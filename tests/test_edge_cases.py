"""Branch and edge-case tests for coverage, specs, signatures and IMDS. Hermetic."""

import copy
import json

import pytest

from driftfix import containment, coverage, spec
from driftfix.cloudtrail import MAX_PAGES, parse_event
from driftfix.evidence import EvidenceBundle
from driftfix.runner import IncidentContext
from driftfix.scenarios import guardduty_signatures as gd
from driftfix.scenarios import imds

ACCOUNT = "123456789012"
OTHER_ACCOUNT = "999999999999"


# --- coverage: advanced event selectors --------------------------------------


def _advanced(**fields):
    return {"FieldSelectors": [{"Field": k.replace("_", "."), "Equals": v}
                               for k, v in fields.items()]}


@pytest.mark.parametrize(
    "read_only, expected",
    [(None, "All"), (["true"], "ReadOnly"), (["false"], "WriteOnly")],
)
def test_advanced_management_selector_read_write_type(read_only, expected):
    fields = {"eventCategory": ["Management"]}
    if read_only:
        fields["readOnly"] = read_only
    mgmt, rw, data = coverage._parse_selectors(
        {"AdvancedEventSelectors": [_advanced(**fields)]})
    assert (mgmt, rw, data) == (True, {expected}, set())


def test_advanced_data_selector_reports_resource_type_only():
    mgmt, rw, data = coverage._parse_selectors({"AdvancedEventSelectors": [
        _advanced(eventCategory=["Data"], resources_type=["AWS::S3::Object"])]})
    assert (mgmt, rw, data) == (False, set(), {"AWS::S3::Object"})


# --- spec validator ----------------------------------------------------------


def _problems(mutate):
    s = copy.deepcopy(spec.load_spec("iam"))
    mutate(s)
    return " | ".join(spec.validate_spec(s))


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda s: s.update(event_source=""), "'event_source'"),
        (lambda s: s.update(scenarios=[]), "non-empty list"),
        (lambda s: s.update(scenarios="x"), "non-empty list"),
        (lambda s: s["scenarios"].append("x"), "must be an object"),
        (lambda s: s["scenarios"][0].update(kind="rumour"), "kind must be"),
        (lambda s: s["scenarios"][0].update(log_source="flow"), "log_source must be"),
        (lambda s: s["scenarios"][0].pop("hunt"), "missing 'hunt'"),
        (lambda s: s["scenarios"][0]["hunt"].update(prefixes="Put"), "hunt.prefixes"),
        (lambda s: s["scenarios"][0]["hunt"].update(mode="some"), "hunt.mode"),
        (lambda s: s["scenarios"][0].update(containment=["x"]), "containment[0]: must be"),
    ],
)
def test_validator_rejects_malformed_specs(mutate, expected):
    assert expected in _problems(mutate)


# --- GuardDuty-equivalent signatures: individual predicates ------------------


def _parsed(name="X", ip=None, identity=None, request=None, recipient=None, extra=None):
    inner = {"userIdentity": identity or {}}
    if ip:
        inner["sourceIPAddress"] = ip
    if request is not None:
        inner["requestParameters"] = request
    if recipient:
        inner["recipientAccountId"] = recipient
    inner.update(extra or {})
    return parse_event({"EventName": name, "CloudTrailEvent": json.dumps(inner)})


@pytest.mark.parametrize(
    "ip, external",
    [
        ("203.0.113.9", True),
        ("2001:db8::1", True),
        (None, False),
        ("AWS Internal", False),
        ("lambda.amazonaws.com", False),
        ("vpce-0abc", False),
        ("unknown", False),
    ],
)
def test_external_source_classification(ip, external):
    assert gd._is_external_source(ip) is external


@pytest.mark.parametrize(
    "request_parameters, disabled",
    [
        ({"BucketLoggingStatus": {}}, True),
        ({"BucketLoggingStatus": {"LoggingEnabled": ""}}, True),
        ({}, True),
        ({"BucketLoggingStatus": {"LoggingEnabled": {"TargetBucket": "logs"}}}, False),
        ({"LoggingEnabled": {"TargetBucket": "logs"}}, False),
        ({"BucketLoggingStatus": "unexpected"}, False),
    ],
)
def test_server_access_logging_disable_shapes(request_parameters, disabled):
    assert gd._logging_disabled(_parsed(request=request_parameters)) is disabled


def test_acl_grantees_accepts_a_single_grant_object():
    request = {"AccessControlPolicy": {"AccessControlList": {
        "Grant": {"Grantee": {"URI": gd._ACL_ALL_USERS}}}}}
    assert gd._acl_grantees(request) == [gd._ACL_ALL_USERS]


@pytest.mark.parametrize(
    "request_parameters",
    [{}, {"AccessControlPolicy": {}},
     {"AccessControlPolicy": {"AccessControlList": {"Grant": "x"}}}],
)
def test_acl_grantees_tolerates_missing_or_odd_shapes(request_parameters):
    assert gd._acl_grantees(request_parameters) == []


@pytest.mark.parametrize(
    "statement, public",
    [
        ({"Effect": "Allow", "Principal": "*"}, True),
        ({"Effect": "Allow", "Principal": {"AWS": ["*"]}}, True),
        ({"Effect": "Deny", "Principal": "*"}, False),
        ({"Effect": "Allow", "Principal": {"AWS": ACCOUNT}}, False),
        ({"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}}, False),
    ],
)
def test_wildcard_bucket_policy_detection(statement, public):
    for document in ({"Statement": statement}, json.dumps({"Statement": [statement]})):
        assert gd._policy_is_wildcard_public({"bucketPolicy": document}) is public


def test_unparseable_bucket_policy_is_not_flagged():
    assert gd._policy_is_wildcard_public({"bucketPolicy": "{"}) is False


def test_compute_role_name_can_come_from_the_session_issuer():
    identity = {"type": "AssumedRole", "arn": "",
                "sessionContext": {"sessionIssuer": {"userName": "task-role"}}}
    assert gd._compute_role(_parsed(identity=identity), {"task-role"}) == (
        "resource-role", "")
    assert gd._compute_role(_parsed(identity=identity), set()) is None


def test_cross_account_indicators():
    same = _parsed(identity={"accountId": ACCOUNT}, recipient=ACCOUNT)
    different = _parsed(identity={"accountId": ACCOUNT}, recipient=OTHER_ACCOUNT)
    enriched = _parsed(extra={"service": {"action": {"awsApiCallAction": {
        "remoteAccountDetails": {"accountId": OTHER_ACCOUNT}}}}})
    assert gd._cross_account(same, ACCOUNT) is False
    assert gd._cross_account(different, ACCOUNT) is True
    assert gd._cross_account(enriched, ACCOUNT) is True


# --- IMDS -------------------------------------------------------------------


def test_instance_ips_include_every_network_interface_address():
    instance = {
        "PrivateIpAddress": "10.0.0.5",
        "NetworkInterfaces": [{"PrivateIpAddresses": [
            {"PrivateIpAddress": "10.0.1.7", "Association": {"PublicIp": "198.51.100.4"}},
            {"PrivateIpAddress": "10.0.1.8"},
        ]}],
    }
    assert imds._instance_ips(instance) == {
        "10.0.0.5", "10.0.1.7", "198.51.100.4", "10.0.1.8"}


def test_describe_instances_pagination_is_bounded():
    class EC2:
        requests = 0

        def describe_instances(self, **kwargs):
            self.requests += 1
            return {"Reservations": [{"Instances": [{"InstanceId": "i-a"}]}],
                    "NextToken": "more"}

    ec2 = EC2()

    class Session:
        def client(self, service, region=None):
            return ec2

    ctx = IncidentContext(Session(), EvidenceBundle(scenario="imds"), {})
    found = imds._describe_instances(ctx, ["us-east-1"])
    assert ec2.requests == len(found) == MAX_PAGES
    assert found[0]["_region"] == "us-east-1"


# --- containment -------------------------------------------------------------


def test_inline_containment_takes_precedence_and_keeps_placeholders():
    action = {"action": "a", "why": "w", "cli": "aws x --bucket <BUCKET>",
              "reversible": False}
    bundle = {"scenario": "imds", "findings": [{
        "step": "imds_posture", "severity": "high",
        "evidence": [{"containment": [action]}]}]}
    [recommendation] = containment.recommend(bundle)["recommendations"]
    assert recommendation["actions"] == [{**action, "caution": ""}]
