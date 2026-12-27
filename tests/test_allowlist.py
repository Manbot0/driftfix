"""Tests for the operator allowlist (known-benign actor suppression). Hermetic."""

from driftfix.allowlist import Allowlist
from driftfix.cloudtrail import ParsedEvent


def _ev(name="AttachUserPolicy", username=None, source_ip=None, user_agent=None,
        arn=None, issuer_arn=None):
    identity = {}
    if arn:
        identity["arn"] = arn
    if issuer_arn:
        identity["sessionContext"] = {"sessionIssuer": {"arn": issuer_arn}}
    return ParsedEvent(
        event_id="e", name=name, time="", username=username, source_ip=source_ip,
        user_agent=user_agent, aws_region="us-east-1", error_code=None,
        event_source="iam.amazonaws.com",
        raw={"userIdentity": identity} if identity else {},
    )


def test_empty_allowlist_expects_nothing():
    al = Allowlist()
    assert al.is_empty
    assert al.match_reason(_ev(username="anyone")) is None
    assert not al.is_expected(_ev(source_ip="203.0.113.1"))


def test_from_params_tolerates_none_and_junk():
    assert Allowlist.from_params(None).is_empty
    assert Allowlist.from_params("not a dict").is_empty
    assert Allowlist.from_params({}).is_empty
    assert not Allowlist.from_params({"principals": ["x"]}).is_empty


def test_principal_matches_username_arn_and_issuer():
    al = Allowlist(principals=["ci-deployer"])
    assert al.is_expected(_ev(username="ci-deployer"))
    assert al.is_expected(_ev(arn="arn:aws:iam::123:role/ci-deployer"))
    # Assumed-role session: the issuer ARN carries the role name.
    assert al.is_expected(_ev(
        issuer_arn="arn:aws:iam::123:role/ci-deployer"))
    assert not al.is_expected(_ev(username="attacker"))


def test_principal_match_is_case_sensitive():
    al = Allowlist(principals=["ci-deployer"])
    assert not al.is_expected(_ev(username="CI-Deployer"))


def test_source_ip_exact_and_cidr():
    al = Allowlist(source_ips=["203.0.113.7", "10.0.0.0/8"])
    assert al.is_expected(_ev(source_ip="203.0.113.7"))      # exact
    assert al.is_expected(_ev(source_ip="10.1.2.3"))         # in CIDR
    assert not al.is_expected(_ev(source_ip="192.0.2.1"))    # outside
    assert al.match_reason(_ev(source_ip="10.1.2.3")) == "source_ip=10.1.2.3"


def test_malformed_cidr_fails_closed():
    # A typo'd network must not raise and must not match any real address in
    # the range the operator presumably intended.
    al = Allowlist(source_ips=["10.0.0.0/999"])
    assert al.is_expected(_ev(source_ip="10.0.0.1")) is False
    assert al.is_expected(_ev(source_ip="10.255.255.255")) is False


def test_user_agent_is_case_insensitive_substring():
    al = Allowlist(user_agents=["Terraform"])
    assert al.is_expected(_ev(user_agent="APN/1.0 HashiCorp/1.0 terraform/1.7"))
    assert not al.is_expected(_ev(user_agent="aws-cli/2.0"))


def test_partition_preserves_order_and_splits():
    al = Allowlist(principals=["ci"])
    events = [_ev(username="ci"), _ev(username="attacker"), _ev(username="ci")]
    flagged, expected = al.partition(events)
    assert len(flagged) == 1 and len(expected) == 2
    assert flagged[0].username == "attacker"


# --- scoped (principal, action) pairs ------------------------------------

def test_pair_scopes_suppression_to_listed_actions():
    # The deploy role is benign *only* for AttachRolePolicy, not StopLogging.
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": ["AttachRolePolicy", "PutRolePolicy"]}])
    assert al.is_expected(_ev(name="AttachRolePolicy", username="deploy-role"))
    assert al.is_expected(_ev(name="PutRolePolicy",
                              arn="arn:aws:iam::1:role/deploy-role"))
    # A dangerous action by the same role is NOT suppressed.
    assert not al.is_expected(_ev(name="StopLogging", username="deploy-role"))


def test_pair_action_match_is_case_insensitive():
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": ["attachrolepolicy"]}])
    assert al.is_expected(_ev(name="AttachRolePolicy", username="deploy-role"))


def test_pair_principal_match_is_case_sensitive_like_principals():
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": ["AttachRolePolicy"]}])
    assert not al.is_expected(_ev(name="AttachRolePolicy", username="Deploy-Role"))


def test_pair_requires_both_principal_and_action():
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": ["AttachRolePolicy"]}])
    # Right action, wrong principal -> flagged.
    assert not al.is_expected(_ev(name="AttachRolePolicy", username="attacker"))
    # Right principal, unlisted action -> flagged.
    assert not al.is_expected(_ev(name="CreateAccessKey", username="deploy-role"))


def test_pair_wildcard_expects_every_action():
    al = Allowlist(pairs=[{"principal": "break-glass", "actions": ["*"]}])
    assert al.is_expected(_ev(name="StopLogging", username="break-glass"))
    assert al.is_expected(_ev(name="DeleteTrail", username="break-glass"))
    assert not al.is_expected(_ev(name="StopLogging", username="someone-else"))


def test_pair_accepts_single_action_string():
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": "AttachRolePolicy"}])
    assert al.is_expected(_ev(name="AttachRolePolicy", username="deploy-role"))


def test_malformed_pairs_fail_closed():
    # Missing principal, missing actions, empty actions, and non-dict entries
    # all expect nothing rather than widening to a blanket principal match.
    al = Allowlist(pairs=[
        {"actions": ["AttachRolePolicy"]},   # no principal
        {"principal": "deploy-role"},         # no actions
        {"principal": "deploy-role", "actions": []},
        "not-a-dict",
        None,
    ])
    assert al.is_empty
    assert not al.is_expected(_ev(name="AttachRolePolicy", username="deploy-role"))


def test_pair_reason_string_names_principal_and_action():
    al = Allowlist(pairs=[{"principal": "deploy-role",
                           "actions": ["AttachRolePolicy"]}])
    reason = al.match_reason(_ev(name="AttachRolePolicy", username="deploy-role"))
    assert reason == "pair~deploy-role:AttachRolePolicy"


def test_from_params_reads_pairs():
    al = Allowlist.from_params(
        {"pairs": [{"principal": "deploy-role", "actions": ["AttachRolePolicy"]}]})
    assert not al.is_empty
    assert al.is_expected(_ev(name="AttachRolePolicy", username="deploy-role"))
