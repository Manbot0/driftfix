"""Tests for the foothold (maintaining-access) playbook. Hermetic fakes."""

import json
from datetime import datetime, timezone

from driftfix.scenarios import foothold

ACCOUNT = "123456789012"


def _event(name, ts, source="iam.amazonaws.com", ip="198.51.100.5",
           user_agent="aws-cli/2.0", policy_arn=None, config_type=None, error=None):
    inner = {
        "eventName": name,
        "eventTime": ts,
        "eventSource": source,
        "sourceIPAddress": ip,
        "userAgent": user_agent,
        "awsRegion": "us-east-1",
        "userIdentity": {"type": "IAMUser", "userName": "attacker"},
    }
    if error:
        inner["errorCode"] = error
    params = {}
    if policy_arn:
        params["policyArn"] = policy_arn
    if config_type:
        params["configurationType"] = config_type
    if params:
        inner["requestParameters"] = params
    return {
        "EventId": f"evt-{name}-{ts}",
        "EventName": name,
        "EventTime": datetime.fromisoformat(ts),
        "EventSource": source,
        "Username": "attacker",
        "CloudTrailEvent": json.dumps(inner),
    }


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir", "UserId": "AIDA"}


class FakeCloudTrail:
    def __init__(self, events):
        self._events = events

    def lookup_events(self, **kwargs):
        return {"Events": self._events}


class FakeSession:
    def __init__(self, events):
        self._clients = {"sts": FakeSTS(), "cloudtrail": FakeCloudTrail(events)}

    def client(self, service):
        return self._clients[service]


def _run(events):
    return foothold.run(FakeSession(events), lookback_days=14).to_dict()


def _run_al(events, allowlist):
    return foothold.run(
        FakeSession(events), lookback_days=14, allowlist=allowlist
    ).to_dict()


def test_allowlist_partially_suppresses_and_still_fires_on_flagged():
    # Two admin grants: one from an allowlisted automation network (held out),
    # one from an external IP (still fires CRITICAL).
    events = [
        _event("AttachUserPolicy", "2026-12-21T02:00:00+00:00", ip="10.0.0.5",
               policy_arn=foothold.ADMIN_POLICY_ARN),
        _event("AttachUserPolicy", "2026-12-21T03:00:00+00:00", ip="203.0.113.9",
               policy_arn=foothold.ADMIN_POLICY_ARN),
    ]
    bundle = _run_al(events, {"source_ips": ["10.0.0.0/8"]})
    pg = [f for f in bundle["findings"] if f["step"] == "privilege_grants"][0]
    assert pg["severity"] == "critical"
    sup = [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"][0]
    assert sup["severity"] == "info"
    ev = sup["evidence"][0]
    assert ev["suppressed_count"] == 1
    assert ev["allowlist_reasons"] == {"source_ip=10.0.0.5": 1}


def test_allowlist_can_fully_suppress_a_matcher():
    # The only principal-creation is from the allowlisted network: new_principals
    # sees nothing flagged and stays INFO.
    events = [_event("CreateUser", "2026-12-21T02:00:00+00:00", ip="10.0.0.5")]
    bundle = _run_al(events, {"source_ips": ["10.0.0.0/8"]})
    np = [f for f in bundle["findings"] if f["step"] == "new_principals"][0]
    assert np["severity"] == "info"
    assert [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"]


def test_no_allowlist_finding_without_a_match():
    # Default (no allowlist) adds no allowlist_suppressed finding.
    bundle = _run([_event("CreateUser", "2026-12-21T02:00:00+00:00")])
    assert not [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"]


def _step(bundle, step):
    return next(f for f in bundle["findings"] if f["step"] == step)


def test_clean_account_has_no_foothold_findings():
    bundle = _run([
        _event("DescribeInstances", "2026-12-20T10:00:00+00:00", "ec2.amazonaws.com"),
    ])
    assert bundle["highest_severity"] in ("info", "low")
    assert bundle["errors"] == []


def test_new_principals_and_credentials_flagged():
    bundle = _run([
        _event("CreateUser", "2026-12-21T00:00:00+00:00"),
        _event("CreateAccessKey", "2026-12-21T00:01:00+00:00"),
        _event("CreateLoginProfile", "2026-12-21T00:02:00+00:00"),
    ])
    assert _step(bundle, "new_principals")["severity"] == "high"
    assert _step(bundle, "credential_implants")["severity"] == "high"


def test_admin_policy_attachment_is_critical():
    bundle = _run([
        _event("AttachUserPolicy", "2026-12-21T00:00:00+00:00",
               policy_arn="arn:aws:iam::aws:policy/AdministratorAccess"),
    ])
    grant = _step(bundle, "privilege_grants")
    assert grant["severity"] == "critical"
    assert bundle["highest_severity"] == "critical"


def test_non_admin_grant_is_high_not_critical():
    bundle = _run([
        _event("AttachUserPolicy", "2026-12-21T00:00:00+00:00",
               policy_arn="arn:aws:iam::aws:policy/AmazonSESFullAccess"),
    ])
    assert _step(bundle, "privilege_grants")["severity"] == "high"


def test_federation_and_trust_flagged():
    bundle = _run([
        _event("GetFederationToken", "2026-12-21T00:00:00+00:00", "sts.amazonaws.com"),
        _event("UpdateAssumeRolePolicy", "2026-12-21T00:01:00+00:00"),
    ])
    assert _step(bundle, "trust_and_federation")["severity"] == "high"


def test_assume_role_variants_caught_by_family():
    # Variants beyond plain AssumeRole must be captured.
    for name in ("AssumeRoleWithWebIdentity", "AssumeRoleWithSAML", "GetSessionToken"):
        bundle = _run([_event(name, "2026-12-21T00:00:00+00:00", "sts.amazonaws.com")])
        assert _step(bundle, "trust_and_federation")["severity"] == "high", name


def test_role_and_group_policy_grants_caught():
    # AttachRolePolicy / AttachGroupPolicy, not just AttachUserPolicy.
    for name in ("AttachRolePolicy", "AttachGroupPolicy", "PutRolePolicy"):
        bundle = _run([_event(name, "2026-12-21T00:00:00+00:00")])
        assert _step(bundle, "privilege_grants")["severity"] in ("high", "critical"), name


def test_get_role_recon_is_not_a_foothold_action():
    # Read/recon (GetRole) must not trip the foothold flags.
    bundle = _run([_event("GetRole", "2026-12-21T00:00:00+00:00")])
    assert bundle["highest_severity"] in ("info", "low")


def test_iam_write_from_lambda_is_critical():
    bundle = _run([
        _event("CreateUser", "2026-12-21T00:00:00+00:00",
               user_agent="aws-sdk-python/1.0 exec-env/AWS_Lambda-python3.12"),
    ])
    lam = _step(bundle, "lambda_backdoor")
    assert lam["severity"] == "critical"


def test_identity_center_mfa_weakening_is_high():
    bundle = _run([
        _event("PutMfaDeviceManagement", "2026-12-21T00:00:00+00:00",
               source="sso.amazonaws.com", config_type="APP_AUTHENTICATION_CONFIGURATION"),
    ])
    sso = _step(bundle, "identity_center")
    assert sso["severity"] == "high"


def test_cloudtrail_tampering_is_critical():
    bundle = _run([
        _event("StopLogging", "2026-12-21T00:00:00+00:00", "cloudtrail.amazonaws.com"),
        _event("DisableAWSServiceAccess", "2026-12-21T00:01:00+00:00", "organizations.amazonaws.com"),
    ])
    tamper = _step(bundle, "control_tampering")
    assert tamper["severity"] == "critical"


def test_audit_trail_and_order():
    bundle = _run([])
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("cloudtrail", "LookupEvents") in ops
    assert all(a["purpose"] for a in bundle["actions"])
    assert [s.name for s in foothold.build_playbook()] == [
        "caller_identity",
        "collect_activity",
        "allowlist_suppressed",
        "new_principals",
        "credential_implants",
        "privilege_grants",
        "trust_and_federation",
        "lambda_backdoor",
        "identity_center",
        "control_tampering",
    ]


# --- outcome-aware severity: denied foothold attempts must not read as a breach

def test_denied_only_actions_are_downgraded_and_marked_attempts():
    ts = "2026-12-21T02:00:00+00:00"
    bundle = _run([
        _event("CreateUser", ts, error="AccessDenied"),
        _event("CreateAccessKey", ts, error="AccessDenied"),
        _event("AttachUserPolicy", ts, policy_arn=foothold.ADMIN_POLICY_ARN, error="AccessDenied"),
        _event("AssumeRole", ts, source="sts.amazonaws.com", error="AccessDenied"),
        _event("StopLogging", ts, source="cloudtrail.amazonaws.com", error="AccessDenied"),
    ])
    # Each would-be finding drops one level, and nothing is critical.
    assert _step(bundle, "new_principals")["severity"] == "medium"
    assert _step(bundle, "credential_implants")["severity"] == "medium"
    assert _step(bundle, "privilege_grants")["severity"] == "high"      # admin CRITICAL -> HIGH
    assert _step(bundle, "trust_and_federation")["severity"] == "medium"
    assert _step(bundle, "control_tampering")["severity"] == "high"     # blinding CRITICAL -> HIGH
    assert bundle["highest_severity"] != "critical"
    for step in ("new_principals", "privilege_grants", "control_tampering"):
        assert "attempted" in _step(bundle, step)["title"].lower()


def test_denied_admin_grant_is_not_critical():
    bundle = _run([
        _event("AttachUserPolicy", "2026-12-21T02:00:00+00:00",
               policy_arn=foothold.ADMIN_POLICY_ARN, error="AccessDenied"),
    ])
    grant = _step(bundle, "privilege_grants")
    assert grant["severity"] == "high"            # downgraded from critical
    assert "attempted" in grant["title"].lower()
    ev = grant["evidence"][0]["events"][0]
    assert ev["succeeded"] is False and ev["username"] == "attacker"


def test_succeeded_action_keeps_full_severity_even_with_a_denied_sibling():
    ts = "2026-12-21T02:00:00+00:00"
    bundle = _run([
        _event("CreateAccessKey", ts),                       # succeeded
        _event("CreateLoginProfile", ts, error="AccessDenied"),  # denied
    ])
    impl = _step(bundle, "credential_implants")
    assert impl["severity"] == "high"
    outcomes = {e["name"]: e["succeeded"] for e in impl["evidence"][0]["events"]}
    assert outcomes == {"CreateAccessKey": True, "CreateLoginProfile": False}
