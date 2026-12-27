"""Tests for the GuardDuty-equivalent management-event signatures. Hermetic.

Each signature gets a fire case and a quiet (no-match) case, using fake STS /
CloudTrail clients and hand-built CloudTrail events. No AWS, no network.
"""

import json
from datetime import datetime

from driftfix import containment
from driftfix.scenarios import guardduty_signatures as gd

ACCOUNT = "123456789012"
TS = "2026-12-20T10:00:00+00:00"


def _event(
    name,
    *,
    ts=TS,
    source="iam.amazonaws.com",
    ip="198.51.100.7",
    user_agent=None,
    identity=None,
    request=None,
    recipient=ACCOUNT,
    event_id=None,
    error=None,
):
    ui = dict(identity) if identity is not None else {"type": "IAMUser"}
    inner = {
        "eventName": name,
        "eventTime": ts,
        "eventSource": source,
        "sourceIPAddress": ip,
        "userIdentity": ui,
        "recipientAccountId": recipient,
    }
    if error is not None:
        inner["errorCode"] = error
    if user_agent is not None:
        inner["userAgent"] = user_agent
    if request is not None:
        inner["requestParameters"] = request
    return {
        "EventId": event_id or f"evt-{name}-{ts}-{ip}",
        "EventName": name,
        "EventTime": datetime.fromisoformat(ts),
        "EventSource": source,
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
        self._c = {"sts": FakeSTS(), "cloudtrail": FakeCloudTrail(events)}

    def client(self, service, region=None):
        return self._c[service]


def _run(events, **kwargs):
    return gd.run(FakeSession(events), lookback_days=14, regions=["us-east-1"], **kwargs).to_dict()


def test_allowlist_suppresses_matched_events():
    # Two StopLogging calls: one from a CloudFormation user-agent (held out),
    # one without (still fires the CloudTrailLoggingDisabled signature).
    events = [
        _event("StopLogging", source="cloudtrail.amazonaws.com",
               user_agent="aws-cloudformation/1.0 exec-env/AWS_ECS"),
        _event("StopLogging", source="cloudtrail.amazonaws.com", ip="203.0.113.9"),
    ]
    bundle = _run(events, allowlist={"user_agents": ["aws-cloudformation"]})
    sup = [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"][0]
    assert sup["severity"] == "info"
    assert sup["evidence"][0]["suppressed_count"] == 1
    assert sup["evidence"][0]["allowlist_reasons"] == {"user_agent~aws-cloudformation": 1}
    # the non-allowlisted StopLogging still fires
    assert [f for f in bundle["findings"]
            if f["step"] == "cloudtrail_logging_disabled" and f["severity"] != "info"]


def test_allowlist_absent_adds_no_suppressed_finding():
    bundle = _run([_event("StopLogging", source="cloudtrail.amazonaws.com")])
    assert not [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"]


def _step(bundle, step, sev=None):
    found = [f for f in bundle["findings"] if f["step"] == step]
    if sev:
        return [f for f in found if f["severity"] == sev]
    return found


def _gd_types(finding):
    for block in finding["evidence"]:
        if "guardduty_finding_types" in block:
            return block["guardduty_finding_types"]
    return []


def _fired(bundle, step):
    """A step fired if it has a non-info finding with that step id."""
    return [f for f in _step(bundle, step) if f["severity"] != "info"]


# --- CloudTrailLoggingDisabled ---------------------------------------------


def test_stop_logging_fires_high():
    b = _run([_event("StopLogging", source="cloudtrail.amazonaws.com")])
    f = _fired(b, "cloudtrail_logging_disabled")
    assert f and f[0]["severity"] == "high"
    assert "Stealth:IAMUser/CloudTrailLoggingDisabled" in _gd_types(f[0])


def test_update_trail_weakening_fires_medium():
    b = _run([_event("UpdateTrail", source="cloudtrail.amazonaws.com",
                     request={"includeGlobalServiceEvents": False})])
    assert _fired(b, "cloudtrail_logging_disabled")[0]["severity"] == "medium"


def test_update_trail_noop_is_quiet():
    b = _run([_event("UpdateTrail", source="cloudtrail.amazonaws.com",
                     request={"includeGlobalServiceEvents": True, "isMultiRegionTrail": True})])
    assert not _fired(b, "cloudtrail_logging_disabled")
    assert _step(b, "cloudtrail_logging_disabled", "info")


# --- PasswordPolicyChange --------------------------------------------------


def test_password_policy_weakened_fires():
    b = _run([_event("UpdateAccountPasswordPolicy",
                     request={"requireSymbols": False, "requireNumbers": False,
                              "minimumPasswordLength": 6})])
    f = _fired(b, "password_policy_weakened")
    assert f and f[0]["severity"] == "medium"
    assert "Stealth:IAMUser/PasswordPolicyChange" in _gd_types(f[0])


def test_password_policy_deleted_fires_high():
    b = _run([_event("DeleteAccountPasswordPolicy")])
    assert _fired(b, "password_policy_weakened")[0]["severity"] == "high"


def test_strong_password_policy_is_quiet():
    b = _run([_event("UpdateAccountPasswordPolicy",
                     request={"requireSymbols": True, "requireNumbers": True,
                              "requireUppercaseCharacters": True,
                              "requireLowercaseCharacters": True,
                              "minimumPasswordLength": 16,
                              "passwordReusePrevention": 24, "maxPasswordAge": 60})])
    assert not _fired(b, "password_policy_weakened")


# --- Root / ShortTermRoot --------------------------------------------------


def test_root_usage_fires():
    b = _run([_event("CreateUser", identity={"type": "Root"})])
    f = _fired(b, "root_credential_usage")
    assert f and "Policy:IAMUser/RootCredentialUsage" in _gd_types(f[0])


def test_no_root_usage_is_quiet():
    b = _run([_event("CreateUser", identity={"type": "IAMUser"})])
    assert not _fired(b, "root_credential_usage")
    assert not _fired(b, "short_term_root_credential_usage")


def test_short_term_root_via_asia_key_fires():
    b = _run([_event("GetCallerIdentity",
                     identity={"type": "Root", "accessKeyId": "ASIAEXAMPLE123"})])
    assert _fired(b, "short_term_root_credential_usage")


def test_short_term_root_via_session_context_fires():
    b = _run([_event("ListBuckets",
                     identity={"type": "Root", "sessionContext": {"attributes": {}}})])
    assert _fired(b, "short_term_root_credential_usage")


def test_long_term_root_not_flagged_short_term():
    b = _run([_event("CreateUser", identity={"type": "Root", "accessKeyId": "AKIALONGTERM"})])
    assert _fired(b, "root_credential_usage")
    assert not _fired(b, "short_term_root_credential_usage")


# --- PenTest user agent ----------------------------------------------------


def test_pentest_iam_user_agent_fires():
    b = _run([_event("ListUsers", source="iam.amazonaws.com",
                     user_agent="aws-cli/2.1 Python/3.11 Linux/kali-6.0 botocore/2")])
    f = _fired(b, "pentest_user_agent")
    assert f and "PenTest:IAMUser/KaliLinux" in _gd_types(f[0])


def test_pentest_s3_user_agent_fires_separately():
    b = _run([_event("ListBuckets", source="s3.amazonaws.com",
                     user_agent="S3Console Parrot Security 5.3")])
    f = _fired(b, "pentest_user_agent_s3")
    assert f and "PenTest:S3/ParrotLinux" in _gd_types(f[0])
    assert not _fired(b, "pentest_user_agent")


def test_normal_user_agent_is_quiet():
    b = _run([_event("ListUsers", user_agent="aws-cli/2.15 Python/3.12 Darwin/23")])
    assert not _fired(b, "pentest_user_agent")
    assert not _fired(b, "pentest_user_agent_s3")


# --- S3 Block Public Access ------------------------------------------------


def test_bucket_bpa_disabled_fires():
    b = _run([_event("PutBucketPublicAccessBlock", source="s3.amazonaws.com",
                     request={"PublicAccessBlockConfiguration": {"BlockPublicAcls": False}})])
    f = _fired(b, "s3_block_public_access_disabled")
    assert f and "Policy:S3/BucketBlockPublicAccessDisabled" in _gd_types(f[0])


def test_account_bpa_disabled_fires():
    b = _run([_event("PutPublicAccessBlock", source="s3-control.amazonaws.com",
                     request={"PublicAccessBlockConfiguration": {"RestrictPublicBuckets": False}})])
    f = _fired(b, "s3_block_public_access_disabled")
    assert "Policy:S3/AccountBlockPublicAccessDisabled" in _gd_types(f[0])


def test_bpa_all_true_is_quiet():
    b = _run([_event("PutBucketPublicAccessBlock", source="s3.amazonaws.com",
                     request={"PublicAccessBlockConfiguration": {
                         "BlockPublicAcls": True, "IgnorePublicAcls": True,
                         "BlockPublicPolicy": True, "RestrictPublicBuckets": True}})])
    assert not _fired(b, "s3_block_public_access_disabled")


# --- S3 public / anonymous access granted ----------------------------------


def test_acl_all_users_is_anonymous():
    acp = {"AccessControlPolicy": {"AccessControlList": {"Grant": [
        {"Grantee": {"URI": gd._ACL_ALL_USERS}, "Permission": "READ"}]}}}
    b = _run([_event("PutBucketAcl", source="s3.amazonaws.com", request=acp)])
    f = _fired(b, "s3_public_access_granted")
    assert f and "Policy:S3/BucketAnonymousAccessGranted" in _gd_types(f[0])
    assert f[0]["severity"] == "high"


def test_acl_authenticated_users_is_public():
    acp = {"AccessControlPolicy": {"AccessControlList": {"Grant": [
        {"Grantee": {"URI": gd._ACL_AUTH_USERS}, "Permission": "READ"}]}}}
    b = _run([_event("PutBucketAcl", source="s3.amazonaws.com", request=acp)])
    assert "Policy:S3/BucketPublicAccessGranted" in _gd_types(_fired(b, "s3_public_access_granted")[0])


def test_bucket_policy_wildcard_principal_is_public():
    pol = {"bucketPolicy": {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::b/*"}]}}
    b = _run([_event("PutBucketPolicy", source="s3.amazonaws.com", request=pol)])
    assert _fired(b, "s3_public_access_granted")


def test_canned_public_read_is_anonymous():
    b = _run([_event("PutBucketAcl", source="s3.amazonaws.com",
                     request={"x-amz-acl": "public-read"})])
    assert "Policy:S3/BucketAnonymousAccessGranted" in _gd_types(_fired(b, "s3_public_access_granted")[0])


def test_private_acl_is_quiet():
    acp = {"AccessControlPolicy": {"AccessControlList": {"Grant": [
        {"Grantee": {"ID": "canonical-owner-id"}, "Permission": "FULL_CONTROL"}]}}}
    b = _run([_event("PutBucketAcl", source="s3.amazonaws.com", request=acp)])
    assert not _fired(b, "s3_public_access_granted")


def test_scoped_principal_policy_is_quiet():
    pol = {"bucketPolicy": {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/app"},
         "Action": "s3:GetObject"}]}}
    b = _run([_event("PutBucketPolicy", source="s3.amazonaws.com", request=pol)])
    assert not _fired(b, "s3_public_access_granted")


# --- S3 server access logging disabled -------------------------------------


def test_logging_disabled_fires():
    b = _run([_event("PutBucketLogging", source="s3.amazonaws.com",
                     request={"BucketLoggingStatus": {}})])
    f = _fired(b, "s3_server_access_logging_disabled")
    assert f and f[0]["severity"] == "low"
    assert "Stealth:S3/ServerAccessLoggingDisabled" in _gd_types(f[0])


def test_logging_enabled_is_quiet():
    b = _run([_event("PutBucketLogging", source="s3.amazonaws.com",
                     request={"BucketLoggingStatus": {"LoggingEnabled": {
                         "TargetBucket": "logs", "TargetPrefix": "b/"}}})])
    assert not _fired(b, "s3_server_access_logging_disabled")


# --- Instance / Resource credential exfiltration ---------------------------


def _role_event(role, session_name, ip, *, recipient=ACCOUNT, cred_account=ACCOUNT, source="iam.amazonaws.com"):
    arn = f"arn:aws:sts::{cred_account}:assumed-role/{role}/{session_name}"
    return _event(
        "ListBuckets", source=source, ip=ip,
        identity={"type": "AssumedRole", "arn": arn, "accountId": cred_account},
        recipient=recipient,
        event_id=f"evt-{session_name}-{ip}",
    )


def test_instance_creds_from_external_ip_is_outside():
    b = _run([_role_event("app-role", "i-0abc123", "203.0.113.9")])
    f = _fired(b, "resource_credential_exfiltration")
    assert f and f[0]["severity"] == "high"
    assert "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS" in _gd_types(f[0])


def test_instance_creds_cross_account_is_inside():
    # Source is AWS-internal, but the credential's account differs from the recipient.
    b = _run([_role_event("app-role", "i-0abc123", "AWS Internal",
                          cred_account="999988887777", recipient=ACCOUNT)])
    f = _fired(b, "resource_credential_exfiltration")
    assert "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS" in _gd_types(f[0])


def test_instance_creds_on_box_internal_is_quiet():
    b = _run([_role_event("app-role", "i-0abc123", "AWS Internal")])
    assert not _fired(b, "resource_credential_exfiltration")


def test_named_lambda_role_from_external_is_resource_exfil():
    b = _run([_role_event("my-lambda-exec", "sess-xyz", "203.0.113.9")],
             compute_roles=["my-lambda-exec"])
    f = _fired(b, "resource_credential_exfiltration")
    assert "UnauthorizedAccess:IAMUser/ResourceCredentialExfiltration.OutsideAWS" in _gd_types(f[0])


def test_unnamed_human_role_from_external_is_quiet():
    # An ordinary assumed-role session from an external IP must NOT fire
    # (no instance marker, role not named as a compute role).
    b = _run([_role_event("developer-role", "alice", "203.0.113.9")])
    assert not _fired(b, "resource_credential_exfiltration")


# --- cross-cutting ---------------------------------------------------------


def test_clean_account_all_quiet():
    b = _run([_event("ListBuckets", source="s3.amazonaws.com",
                     user_agent="aws-cli/2.15 Darwin/23")])
    non_info = [f for f in b["findings"]
                if f["severity"] != "info" and f["step"] not in ("caller_identity", "collect_activity")]
    assert non_info == []
    assert b["highest_severity"] == "info"


def test_audit_trail_and_step_order():
    b = _run([])
    ops = {(a["service"], a["operation"]) for a in b["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("cloudtrail", "LookupEvents") in ops
    assert all(a["purpose"] for a in b["actions"])
    assert [s.name for s in gd.build_playbook()] == [
        "caller_identity", "collect_activity", "allowlist_suppressed",
        "cloudtrail_logging_disabled",
        "password_policy_weakened", "root_credential_usage",
        "short_term_root_credential_usage", "pentest_user_agent",
        "s3_block_public_access_disabled", "s3_public_access_granted",
        "s3_server_access_logging_disabled", "resource_credential_exfiltration",
    ]


def test_deterministic_same_events_same_findings():
    events = [_event("StopLogging", source="cloudtrail.amazonaws.com"),
              _event("CreateUser", identity={"type": "Root"})]
    a = _run(list(events))
    b = _run(list(events))
    assert a["findings"] == b["findings"]


def test_fired_findings_flow_into_containment():
    b = _run([_event("StopLogging", source="cloudtrail.amazonaws.com")])
    rec = containment.recommend(b)
    steps = {r["step"] for r in rec["recommendations"]}
    assert "cloudtrail_logging_disabled" in steps
    actions = next(r for r in rec["recommendations"]
                   if r["step"] == "cloudtrail_logging_disabled")["actions"]
    assert actions and actions[0]["cli"]


def test_multiple_signatures_coexist():
    b = _run([
        _event("StopLogging", source="cloudtrail.amazonaws.com"),
        _event("DeleteAccountPasswordPolicy"),
        _event("CreateUser", identity={"type": "Root"}),
        _role_event("app-role", "i-0abc123", "203.0.113.9"),
    ])
    assert _fired(b, "cloudtrail_logging_disabled")
    assert _fired(b, "password_policy_weakened")
    assert _fired(b, "root_credential_usage")
    assert _fired(b, "resource_credential_exfiltration")
    assert b["highest_severity"] == "high"


# --- outcome-aware severity: denied config-changes vs usage signals --------

def test_denied_stop_logging_is_downgraded_to_medium():
    # A StopLogging that was denied blinded nothing: HIGH -> MEDIUM, marked attempt.
    b = _run([_event("StopLogging", source="cloudtrail.amazonaws.com", error="AccessDenied")])
    f = _fired(b, "cloudtrail_logging_disabled")
    assert f and f[0]["severity"] == "medium"
    assert "attempted" in f[0]["title"].lower()
    row = next(bl for bl in f[0]["evidence"] if "matches" in bl)["matches"][0]
    assert row["error_code"] == "AccessDenied" and row["succeeded"] is False


def test_denied_delete_password_policy_is_downgraded():
    # Deletion would be HIGH; denied -> MEDIUM.
    b = _run([_event("DeleteAccountPasswordPolicy", error="AccessDenied")])
    assert _fired(b, "password_policy_weakened")[0]["severity"] == "medium"


def test_denied_s3_public_grant_is_downgraded_to_medium():
    b = _run([_event("PutBucketPolicy", source="s3.amazonaws.com", error="AccessDenied",
                     request={"bucketPolicy": {"Statement": [
                         {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}})])
    f = _fired(b, "s3_public_access_granted")
    assert f and f[0]["severity"] == "medium"        # HIGH -> MEDIUM
    assert "attempted" in f[0]["title"].lower()


def test_denied_root_use_stays_full_severity():
    # A denied root call still proves root creds are active -> NOT downgraded.
    b = _run([_event("CreateUser", identity={"type": "Root"}, error="AccessDenied")])
    f = _fired(b, "root_credential_usage")
    assert f and f[0]["severity"] == "medium"         # unchanged
    assert "attempted" not in f[0]["title"].lower()


def test_succeeded_stop_logging_still_high_with_denied_sibling_noted():
    b = _run([
        _event("StopLogging", source="cloudtrail.amazonaws.com"),                 # succeeded
        _event("DeleteTrail", source="cloudtrail.amazonaws.com", error="AccessDenied"),  # denied
    ])
    f = _fired(b, "cloudtrail_logging_disabled")[0]
    assert f["severity"] == "high"
    outcomes = {r["event"]: r["succeeded"]
                for r in next(bl for bl in f["evidence"] if "matches" in bl)["matches"]}
    assert outcomes == {"StopLogging": True, "DeleteTrail": False}
