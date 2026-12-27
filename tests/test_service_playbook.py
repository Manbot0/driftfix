"""Tests for the generic, spec-driven service playbook. Hermetic."""

import json
from datetime import datetime

from driftfix import containment
from driftfix.evidence import EvidenceBundle, Severity
from driftfix.runner import IncidentContext
from driftfix.scenarios import service_playbook

ACCOUNT = "123456789012"


def _event(name, source, ts="2026-12-20T10:00:00+00:00", ip="203.0.113.9",
           itype="IAMUser", err=None, user="ir-user", agent=None, arn=None):
    identity = {"type": itype, "userName": user}
    if arn:
        identity["arn"] = arn
    inner = {
        "eventName": name, "eventSource": source, "eventTime": ts,
        "sourceIPAddress": ip, "userIdentity": identity,
    }
    if agent:
        inner["userAgent"] = agent
    if err:
        inner["errorCode"] = err
    return {
        "EventId": f"evt-{name}", "EventName": name, "EventSource": source,
        "EventTime": datetime.fromisoformat(ts), "Username": user,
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


def _run(service, events, allowlist=None):
    # Fire-path tests disable coverage; coverage is exercised separately below.
    return service_playbook.run(
        FakeSession(events), service, lookback_days=14, regions=["us-east-1"],
        check_coverage=False, allowlist=allowlist,
    ).to_dict()


def _finding(bundle, step):
    return [f for f in bundle["findings"] if f["step"] == step]


def test_iam_privilege_escalation_fires():
    bundle = _run("iam", [_event("AttachUserPolicy", "iam.amazonaws.com")])
    hit = _finding(bundle, "privilege_escalation")
    assert hit and hit[0]["severity"] == "high"
    assert bundle["highest_severity"] == "high"


def test_denied_only_match_is_downgraded_and_relabelled():
    # Same AttachUserPolicy that fires HIGH when it succeeds, but denied: the
    # action never took effect, so it drops to MEDIUM and is marked an attempt.
    bundle = _run("iam", [_event("AttachUserPolicy", "iam.amazonaws.com", err="AccessDenied")])
    hit = _finding(bundle, "privilege_escalation")[0]
    assert hit["severity"] == "medium"                      # downgraded from high
    assert "attempted" in hit["title"].lower()
    stats = hit["evidence"][0]
    assert stats["succeeded_count"] == 0 and stats["failed_count"] == 1
    sample = stats["matches"][0]
    assert sample["error_code"] == "AccessDenied"
    assert sample["succeeded"] is False
    assert sample["username"] == "ir-user"                  # principal in evidence


def test_succeeded_match_keeps_full_severity_with_outcome_counts():
    bundle = _run("iam", [_event("AttachUserPolicy", "iam.amazonaws.com")])
    hit = _finding(bundle, "privilege_escalation")[0]
    assert hit["severity"] == "high"
    stats = hit["evidence"][0]
    assert stats["succeeded_count"] == 1 and stats["failed_count"] == 0


def test_event_source_filter_excludes_other_services():
    # An EC2 event must not fire an IAM scenario even if names overlapped.
    bundle = _run("iam", [_event("RunInstances", "ec2.amazonaws.com")])
    assert _finding(bundle, "evaluate")  # the "nothing fired" info finding
    assert all(f["severity"] == "info" for f in bundle["findings"])


def test_fired_finding_carries_inline_containment():
    bundle = _run("ec2", [_event("ModifyInstanceMetadataOptions", "ec2.amazonaws.com")])
    hit = _finding(bundle, "imds_weakening")[0]
    blocks = [b for b in hit["evidence"] if "containment" in b]
    assert blocks and blocks[0]["containment"][0]["cli"].startswith("aws ec2 modify-instance-metadata-options")


def test_recommend_containment_consumes_spec_findings():
    bundle = _run("ec2", [_event("ModifyInstanceMetadataOptions", "ec2.amazonaws.com")])
    rec = containment.recommend(bundle)
    assert rec["recommendation_count"] >= 1
    steps = [r["step"] for r in rec["recommendations"]]
    assert "imds_weakening" in steps


def test_no_matches_reports_data_event_caveat_for_s3():
    bundle = _run("s3", [])  # no events at all
    info = _finding(bundle, "evaluate")[0]
    assert info["severity"] == "info"
    assert "data-event logging" in info["detail"]


def test_all_mode_requires_every_action():
    # Drive evaluate() directly with a synthetic 'all'-mode spec.
    spec = {
        "service": "x", "event_source": "x.amazonaws.com",
        "display_name": "X", "description": "d",
        "scenarios": [{
            "id": "combo", "title": "Combo", "kind": "anomaly", "severity": "high",
            "rationale": "needs both",
            "hunt": {"actions": ["A", "B"], "mode": "all"},
            "containment": [{"action": "x", "why": "y", "cli": "z", "reversible": True}],
        }],
    }

    def run_eval(events):
        bundle = EvidenceBundle(scenario="service_playbook:x", subject={})
        ctx = IncidentContext(session=None, bundle=bundle, params={"spec": spec})
        ctx.cache["events"] = events
        service_playbook.evaluate(ctx)
        return bundle.to_dict()

    only_a = run_eval([service_playbook.ParsedEvent(
        event_id="1", name="A", time="", username=None, source_ip=None,
        user_agent=None, aws_region=None, error_code=None,
        event_source="x.amazonaws.com")])
    assert all(f["severity"] == "info" for f in only_a["findings"])

    both = run_eval([
        service_playbook.ParsedEvent(event_id="1", name="A", time="", username=None,
            source_ip=None, user_agent=None, aws_region=None, error_code=None,
            event_source="x.amazonaws.com"),
        service_playbook.ParsedEvent(event_id="2", name="B", time="", username=None,
            source_ip=None, user_agent=None, aws_region=None, error_code=None,
            event_source="x.amazonaws.com"),
    ])
    assert any(f["step"] == "combo" for f in both["findings"])


def test_bedrock_llmjacking_fires_on_invoke_model():
    bundle = _run("bedrock", [_event("InvokeModel", "bedrock.amazonaws.com")])
    hit = _finding(bundle, "llmjacking_invocation")
    assert hit and hit[0]["severity"] == "high"


def test_cognito_admin_user_manipulation_fires():
    bundle = _run("cognito", [_event("AdminCreateUser", "cognito-idp.amazonaws.com")])
    assert _finding(bundle, "admin_user_manipulation")


def test_ses_outbound_abuse_is_data_sourced_and_fires():
    bundle = _run("ses", [_event("SendEmail", "ses.amazonaws.com")])
    assert _finding(bundle, "outbound_email_abuse")


def test_lambda_prefix_matches_version_suffixed_event():
    # CloudTrail logs Lambda with API-version suffixes; prefix match must catch it.
    bundle = _run("lambda", [_event("CreateFunction20150331", "lambda.amazonaws.com")])
    assert _finding(bundle, "function_backdoor")
    bundle2 = _run("lambda", [_event("AddPermission20150331v2", "lambda.amazonaws.com")])
    assert _finding(bundle2, "public_exposure")


def test_kms_key_destruction_is_critical():
    bundle = _run("kms", [_event("ScheduleKeyDeletion", "kms.amazonaws.com")])
    hit = _finding(bundle, "key_destruction")
    assert hit and hit[0]["severity"] == "critical"


def test_secrets_exfiltration_fires():
    bundle = _run("secretsmanager", [_event("GetSecretValue", "secretsmanager.amazonaws.com")])
    assert _finding(bundle, "secret_exfiltration")


def test_cloudtrail_stoplogging_is_critical():
    bundle = _run("cloudtrail", [_event("StopLogging", "cloudtrail.amazonaws.com")])
    hit = _finding(bundle, "logging_disabled")
    assert hit and hit[0]["severity"] == "critical"


def test_ssm_remote_execution_is_critical():
    bundle = _run("ssm", [_event("SendCommand", "ssm.amazonaws.com")])
    hit = _finding(bundle, "remote_execution")
    assert hit and hit[0]["severity"] == "critical"


def test_organizations_scp_tampering_is_critical():
    bundle = _run("organizations", [_event("DetachPolicy", "organizations.amazonaws.com")])
    hit = _finding(bundle, "scp_tampering")
    assert hit and hit[0]["severity"] == "critical"


def test_route53_record_tampering_fires():
    bundle = _run("route53", [_event("ChangeResourceRecordSets", "route53.amazonaws.com")])
    assert _finding(bundle, "dns_record_tampering")


def test_cloudformation_stackset_fanout_is_critical():
    bundle = _run("cloudformation", [_event("CreateStackSet", "cloudformation.amazonaws.com")])
    hit = _finding(bundle, "stackset_fanout")
    assert hit and hit[0]["severity"] == "critical"


def test_backup_recovery_destruction_is_critical():
    bundle = _run("backup", [_event("DeleteRecoveryPoint", "backup.amazonaws.com")])
    hit = _finding(bundle, "recovery_destruction")
    assert hit and hit[0]["severity"] == "critical"


def test_acm_certificate_export_fires():
    bundle = _run("acm", [_event("ExportCertificate", "acm.amazonaws.com")])
    assert _finding(bundle, "certificate_export")


def test_redshift_snapshot_sharing_is_critical():
    bundle = _run("redshift", [_event("AuthorizeSnapshotAccess", "redshift.amazonaws.com")])
    hit = _finding(bundle, "snapshot_sharing")
    assert hit and hit[0]["severity"] == "critical"


def test_elb_event_source_is_elasticloadbalancing():
    bundle = _run("elb", [_event("CreateListener", "elasticloadbalancing.amazonaws.com")])
    assert _finding(bundle, "exposure_routing")


def test_datasync_exfiltration_task_fires():
    bundle = _run("datasync", [_event("StartTaskExecution", "datasync.amazonaws.com")])
    hit = _finding(bundle, "exfiltration_task")
    assert hit and hit[0]["severity"] == "high"


def test_emr_cluster_launch_fires():
    bundle = _run("emr", [_event("RunJobFlow", "elasticmapreduce.amazonaws.com")])
    assert _finding(bundle, "cluster_launch_abuse")


def test_connect_toll_fraud_fires():
    bundle = _run("connect", [_event("StartOutboundVoiceContact", "connect.amazonaws.com")])
    assert _finding(bundle, "toll_fraud")


def test_pcs_hpc_abuse_fires():
    bundle = _run("pcs", [_event("CreateComputeNodeGroup", "pcs.amazonaws.com")])
    assert _finding(bundle, "hpc_compute_abuse")


def test_agentcore_runtime_backdoor_is_critical():
    bundle = _run("agentcore", [_event("CreateAgentRuntime", "bedrock-agentcore.amazonaws.com")])
    hit = _finding(bundle, "runtime_backdoor")
    assert hit and hit[0]["severity"] == "critical"


class _CoverageCloudTrail(FakeCloudTrail):
    """Adds the coverage-discovery calls on top of lookup_events."""
    def __init__(self, events, mgmt=True, rw="All", data_types=None):
        super().__init__(events)
        self._mgmt, self._rw, self._data = mgmt, rw, data_types or []

    def describe_trails(self, **kwargs):
        return {"trailList": [{"Name": "org", "TrailARN": "arn:aws:cloudtrail:::trail/org",
                               "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}]}

    def get_trail_status(self, **kwargs):
        return {"IsLogging": True}

    def get_event_selectors(self, **kwargs):
        return {"EventSelectors": [{"ReadWriteType": self._rw,
                                    "IncludeManagementEvents": self._mgmt,
                                    "DataResources": [{"Type": t} for t in self._data]}]}


class _CoverageConfig:
    def describe_configuration_recorder_status(self, **kwargs):
        return {"ConfigurationRecordersStatus": [{"recording": True}]}


class _CoverageSession:
    def __init__(self, ct):
        self._c = {"sts": FakeSTS(), "cloudtrail": ct, "config": _CoverageConfig()}

    def client(self, service, region=None):
        return self._c[service]


def test_run_with_coverage_adds_finding_and_labels_blind():
    # S3 with no events: data scenario is BLIND (no data events), so the quiet
    # result must be labelled, not read as all-clear.
    ct = _CoverageCloudTrail(events=[], mgmt=True, rw="All", data_types=[])
    bundle = service_playbook.run(
        _CoverageSession(ct), "s3", lookback_days=14, regions=["us-east-1"],
        check_coverage=True,
    ).to_dict()
    cov = [f for f in bundle["findings"] if f["step"] == "logging_coverage"]
    assert cov, "coverage finding should be present"
    evaluate = [f for f in bundle["findings"] if f["step"] == "evaluate"][0]
    assert "BLIND" in evaluate["detail"]


def test_allowlist_fully_suppresses_a_known_benign_actor():
    # AttachUserPolicy by a CI deploy role (allowlisted principal): no finding
    # fires, and a transparent INFO record names what was suppressed.
    bundle = _run(
        "iam",
        [_event("AttachUserPolicy", "iam.amazonaws.com", user="ci-deployer")],
        allowlist={"principals": ["ci-deployer"]},
    )
    assert not _finding(bundle, "privilege_escalation")
    sup = _finding(bundle, "allowlist_suppressed")[0]
    assert sup["severity"] == "info"
    entry = sup["evidence"][0]["suppressed"][0]
    assert entry["scenario"] == "privilege_escalation"
    assert entry["expected_count"] == 1
    assert entry["allowlist_reasons"] == {"principal~ci-deployer": 1}


def test_allowlist_does_not_suppress_a_non_allowlisted_actor():
    # Same action by a different principal still fires at full severity.
    bundle = _run(
        "iam",
        [_event("AttachUserPolicy", "iam.amazonaws.com", user="attacker")],
        allowlist={"principals": ["ci-deployer"]},
    )
    hit = _finding(bundle, "privilege_escalation")
    assert hit and hit[0]["severity"] == "high"
    assert not _finding(bundle, "allowlist_suppressed")


def test_allowlist_partial_suppression_scores_remaining_events():
    # One allowlisted, one not: the finding fires on the flagged event and
    # records the suppressed one for explainability.
    bundle = _run(
        "iam",
        [_event("AttachUserPolicy", "iam.amazonaws.com", user="ci-deployer"),
         _event("AttachUserPolicy", "iam.amazonaws.com", user="attacker")],
        allowlist={"principals": ["ci-deployer"]},
    )
    hit = _finding(bundle, "privilege_escalation")[0]
    assert hit["severity"] == "high"
    stats = hit["evidence"][0]
    assert stats["match_count"] == 1            # only the flagged event scored
    assert stats["expected_suppressed"] == 1
    assert stats["allowlist_reasons"] == {"principal~ci-deployer": 1}


def test_allowlist_matches_source_ip_cidr_and_user_agent():
    # A CIDR source range and a user-agent substring both suppress.
    by_ip = _run(
        "iam",
        [_event("CreateAccessKey", "iam.amazonaws.com", ip="10.1.2.3", user="x")],
        allowlist={"source_ips": ["10.0.0.0/8"]},
    )
    assert not _finding(by_ip, "backdoor_credentials")
    assert _finding(by_ip, "allowlist_suppressed")

    by_ua = _run(
        "iam",
        [_event("CreateAccessKey", "iam.amazonaws.com", user="x",
                agent="aws-cloudformation/1.0 exec-env/AWS_ECS")],
        allowlist={"user_agents": ["aws-cloudformation"]},
    )
    assert _finding(by_ua, "allowlist_suppressed")


def test_audit_trail_records_calls():
    bundle = _run("iam", [_event("CreateAccessKey", "iam.amazonaws.com")])
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("cloudtrail", "LookupEvents") in ops
