"""Tests for the compromised-credential playbook.

Uses hand-built fake AWS clients so the scenario logic is exercised without any
network, credentials, or boto3 dependency.
"""

import json
from datetime import datetime, timezone

from driftfix.evidence import Severity
from driftfix.scenarios import compromised_credential as cc

KEY = "AKIAEXAMPLE1234567"
USER = "deploy-bot"


def _ct_event(name, ip, ts, user_agent="aws-cli/2.0", error=None):
    inner = {
        "eventName": name,
        "eventTime": ts,
        "sourceIPAddress": ip,
        "userAgent": user_agent,
        "awsRegion": "us-east-1",
    }
    if error:
        inner["errorCode"] = error
    return {
        "EventId": f"evt-{name}-{ip}",
        "EventName": name,
        "EventTime": datetime.fromisoformat(ts),
        "Username": USER,
        "CloudTrailEvent": json.dumps(inner),
    }


class FakeIAM:
    def __init__(self, extra_keys=0):
        self._extra_keys = extra_keys

    def get_access_key_last_used(self, AccessKeyId):
        return {
            "UserName": USER,
            "AccessKeyLastUsed": {
                "LastUsedDate": datetime(2026, 12, 20, tzinfo=timezone.utc),
                "ServiceName": "iam",
                "Region": "us-east-1",
            },
        }

    def list_access_keys(self, UserName):
        keys = [{"UserName": UserName, "AccessKeyId": KEY, "Status": "Active",
                 "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc)}]
        for i in range(self._extra_keys):
            keys.append({"UserName": UserName, "AccessKeyId": f"AKIANEW{i}",
                         "Status": "Active",
                         "CreateDate": datetime(2026, 12, 25, tzinfo=timezone.utc)})
        return {"AccessKeyMetadata": keys}


class FakeCloudTrail:
    def __init__(self, events):
        self._events = events

    def lookup_events(self, **kwargs):
        # No NextToken -> single page, which ends the runner's pagination loop.
        return {"Events": self._events}


class FakeEC2:
    def __init__(self, regions):
        self._regions = regions

    def describe_regions(self, **kwargs):
        return {"Regions": [{"RegionName": r, "OptInStatus": "opt-in-not-required"}
                            for r in self._regions]}


class FakeSession:
    """Serves a per-region CloudTrail client, plus IAM and EC2.

    ``events_by_region`` maps a region to the events its CloudTrail returns, so a
    test can place IAM activity in us-east-1 (where global events surface) and
    confirm the sweep reaches it.
    """

    def __init__(self, events_by_region, extra_keys=0, regions=None):
        self._events_by_region = events_by_region
        self._iam = FakeIAM(extra_keys=extra_keys)
        self._ec2 = FakeEC2(regions or list(events_by_region) or ["us-east-1"])

    def client(self, service, region=None):
        if service == "iam":
            return self._iam
        if service == "ec2":
            return self._ec2
        if service == "cloudtrail":
            return FakeCloudTrail(self._events_by_region.get(region, []))
        raise KeyError(service)


def _run(events, extra_keys=0):
    # All fixture events carry awsRegion us-east-1, so place them there and sweep
    # that one region; the counts then match a single-region investigation.
    session = FakeSession({"us-east-1": events}, extra_keys=extra_keys,
                          regions=["us-east-1"])
    return cc.run(session, KEY, lookback_days=14)


def test_allowlist_suppresses_events_from_a_known_network():
    # The key is used from a known automation network (held out) and from an
    # external IP (still scored): persistence_check fires on the flagged one.
    events = {"us-east-1": [
        _ct_event("CreateUser", "10.0.0.5", "2026-12-21T02:00:00+00:00"),
        _ct_event("CreateAccessKey", "203.0.113.9", "2026-12-21T03:00:00+00:00"),
    ]}
    session = FakeSession(events, regions=["us-east-1"])
    bundle = cc.run(session, KEY, lookback_days=14, regions=["us-east-1"],
                    allowlist={"source_ips": ["10.0.0.0/8"]}).to_dict()
    sup = [f for f in bundle["findings"] if f["step"] == "allowlist_suppressed"][0]
    assert sup["evidence"][0]["suppressed_count"] == 1
    assert sup["evidence"][0]["allowlist_reasons"] == {"source_ip=10.0.0.5": 1}
    pc = [f for f in bundle["findings"] if f["step"] == "persistence_check"][0]
    assert pc["severity"] == "high"  # the flagged CreateAccessKey still fires


def test_sweep_visits_us_east_1_first_and_catches_iam_activity():
    # The persistence signal (CreateUser, a global IAM event) is only in
    # us-east-1; a benign event sits in eu-west-1. A correct sweep reaches both
    # and queries us-east-1 first.
    events = {
        "us-east-1": [_ct_event("CreateUser", "198.51.100.5", "2026-12-21T02:00:00+00:00")],
        "eu-west-1": [_ct_event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00")],
    }
    session = FakeSession(events, regions=["eu-west-1", "us-east-1"])
    bundle = cc.run(session, KEY, lookback_days=14, regions=["eu-west-1", "us-east-1"]).to_dict()

    ct_regions = [a["parameters"]["region"] for a in bundle["actions"]
                  if a["operation"] == "LookupEvents"]
    assert ct_regions[0] == "us-east-1"            # global-event region swept first
    assert set(ct_regions) == {"us-east-1", "eu-west-1"}
    steps = {f["step"]: f["severity"] for f in bundle["findings"]}
    assert steps["persistence_check"] == Severity.HIGH.value
    assert bundle["errors"] == []


def test_clean_credential_is_low_severity():
    events = [
        _ct_event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00"),
        _ct_event("ListBuckets", "203.0.113.10", "2026-12-20T10:05:00+00:00"),
    ]
    bundle = _run(events).to_dict()
    assert bundle["subject"]["username"] == USER
    assert bundle["highest_severity"] in ("info", "low")
    assert bundle["errors"] == []


def test_full_attack_chain_flags_critical():
    events = [
        _ct_event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00"),
        # fan-out: a second external IP
        _ct_event("ListUsers", "198.51.100.5", "2026-12-21T02:00:00+00:00"),
        # persistence
        _ct_event("CreateAccessKey", "198.51.100.5", "2026-12-21T02:01:00+00:00"),
        # privilege escalation
        _ct_event("AttachUserPolicy", "198.51.100.5", "2026-12-21T02:02:00+00:00"),
        # lateral movement
        _ct_event("AssumeRole", "198.51.100.5", "2026-12-21T02:03:00+00:00"),
    ]
    bundle = _run(events, extra_keys=1).to_dict()

    assert bundle["highest_severity"] == "critical"
    steps = {f["step"]: f["severity"] for f in bundle["findings"]}
    assert steps["persistence_check"] == Severity.HIGH.value
    assert steps["privilege_escalation"] == Severity.CRITICAL.value
    assert steps["lateral_movement"] == Severity.HIGH.value
    assert steps["source_analysis"] == Severity.MEDIUM.value
    assert bundle["errors"] == []


def test_all_denied_chain_is_not_critical():
    # Identical event NAMES to the full chain, but every state-changing call was
    # denied. Nothing took effect, so this must read as an attempt, never the
    # critical of a real breach.
    events = [
        _ct_event("ListUsers", "198.51.100.5", "2026-12-21T02:00:00+00:00"),
        _ct_event("CreateAccessKey", "198.51.100.5", "2026-12-21T02:01:00+00:00", error="AccessDenied"),
        _ct_event("AttachUserPolicy", "198.51.100.5", "2026-12-21T02:02:00+00:00", error="AccessDenied"),
        _ct_event("AssumeRole", "198.51.100.5", "2026-12-21T02:03:00+00:00", error="AccessDenied"),
    ]
    bundle = _run(events).to_dict()
    steps = {f["step"]: f["severity"] for f in bundle["findings"]}
    assert steps["persistence_check"] == Severity.MEDIUM.value
    assert steps["privilege_escalation"] == Severity.MEDIUM.value
    assert steps["lateral_movement"] == Severity.LOW.value
    assert bundle["highest_severity"] != "critical"
    assert bundle["errors"] == []


def test_mixed_outcome_keeps_full_severity_but_records_the_denied():
    # One CreateAccessKey succeeds, another is denied: persistence still HIGH,
    # and the denied attempt is still carried in the evidence (not dropped).
    events = [
        _ct_event("CreateAccessKey", "198.51.100.5", "2026-12-21T02:01:00+00:00"),
        _ct_event("CreateLoginProfile", "198.51.100.5", "2026-12-21T02:02:00+00:00", error="AccessDenied"),
    ]
    findings = {f["step"]: f for f in _run(events).to_dict()["findings"]}
    assert findings["persistence_check"]["severity"] == Severity.HIGH.value
    recorded = findings["persistence_check"]["evidence"][0]["events"]
    outcomes = {e["name"]: e["succeeded"] for e in recorded}
    assert outcomes == {"CreateAccessKey": True, "CreateLoginProfile": False}


def test_evidence_carries_principal_and_outcome():
    events = [_ct_event("AttachUserPolicy", "198.51.100.5", "2026-12-21T02:02:00+00:00", error="AccessDenied")]
    findings = {f["step"]: f for f in _run(events).to_dict()["findings"]}
    ev = findings["privilege_escalation"]["evidence"][0]["events"][0]
    assert ev["username"] == USER          # principal is now in the evidence
    assert ev["error_code"] == "AccessDenied"
    assert ev["succeeded"] is False


def test_timeline_is_sorted_chronologically():
    events = [
        _ct_event("ListUsers", "198.51.100.5", "2026-12-21T02:00:00+00:00"),
        _ct_event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00"),
    ]
    bundle = _run(events).to_dict()
    timestamps = [e["timestamp"] for e in bundle["timeline"]]
    assert timestamps == sorted(timestamps)


def test_audit_trail_records_calls_with_purpose():
    events = [_ct_event("CreateAccessKey", "198.51.100.5", "2026-12-21T02:01:00+00:00")]
    bundle = _run(events).to_dict()
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("iam", "GetAccessKeyLastUsed") in ops
    assert ("cloudtrail", "LookupEvents") in ops
    assert ("iam", "ListAccessKeys") in ops
    # Every logged action explains why it ran.
    assert all(a["purpose"] for a in bundle["actions"])


def test_steps_run_in_deterministic_order():
    playbook = cc.build_playbook()
    assert [s.name for s in playbook] == [
        "identify_principal",
        "collect_activity",
        "allowlist_suppressed",
        "source_analysis",
        "persistence_check",
        "privilege_escalation",
        "lateral_movement",
    ]
