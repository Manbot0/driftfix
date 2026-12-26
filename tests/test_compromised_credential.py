"""Tests for the compromised-credential playbook.

Uses hand-built fake AWS clients so the scenario logic is exercised without any
network, credentials, or boto3 dependency.
"""

import json
from datetime import datetime, timezone

from aws_ir_mcp.evidence import Severity
from aws_ir_mcp.scenarios import compromised_credential as cc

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


class FakeSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, service):
        return self._clients[service]


def _run(events, extra_keys=0):
    session = FakeSession({
        "iam": FakeIAM(extra_keys=extra_keys),
        "cloudtrail": FakeCloudTrail(events),
    })
    return cc.run(session, KEY, lookback_days=14)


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
        "source_analysis",
        "persistence_check",
        "privilege_escalation",
        "lateral_movement",
    ]
