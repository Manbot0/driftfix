"""Tests for the hunter account-baseline playbook.

Hermetic: fake STS/IAM/CloudTrail clients, no network or credentials.
"""

import json
from datetime import datetime, timezone

from deadreckon.evidence import Severity
from deadreckon.scenarios import hunter

ACCOUNT = "123456789012"


def _event(name, ip, ts, source, identity_type="IAMUser", username="alice",
           error=None, login_result=None, invoked_by=None):
    inner = {
        "eventName": name,
        "eventTime": ts,
        "eventSource": source,
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.0",
        "awsRegion": "us-east-1",
        "userIdentity": {"type": identity_type, "userName": username},
    }
    if error:
        inner["errorCode"] = error
    if login_result:
        inner["responseElements"] = {"ConsoleLogin": login_result}
    if invoked_by:
        inner["invokedBy"] = invoked_by
    return {
        "EventId": f"evt-{name}-{ip}-{ts}",
        "EventName": name,
        "EventTime": datetime.fromisoformat(ts),
        "EventSource": source,
        "Username": username,
        "CloudTrailEvent": json.dumps(inner),
    }


class FakeSTS:
    def get_caller_identity(self):
        return {
            "Account": ACCOUNT,
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir-readonly",
            "UserId": "AIDAEXAMPLE",
        }


class FakeIAM:
    def __init__(self, summary):
        self._summary = summary

    def get_account_summary(self):
        return {"SummaryMap": self._summary}


class FakeCloudTrail:
    def __init__(self, events):
        self._events = events

    def lookup_events(self, **kwargs):
        return {"Events": self._events}


class FakeEC2:
    def __init__(self, regions):
        self._regions = regions

    def describe_regions(self, **kwargs):
        return {"Regions": [{"RegionName": r, "OptInStatus": "opted-in"} for r in self._regions]}


class FakeSession:
    def __init__(self, clients):
        self._clients = clients

    def client(self, service, region=None):
        return self._clients[service]


def _run(events, summary=None, regions=("us-east-1",)):
    summary = summary if summary is not None else {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}
    session = FakeSession({
        "sts": FakeSTS(),
        "iam": FakeIAM(summary),
        "cloudtrail": FakeCloudTrail(events),
        "ec2": FakeEC2(["us-east-1", "eu-west-1"]),
    })
    # Pass regions explicitly so most tests skip region enumeration.
    return hunter.run(session, lookback_days=14, regions=list(regions))


def test_clean_account_baseline_is_informational():
    events = [
        _event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00", "ec2.amazonaws.com"),
        _event("ListBuckets", "203.0.113.10", "2026-12-20T10:05:00+00:00", "s3.amazonaws.com"),
    ]
    bundle = _run(events).to_dict()
    assert bundle["subject"]["account"] == ACCOUNT
    assert bundle["highest_severity"] in ("info", "low")
    assert bundle["errors"] == []


def test_root_access_keys_are_critical():
    bundle = _run([], summary={"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1}).to_dict()
    posture = [f for f in bundle["findings"] if f["step"] == "account_posture"]
    assert any(f["severity"] == "critical" for f in posture)


def test_root_no_mfa_is_high():
    bundle = _run([], summary={"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0}).to_dict()
    posture = [f for f in bundle["findings"] if f["step"] == "account_posture"]
    assert any(f["severity"] == "high" and "MFA" in f["title"] for f in posture)


def test_service_inventory_derived_from_event_sources():
    events = [
        _event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00", "ec2.amazonaws.com"),
        _event("RunInstances", "203.0.113.10", "2026-12-20T10:01:00+00:00", "ec2.amazonaws.com"),
        _event("ListBuckets", "203.0.113.10", "2026-12-20T10:05:00+00:00", "s3.amazonaws.com"),
    ]
    bundle = _run(events).to_dict()
    inv = next(f for f in bundle["findings"] if f["step"] == "service_inventory")
    services = {s["service"]: s["call_count"] for s in inv["evidence"][0]["services"]}
    assert services["ec2.amazonaws.com"] == 2
    assert services["s3.amazonaws.com"] == 1


def test_root_console_login_is_high_but_root_write_is_critical():
    login_only = [
        _event("ConsoleLogin", "198.51.100.5", "2026-12-21T00:00:00+00:00",
               "signin.amazonaws.com", identity_type="Root", username="root"),
    ]
    b1 = _run(login_only).to_dict()
    root1 = next(f for f in b1["findings"] if f["step"] == "root_activity")
    assert root1["severity"] == Severity.HIGH.value

    with_write = login_only + [
        _event("CreateAccessKey", "198.51.100.5", "2026-12-21T00:01:00+00:00",
               "iam.amazonaws.com", identity_type="Root", username="root"),
    ]
    b2 = _run(with_write).to_dict()
    root2 = next(f for f in b2["findings"] if f["step"] == "root_activity")
    assert root2["severity"] == Severity.CRITICAL.value
    assert b2["highest_severity"] == "critical"


def test_denied_calls_flag_recon():
    events = []
    for i in range(10):
        events.append(_event("DescribeInstances", "198.51.100.9",
                             f"2026-12-20T10:{i:02d}:00+00:00", "ec2.amazonaws.com",
                             error="AccessDenied"))
    events.append(_event("ListBuckets", "198.51.100.9", "2026-12-20T11:00:00+00:00", "s3.amazonaws.com"))
    bundle = _run(events).to_dict()
    source = next(f for f in bundle["findings"] if f["step"] == "source_profile")
    anomaly = next(f for f in bundle["findings"] if f["step"] == "anomaly_profile")
    assert source["severity"] == Severity.MEDIUM.value
    assert anomaly["severity"] == Severity.MEDIUM.value


def test_audit_trail_and_order():
    bundle = _run([]).to_dict()
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("iam", "GetAccountSummary") in ops
    assert ("cloudtrail", "LookupEvents") in ops
    assert all(a["purpose"] for a in bundle["actions"])
    assert [s.name for s in hunter.build_playbook()] == [
        "caller_identity",
        "account_posture",
        "collect_activity",
        "service_inventory",
        "root_activity",
        "source_profile",
        "endpoint_anomaly",
        "anomaly_profile",
    ]


def test_assume_root_is_critical():
    events = [
        _event("AssumeRoot", "198.51.100.5", "2026-12-21T00:00:00+00:00",
               "sts.amazonaws.com", identity_type="IAMUser", username="mgmt-admin"),
    ]
    bundle = _run(events).to_dict()
    root = [f for f in bundle["findings"] if f["step"] == "root_activity"]
    assert any(f["severity"] == "critical" and "AssumeRoot" in f["title"] for f in root)
    assert bundle["highest_severity"] == "critical"


def test_failed_root_login_is_high():
    events = [
        _event("ConsoleLogin", "198.51.100.5", "2026-12-21T00:00:00+00:00",
               "signin.amazonaws.com", identity_type="Root", username="root",
               login_result="Failure"),
    ]
    bundle = _run(events).to_dict()
    root = [f for f in bundle["findings"] if f["step"] == "root_activity"]
    assert any(f["severity"] == "high" and "Failed root" in f["title"] for f in root)


def test_non_standard_event_source_flagged():
    events = [
        _event("ListChannels", "198.51.100.5", "2026-12-21T00:00:00+00:00",
               "gamma-starfruit.amazonaws.com"),
        # AWS-internal calls must NOT be flagged even with an odd source.
        _event("DescribeVpcs", "AWS Internal", "2026-12-21T00:01:00+00:00",
               "ec2.amazonaws.com", invoked_by="AWS Internal"),
    ]
    bundle = _run(events).to_dict()
    ep = next(f for f in bundle["findings"] if f["step"] == "endpoint_anomaly")
    assert ep["severity"] == "medium"
    sources = dict(ep["evidence"][0]["non_standard_event_sources"])
    assert "gamma-starfruit.amazonaws.com" in sources


def test_standard_event_sources_not_flagged():
    events = [
        _event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00", "ec2.amazonaws.com"),
    ]
    bundle = _run(events).to_dict()
    ep = next(f for f in bundle["findings"] if f["step"] == "endpoint_anomaly")
    assert ep["severity"] == "info"


def test_regions_enumerated_when_not_specified():
    # regions=None triggers ec2:DescribeRegions and a per-region CloudTrail sweep.
    session = FakeSession({
        "sts": FakeSTS(),
        "iam": FakeIAM({"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}),
        "cloudtrail": FakeCloudTrail([
            _event("DescribeInstances", "203.0.113.10", "2026-12-20T10:00:00+00:00", "ec2.amazonaws.com"),
        ]),
        "ec2": FakeEC2(["us-east-1", "eu-west-1", "ap-south-1"]),
    })
    bundle = hunter.run(session, lookback_days=14).to_dict()
    ops = [(a["service"], a["operation"]) for a in bundle["actions"]]
    assert ("ec2", "DescribeRegions") in ops
    # One LookupEvents call per enumerated region.
    lookups = [a for a in bundle["actions"] if a["operation"] == "LookupEvents"]
    assert len(lookups) == 3
    coll = next(f for f in bundle["findings"] if f["step"] == "collect_activity")
    assert coll["evidence"][0]["regions"] == ["us-east-1", "eu-west-1", "ap-south-1"]
