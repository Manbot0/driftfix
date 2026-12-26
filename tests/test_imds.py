"""Tests for the IMDS exposure / instance-credential-theft playbook. Hermetic."""

import json
from datetime import datetime

from deadreckon.scenarios import imds

ACCOUNT = "123456789012"


def _instance(iid, tokens="required", endpoint="enabled", hop=1,
              private="10.0.0.5", public="54.0.0.5", region="us-east-1"):
    return {
        "InstanceId": iid,
        "_region": region,
        "PrivateIpAddress": private,
        "PublicIpAddress": public,
        "MetadataOptions": {
            "HttpEndpoint": endpoint,
            "HttpTokens": tokens,
            "HttpPutResponseHopLimit": hop,
        },
    }


def _event(name, ts, ip, identity_type="IAMUser", arn=None, account_id=None):
    ui = {"type": identity_type}
    if arn:
        ui["arn"] = arn
    if account_id is not None:
        ui["accountId"] = account_id
    inner = {
        "eventName": name, "eventTime": ts, "eventSource": "ec2.amazonaws.com",
        "sourceIPAddress": ip, "userIdentity": ui,
    }
    return {
        "EventId": f"evt-{name}-{ts}", "EventName": name,
        "EventTime": datetime.fromisoformat(ts), "CloudTrailEvent": json.dumps(inner),
    }


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir", "UserId": "AIDA"}


class FakeEC2:
    def __init__(self, instances):
        self._instances = instances

    def describe_instances(self, **kwargs):
        return {"Reservations": [{"Instances": self._instances}]}


class FakeCloudTrail:
    def __init__(self, events):
        self._events = events

    def lookup_events(self, **kwargs):
        return {"Events": self._events}


class FakeSession:
    def __init__(self, instances, events):
        self._c = {"sts": FakeSTS(), "ec2": FakeEC2(instances), "cloudtrail": FakeCloudTrail(events)}

    def client(self, service, region=None):
        return self._c[service]


def _run(instances, events):
    return imds.run(FakeSession(instances, events), lookback_days=14, regions=["us-east-1"]).to_dict()


def _step(bundle, step, sev=None):
    found = [f for f in bundle["findings"] if f["step"] == step]
    if sev:
        return [f for f in found if f["severity"] == sev]
    return found


def test_imdsv1_usable_is_high():
    bundle = _run([_instance("i-aaa", tokens="optional")], [])
    assert _step(bundle, "imds_posture", "high")
    assert bundle["highest_severity"] == "high"


def test_hop_limit_two_is_medium():
    bundle = _run([_instance("i-aaa", tokens="required", hop=2)], [])
    assert _step(bundle, "imds_posture", "medium")
    assert not _step(bundle, "imds_posture", "high")


def test_metadata_endpoint_disabled_not_flagged():
    bundle = _run([_instance("i-aaa", tokens="optional", endpoint="disabled", hop=3)], [])
    posture = _step(bundle, "imds_posture")
    assert all(f["severity"] == "info" for f in posture)


def test_hardened_instance_is_clean():
    bundle = _run([_instance("i-aaa", tokens="required", hop=1)], [])
    assert bundle["highest_severity"] in ("info", "low")


def test_instance_credentials_used_off_box_is_high():
    inst = _instance("i-aaa", private="10.0.0.5", public="54.0.0.5")
    ev = _event("ListBuckets", "2026-12-20T10:00:00+00:00", "203.0.113.9",
                identity_type="AssumedRole",
                arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/app-role/i-aaa")
    bundle = _run([inst], [ev])
    assert _step(bundle, "instance_credential_use", "high")


def test_instance_credentials_used_on_box_not_flagged():
    inst = _instance("i-aaa", private="10.0.0.5", public="54.0.0.5")
    ev = _event("ListBuckets", "2026-12-20T10:00:00+00:00", "54.0.0.5",
                identity_type="AssumedRole",
                arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/app-role/i-aaa")
    bundle = _run([inst], [ev])
    assert _step(bundle, "instance_credential_use", "info")


def test_uncorrelated_instance_role_is_medium():
    ev = _event("ListBuckets", "2026-12-20T10:00:00+00:00", "203.0.113.9",
                identity_type="AssumedRole",
                arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/app-role/i-zzz")
    bundle = _run([_instance("i-aaa")], [ev])
    assert _step(bundle, "instance_credential_use", "medium")


def test_anonymous_access_is_medium():
    ev = _event("GetObject", "2026-12-20T10:00:00+00:00", "203.0.113.9",
                identity_type="AWSAccount", account_id="anonymous")
    bundle = _run([_instance("i-aaa")], [ev])
    assert _step(bundle, "anonymous_access", "medium")


def test_audit_trail_and_order():
    bundle = _run([_instance("i-aaa")], [])
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("ec2", "DescribeInstances") in ops
    assert ("cloudtrail", "LookupEvents") in ops
    assert all(a["purpose"] for a in bundle["actions"])
    assert [s.name for s in imds.build_playbook()] == [
        "caller_identity",
        "imds_posture",
        "collect_activity",
        "instance_credential_use",
        "anonymous_access",
    ]
