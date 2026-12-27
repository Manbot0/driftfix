"""Edge cases for the AWS primitives, runner and evidence bundle. Hermetic."""

import json
from datetime import timedelta

import pytest

from driftfix import cloudtrail
from driftfix.aws_client import GuardedSession
from driftfix.evidence import EvidenceBundle, Severity
from driftfix.readonly_guard import ReadOnlyViolation
from driftfix.runner import IncidentContext, Step, run_playbook


# --- GuardedSession ----------------------------------------------------------


class _Events:
    def __init__(self):
        self.registered = []

    def register(self, name, handler):
        self.registered.append(name)


class _Client:
    def __init__(self):
        self.meta = type("Meta", (), {})()
        self.meta.events = _Events()


class _Boto:
    def __init__(self):
        self.created = []

    def client(self, service, region_name=None):
        self.created.append((service, region_name))
        return _Client()


def test_every_client_is_guarded():
    client = GuardedSession(session=_Boto()).client("iam")
    assert client.meta.events.registered == ["before-call"]


def test_clients_are_cached_per_service_and_region():
    boto = _Boto()
    session = GuardedSession(session=boto, region="us-east-1")
    first = session.client("ec2")
    assert session.client("ec2") is first
    assert session.client("ec2", region="us-east-1") is first
    assert session.client("ec2", region="eu-west-1") is not first
    assert boto.created == [("ec2", "us-east-1"), ("ec2", "eu-west-1")]
    assert first.meta.events.registered == ["before-call"]  # registered once


# --- CloudTrail helpers ------------------------------------------------------


@pytest.mark.parametrize("blob", ["not json", None])
def test_parse_event_tolerates_an_unusable_detail_blob(blob):
    event = {"EventId": "e1", "EventName": "CreateUser", "CloudTrailEvent": blob}
    parsed = cloudtrail.parse_event(event)
    assert (parsed.name, parsed.source_ip, parsed.raw) == ("CreateUser", None, {})


def test_parse_event_falls_back_to_the_detail_blob():
    inner = {"eventName": "StopLogging", "eventTime": "2026-12-20T10:00:00Z",
             "eventSource": "cloudtrail.amazonaws.com",
             "userIdentity": {"type": "IAMUser", "userName": "dev"}}
    parsed = cloudtrail.parse_event({"CloudTrailEvent": json.dumps(inner)})
    assert parsed.name == "StopLogging"
    assert parsed.time == "2026-12-20T10:00:00Z"
    assert parsed.event_source == "cloudtrail.amazonaws.com"
    assert (parsed.username, parsed.identity_type) == ("dev", "IAMUser")


class _Paged:
    """LookupEvents that always has another page."""

    def __init__(self, per_page):
        self.per_page = per_page
        self.requests = []

    def lookup_events(self, **kwargs):
        self.requests.append(kwargs)
        return {"Events": [{"EventName": "X"}] * self.per_page, "NextToken": "more"}


def test_lookup_events_stops_at_the_page_cap_and_follows_tokens():
    client = _Paged(per_page=1)
    events = cloudtrail.lookup_events(client, lookback_days=1)
    assert len(events) == len(client.requests) == cloudtrail.MAX_PAGES
    assert "NextToken" not in client.requests[0]
    assert client.requests[1]["NextToken"] == "more"
    assert "LookupAttributes" not in client.requests[0]


def test_lookup_events_stops_at_the_event_cap():
    client = _Paged(per_page=cloudtrail.MAX_EVENTS)
    cloudtrail.lookup_events(client, lookback_days=1)
    assert len(client.requests) == 1


def test_lookback_is_clamped_to_ninety_days():
    client = _Paged(per_page=cloudtrail.MAX_EVENTS)
    cloudtrail.lookup_events(client, lookback_days=365)
    window = client.requests[0]["EndTime"] - client.requests[0]["StartTime"]
    assert window == timedelta(days=cloudtrail.MAX_LOOKBACK_DAYS)


class _Ctx:
    def __init__(self, client, params=None):
        self._client = client
        self.params = params or {}
        self.calls = []

    def client(self, service, region=None):
        return self._client

    def record_call(self, *args):
        self.calls.append(args)


def test_requested_regions_skip_enumeration():
    ctx = _Ctx(client=None, params={"regions": ["eu-west-1"]})
    assert cloudtrail.resolve_regions(ctx) == ["eu-west-1"]
    assert ctx.calls == []


def test_enumeration_drops_regions_not_opted_into():
    class EC2:
        def describe_regions(self, **kwargs):
            return {"Regions": [
                {"RegionName": "us-east-1", "OptInStatus": "opt-in-not-required"},
                {"RegionName": "ap-east-1", "OptInStatus": "not-opted-in"},
                {"RegionName": "eu-south-1", "OptInStatus": "opted-in"},
                {},
            ]}

    ctx = _Ctx(EC2())
    assert cloudtrail.resolve_regions(ctx) == ["us-east-1", "eu-south-1"]
    assert ctx.calls[0][:2] == ("ec2", "DescribeRegions")


def test_shared_event_budget_leaves_later_regions_unqueried():
    client = _Paged(per_page=5)
    ctx = _Ctx(client)
    events = cloudtrail.collect_management_events(
        ctx, lookback_days=1, regions=["us-east-1", "eu-west-1"], budget=3)
    assert len(events) == 3
    assert {e.query_region for e in events} == {"us-east-1"}
    assert [c[2]["region"] for c in ctx.calls] == ["us-east-1"]


class _BundleCtx(_Ctx):
    """_Ctx with the cache and bundle collect_management_events writes to."""

    def __init__(self, client, params=None):
        super().__init__(client, params)
        self.cache: dict = {}
        self.bundle = EvidenceBundle(scenario="t")


def test_truncated_sweep_records_stats_and_adds_a_finding():
    ctx = _BundleCtx(_Paged(per_page=5))
    cloudtrail.collect_management_events(
        ctx, lookback_days=1, regions=["eu-west-1", "us-east-1"], budget=3)
    stats = ctx.cache["collection_stats"]
    assert stats["regions_queried"] == ["us-east-1"]       # us-east-1 swept first
    assert "eu-west-1" in stats["regions_skipped"]
    assert stats["complete"] is False
    trunc = [f for f in ctx.bundle.findings if f.step == "collect_management_events"]
    assert trunc and trunc[0].severity is Severity.MEDIUM
    assert "partial sample" in trunc[0].title


def test_complete_sweep_adds_no_truncation_finding():
    class _OnePage:
        def lookup_events(self, **kwargs):
            return {"Events": [{"EventName": "X"}]}  # no NextToken -> exhausted

    ctx = _BundleCtx(_OnePage())
    cloudtrail.collect_management_events(
        ctx, lookback_days=1, regions=["us-east-1"], budget=100)
    assert ctx.cache["collection_stats"]["complete"] is True
    assert [f for f in ctx.bundle.findings if f.step == "collect_management_events"] == []


# --- runner and evidence -----------------------------------------------------


def test_a_failing_step_is_recorded_and_the_rest_still_run():
    ran = []

    def boom(ctx):
        raise RuntimeError("AccessDenied")

    bundle = run_playbook(
        "x", [Step("first", boom), Step("second", lambda ctx: ran.append(1))],
        session=None, params={})
    assert bundle.errors == ["first: RuntimeError: AccessDenied"]
    assert ran == [1]


def test_a_guard_violation_is_never_swallowed():
    def mutate(ctx):
        raise ReadOnlyViolation("DeleteUser")

    with pytest.raises(ReadOnlyViolation):
        run_playbook("x", [Step("bad", mutate)], session=None, params={})


def test_context_without_region_uses_the_session_default():
    class Session:
        def client(self, service):  # no region argument accepted
            return service

    ctx = IncidentContext(Session(), EvidenceBundle(scenario="x"), {})
    assert ctx.client("iam") == "iam"


def test_timeline_is_chronological_with_unknown_times_last():
    bundle = EvidenceBundle(scenario="x")
    bundle.add_timeline("", "unknown")
    bundle.add_timeline("2026-12-21T00:00:00+00:00", "later")
    bundle.add_timeline("2026-12-20T00:00:00+00:00", "earlier")
    assert [e["event"] for e in bundle.to_dict()["timeline"]] == [
        "earlier", "later", "unknown"]


def test_highest_severity():
    bundle = EvidenceBundle(scenario="x")
    assert bundle.highest_severity() is Severity.INFO
    bundle.add_finding("a", Severity.LOW, "t", "d")
    bundle.add_finding("b", Severity.CRITICAL, "t", "d")
    bundle.add_finding("c", Severity.MEDIUM, "t", "d")
    assert bundle.highest_severity() is Severity.CRITICAL
