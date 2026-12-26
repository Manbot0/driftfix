"""CloudTrail helpers shared across playbooks.

CloudTrail's ``LookupEvents`` returns at most 90 days of management-event
history, paginated. Each event carries a ``CloudTrailEvent`` JSON blob with the
useful detail (source IP, user agent, principal). These helpers normalise that
into a flat, boto3-free shape the scenarios can reason over, and keep the live
API usage (pagination, bounded window) in one place.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

# Bounds so a single investigation cannot run unbounded against a noisy account.
MAX_PAGES = 20
MAX_EVENTS = 2000

# LookupEvents only exposes the last 90 days of management-event history.
MAX_LOOKBACK_DAYS = 90


@dataclass
class ParsedEvent:
    event_id: str
    name: str
    time: str  # ISO-8601, "" if unknown
    username: str | None
    source_ip: str | None
    user_agent: str | None
    aws_region: str | None
    error_code: str | None
    event_source: str | None = None  # e.g. "ec2.amazonaws.com"
    identity_type: str | None = None  # e.g. "Root", "IAMUser", "AssumedRole"
    query_region: str | None = None  # region whose trail returned this event
    raw: dict[str, Any] = field(default_factory=dict)


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if value:
        return str(value)
    return ""


def parse_event(event: dict[str, Any]) -> ParsedEvent:
    """Normalise one raw ``LookupEvents`` event into a :class:`ParsedEvent`."""
    try:
        inner = json.loads(event.get("CloudTrailEvent", "{}"))
    except (ValueError, TypeError):
        inner = {}
    identity = inner.get("userIdentity", {}) if isinstance(inner, dict) else {}
    return ParsedEvent(
        event_id=event.get("EventId", ""),
        name=event.get("EventName") or inner.get("eventName", ""),
        time=_iso(event.get("EventTime") or inner.get("eventTime")),
        username=event.get("Username") or identity.get("userName"),
        source_ip=inner.get("sourceIPAddress"),
        user_agent=inner.get("userAgent"),
        aws_region=inner.get("awsRegion"),
        error_code=inner.get("errorCode"),
        event_source=event.get("EventSource") or inner.get("eventSource"),
        identity_type=identity.get("type"),
        raw=inner,
    )


def lookup_events(
    client,
    *,
    lookback_days: int,
    attributes: list[dict[str, str]] | None = None,
) -> list[ParsedEvent]:
    """Page through ``LookupEvents`` within the window and return parsed events.

    ``attributes`` maps to CloudTrail ``LookupAttributes`` (e.g. filtering by
    ``AccessKeyId`` or ``Username``). Results are bounded by ``MAX_PAGES`` and
    ``MAX_EVENTS``.
    """
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=min(lookback_days, MAX_LOOKBACK_DAYS))
    parsed: list[ParsedEvent] = []
    token: str | None = None
    pages = 0

    while True:
        kwargs: dict[str, Any] = {"StartTime": start, "EndTime": end, "MaxResults": 50}
        if attributes:
            kwargs["LookupAttributes"] = attributes
        if token:
            kwargs["NextToken"] = token

        resp = client.lookup_events(**kwargs)
        for raw in resp.get("Events", []):
            parsed.append(parse_event(raw))

        token = resp.get("NextToken")
        pages += 1
        if not token or pages >= MAX_PAGES or len(parsed) >= MAX_EVENTS:
            break

    return parsed


def resolve_regions(ctx: Any) -> list[str]:
    """Return the regions to investigate.

    If the caller passed ``regions`` in params, use those. Otherwise enumerate
    the account's enabled regions via ``ec2:DescribeRegions`` -- threat actors
    pivot across regions, and CloudTrail ``LookupEvents`` is per-region, so a
    single-region search misses activity elsewhere.
    """
    requested = ctx.params.get("regions")
    if requested:
        return list(requested)
    ec2 = ctx.client("ec2")
    ctx.record_call(
        "ec2",
        "DescribeRegions",
        {"AllRegions": False},
        "Enumerate enabled regions so the search covers multi-region pivots.",
    )
    resp = ec2.describe_regions(AllRegions=False)
    regions = []
    for r in resp.get("Regions", []):
        name = r.get("RegionName")
        # Skip regions the account has not opted into, when that is reported.
        if name and r.get("OptInStatus") != "not-opted-in":
            regions.append(name)
    return regions


def collect_management_events(
    ctx: Any,
    *,
    lookback_days: int,
    regions: list[str],
    attributes: list[dict[str, str]] | None = None,
    budget: int = MAX_EVENTS,
) -> list[ParsedEvent]:
    """Sweep ``LookupEvents`` across ``regions`` up to a shared event budget.

    Each region's call is logged to the audit trail, and each returned event is
    tagged with the region whose trail produced it.
    """
    collected: list[ParsedEvent] = []
    for region in regions:
        if len(collected) >= budget:
            break
        ct = ctx.client("cloudtrail", region=region)
        ctx.record_call(
            "cloudtrail",
            "LookupEvents",
            {"region": region, "lookback_days": lookback_days, "attributes": attributes},
            f"Collect management events in {region}.",
        )
        for ev in lookup_events(ct, lookback_days=lookback_days, attributes=attributes):
            ev.query_region = region
            collected.append(ev)
    return collected[:budget]
