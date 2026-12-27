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

from .evidence import Severity

# Bounds so a single investigation cannot run unbounded against a noisy account.
MAX_PAGES = 20
MAX_EVENTS = 2000

# LookupEvents only exposes the last 90 days of management-event history.
MAX_LOOKBACK_DAYS = 90

# Global service events (IAM, STS, CloudFront) surface in us-east-1 event
# history, so a budget-bounded sweep must visit it first or risk spending the
# whole budget elsewhere and never seeing IAM activity.
GLOBAL_EVENT_REGION = "us-east-1"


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


def _page_region(
    client,
    *,
    lookback_days: int,
    attributes: list[dict[str, str]] | None = None,
) -> tuple[list[ParsedEvent], bool]:
    """Page ``LookupEvents`` for a single region.

    Returns ``(events, truncated)``. ``truncated`` is True when a bound
    (``MAX_PAGES`` or ``MAX_EVENTS``) stopped the walk while CloudTrail still had
    more pages to give -- i.e. the returned events are only a partial sample of
    what the region holds.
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

    # A NextToken still in hand means a bound -- not exhaustion -- stopped us.
    return parsed, bool(token)


def lookup_events(
    client,
    *,
    lookback_days: int,
    attributes: list[dict[str, str]] | None = None,
) -> list[ParsedEvent]:
    """Page through ``LookupEvents`` within the window and return parsed events.

    ``attributes`` maps to CloudTrail ``LookupAttributes`` (e.g. filtering by
    ``AccessKeyId`` or ``Username``). Results are bounded by ``MAX_PAGES`` and
    ``MAX_EVENTS``; call :func:`collect_management_events` instead when you need
    the truncation signal surfaced to the evidence bundle.
    """
    events, _ = _page_region(client, lookback_days=lookback_days, attributes=attributes)
    return events


def _prioritize_regions(regions: list[str]) -> list[str]:
    """De-duplicate ``regions`` and sweep :data:`GLOBAL_EVENT_REGION` first.

    Global service events (IAM, STS, CloudFront) surface in ``us-east-1`` event
    history. Collection is budget-bounded, so visiting ``us-east-1`` first means
    a credential/persistence sweep does not exhaust its budget in other regions
    and skip the one where IAM activity actually appears.
    """
    ordered = list(dict.fromkeys(regions))
    if GLOBAL_EVENT_REGION in ordered:
        ordered = [GLOBAL_EVENT_REGION] + [r for r in ordered if r != GLOBAL_EVENT_REGION]
    return ordered


def resolve_regions(ctx: Any) -> list[str]:
    """Return the regions to investigate, ``us-east-1`` first.

    If the caller passed ``regions`` in params, use those. Otherwise enumerate
    the account's enabled regions via ``ec2:DescribeRegions`` -- threat actors
    pivot across regions, and CloudTrail ``LookupEvents`` is per-region, so a
    single-region search misses activity elsewhere.
    """
    requested = ctx.params.get("regions")
    if requested:
        return _prioritize_regions(list(requested))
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
    return _prioritize_regions(regions)


@dataclass
class CollectionStats:
    """What a multi-region collection actually covered, for transparency.

    A quiet result only means "all-clear" if the sweep was complete. These
    fields say whether it was, so a truncated sweep is never mistaken for one.
    """

    regions_requested: list[str]
    regions_queried: list[str]
    regions_skipped: list[str]
    regions_truncated: list[str]
    events_collected: int
    budget: int

    @property
    def budget_exhausted(self) -> bool:
        return self.events_collected >= self.budget

    @property
    def truncated(self) -> bool:
        return bool(self.regions_skipped or self.regions_truncated) or self.budget_exhausted

    def to_dict(self) -> dict[str, Any]:
        return {
            "regions_requested": self.regions_requested,
            "regions_queried": self.regions_queried,
            "regions_skipped": self.regions_skipped,
            "regions_truncated": self.regions_truncated,
            "events_collected": self.events_collected,
            "budget": self.budget,
            "budget_exhausted": self.budget_exhausted,
            "complete": not self.truncated,
        }


def collect_management_events(
    ctx: Any,
    *,
    lookback_days: int,
    regions: list[str],
    attributes: list[dict[str, str]] | None = None,
    budget: int = MAX_EVENTS,
    step: str = "collect_management_events",
) -> list[ParsedEvent]:
    """Sweep ``LookupEvents`` across ``regions`` up to a shared event budget.

    ``us-east-1`` is swept first (global IAM/STS/CloudFront events surface
    there). Each region's call is logged to the audit trail, and each returned
    event is tagged with the region it came from. When a bound stops the sweep
    short -- the shared budget is hit and later regions go unqueried, or a
    region's own pagination caps out -- a ``step`` finding is added to the
    bundle so a *partial* sample is never read as a clean one. The coverage
    stats are also stashed in ``ctx.cache['collection_stats']``.
    """
    ordered = _prioritize_regions(regions)
    collected: list[ParsedEvent] = []
    queried: list[str] = []
    truncated_regions: list[str] = []

    for region in ordered:
        if len(collected) >= budget:
            break
        ct = ctx.client("cloudtrail", region=region)
        ctx.record_call(
            "cloudtrail",
            "LookupEvents",
            {"region": region, "lookback_days": lookback_days, "attributes": attributes},
            f"Collect management events in {region}.",
        )
        events, region_truncated = _page_region(
            ct, lookback_days=lookback_days, attributes=attributes
        )
        for ev in events:
            ev.query_region = region
        collected.extend(events)
        queried.append(region)
        if region_truncated:
            truncated_regions.append(region)

    collected = collected[:budget]
    stats = CollectionStats(
        regions_requested=ordered,
        regions_queried=queried,
        regions_skipped=[r for r in ordered if r not in queried],
        regions_truncated=truncated_regions,
        events_collected=len(collected),
        budget=budget,
    )

    cache = getattr(ctx, "cache", None)
    if cache is not None:
        cache["collection_stats"] = stats.to_dict()

    bundle = getattr(ctx, "bundle", None)
    if stats.truncated and bundle is not None:
        parts: list[str] = []
        if stats.regions_skipped:
            parts.append(
                f"{len(stats.regions_skipped)} region(s) were not queried at all "
                f"({', '.join(stats.regions_skipped)})"
            )
        if truncated_regions:
            parts.append(f"pagination capped in {', '.join(truncated_regions)}")
        if stats.budget_exhausted and not stats.regions_skipped and not truncated_regions:
            parts.append(f"the {budget}-event budget was reached")
        bundle.add_finding(
            step=step,
            severity=Severity.MEDIUM,
            title="Event collection was truncated \u2014 results are a partial sample",
            detail=(
                "Collection hit a bound before exhausting CloudTrail: "
                + "; ".join(parts)
                + ". A quiet result is therefore not proof of absence. Narrow the "
                "search with explicit `regions` or a shorter `lookback_days` and "
                "re-run to cover what was skipped."
            ),
            evidence=[{"collection": stats.to_dict()}],
        )

    return collected
