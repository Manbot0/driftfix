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
