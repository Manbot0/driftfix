"""Hermetic replay session for validating scenarios against recorded logs.

A :class:`ReplaySession` stands in for a live AWS session. It serves canned,
read-only responses from a sample fixture, and serves CloudTrail
``LookupEvents`` per Region from recorded events. It makes no network calls and
needs no credentials, so the whole detection path -- a scenario's ``run()`` all
the way to its evidence bundle -- executes deterministically and can be checked
against expected findings.

This is *regression validation on representative CloudTrail records*, not a live
pentest. To validate against a real account, export its events (each bundle's
audit trail records exactly which read-only calls to reproduce) into the same
fixture shape and run them through here.
"""

from __future__ import annotations

import json
from typing import Any


def to_raw_event(e: dict[str, Any]) -> dict[str, Any]:
    """Expand a compact fixture event into a raw ``LookupEvents`` event.

    A fixture event is a small dict (``name``, ``ip``, ``time`` and optional
    ``source``/``error``/``identity``/``request_parameters``); this wraps it in
    the ``CloudTrailEvent`` JSON blob shape that :func:`driftfix.cloudtrail.parse_event`
    reads, so fixtures stay readable while exercising the real parser.
    """
    inner: dict[str, Any] = {
        "eventName": e["name"],
        "eventTime": e.get("time", ""),
        "sourceIPAddress": e.get("ip"),
        "userAgent": e.get("agent", "aws-cli/2.0"),
        "awsRegion": e.get("region", "us-east-1"),
    }
    if e.get("source"):
        inner["eventSource"] = e["source"]
    if e.get("error"):
        inner["errorCode"] = e["error"]
    if e.get("identity"):
        inner["userIdentity"] = e["identity"]
    if e.get("request_parameters"):
        inner["requestParameters"] = e["request_parameters"]
    return {
        "EventId": e.get("id", f"{e['name']}-{e.get('ip', '')}"),
        "EventName": e["name"],
        "EventTime": e.get("time", ""),
        "EventSource": e.get("source"),
        "Username": e.get("username"),
        "CloudTrailEvent": json.dumps(inner),
    }


class _ReplayClient:
    """A fake boto3 client: every operation returns its recorded response."""

    def __init__(self, service, region, responses, events_by_region):
        self._service = service
        self._region = region
        self._responses = responses
        self._events_by_region = events_by_region

    def __getattr__(self, operation):
        def _call(**kwargs):
            if self._service == "cloudtrail" and operation == "lookup_events":
                events = self._events_by_region.get(self._region, [])
                return {"Events": [to_raw_event(e) for e in events]}
            return self._responses.get(f"{self._service}:{operation}", {})

        return _call


class ReplaySession:
    """Session stand-in that serves recorded responses, keyed by Region."""

    def __init__(self, responses=None, events_by_region=None,
                 region="us-east-1", profile=None):
        self._responses = responses or {}
        self._events_by_region = events_by_region or {}
        self.region = region
        self.profile = profile

    def client(self, service, region=None):
        return _ReplayClient(
            service, region or self.region, self._responses, self._events_by_region
        )
