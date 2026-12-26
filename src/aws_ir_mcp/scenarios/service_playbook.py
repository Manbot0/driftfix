"""Generic, spec-driven service playbook.

Runs one service's playbook spec (``specs/<service>.json``) against CloudTrail:
collect management events, filter to the service's event source, and fire each
scenario whose behavioural API-action family appears. Deterministic -- the same
events always yield the same findings -- and read-only. Each fired finding
carries the spec's containment actions inline, so ``recommend_containment``
turns them into guidance unchanged.
"""

from __future__ import annotations

from typing import Any

from ..cloudtrail import ParsedEvent, collect_management_events, resolve_regions
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook
from ..spec import load_spec, validate_spec

_SEV = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}
MAX_SAMPLE = 25


def _event_matches(ev: ParsedEvent, hunt: dict[str, Any]) -> bool:
    if ev.name in set(hunt.get("actions", [])):
        return True
    for prefix in hunt.get("prefixes", []) or []:
        if ev.name.startswith(prefix):
            return True
    return False


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call("sts", "GetCallerIdentity", {}, "Establish the operating account/principal.")
    ident = sts.get_caller_identity()
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
    }
    spec = ctx.params["spec"]
    ctx.bundle.add_finding(
        "caller_identity", Severity.INFO, "Operating identity established",
        f"Running the {spec['display_name']} playbook in account {ident.get('Account')}.",
        evidence=[ctx.bundle.subject],
    )


def collect_activity(ctx: IncidentContext) -> None:
    lookback = ctx.params["lookback_days"]
    regions = ctx.cache.get("regions") or resolve_regions(ctx)
    ctx.cache["regions"] = regions
    events = collect_management_events(ctx, lookback_days=lookback, regions=regions)
    ctx.cache["events"] = events
    ctx.bundle.add_finding(
        "collect_activity", Severity.INFO, "Activity collected",
        f"Collected {len(events)} management events across {len(regions)} "
        f"region(s) over the last {lookback} day(s) (bounded sample).",
        evidence=[{"event_count": len(events)}],
    )


def evaluate(ctx: IncidentContext) -> None:
    spec = ctx.params["spec"]
    source = spec["event_source"]
    events: list[ParsedEvent] = [
        e for e in ctx.cache.get("events", []) if e.event_source == source
    ]

    fired = 0
    has_data_scenario = False
    for sc in spec["scenarios"]:
        if sc.get("log_source", "management") == "data":
            has_data_scenario = True
        hunt = sc["hunt"]
        matched = [e for e in events if _event_matches(e, hunt)]
        if hunt.get("mode", "any") == "all":
            names = {e.name for e in matched}
            if not set(hunt["actions"]).issubset(names):
                matched = []
        if not matched:
            continue

        fired += 1
        sample = [
            {"event": e.name, "time": e.time, "source_ip": e.source_ip,
             "identity_type": e.identity_type}
            for e in matched[:MAX_SAMPLE]
        ]
        desc = sc["rationale"]
        if sc.get("log_source", "management") == "data":
            desc += " (Matched from data-event logs.)"
        ctx.bundle.add_finding(
            sc["id"], _SEV[sc["severity"]], sc["title"], desc,
            evidence=[
                {"match_count": len(matched), "kind": sc["kind"], "matches": sample},
                {"containment": sc["containment"]},
            ],
        )

    if fired == 0:
        note = ""
        if has_data_scenario:
            note = (
                " Some scenarios require data-event logging (e.g. S3 object-level); "
                "no matches there may mean logging is off, not absence of activity."
            )
        ctx.bundle.add_finding(
            "evaluate", Severity.INFO, "No playbook scenarios fired",
            f"Evaluated {len(spec['scenarios'])} scenario(s) for "
            f"{spec['display_name']}; none matched in the window.{note}",
        )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("collect_activity", collect_activity),
        Step("evaluate", evaluate),
    ]


def run(
    session: Any,
    service: str,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
) -> EvidenceBundle:
    spec = load_spec(service)
    problems = validate_spec(spec, stem=service)
    if problems:
        raise ValueError(f"Invalid spec '{service}': " + "; ".join(problems))
    params = {
        "spec": spec,
        "lookback_days": lookback_days,
        "region": region or "us-east-1",
        "regions": regions,
    }
    return run_playbook(f"service_playbook:{service}", build_playbook(), session, params)
