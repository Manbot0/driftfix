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

from .. import allowlist as _allowlist
from .. import coverage as _coverage
from .. import signals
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
# When every matched call failed/was denied, the behaviour did not take effect,
# so the scenario drops one severity level (floored at LOW -- an attempt is still
# worth surfacing). This keeps a wall of AccessDenied from reading as a breach.
_DOWNGRADE = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.LOW,
    Severity.INFO: Severity.INFO,
}
MAX_SAMPLE = 25


def _reason_counts(al: _allowlist.Allowlist, events: list[ParsedEvent]) -> dict[str, int]:
    """Count expected events by the allowlist rule that matched each."""
    counts: dict[str, int] = {}
    for e in events:
        reason = al.match_reason(e) or "unknown"
        counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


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


def assess_coverage(ctx: IncidentContext) -> None:
    if not ctx.params.get("check_coverage", True):
        return
    spec = ctx.params["spec"]
    try:
        _coverage.add_coverage_finding(ctx, spec)
    except Exception as exc:  # noqa: BLE001 - coverage is best-effort, never fatal
        ctx.bundle.add_finding(
            "logging_coverage", Severity.INFO, "Logging coverage unavailable",
            f"Could not assess logging posture ({type(exc).__name__}); "
            "scenario coverage is unknown for this run.",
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

    al = _allowlist.Allowlist.from_params(ctx.params.get("allowlist"))

    fired = 0
    has_data_scenario = False
    suppressed: list[dict[str, Any]] = []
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

        # Operator allowlist: events attributable to a known-benign actor are
        # "expected" and kept out of the scored set, but still recorded.
        flagged, expected = al.partition(matched)
        if not flagged:
            # Everything matched was expected -- suppress the finding, but keep a
            # transparent record of what (and why) was suppressed.
            suppressed.append({
                "scenario": sc["id"], "title": sc["title"],
                "expected_count": len(expected),
                "allowlist_reasons": _reason_counts(al, expected),
            })
            continue

        fired += 1
        succeeded, failed = signals.split_by_outcome(flagged)
        sample = [
            {"event": e.name, "time": e.time, "source_ip": e.source_ip,
             "identity_type": e.identity_type, "username": e.username,
             "error_code": e.error_code, "succeeded": signals.call_succeeded(e)}
            for e in flagged[:MAX_SAMPLE]
        ]
        desc = sc["rationale"]
        base_sev = _SEV[sc["severity"]]
        if succeeded:
            severity = base_sev
            title = sc["title"]
        else:
            # Every flagged call failed or was denied: the action did not take
            # effect. Downgrade and relabel so it reads as an attempt.
            severity = _DOWNGRADE[base_sev]
            title = sc["title"] + " (attempted; all calls failed/denied)"
            desc += (
                " NOTE: every matched call carries an errorCode (failed or denied), "
                "so the action did not take effect -- treat as an attempt, not a "
                "completed action."
            )
        if sc.get("log_source", "management") == "data":
            desc += " (Matched from data-event logs.)"
        detail = {"match_count": len(flagged), "succeeded_count": len(succeeded),
                  "failed_count": len(failed), "kind": sc["kind"], "matches": sample}
        if expected:
            # Partial suppression: some matches were allowlisted. Record the
            # count/reasons so the scoped-down severity is explainable.
            detail["expected_suppressed"] = len(expected)
            detail["allowlist_reasons"] = _reason_counts(al, expected)
        ctx.bundle.add_finding(
            sc["id"], severity, title, desc,
            evidence=[detail, {"containment": sc["containment"]}],
        )

    if suppressed:
        total = sum(s["expected_count"] for s in suppressed)
        ctx.bundle.add_finding(
            "allowlist_suppressed", Severity.INFO,
            f"{len(suppressed)} scenario(s) suppressed by allowlist",
            f"{total} matched event(s) across {len(suppressed)} scenario(s) were "
            "attributable only to allowlisted (known-benign) actors, so no finding "
            "was raised for them. They are retained here for review -- an "
            "allowlisted actor that is itself compromised would still appear in "
            "this list.",
            evidence=[{"suppressed": suppressed}],
        )

    if fired == 0:
        coverage = ctx.cache.get("coverage", {})
        blind = [sid for sid, c in coverage.items() if not c.get("covered")]
        if blind:
            note = (
                f" {len(blind)} scenario(s) are BLIND (logging off): "
                f"{', '.join(sorted(blind))} -- a quiet result there is not all-clear."
            )
        elif has_data_scenario:
            note = (
                " Some scenarios require data-event logging (e.g. S3 object-level); "
                "no matches there may mean logging is off, not absence of activity."
            )
        else:
            note = ""
        if suppressed:
            note += (
                f" {len(suppressed)} scenario(s) matched only allowlisted actors "
                "and were suppressed (see the allowlist finding)."
            )
        ctx.bundle.add_finding(
            "evaluate", Severity.INFO, "No playbook scenarios fired",
            f"Evaluated {len(spec['scenarios'])} scenario(s) for "
            f"{spec['display_name']}; none matched in the window.{note}",
        )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("assess_coverage", assess_coverage),
        Step("collect_activity", collect_activity),
        Step("evaluate", evaluate),
    ]


def run(
    session: Any,
    service: str,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    check_coverage: bool = True,
    allowlist: dict[str, Any] | None = None,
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
        "check_coverage": check_coverage,
        "allowlist": allowlist,
    }
    return run_playbook(f"service_playbook:{service}", build_playbook(), session, params)
