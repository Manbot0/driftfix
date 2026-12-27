"""Scenario: compromised IAM access key.

Given a (suspected leaked) ``AKIA...`` access key, walk the canonical
leaked-credential attack chain as a fixed, ordered set of read-only steps:

    1. identify_principal   - whose key is it, and when was it last used?
    2. collect_activity     - every CloudTrail event attributed to the key
    3. source_analysis      - distinct source IPs / user agents (fan-out signal)
    4. persistence_check    - new users / keys / login profiles created
    5. privilege_escalation - policy attachments and permission grants
    6. lateral_movement     - AssumeRole / federation / session-token use

The step set is deterministic. The agent picks this scenario; it does not
decide which API to call next.
"""

from __future__ import annotations

from typing import Any

from .. import allowlist as _allowlist
from .. import signals
from ..cloudtrail import ParsedEvent, collect_management_events, resolve_regions
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "compromised_credential"

# How many suppressed events to sample in the allowlist finding.
_SUPPRESS_SAMPLE = 25


# Behavioural matchers (by family, via the shared `signals` module) so every
# variant is captured, not a hardcoded slice.
def _is_persistence(name: str) -> bool:
    # New principals or new credentials/console access.
    return signals.is_principal_creation(name) or signals.is_credential_implant(name)


def _is_privilege(name: str) -> bool:
    # Policy grants, plus a role trust-policy edit by the key.
    return signals.is_policy_grant(name) or name == "UpdateAssumeRolePolicy"


def _is_lateral(name: str) -> bool:
    # Role assumption (incl. WebIdentity/SAML) or federation/session tokens.
    return signals.is_role_assumption(name) or signals.is_federation_token(name)


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def identify_principal(ctx: IncidentContext) -> None:
    key = ctx.params["access_key_id"]
    iam = ctx.client("iam")
    ctx.record_call(
        "iam",
        "GetAccessKeyLastUsed",
        {"AccessKeyId": key},
        "Identify which IAM user owns the key and when/where it was last used.",
    )
    resp = iam.get_access_key_last_used(AccessKeyId=key)
    username = resp.get("UserName")
    last_used = resp.get("AccessKeyLastUsed", {})
    ctx.cache["username"] = username
    ctx.bundle.subject = {
        "access_key_id": key,
        "username": username,
        "last_used_date": _s(last_used.get("LastUsedDate")),
        "last_used_service": last_used.get("ServiceName"),
        "last_used_region": last_used.get("Region"),
    }
    ctx.bundle.add_finding(
        step="identify_principal",
        severity=Severity.INFO,
        title="Credential owner identified",
        detail=(
            f"Access key {key} belongs to IAM user {username!r}. "
            f"Last used {_s(last_used.get('LastUsedDate'))} "
            f"for {last_used.get('ServiceName')} in {last_used.get('Region')}."
        ),
        evidence=[ctx.bundle.subject],
    )


def collect_activity(ctx: IncidentContext) -> None:
    attributes = [
        {"AttributeKey": "AccessKeyId", "AttributeValue": ctx.params["access_key_id"]}
    ]
    # Sweep every enabled region, us-east-1 first. LookupEvents is per-region and
    # IAM/STS events (the persistence and privilege-escalation signal) surface in
    # us-east-1, so a single-region search can miss the attack chain entirely.
    regions = ctx.params.get("regions") or resolve_regions(ctx)
    events = collect_management_events(
        ctx,
        lookback_days=ctx.params["lookback_days"],
        regions=regions,
        attributes=attributes,
        step="collect_activity",
    )
    # Operator allowlist: hold out events attributable to a known-benign actor
    # (e.g. this key used from an automation source network). Every analysis
    # step below reads the flagged set via _events; suppressed events are kept
    # in the allowlist_suppressed finding for transparency.
    al = _allowlist.Allowlist.from_params(ctx.params.get("allowlist"))
    flagged, expected = al.partition(events)
    ctx.cache["events"] = flagged
    ctx.cache["expected_events"] = expected
    ctx.cache["allowlist"] = al
    for ev in flagged:
        ctx.bundle.add_timeline(
            timestamp=ev.time,
            event=ev.name,
            source_ip=ev.source_ip,
            detail=(f"error={ev.error_code}" if ev.error_code else ""),
        )
    swept = ctx.cache.get("collection_stats", {}).get("regions_queried", list(regions))
    suppressed_note = (
        f" {len(expected)} event(s) matched an allowlisted actor and were held "
        "out of the analysis (see allowlist_suppressed)."
        if expected else ""
    )
    ctx.bundle.add_finding(
        step="collect_activity",
        severity=Severity.INFO,
        title="Activity collected",
        detail=(
            f"Found {len(events)} CloudTrail events for this key over the last "
            f"{ctx.params['lookback_days']} days across {len(swept)} region(s) "
            f"(us-east-1 first, where global IAM/STS events are recorded).{suppressed_note}"
        ),
        evidence=[{"event_count": len(events), "analysed_count": len(flagged),
                   "suppressed_count": len(expected), "regions_queried": swept}],
    )


def allowlist_suppressed(ctx: IncidentContext) -> None:
    expected = ctx.cache.get("expected_events", [])
    if not expected:
        return
    al = ctx.cache.get("allowlist")
    ctx.bundle.add_finding(
        step="allowlist_suppressed",
        severity=Severity.INFO,
        title=f"{len(expected)} event(s) suppressed by allowlist",
        detail=(
            f"{len(expected)} collected event(s) were attributable only to "
            "allowlisted (known-benign) actors and were held out of the analysis. "
            "They are retained here for review -- an allowlisted actor that is "
            "itself compromised would still appear in this list."
        ),
        evidence=[{"suppressed_count": len(expected),
                   "allowlist_reasons": al.reason_counts(expected),
                   "events": [_ev(e) for e in expected[:_SUPPRESS_SAMPLE]]}],
    )


def source_analysis(ctx: IncidentContext) -> None:
    ips: dict[str, int] = {}
    agents: set[str] = set()
    for ev in _events(ctx):
        if ev.source_ip:
            ips[ev.source_ip] = ips.get(ev.source_ip, 0) + 1
        if ev.user_agent:
            agents.add(ev.user_agent)

    # AWS-internal calls are attributed to *.amazonaws.com rather than an IP.
    external_ips = {ip: n for ip, n in ips.items() if not ip.endswith("amazonaws.com")}
    severity = Severity.MEDIUM if len(external_ips) > 1 else Severity.INFO
    ctx.bundle.add_finding(
        step="source_analysis",
        severity=severity,
        title=f"{len(external_ips)} distinct external source IP(s)",
        detail=(
            "Multiple distinct source IPs used this key, which can indicate the "
            "credential is being used from more than one location."
            if len(external_ips) > 1
            else "Source IP footprint is consistent with a single origin."
        ),
        evidence=[{"source_ips": ips, "user_agents": sorted(agents)}],
    )


def _match(ctx: IncidentContext, predicate) -> list[ParsedEvent]:
    return [ev for ev in _events(ctx) if predicate(ev.name)]


def persistence_check(ctx: IncidentContext) -> None:
    hits = _match(ctx, _is_persistence)

    # Also capture the key's current sibling keys, if we know the owner.
    current_keys: list[dict[str, Any]] = []
    username = ctx.cache.get("username")
    if username:
        iam = ctx.client("iam")
        ctx.record_call(
            "iam",
            "ListAccessKeys",
            {"UserName": username},
            "Enumerate the owner's current access keys to spot attacker-created ones.",
        )
        meta = iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
        current_keys = [
            {"id": k.get("AccessKeyId"), "status": k.get("Status"), "created": _s(k.get("CreateDate"))}
            for k in meta
        ]

    succeeded, failed = signals.split_by_outcome(hits)
    if succeeded:
        detail = (
            "This key created IAM principals/credentials, a hallmark of an "
            "attacker establishing persistence: "
            + ", ".join(sorted({h.name for h in succeeded}))
        )
        if failed:
            detail += (
                f" ({len(failed)} further persistence attempt(s) failed or were "
                "denied -- recorded below.)"
            )
        ctx.bundle.add_finding(
            step="persistence_check",
            severity=Severity.HIGH,
            title=f"{len(succeeded)} persistence action(s) performed by this key",
            detail=detail,
            evidence=[
                {"events": [_ev(h) for h in succeeded + failed],
                 "current_user_keys": current_keys}
            ],
        )
    elif failed:
        ctx.bundle.add_finding(
            step="persistence_check",
            severity=Severity.MEDIUM,
            title=f"{len(failed)} persistence attempt(s) by this key failed or were denied",
            detail=(
                "This key attempted to create IAM principals/credentials but every "
                "call failed (e.g. AccessDenied) -- no persistence was established, "
                "yet attempted IAM writes from this key are a strong sign it is "
                "compromised and probing: "
                + ", ".join(sorted({h.name for h in failed}))
            ),
            evidence=[
                {"events": [_ev(h) for h in failed],
                 "current_user_keys": current_keys}
            ],
        )
    else:
        ctx.bundle.add_finding(
            step="persistence_check",
            severity=Severity.INFO,
            title="No persistence actions observed",
            detail="No user/key/login-profile creation attributed to this key in the window.",
            evidence=[{"current_user_keys": current_keys}],
        )


def privilege_escalation(ctx: IncidentContext) -> None:
    hits = _match(ctx, _is_privilege)
    succeeded, failed = signals.split_by_outcome(hits)
    if succeeded:
        detail = (
            "This key modified IAM permissions, consistent with privilege "
            "escalation: " + ", ".join(sorted({h.name for h in succeeded}))
        )
        if failed:
            detail += (
                f" ({len(failed)} further permission-change attempt(s) failed or "
                "were denied -- recorded below.)"
            )
        ctx.bundle.add_finding(
            step="privilege_escalation",
            severity=Severity.CRITICAL,
            title=f"{len(succeeded)} privilege/permission change(s) by this key",
            detail=detail,
            evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
        )
    elif failed:
        ctx.bundle.add_finding(
            step="privilege_escalation",
            severity=Severity.MEDIUM,
            title=f"{len(failed)} privilege-escalation attempt(s) by this key failed or were denied",
            detail=(
                "This key attempted to modify IAM permissions but every call failed "
                "(e.g. AccessDenied) -- no privileges were gained, yet attempted "
                "permission changes from this key indicate it is compromised and "
                "probing for an escalation path: "
                + ", ".join(sorted({h.name for h in failed}))
            ),
            evidence=[{"events": [_ev(h) for h in failed]}],
        )
    else:
        ctx.bundle.add_finding(
            step="privilege_escalation",
            severity=Severity.INFO,
            title="No permission changes observed",
            detail="No IAM policy/permission modifications attributed to this key.",
        )


def lateral_movement(ctx: IncidentContext) -> None:
    hits = _match(ctx, _is_lateral)
    succeeded, failed = signals.split_by_outcome(hits)
    if succeeded:
        detail = (
            "This key assumed roles or minted session/federation tokens, "
            "which can be used to pivot: "
            + ", ".join(sorted({h.name for h in succeeded}))
        )
        if failed:
            detail += (
                f" ({len(failed)} further role/session attempt(s) failed or were "
                "denied -- recorded below.)"
            )
        ctx.bundle.add_finding(
            step="lateral_movement",
            severity=Severity.HIGH,
            title=f"{len(succeeded)} role/session action(s) by this key",
            detail=detail,
            evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
        )
    elif failed:
        ctx.bundle.add_finding(
            step="lateral_movement",
            severity=Severity.LOW,
            title=f"{len(failed)} role/session attempt(s) by this key failed or were denied",
            detail=(
                "This key attempted to assume roles or mint session/federation "
                "tokens but every call failed (e.g. AccessDenied) -- no pivot "
                "succeeded. Denied AssumeRole is also common for benign apps, so "
                "this is noted at low severity: "
                + ", ".join(sorted({h.name for h in failed}))
            ),
            evidence=[{"events": [_ev(h) for h in failed]}],
        )
    else:
        ctx.bundle.add_finding(
            step="lateral_movement",
            severity=Severity.INFO,
            title="No lateral movement observed",
            detail="No AssumeRole / federation / session-token activity for this key.",
        )


def build_playbook() -> list[Step]:
    return [
        Step("identify_principal", identify_principal),
        Step("collect_activity", collect_activity),
        Step("allowlist_suppressed", allowlist_suppressed),
        Step("source_analysis", source_analysis),
        Step("persistence_check", persistence_check),
        Step("privilege_escalation", privilege_escalation),
        Step("lateral_movement", lateral_movement),
    ]


def run(
    session: Any,
    access_key_id: str,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    allowlist: dict[str, Any] | None = None,
) -> EvidenceBundle:
    params = {
        "access_key_id": access_key_id,
        "lookback_days": lookback_days,
        "region": region,
        "regions": regions,
        "allowlist": allowlist,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)


def _s(value: Any) -> str | None:
    if value is None:
        return None
    try:
        return value.isoformat()  # datetime
    except AttributeError:
        return str(value)


def _ev(ev: ParsedEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "name": ev.name,
        "time": ev.time,
        "source_ip": ev.source_ip,
        "user_agent": ev.user_agent,
        "error_code": ev.error_code,
        "succeeded": signals.call_succeeded(ev),
        "username": ev.username,
        "identity_type": ev.identity_type,
    }
