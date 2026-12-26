"""Scenario: account baseline ("hunter").

Baselines an account from scratch, read-only and deterministically, to surface
what exists and what deviates. It works service-by-service:

    1. caller_identity   - (STS)        who/what are we running as?
    2. account_posture   - (IAM)        account-wide security posture
    3. collect_activity  - (EC2+CloudTrail) enumerate enabled regions, then
                                         sweep management-event history across
                                         them (global events land in us-east-1)
    4. service_inventory - (derived)    which services are actually in use,
                                         from observed event sources
    5. root_activity     - (derived)    root identity use, sts:AssumeRoot, and
                                         failed root console logins
    6. source_profile    - (derived)    source-IP footprint + recon signals
    7. endpoint_anomaly  - (derived)    calls from non-standard API endpoints
    8. anomaly_profile   - (derived)    error/AccessDenied profile + top actors

Steps 1-3 make the only live API calls; 4-8 analyse what was collected. The
model picks this scenario; it never chooses the next API call.

Detection references: Elastic Security Labs (AWS STS AssumeRoot) and Datadog
Security Labs (non-production endpoints as an AWS attack surface; root
password-spraying).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..cloudtrail import (
    ParsedEvent,
    collect_management_events,
    resolve_regions,
)
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "hunter"

# Global-service events (IAM, STS, root console sign-in, CloudFront, Route 53)
# are recorded in us-east-1, so that is the default region for the baseline.
DEFAULT_REGION = "us-east-1"

# Event names worth pinning on the timeline even in a noisy baseline.
NOTABLE_EVENTS = {
    "ConsoleLogin",
    "CreateUser",
    "CreateAccessKey",
    "CreateLoginProfile",
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachRolePolicy",
    "CreatePolicyVersion",
    "UpdateAssumeRolePolicy",
    "DeactivateMFADevice",
    "StopLogging",
    "DeleteTrail",
    "AssumeRole",
    "AssumeRoot",
}

# CloudTrail error codes that signal denied/unauthorized calls (recon signal).
DENIED_CODES = {"AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation"}

# Labels that mark a non-production AWS endpoint. A standard event source is
# "<service>.amazonaws.com"; a non-production one may carry one of these as a
# label (e.g. "gamma-starfruit.amazonaws.com"). Ref: Datadog Security Labs,
# non-production endpoints as an AWS attack surface.
NONPROD_MARKERS = {"gamma", "beta", "preprod", "integ", "preview", "alpha"}


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call(
        "sts",
        "GetCallerIdentity",
        {},
        "Establish which account and principal the server is operating as.",
    )
    ident = sts.get_caller_identity()
    ctx.cache["account"] = ident.get("Account")
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
        "region": ctx.params.get("region"),
    }
    ctx.bundle.add_finding(
        step="caller_identity",
        severity=Severity.INFO,
        title="Operating identity established",
        detail=f"Baselining account {ident.get('Account')} as {ident.get('Arn')}.",
        evidence=[ctx.bundle.subject],
    )


def account_posture(ctx: IncidentContext) -> None:
    iam = ctx.client("iam")
    ctx.record_call(
        "iam",
        "GetAccountSummary",
        {},
        "Read account-wide IAM posture (root MFA, root access keys, entity counts).",
    )
    summary = iam.get_account_summary().get("SummaryMap", {})

    if summary.get("AccountAccessKeysPresent", 0) == 1:
        ctx.bundle.add_finding(
            step="account_posture",
            severity=Severity.CRITICAL,
            title="Root account has access keys",
            detail=(
                "AccountAccessKeysPresent=1. Root access keys are a critical "
                "exposure and AWS advises removing them."
            ),
            evidence=[{"AccountAccessKeysPresent": 1}],
        )
    if summary.get("AccountMFAEnabled", 1) == 0:
        ctx.bundle.add_finding(
            step="account_posture",
            severity=Severity.HIGH,
            title="Root account has no MFA",
            detail="AccountMFAEnabled=0. The root user is not protected by MFA.",
            evidence=[{"AccountMFAEnabled": 0}],
        )
    ctx.bundle.add_finding(
        step="account_posture",
        severity=Severity.INFO,
        title="Account posture summary",
        detail="Full IAM account summary captured as evidence.",
        evidence=[dict(summary)],
    )


def collect_activity(ctx: IncidentContext) -> None:
    lookback = ctx.params["lookback_days"]
    regions = resolve_regions(ctx)
    ctx.cache["regions"] = regions
    events = collect_management_events(ctx, lookback_days=lookback, regions=regions)
    ctx.cache["events"] = events

    for ev in events:
        if ev.identity_type == "Root" or ev.name in NOTABLE_EVENTS or ev.error_code:
            detail_bits = []
            if ev.identity_type:
                detail_bits.append(f"identity={ev.identity_type}")
            if ev.error_code:
                detail_bits.append(f"error={ev.error_code}")
            ctx.bundle.add_timeline(
                timestamp=ev.time,
                event=ev.name,
                source_ip=ev.source_ip,
                detail=" ".join(detail_bits),
            )

    ctx.bundle.add_finding(
        step="collect_activity",
        severity=Severity.INFO,
        title="Activity collected",
        detail=(
            f"Collected {len(events)} management events across {len(regions)} "
            f"region(s) over the last {lookback} day(s) (bounded sample). "
            f"Notable events pinned to the timeline."
        ),
        evidence=[{"event_count": len(events), "regions": regions}],
    )


def service_inventory(ctx: IncidentContext) -> None:
    sources = Counter(ev.event_source for ev in _events(ctx) if ev.event_source)
    inventory = [
        {"service": src, "call_count": count}
        for src, count in sources.most_common()
    ]
    ctx.bundle.add_finding(
        step="service_inventory",
        severity=Severity.INFO,
        title=f"{len(inventory)} service(s) observed in use",
        detail=(
            "Services are inferred from the event sources actually seen in "
            "CloudTrail, not from probing every API."
        ),
        evidence=[{"services": inventory}],
    )


def _console_login_failed(ev: ParsedEvent) -> bool:
    # CloudTrail records the outcome in responseElements.ConsoleLogin.
    result = (ev.raw.get("responseElements") or {}).get("ConsoleLogin")
    return ev.name == "ConsoleLogin" and result == "Failure"


def root_activity(ctx: IncidentContext) -> None:
    events = _events(ctx)
    root_events = [ev for ev in events if ev.identity_type == "Root"]
    # sts:AssumeRoot is the member-account root-access path. The caller is an
    # IAM user in the management account, so identity_type is NOT "Root" --
    # detect it by event name (ref: Elastic Security Labs, AWS STS AssumeRoot).
    assume_root = [ev for ev in events if ev.name == "AssumeRoot"]
    failed_root_logins = [ev for ev in root_events if _console_login_failed(ev)]

    if assume_root:
        ctx.bundle.add_finding(
            step="root_activity",
            severity=Severity.CRITICAL,
            title=f"sts:AssumeRoot used ({len(assume_root)} time(s))",
            detail=(
                "AssumeRoot grants root-equivalent access to a member account "
                "from the management account. This is rarely legitimate and "
                "should be investigated immediately."
            ),
            evidence=[{"events": [_ev(e) for e in assume_root]}],
        )

    if failed_root_logins:
        ctx.bundle.add_finding(
            step="root_activity",
            severity=Severity.HIGH,
            title=f"Failed root console login(s) ({len(failed_root_logins)})",
            detail=(
                "Failed sign-in attempts against the root user can indicate a "
                "password-spraying or brute-force campaign targeting root."
            ),
            evidence=[{"events": [_ev(e) for e in failed_root_logins]}],
        )

    if root_events:
        names = sorted({ev.name for ev in root_events})
        # Any successful root use beyond a plain console login is especially
        # notable (e.g. root creating its own login profile or keys).
        non_login = [
            ev for ev in root_events
            if ev.name != "ConsoleLogin" and not ev.error_code
        ]
        severity = Severity.CRITICAL if non_login else Severity.HIGH
        ctx.bundle.add_finding(
            step="root_activity",
            severity=severity,
            title=f"Root identity used ({len(root_events)} event(s))",
            detail=(
                "Activity by the root identity was observed. Root should be used "
                "rarely and only for tasks that require it: " + ", ".join(names)
            ),
            evidence=[{"events": [_ev(e) for e in root_events]}],
        )
    elif not assume_root and not failed_root_logins:
        ctx.bundle.add_finding(
            step="root_activity",
            severity=Severity.INFO,
            title="No root activity observed",
            detail="No root-identity, AssumeRoot, or failed-root-login events "
            "in the window.",
        )


def source_profile(ctx: IncidentContext) -> None:
    external: Counter[str] = Counter()
    denied_ips: Counter[str] = Counter()
    for ev in _events(ctx):
        ip = ev.source_ip
        if not ip or ip.endswith("amazonaws.com"):
            continue
        external[ip] += 1
        if ev.error_code in DENIED_CODES:
            denied_ips[ip] += 1

    severity = Severity.MEDIUM if denied_ips else Severity.INFO
    ctx.bundle.add_finding(
        step="source_profile",
        severity=severity,
        title=f"{len(external)} distinct external source IP(s)",
        detail=(
            f"{len(denied_ips)} IP(s) generated denied/unauthorized calls, which "
            "can indicate enumeration or recon."
            if denied_ips
            else "No denied/unauthorized calls tied to external IPs."
        ),
        evidence=[
            {
                "top_source_ips": external.most_common(20),
                "ips_with_denied_calls": denied_ips.most_common(20),
            }
        ],
    )


def anomaly_profile(ctx: IncidentContext) -> None:
    events = _events(ctx)
    denied = [ev for ev in events if ev.error_code in DENIED_CODES]
    top_events = Counter(ev.name for ev in events).most_common(15)
    top_principals = Counter(
        ev.username for ev in events if ev.username
    ).most_common(15)

    # A high share of denied calls across the window is a recon signal.
    denied_ratio = (len(denied) / len(events)) if events else 0.0
    severity = Severity.MEDIUM if denied_ratio >= 0.2 and len(denied) >= 5 else Severity.INFO
    ctx.bundle.add_finding(
        step="anomaly_profile",
        severity=severity,
        title=f"{len(denied)} denied call(s) ({denied_ratio:.0%} of activity)",
        detail=(
            "Elevated share of denied/unauthorized calls suggests enumeration."
            if severity is Severity.MEDIUM
            else "Denied-call volume is within an unremarkable range."
        ),
        evidence=[
            {
                "denied_count": len(denied),
                "total_events": len(events),
                "top_event_names": top_events,
                "top_principals": top_principals,
            }
        ],
    )


def _is_nonstandard_source(src: str) -> bool:
    """True if an event source is outside the standard <service>.amazonaws.com
    shape or carries a non-production label (gamma/beta/preprod/...)."""
    if not src.endswith(".amazonaws.com"):
        return True
    first_label = src.split(".")[0].lower()
    return any(token in NONPROD_MARKERS for token in first_label.split("-"))


def endpoint_anomaly(ctx: IncidentContext) -> None:
    """Flag events from non-standard API endpoints.

    Standard AWS event sources look like ``<service>.amazonaws.com``. Calls to
    non-production endpoints (gamma/beta/preprod/preview) can surface as an
    event source outside that shape (ref: Datadog Security Labs, non-production
    endpoints as an AWS attack surface). Service-initiated calls (``invokedBy``
    "AWS Internal") are excluded.

    Caveat: many non-production endpoints do not log to CloudTrail at all, so a
    clean result here is not proof those endpoints were never used.
    """
    odd: dict[str, int] = {}
    for ev in _events(ctx):
        src = ev.event_source
        invoked_by = ev.raw.get("invokedBy")
        if not src or invoked_by == "AWS Internal":
            continue
        if _is_nonstandard_source(src):
            odd[src] = odd.get(src, 0) + 1

    severity = Severity.MEDIUM if odd else Severity.INFO
    ctx.bundle.add_finding(
        step="endpoint_anomaly",
        severity=severity,
        title=f"{len(odd)} non-standard event source(s)",
        detail=(
            "Event sources outside the <service>.amazonaws.com shape were seen, "
            "which can indicate use of non-production endpoints. Verify against "
            "your account baseline."
            if odd
            else "All event sources match the standard <service>.amazonaws.com "
            "shape. Note: some non-production endpoints do not log to CloudTrail."
        ),
        evidence=[{"non_standard_event_sources": sorted(odd.items())}],
    )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("account_posture", account_posture),
        Step("collect_activity", collect_activity),
        Step("service_inventory", service_inventory),
        Step("root_activity", root_activity),
        Step("source_profile", source_profile),
        Step("endpoint_anomaly", endpoint_anomaly),
        Step("anomaly_profile", anomaly_profile),
    ]


def run(
    session: Any,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
) -> EvidenceBundle:
    params = {
        "lookback_days": lookback_days,
        "region": region or DEFAULT_REGION,
        "regions": regions,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)


def _ev(ev: ParsedEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "name": ev.name,
        "time": ev.time,
        "source_ip": ev.source_ip,
        "identity_type": ev.identity_type,
        "event_source": ev.event_source,
        "error_code": ev.error_code,
    }
