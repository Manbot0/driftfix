"""Scenario: account baseline ("hunter").

Baselines an account from scratch, read-only and deterministically, to surface
what exists and what deviates. It works service-by-service:

    1. caller_identity   - (STS)        who/what are we running as?
    2. account_posture   - (IAM)        account-wide security posture
    3. collect_activity  - (CloudTrail) management-event history (global events
                                         land in us-east-1)
    4. service_inventory - (derived)    which services are actually in use,
                                         from observed event sources
    5. root_activity     - (derived)    any use of the root identity
    6. source_profile    - (derived)    source-IP footprint + recon signals
    7. anomaly_profile   - (derived)    error/AccessDenied profile + top actors

Steps 1-3 make the only live API calls; 4-7 analyse what was collected. The
model picks this scenario; it never chooses the next API call.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..cloudtrail import ParsedEvent, lookup_events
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
}

# CloudTrail error codes that signal denied/unauthorized calls (recon signal).
DENIED_CODES = {"AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation"}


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
    ct = ctx.client("cloudtrail")
    lookback = ctx.params["lookback_days"]
    ctx.record_call(
        "cloudtrail",
        "LookupEvents",
        {"lookback_days": lookback, "region": ctx.params.get("region")},
        "Collect the account's recent management-event history to baseline "
        "activity.",
    )
    events = lookup_events(ct, lookback_days=lookback)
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
            f"Collected {len(events)} management events over the last "
            f"{lookback} day(s) (bounded sample). Notable events pinned to the "
            f"timeline."
        ),
        evidence=[{"event_count": len(events)}],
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


def root_activity(ctx: IncidentContext) -> None:
    root_events = [ev for ev in _events(ctx) if ev.identity_type == "Root"]
    if root_events:
        names = sorted({ev.name for ev in root_events})
        # Any root use beyond a plain console login is especially notable.
        non_login = [ev for ev in root_events if ev.name != "ConsoleLogin"]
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
    else:
        ctx.bundle.add_finding(
            step="root_activity",
            severity=Severity.INFO,
            title="No root activity observed",
            detail="No events attributed to the root identity in the window.",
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


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("account_posture", account_posture),
        Step("collect_activity", collect_activity),
        Step("service_inventory", service_inventory),
        Step("root_activity", root_activity),
        Step("source_profile", source_profile),
        Step("anomaly_profile", anomaly_profile),
    ]


def run(
    session: Any,
    lookback_days: int = 14,
    region: str | None = None,
) -> EvidenceBundle:
    params = {"lookback_days": lookback_days, "region": region or DEFAULT_REGION}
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
