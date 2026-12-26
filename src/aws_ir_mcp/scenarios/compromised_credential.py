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

from ..cloudtrail import ParsedEvent, lookup_events
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "compromised_credential"

# CloudTrail event names that indicate the attacker establishing persistence.
PERSISTENCE_EVENTS = {
    "CreateUser",
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateRole",
    "CreateServiceSpecificCredential",
}

# Event names that indicate privilege escalation / permission changes.
PRIVILEGE_EVENTS = {
    "AttachUserPolicy",
    "PutUserPolicy",
    "AttachRolePolicy",
    "PutRolePolicy",
    "AttachGroupPolicy",
    "PutGroupPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
    "UpdateAssumeRolePolicy",
}

# Event names that indicate lateral movement off the original credential.
LATERAL_EVENTS = {"AssumeRole", "GetFederationToken", "GetSessionToken"}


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
    ct = ctx.client("cloudtrail")
    attributes = [
        {"AttributeKey": "AccessKeyId", "AttributeValue": ctx.params["access_key_id"]}
    ]
    ctx.record_call(
        "cloudtrail",
        "LookupEvents",
        {"LookupAttributes": attributes, "lookback_days": ctx.params["lookback_days"]},
        "Retrieve every management event attributed to this access key to "
        "reconstruct what it did.",
    )
    events = lookup_events(
        ct,
        lookback_days=ctx.params["lookback_days"],
        attributes=attributes,
    )
    ctx.cache["events"] = events
    for ev in events:
        ctx.bundle.add_timeline(
            timestamp=ev.time,
            event=ev.name,
            source_ip=ev.source_ip,
            detail=(f"error={ev.error_code}" if ev.error_code else ""),
        )
    ctx.bundle.add_finding(
        step="collect_activity",
        severity=Severity.INFO,
        title="Activity collected",
        detail=(
            f"Found {len(events)} CloudTrail events for this key over the last "
            f"{ctx.params['lookback_days']} days."
        ),
        evidence=[{"event_count": len(events)}],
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


def _match(ctx: IncidentContext, names: set[str]) -> list[ParsedEvent]:
    return [ev for ev in _events(ctx) if ev.name in names]


def persistence_check(ctx: IncidentContext) -> None:
    hits = _match(ctx, PERSISTENCE_EVENTS)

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

    if hits:
        ctx.bundle.add_finding(
            step="persistence_check",
            severity=Severity.HIGH,
            title=f"{len(hits)} persistence action(s) performed by this key",
            detail=(
                "This key created IAM principals/credentials, a hallmark of an "
                "attacker establishing persistence: "
                + ", ".join(sorted({h.name for h in hits}))
            ),
            evidence=[{"events": [ _ev(h) for h in hits ], "current_user_keys": current_keys}],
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
    hits = _match(ctx, PRIVILEGE_EVENTS)
    if hits:
        ctx.bundle.add_finding(
            step="privilege_escalation",
            severity=Severity.CRITICAL,
            title=f"{len(hits)} privilege/permission change(s) by this key",
            detail=(
                "This key modified IAM permissions, consistent with privilege "
                "escalation: " + ", ".join(sorted({h.name for h in hits}))
            ),
            evidence=[{"events": [ _ev(h) for h in hits ]}],
        )
    else:
        ctx.bundle.add_finding(
            step="privilege_escalation",
            severity=Severity.INFO,
            title="No permission changes observed",
            detail="No IAM policy/permission modifications attributed to this key.",
        )


def lateral_movement(ctx: IncidentContext) -> None:
    hits = _match(ctx, LATERAL_EVENTS)
    if hits:
        ctx.bundle.add_finding(
            step="lateral_movement",
            severity=Severity.HIGH,
            title=f"{len(hits)} role/session action(s) by this key",
            detail=(
                "This key assumed roles or minted session/federation tokens, "
                "which can be used to pivot: "
                + ", ".join(sorted({h.name for h in hits}))
            ),
            evidence=[{"events": [ _ev(h) for h in hits ]}],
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
) -> EvidenceBundle:
    params = {
        "access_key_id": access_key_id,
        "lookback_days": lookback_days,
        "region": region,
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
    }
