"""Scenario: maintaining a foothold.

Surfaces the ways an attacker keeps access to an AWS account after initial
entry, read-only and deterministically, from CloudTrail management events.
Global IAM / STS / Organizations / Identity Center events are recorded in
us-east-1, so that is the default region.

    1. caller_identity       - (STS)        operating account/principal
    2. collect_activity      - (CloudTrail) management-event history
    3. new_principals        - (derived)    new IAM users/roles created
    4. credential_implants   - (derived)    new access keys / login profiles
    5. privilege_grants      - (derived)    admin/broad policy attachments
    6. trust_and_federation  - (derived)    trust-policy edits, federation tokens
    7. lambda_backdoor       - (derived)    IAM writes made from Lambda
    8. identity_center       - (derived)    SSO config / MFA weakening
    9. control_tampering     - (derived)    CloudTrail/Org trusted-access tamper

Only steps 1-2 make live API calls; 3-9 analyse what was collected. The model
picks this scenario; it never chooses the next API call.

Detection references: Datadog Security Labs, "Tales from the cloud trenches:
the attacker doth persist too much" (IAM foothold techniques observed in a real
intrusion).
"""

from __future__ import annotations

from typing import Any

from ..cloudtrail import ParsedEvent, lookup_events
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "foothold"

# Global-service events (IAM, STS, Organizations, Identity Center) are recorded
# in us-east-1.
DEFAULT_REGION = "us-east-1"

NEW_PRINCIPAL_EVENTS = {"CreateUser", "CreateRole"}

# New long-lived credentials or console access granted to a principal.
CREDENTIAL_IMPLANT_EVENTS = {
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateServiceSpecificCredential",
}

# Permission grants that can hand an attacker standing privilege.
PRIVILEGE_GRANT_EVENTS = {
    "AttachUserPolicy",
    "AttachGroupPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutGroupPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
}

# Role trust-policy edits and short-lived-credential minting from a long-lived key.
TRUST_AND_FEDERATION_EVENTS = {
    "UpdateAssumeRolePolicy",
    "GetFederationToken",
    "GetSessionToken",
}

# Tampering with detective controls / org-wide trusted access.
CONTROL_TAMPERING_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "DeleteFlowLogs",
    "DeactivateMFADevice",
    "DisableAWSServiceAccess",
    "LeaveOrganization",
    "RemoveAccountFromOrganization",
}

# The AWS managed admin policy; attachment of it is the strongest grant signal.
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# User-agent fragment seen when IAM writes are driven from Lambda code
# ("persistence-as-a-service").
LAMBDA_USER_AGENT = "exec-env/AWS_Lambda"

# Identity Center / SSO event sources (prefix match).
SSO_SOURCE_PREFIXES = ("sso", "identitystore")

# MFA configuration change marker seen when SSO MFA enforcement is weakened.
MFA_CONFIG_TYPE = "APP_AUTHENTICATION_CONFIGURATION"


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def _match(ctx: IncidentContext, names: set[str]) -> list[ParsedEvent]:
    return [ev for ev in _events(ctx) if ev.name in names]


def _pin(ctx: IncidentContext, events: list[ParsedEvent], note: str) -> None:
    for ev in events:
        ctx.bundle.add_timeline(
            timestamp=ev.time, event=ev.name, source_ip=ev.source_ip, detail=note
        )


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call(
        "sts", "GetCallerIdentity", {}, "Establish the operating account/principal."
    )
    ident = sts.get_caller_identity()
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
        "region": ctx.params.get("region"),
    }
    ctx.bundle.add_finding(
        "caller_identity", Severity.INFO, "Operating identity established",
        f"Hunting for foothold activity in account {ident.get('Account')}.",
        evidence=[ctx.bundle.subject],
    )


def collect_activity(ctx: IncidentContext) -> None:
    ct = ctx.client("cloudtrail")
    lookback = ctx.params["lookback_days"]
    ctx.record_call(
        "cloudtrail", "LookupEvents",
        {"lookback_days": lookback, "region": ctx.params.get("region")},
        "Collect management-event history to find foothold-establishing actions.",
    )
    events = lookup_events(ct, lookback_days=lookback)
    ctx.cache["events"] = events
    ctx.bundle.add_finding(
        "collect_activity", Severity.INFO, "Activity collected",
        f"Collected {len(events)} management events over the last {lookback} "
        f"day(s) (bounded sample).",
        evidence=[{"event_count": len(events)}],
    )


def new_principals(ctx: IncidentContext) -> None:
    hits = _match(ctx, NEW_PRINCIPAL_EVENTS)
    _pin(ctx, hits, "new principal")
    sev = Severity.HIGH if hits else Severity.INFO
    ctx.bundle.add_finding(
        "new_principals", sev,
        f"{len(hits)} IAM principal(s) created" if hits else "No new IAM principals",
        "New IAM users or roles were created, which an attacker can use to keep "
        "access independent of the entry credential."
        if hits else "No CreateUser/CreateRole events in the window.",
        evidence=[{"events": [_ev(h) for h in hits]}],
    )


def credential_implants(ctx: IncidentContext) -> None:
    hits = _match(ctx, CREDENTIAL_IMPLANT_EVENTS)
    _pin(ctx, hits, "credential implant")
    sev = Severity.HIGH if hits else Severity.INFO
    ctx.bundle.add_finding(
        "credential_implants", sev,
        f"{len(hits)} credential/console-access implant(s)"
        if hits else "No credential implants",
        "New access keys or login profiles were created. Login-profile "
        "creation/modification grants console access and is a common foothold "
        "technique: " + ", ".join(sorted({h.name for h in hits}))
        if hits else "No new access keys or login profiles in the window.",
        evidence=[{"events": [_ev(h) for h in hits]}],
    )


def privilege_grants(ctx: IncidentContext) -> None:
    hits = _match(ctx, PRIVILEGE_GRANT_EVENTS)
    _pin(ctx, hits, "privilege grant")
    admin = [h for h in hits if _policy_arn(h) == ADMIN_POLICY_ARN]
    if admin:
        sev, headline = Severity.CRITICAL, "AdministratorAccess granted"
    elif hits:
        sev, headline = Severity.HIGH, f"{len(hits)} permission grant(s)"
    else:
        sev, headline = Severity.INFO, "No permission grants"
    ctx.bundle.add_finding(
        "privilege_grants", sev, headline,
        "Permissions were attached/modified, giving a principal standing "
        "privilege" + (" including AdministratorAccess." if admin else ".")
        if hits else "No policy attachments or inline-policy changes in the window.",
        evidence=[{"events": [_ev(h) for h in hits], "admin_grants": [_ev(a) for a in admin]}],
    )


def trust_and_federation(ctx: IncidentContext) -> None:
    hits = _match(ctx, TRUST_AND_FEDERATION_EVENTS)
    _pin(ctx, hits, "trust/federation")
    sev = Severity.HIGH if hits else Severity.INFO
    ctx.bundle.add_finding(
        "trust_and_federation", sev,
        f"{len(hits)} trust-policy/federation action(s)"
        if hits else "No trust/federation activity",
        "Role trust-policy edits or federation/session tokens were seen. "
        "GetFederationToken turns a long-lived key into console access; "
        "UpdateAssumeRolePolicy can backdoor who may assume a role."
        if hits else "No UpdateAssumeRolePolicy/GetFederationToken/GetSessionToken.",
        evidence=[{"events": [_ev(h) for h in hits]}],
    )


def lambda_backdoor(ctx: IncidentContext) -> None:
    iam_write = NEW_PRINCIPAL_EVENTS | CREDENTIAL_IMPLANT_EVENTS | PRIVILEGE_GRANT_EVENTS
    hits = [
        ev for ev in _events(ctx)
        if ev.name in iam_write and ev.user_agent and LAMBDA_USER_AGENT in ev.user_agent
    ]
    _pin(ctx, hits, "IAM write from Lambda")
    sev = Severity.CRITICAL if hits else Severity.INFO
    ctx.bundle.add_finding(
        "lambda_backdoor", sev,
        f"{len(hits)} IAM write(s) made from Lambda" if hits else "No IAM writes from Lambda",
        "IAM-modifying calls were made from Lambda (user agent contains "
        f"{LAMBDA_USER_AGENT!r}), a 'persistence-as-a-service' pattern that keeps "
        "working after the entry credential is revoked."
        if hits else f"No IAM writes with a {LAMBDA_USER_AGENT!r} user agent.",
        evidence=[{"events": [_ev(h) for h in hits]}],
    )


def identity_center(ctx: IncidentContext) -> None:
    sso_events = [
        ev for ev in _events(ctx)
        if ev.event_source and ev.event_source.split(".")[0].startswith(SSO_SOURCE_PREFIXES)
    ]
    mfa_weakened = [
        ev for ev in _events(ctx)
        if (ev.raw.get("requestParameters") or {}).get("configurationType") == MFA_CONFIG_TYPE
    ]
    _pin(ctx, sso_events, "identity center change")
    if mfa_weakened:
        sev, headline = Severity.HIGH, "Identity Center MFA configuration changed"
    elif sso_events:
        sev, headline = Severity.MEDIUM, f"{len(sso_events)} Identity Center change(s)"
    else:
        sev, headline = Severity.INFO, "No Identity Center changes"
    ctx.bundle.add_finding(
        "identity_center", sev, headline,
        "Identity Center (SSO) configuration changed. Attackers add SSO users/"
        "permission sets and weaken MFA enforcement to keep console access"
        + (f" (configurationType={MFA_CONFIG_TYPE})." if mfa_weakened else ".")
        if sso_events or mfa_weakened
        else "No SSO/Identity Center events in the window.",
        evidence=[{"events": [_ev(e) for e in sso_events],
                   "mfa_config_changes": [_ev(e) for e in mfa_weakened]}],
    )


def control_tampering(ctx: IncidentContext) -> None:
    hits = _match(ctx, CONTROL_TAMPERING_EVENTS)
    _pin(ctx, hits, "control tampering")
    # CloudTrail logging tamper is the most severe (it blinds detection).
    blinding = [h for h in hits if h.name in {"StopLogging", "DeleteTrail"}]
    if blinding:
        sev = Severity.CRITICAL
    elif hits:
        sev = Severity.HIGH
    else:
        sev = Severity.INFO
    ctx.bundle.add_finding(
        "control_tampering", sev,
        f"{len(hits)} control-tampering action(s)" if hits else "No control tampering",
        "Detective controls or org-wide trusted access were tampered with: "
        + ", ".join(sorted({h.name for h in hits}))
        if hits else "No CloudTrail/Organizations/MFA tampering in the window.",
        evidence=[{"events": [_ev(h) for h in hits]}],
    )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("collect_activity", collect_activity),
        Step("new_principals", new_principals),
        Step("credential_implants", credential_implants),
        Step("privilege_grants", privilege_grants),
        Step("trust_and_federation", trust_and_federation),
        Step("lambda_backdoor", lambda_backdoor),
        Step("identity_center", identity_center),
        Step("control_tampering", control_tampering),
    ]


def run(session: Any, lookback_days: int = 14, region: str | None = None) -> EvidenceBundle:
    params = {"lookback_days": lookback_days, "region": region or DEFAULT_REGION}
    return run_playbook(SCENARIO, build_playbook(), session, params)


def _policy_arn(ev: ParsedEvent) -> str | None:
    return (ev.raw.get("requestParameters") or {}).get("policyArn")


def _ev(ev: ParsedEvent) -> dict[str, Any]:
    return {
        "event_id": ev.event_id,
        "name": ev.name,
        "time": ev.time,
        "source_ip": ev.source_ip,
        "user_agent": ev.user_agent,
        "event_source": ev.event_source,
        "policy_arn": _policy_arn(ev),
        "error_code": ev.error_code,
    }
