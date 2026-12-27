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

from .. import allowlist as _allowlist
from .. import signals
from ..cloudtrail import ParsedEvent, lookup_events
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "foothold"

# How many suppressed events to sample in the allowlist finding.
_SUPPRESS_SAMPLE = 25

# Global-service events (IAM, STS, Organizations, Identity Center) are recorded
# in us-east-1.
DEFAULT_REGION = "us-east-1"

# Principal / credential / grant / trust-and-federation activity is matched by
# behavioural family via the shared `signals` module (captures every variant,
# e.g. AssumeRoleWithWebIdentity/SAML, AttachRole/User/GroupPolicy), not by
# hardcoded name lists.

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

# A foothold action that FAILED/was denied (errorCode set) changed nothing, so
# it drops one severity level (floored at LOW -- an attempt is still worth
# surfacing) and is relabelled. This keeps a wall of denied calls from reading
# like an established foothold.
_DOWNGRADE = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.LOW,
    Severity.INFO: Severity.INFO,
}
_ATTEMPT_TITLE = " (attempted; all denied/failed)"
_ATTEMPT_DESC = (
    " NOTE: every matched call failed or was denied (errorCode set), so the "
    "action did not take effect -- treat as an attempt, not a completed action."
)


def _denied_suffix(failed: list[ParsedEvent]) -> str:
    """A trailing note when some calls in a succeeded finding were also denied."""
    return (
        f" ({len(failed)} further attempt(s) failed or were denied -- recorded below.)"
        if failed else ""
    )


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def _match(ctx: IncidentContext, matcher) -> list[ParsedEvent]:
    """Select events by a name predicate (callable) or an exact name set."""
    if callable(matcher):
        return [ev for ev in _events(ctx) if matcher(ev.name)]
    return [ev for ev in _events(ctx) if ev.name in matcher]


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
    # Operator allowlist: events attributable to a known-benign actor are held
    # out of every matcher below (they all read the flagged set via _events),
    # but recorded in the allowlist_suppressed finding for transparency.
    al = _allowlist.Allowlist.from_params(ctx.params.get("allowlist"))
    flagged, expected = al.partition(events)
    ctx.cache["events"] = flagged
    ctx.cache["expected_events"] = expected
    ctx.cache["allowlist"] = al
    suppressed_note = (
        f" {len(expected)} event(s) matched an allowlisted actor and were "
        "held out of the analysis (see allowlist_suppressed)."
        if expected else ""
    )
    ctx.bundle.add_finding(
        "collect_activity", Severity.INFO, "Activity collected",
        f"Collected {len(events)} management events over the last {lookback} "
        f"day(s) (bounded sample).{suppressed_note}",
        evidence=[{"event_count": len(events), "analysed_count": len(flagged),
                   "suppressed_count": len(expected)}],
    )


def allowlist_suppressed(ctx: IncidentContext) -> None:
    expected = ctx.cache.get("expected_events", [])
    if not expected:
        return
    al = ctx.cache.get("allowlist")
    ctx.bundle.add_finding(
        "allowlist_suppressed", Severity.INFO,
        f"{len(expected)} event(s) suppressed by allowlist",
        f"{len(expected)} collected event(s) were attributable only to "
        "allowlisted (known-benign) actors and were held out of the foothold "
        "analysis. They are retained here for review -- an allowlisted actor "
        "that is itself compromised would still appear in this list.",
        evidence=[{"suppressed_count": len(expected),
                   "allowlist_reasons": al.reason_counts(expected),
                   "events": [_ev(e) for e in expected[:_SUPPRESS_SAMPLE]]}],
    )


def new_principals(ctx: IncidentContext) -> None:
    hits = _match(ctx, signals.is_principal_creation)
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "new principal")
    if succeeded:
        sev = Severity.HIGH
        title = f"{len(succeeded)} IAM principal(s) created"
        desc = (
            "New IAM users or roles were created, which an attacker can use to "
            "keep access independent of the entry credential." + _denied_suffix(failed)
        )
    elif failed:
        sev = _DOWNGRADE[Severity.HIGH]
        title = f"{len(failed)} IAM principal creation(s)" + _ATTEMPT_TITLE
        desc = (
            "CreateUser/CreateRole calls were attempted but all failed or were "
            "denied -- no principal was created." + _ATTEMPT_DESC
        )
    else:
        sev, title, desc = Severity.INFO, "No new IAM principals", (
            "No CreateUser/CreateRole events in the window."
        )
    ctx.bundle.add_finding(
        "new_principals", sev, title, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
    )


def credential_implants(ctx: IncidentContext) -> None:
    hits = _match(ctx, signals.is_credential_implant)
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "credential implant")
    if succeeded:
        sev = Severity.HIGH
        title = f"{len(succeeded)} credential/console-access implant(s)"
        desc = (
            "New access keys or login profiles were created. Login-profile "
            "creation/modification grants console access and is a common foothold "
            "technique: " + ", ".join(sorted({h.name for h in succeeded}))
            + _denied_suffix(failed)
        )
    elif failed:
        sev = _DOWNGRADE[Severity.HIGH]
        title = f"{len(failed)} credential-implant attempt(s)" + _ATTEMPT_TITLE
        desc = (
            "Access-key/login-profile creation was attempted but all failed or "
            "were denied -- no implant was created: "
            + ", ".join(sorted({h.name for h in failed})) + _ATTEMPT_DESC
        )
    else:
        sev, title, desc = Severity.INFO, "No credential implants", (
            "No new access keys or login profiles in the window."
        )
    ctx.bundle.add_finding(
        "credential_implants", sev, title, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
    )


def privilege_grants(ctx: IncidentContext) -> None:
    hits = _match(ctx, signals.is_policy_grant)
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "privilege grant")
    if succeeded:
        admin = [h for h in succeeded if _policy_arn(h) == ADMIN_POLICY_ARN]
        if admin:
            sev, headline = Severity.CRITICAL, "AdministratorAccess granted"
        else:
            sev, headline = Severity.HIGH, f"{len(succeeded)} permission grant(s)"
        desc = (
            "Permissions were attached/modified, giving a principal standing "
            "privilege" + (" including AdministratorAccess." if admin else ".")
            + _denied_suffix(failed)
        )
    elif failed:
        admin = [h for h in failed if _policy_arn(h) == ADMIN_POLICY_ARN]
        would_be = Severity.CRITICAL if admin else Severity.HIGH
        sev = _DOWNGRADE[would_be]
        headline = (
            "AdministratorAccess grant attempted" if admin
            else f"{len(failed)} permission grant(s)"
        ) + _ATTEMPT_TITLE
        desc = (
            "Permission grants were attempted"
            + (" including AdministratorAccess" if admin else "")
            + " but all failed or were denied -- no privilege was granted."
            + _ATTEMPT_DESC
        )
    else:
        admin = []
        sev, headline = Severity.INFO, "No permission grants"
        desc = "No policy attachments or inline-policy changes in the window."
    ctx.bundle.add_finding(
        "privilege_grants", sev, headline, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed],
                   "admin_grants": [_ev(a) for a in admin]}],
    )


def trust_and_federation(ctx: IncidentContext) -> None:
    hits = _match(ctx, signals.is_trust_or_federation)
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "trust/federation")
    if succeeded:
        sev = Severity.HIGH
        title = f"{len(succeeded)} trust-policy/federation action(s)"
        desc = (
            "Role trust-policy edits or federation/session tokens were seen. "
            "GetFederationToken turns a long-lived key into console access; "
            "UpdateAssumeRolePolicy can backdoor who may assume a role."
            + _denied_suffix(failed)
        )
    elif failed:
        sev = _DOWNGRADE[Severity.HIGH]
        title = f"{len(failed)} trust-policy/federation action(s)" + _ATTEMPT_TITLE
        desc = (
            "Trust-policy edits or federation/session-token calls were attempted "
            "but all failed or were denied -- no trust change or token took "
            "effect." + _ATTEMPT_DESC
        )
    else:
        sev, title, desc = Severity.INFO, "No trust/federation activity", (
            "No UpdateAssumeRolePolicy/GetFederationToken/GetSessionToken."
        )
    ctx.bundle.add_finding(
        "trust_and_federation", sev, title, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
    )


def lambda_backdoor(ctx: IncidentContext) -> None:
    hits = [
        ev for ev in _events(ctx)
        if signals.is_iam_write(ev.name)
        and ev.user_agent
        and LAMBDA_USER_AGENT in ev.user_agent
    ]
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "IAM write from Lambda")
    if succeeded:
        sev = Severity.CRITICAL
        title = f"{len(succeeded)} IAM write(s) made from Lambda"
        desc = (
            "IAM-modifying calls were made from Lambda (user agent contains "
            f"{LAMBDA_USER_AGENT!r}), a 'persistence-as-a-service' pattern that "
            "keeps working after the entry credential is revoked."
            + _denied_suffix(failed)
        )
    elif failed:
        sev = _DOWNGRADE[Severity.CRITICAL]
        title = f"{len(failed)} IAM write(s) from Lambda" + _ATTEMPT_TITLE
        desc = (
            "IAM-modifying calls from Lambda (user agent contains "
            f"{LAMBDA_USER_AGENT!r}) were attempted but all failed or were denied "
            "-- no IAM change took effect." + _ATTEMPT_DESC
        )
    else:
        sev, title, desc = Severity.INFO, "No IAM writes from Lambda", (
            f"No IAM writes with a {LAMBDA_USER_AGENT!r} user agent."
        )
    ctx.bundle.add_finding(
        "lambda_backdoor", sev, title, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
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
    mfa_ok, _mfa_failed = signals.split_by_outcome(mfa_weakened)
    sso_ok, _sso_failed = signals.split_by_outcome(sso_events)
    attempt = ""
    if mfa_ok:
        sev, headline = Severity.HIGH, "Identity Center MFA configuration changed"
    elif sso_ok:
        sev, headline = Severity.MEDIUM, f"{len(sso_ok)} Identity Center change(s)"
    elif mfa_weakened:  # attempted MFA weakening, all denied/failed
        sev, headline = _DOWNGRADE[Severity.HIGH], (
            "Identity Center MFA configuration change" + _ATTEMPT_TITLE)
        attempt = _ATTEMPT_DESC
    elif sso_events:  # attempted SSO change, all denied/failed
        sev, headline = _DOWNGRADE[Severity.MEDIUM], (
            f"{len(sso_events)} Identity Center change(s)" + _ATTEMPT_TITLE)
        attempt = _ATTEMPT_DESC
    else:
        sev, headline = Severity.INFO, "No Identity Center changes"
    ctx.bundle.add_finding(
        "identity_center", sev, headline,
        ("Identity Center (SSO) configuration changed. Attackers add SSO users/"
         "permission sets and weaken MFA enforcement to keep console access"
         + (f" (configurationType={MFA_CONFIG_TYPE})." if mfa_weakened else ".")
         + attempt)
        if sso_events or mfa_weakened
        else "No SSO/Identity Center events in the window.",
        evidence=[{"events": [_ev(e) for e in sso_events],
                   "mfa_config_changes": [_ev(e) for e in mfa_weakened]}],
    )


def control_tampering(ctx: IncidentContext) -> None:
    hits = _match(ctx, CONTROL_TAMPERING_EVENTS)
    succeeded, failed = signals.split_by_outcome(hits)
    _pin(ctx, succeeded + failed, "control tampering")
    # CloudTrail logging tamper is the most severe (it blinds detection).
    _blinding = {"StopLogging", "DeleteTrail"}
    if succeeded:
        blinding = [h for h in succeeded if h.name in _blinding]
        sev = Severity.CRITICAL if blinding else Severity.HIGH
        title = f"{len(succeeded)} control-tampering action(s)"
        desc = (
            "Detective controls or org-wide trusted access were tampered with: "
            + ", ".join(sorted({h.name for h in succeeded})) + _denied_suffix(failed)
        )
    elif failed:
        blinding = [h for h in failed if h.name in _blinding]
        would_be = Severity.CRITICAL if blinding else Severity.HIGH
        sev = _DOWNGRADE[would_be]
        title = f"{len(failed)} control-tampering action(s)" + _ATTEMPT_TITLE
        desc = (
            "Control-tampering calls were attempted but all failed or were denied "
            "-- detection and trusted access were not actually changed: "
            + ", ".join(sorted({h.name for h in failed})) + _ATTEMPT_DESC
        )
    else:
        sev, title, desc = Severity.INFO, "No control tampering", (
            "No CloudTrail/Organizations/MFA tampering in the window."
        )
    ctx.bundle.add_finding(
        "control_tampering", sev, title, desc,
        evidence=[{"events": [_ev(h) for h in succeeded + failed]}],
    )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("collect_activity", collect_activity),
        Step("allowlist_suppressed", allowlist_suppressed),
        Step("new_principals", new_principals),
        Step("credential_implants", credential_implants),
        Step("privilege_grants", privilege_grants),
        Step("trust_and_federation", trust_and_federation),
        Step("lambda_backdoor", lambda_backdoor),
        Step("identity_center", identity_center),
        Step("control_tampering", control_tampering),
    ]


def run(
    session: Any,
    lookback_days: int = 14,
    region: str | None = None,
    allowlist: dict[str, Any] | None = None,
) -> EvidenceBundle:
    params = {
        "lookback_days": lookback_days,
        "region": region or DEFAULT_REGION,
        "allowlist": allowlist,
    }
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
        "succeeded": signals.call_succeeded(ev),
        "username": ev.username,
        "identity_type": ev.identity_type,
    }
