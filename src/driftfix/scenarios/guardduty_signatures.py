"""Scenario: GuardDuty-equivalent deterministic signatures (management events).

Reproduces the Amazon GuardDuty finding types whose signal is an **exact field
match in CloudTrail management events** -- the "bucket A" signatures that the
family's coverage map assigns to this (core) engine. Every rule here is a hard
condition over the fields CloudTrail already records (``eventName``,
``userIdentity``, ``userAgent``, ``sourceIPAddress``, ``requestParameters``), so
the same events always yield the same findings. No ML, no baselines, no IOC
feed: those behavioural/stateful signatures live in the sibling engines.

Signatures implemented (GuardDuty finding type -> step):

    cloudtrail_logging_disabled        Stealth:IAMUser/CloudTrailLoggingDisabled
    password_policy_weakened           Stealth:IAMUser/PasswordPolicyChange
    root_credential_usage              Policy:IAMUser/RootCredentialUsage
    short_term_root_credential_usage   Policy:IAMUser/ShortTermRootCredentialUsage
    pentest_user_agent                 PenTest:IAMUser/{Kali,Parrot,Pentoo}Linux
    pentest_user_agent (s3 split)      PenTest:S3/{Kali,Parrot,Pentoo}Linux
    s3_block_public_access_disabled    Policy:S3/{Account,Bucket}BlockPublicAccessDisabled
    s3_public_access_granted           Policy:S3/Bucket{Public,Anonymous}AccessGranted
    s3_server_access_logging_disabled  Stealth:S3/ServerAccessLoggingDisabled
    resource_credential_exfiltration   UnauthorizedAccess:IAMUser/
                                       {Instance,Resource}CredentialExfiltration.{Inside,Outside}AWS

Honesty notes (the family records every approximation, not just the exact
matches):

* GuardDuty states its triggers in prose and keeps the exact fields internal;
  the ``eventName`` / parameter mappings here come from the current AWS API
  references for each operation (CloudTrail ``UpdateTrail``; IAM
  ``UpdateAccountPasswordPolicy``; S3 ``PutPublicAccessBlock`` / ``PutBucketAcl``
  / ``PutBucketLogging`` / ``PutBucketPolicy``) and the CloudTrail
  ``userIdentity`` reference, not from memory.
* ``password_policy_weakened`` is **stateless**: with no prior policy to diff
  against we flag a change whose *resulting* policy is weak (a required
  character class off, a short minimum length, no/again-expiring reuse
  prevention, or passwords set never to expire). GuardDuty compares against the
  previous policy; a strengthening change will not be flagged by it but may be
  by us. Deletion is always flagged.
* ``s3_public_access_granted`` is **approximate**: we match the public grantee
  group URIs / canned ACLs and a wildcard ``Principal`` in a bucket policy.
  GuardDuty additionally runs Zelkova policy reasoning (and honours Block Public
  Access), which we do not; a policy that is wildcard-but-conditionally-scoped
  may be flagged here though GuardDuty would clear it.
* ``resource_credential_exfiltration`` reproduces the **EC2 instance** case
  precisely (an instance-role session is named for its instance, ``i-...``),
  classified ``.OutsideAWS`` when used from a non-AWS source and ``.InsideAWS``
  when the event carries a cross-account indicator. ECS-task / Lambda execution
  roles have no equally reliable instance-identity marker in management events,
  so they are covered only for roles the operator names in ``compute_roles``;
  GuardDuty links a credential to its compute resource from its own vend-time
  telemetry, which this layer does not have.

Read-only and deterministic throughout; only the two collection steps make live
API calls.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .. import allowlist as _allowlist
from .. import signals
from ..cloudtrail import ParsedEvent, collect_management_events, resolve_regions
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "guardduty_signatures"

MAX_SAMPLE = 25

# A config-changing signature whose matched calls ALL failed/were denied
# (errorCode set) changed nothing, so it drops one severity level (floored at
# LOW) and is relabelled an attempt. This applies only to the mutating
# signatures below (disable logging, weaken password policy, open S3); the
# root-use, pentest-user-agent and credential-exfiltration signatures are
# usage/identity signals where a denied call still proves the credential or
# identity was used, so they are NOT downgraded.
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
    "change did not take effect -- treat as an attempt, not a completed action."
)


def _denied_suffix(failed: list[ParsedEvent]) -> str:
    return (
        f" ({len(failed)} further attempt(s) failed or were denied -- recorded below.)"
        if failed else ""
    )

# --- source classification -------------------------------------------------

# CloudTrail records service-initiated / AWS-internal calls with these in place
# of a routable caller IP; they are not an "outside AWS" signal.
_AWS_INTERNAL_IPS = frozenset({"AWS Internal", "aws-internal"})

# EC2 instance-role sessions are named for the instance that the credentials
# were vended to (the role-session name is the instance id).
_INSTANCE_SESSION = re.compile(r"^i-[0-9a-f]+$")

# User-agent fragments for the pentest Linux distributions GuardDuty flags.
# Matched case-insensitively as a substring, which is an approximation of
# GuardDuty's (undocumented) detection -- recorded as such.
_PENTEST_AGENTS = ("kali", "parrot", "pentoo")

# Public ACL grantee groups (canonical S3 group URIs).
_ACL_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
_ACL_AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

# Canned ACLs that grant public access.
_CANNED_ANONYMOUS = frozenset({"public-read", "public-read-write"})
_CANNED_PUBLIC = frozenset({"authenticated-read"})

# S3 Block Public Access toggles; any set false weakens the block.
_BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

# A "strong enough" minimum password length; below this a policy is weak.
_MIN_PASSWORD_LENGTH_FLOOR = 14
# A reasonable password-rotation ceiling (days); above this (or 0 = never) is weak.
_MAX_PASSWORD_AGE_CEILING = 90


# --- small helpers ---------------------------------------------------------


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def _ci_get(obj: Any, *names: str) -> Any:
    """Case-insensitively fetch the first of ``names`` present in a dict.

    CloudTrail ``requestParameters`` casing is not uniform (S3 uses PascalCase,
    IAM/CloudTrail lowerCamelCase), so matchers look values up tolerantly while
    staying deterministic.
    """
    if not isinstance(obj, dict):
        return None
    lowered = {k.lower(): v for k, v in obj.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _identity(ev: ParsedEvent) -> dict[str, Any]:
    ui = ev.raw.get("userIdentity")
    return ui if isinstance(ui, dict) else {}


def _request_params(ev: ParsedEvent) -> dict[str, Any]:
    rp = ev.raw.get("requestParameters")
    return rp if isinstance(rp, dict) else {}


def _is_external_source(ip: str | None) -> bool:
    """True if a source is a routable non-AWS caller (an 'outside AWS' signal)."""
    if not ip:
        return False
    if ip in _AWS_INTERNAL_IPS or ip.endswith(".amazonaws.com") or ip.endswith("amazonaws.com"):
        return False
    # VPC endpoint ids (vpce-...) are AWS-internal plumbing, not an external IP.
    if ip.startswith("vpce-"):
        return False
    # Must look like an IP address (contains a dot or a colon).
    return ("." in ip) or (":" in ip)


def _event_source_is_s3(ev: ParsedEvent) -> bool:
    src = ev.event_source or ""
    return src == "s3.amazonaws.com" or src.startswith("s3-")


def _sample(events: list[ParsedEvent], extra=None) -> list[dict[str, Any]]:
    rows = []
    for e in events[:MAX_SAMPLE]:
        row = {
            "event": e.name,
            "time": e.time,
            "source_ip": e.source_ip,
            "user_agent": e.user_agent,
            "identity_type": e.identity_type,
            "username": e.username,
            "event_source": e.event_source,
            "region": e.query_region or e.aws_region,
            "error_code": e.error_code,
            "succeeded": signals.call_succeeded(e),
        }
        if extra:
            row.update(extra(e))
        rows.append(row)
    return rows


def _fire(
    ctx: IncidentContext,
    step: str,
    severity: Severity,
    title: str,
    detail: str,
    matched: list[ParsedEvent],
    *,
    gd_types: list[str],
    gd_default_severity: str,
    containment: list[dict[str, Any]],
    extra=None,
    extra_evidence: dict[str, Any] | None = None,
) -> None:
    """Record a fired signature finding and pin its events to the timeline."""
    for e in matched:
        ctx.bundle.add_timeline(
            timestamp=e.time, event=e.name, source_ip=e.source_ip, detail=step
        )
    evidence: list[dict[str, Any]] = [
        {
            "match_count": len(matched),
            "guardduty_finding_types": gd_types,
            "guardduty_default_severity": gd_default_severity,
            "matches": _sample(matched, extra),
        }
    ]
    if extra_evidence:
        evidence.append(extra_evidence)
    evidence.append({"containment": containment})
    ctx.bundle.add_finding(step, severity, title, detail, evidence=evidence)


def _quiet(ctx: IncidentContext, step: str, detail: str) -> None:
    ctx.bundle.add_finding(step, Severity.INFO, "No match", detail)


# --- collection ------------------------------------------------------------


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call("sts", "GetCallerIdentity", {}, "Establish the operating account/principal.")
    ident = sts.get_caller_identity()
    ctx.cache["account"] = ident.get("Account")
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
        "region": ctx.params.get("region"),
    }
    ctx.bundle.add_finding(
        "caller_identity", Severity.INFO, "Operating identity established",
        f"Matching GuardDuty-equivalent management-event signatures in account "
        f"{ident.get('Account')}.",
        evidence=[ctx.bundle.subject],
    )


def collect_activity(ctx: IncidentContext) -> None:
    lookback = ctx.params["lookback_days"]
    regions = ctx.cache.get("regions") or resolve_regions(ctx)
    ctx.cache["regions"] = regions
    events = collect_management_events(ctx, lookback_days=lookback, regions=regions)
    # Operator allowlist: events from a known-benign actor are held out of every
    # signature below (all read the flagged set via _events), but recorded in
    # the allowlist_suppressed finding for transparency.
    al = _allowlist.Allowlist.from_params(ctx.params.get("allowlist"))
    flagged, expected = al.partition(events)
    ctx.cache["events"] = flagged
    ctx.cache["expected_events"] = expected
    ctx.cache["allowlist"] = al
    suppressed_note = (
        f" {len(expected)} event(s) matched an allowlisted actor and were held "
        "out of signature evaluation (see allowlist_suppressed)."
        if expected else ""
    )
    ctx.bundle.add_finding(
        "collect_activity", Severity.INFO, "Activity collected",
        f"Collected {len(events)} management events across {len(regions)} "
        f"region(s) over the last {lookback} day(s) (bounded sample).{suppressed_note}",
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
        "allowlisted (known-benign) actors and were held out of signature "
        "evaluation. They are retained here for review -- an allowlisted actor "
        "that is itself compromised would still appear in this list.",
        evidence=[{"suppressed_count": len(expected),
                   "allowlist_reasons": al.reason_counts(expected),
                   "matches": _sample(expected)}],
    )


# --- Stealth:IAMUser/CloudTrailLoggingDisabled -----------------------------


def _update_trail_weakens(ev: ParsedEvent) -> bool:
    """An UpdateTrail that reduces logging coverage."""
    rp = _request_params(ev)
    for key in ("includeGlobalServiceEvents", "isMultiRegionTrail", "enableLogFileValidation"):
        val = _ci_get(rp, key)
        if val is False:
            return True
    return False


def cloudtrail_logging_disabled(ctx: IncidentContext) -> None:
    disabling: list[ParsedEvent] = []
    for ev in _events(ctx):
        if ev.event_source and ev.event_source != "cloudtrail.amazonaws.com":
            continue
        if ev.name in {"StopLogging", "DeleteTrail"}:
            disabling.append(ev)
        elif ev.name == "UpdateTrail" and _update_trail_weakens(ev):
            disabling.append(ev)
    if not disabling:
        _quiet(ctx, "cloudtrail_logging_disabled",
                "No StopLogging/DeleteTrail or coverage-reducing UpdateTrail in the window.")
        return
    succeeded, failed = signals.split_by_outcome(disabling)
    _hard = {"StopLogging", "DeleteTrail"}
    base_detail = (
        "CloudTrail logging was disabled, a trail deleted, or a trail updated to "
        "reduce coverage (global-service events, multi-region, or log-file "
        "validation turned off). Disabling the trail blinds detection -- the "
        "classic first move after access. Confirm each change was expected and "
        "re-enable logging."
    )
    if succeeded:
        severity = Severity.HIGH if any(e.name in _hard for e in succeeded) else Severity.MEDIUM
        title = f"{len(succeeded)} CloudTrail logging-disable action(s)"
        detail = base_detail + _denied_suffix(failed)
        shown = succeeded + failed
    else:
        would_be = Severity.HIGH if any(e.name in _hard for e in failed) else Severity.MEDIUM
        severity = _DOWNGRADE[would_be]
        title = f"{len(failed)} CloudTrail logging-disable action(s)" + _ATTEMPT_TITLE
        detail = base_detail + _ATTEMPT_DESC
        shown = failed
    _fire(
        ctx, "cloudtrail_logging_disabled", severity,
        title, detail,
        shown,
        gd_types=["Stealth:IAMUser/CloudTrailLoggingDisabled"],
        gd_default_severity="low",
        containment=[{
            "action": "Re-enable CloudTrail logging / restore the trail",
            "why": "Restores the detective control the attacker disabled.",
            "cli": "aws cloudtrail start-logging --name <TRAIL_NAME>",
            "reversible": True,
            "caution": "For a deleted trail, recreate it; verify the S3 bucket "
            "that stores logs still exists and was not deleted.",
        }],
    )


# --- Stealth:IAMUser/PasswordPolicyChange ----------------------------------


def _password_policy_weaknesses(ev: ParsedEvent) -> list[str]:
    """Concrete weakness markers in an UpdateAccountPasswordPolicy's result.

    Stateless: omitted parameters reset to AWS's weak defaults (no required
    character classes, length 6, no reuse prevention, never expires), so an
    absent requirement counts as weak.
    """
    rp = _request_params(ev)
    weak: list[str] = []
    for key, label in (
        ("requireSymbols", "symbols not required"),
        ("requireNumbers", "numbers not required"),
        ("requireUppercaseCharacters", "uppercase not required"),
        ("requireLowercaseCharacters", "lowercase not required"),
    ):
        if _ci_get(rp, key) is not True:
            weak.append(label)
    length = _ci_get(rp, "minimumPasswordLength")
    if not isinstance(length, (int, float)) or length < _MIN_PASSWORD_LENGTH_FLOOR:
        weak.append(f"minimum length < {_MIN_PASSWORD_LENGTH_FLOOR}")
    reuse = _ci_get(rp, "passwordReusePrevention")
    if not isinstance(reuse, (int, float)) or reuse < 1:
        weak.append("no password-reuse prevention")
    max_age = _ci_get(rp, "maxPasswordAge")
    if not isinstance(max_age, (int, float)) or max_age == 0 or max_age > _MAX_PASSWORD_AGE_CEILING:
        weak.append("passwords never/slowly expire")
    return weak


def password_policy_weakened(ctx: IncidentContext) -> None:
    deletions: list[ParsedEvent] = []
    weakenings: list[tuple[ParsedEvent, list[str]]] = []
    for ev in _events(ctx):
        if ev.name == "DeleteAccountPasswordPolicy":
            deletions.append(ev)
        elif ev.name == "UpdateAccountPasswordPolicy":
            weak = _password_policy_weaknesses(ev)
            if weak:
                weakenings.append((ev, weak))
    matched = deletions + [e for e, _ in weakenings]
    if not matched:
        _quiet(ctx, "password_policy_weakened",
                "No account password-policy deletion or weakening in the window.")
        return
    succeeded, failed = signals.split_by_outcome(matched)
    reasons = {w for _, ws in weakenings for w in ws}
    if deletions:
        reasons.add("policy deleted")
    base_detail = (
        "The account password policy was deleted or changed to a weaker state "
        f"({', '.join(sorted(reasons))}). Weakening password requirements eases "
        "credential attacks. Note: being stateless we flag a weak resulting "
        "policy, not a diff against the prior policy."
    )
    if succeeded:
        severity = Severity.HIGH if any(e in deletions for e in succeeded) else Severity.MEDIUM
        title = f"{len(succeeded)} account password-policy change(s) weakening the policy"
        detail = base_detail + _denied_suffix(failed)
        shown = succeeded + failed
    else:
        would_be = Severity.HIGH if any(e in deletions for e in failed) else Severity.MEDIUM
        severity = _DOWNGRADE[would_be]
        title = (f"{len(failed)} account password-policy change(s) weakening the policy"
                 + _ATTEMPT_TITLE)
        detail = base_detail + _ATTEMPT_DESC
        shown = failed
    _fire(
        ctx, "password_policy_weakened", severity,
        title, detail,
        shown,
        gd_types=["Stealth:IAMUser/PasswordPolicyChange"],
        gd_default_severity="low",
        extra=lambda e: {"weaknesses": (["policy deleted"] if e.name ==
                         "DeleteAccountPasswordPolicy" else _password_policy_weaknesses(e))},
        containment=[{
            "action": "Restore a strong account password policy",
            "why": "Re-imposes credential-strength requirements the change removed.",
            "cli": "aws iam update-account-password-policy "
            "--minimum-password-length 14 --require-symbols --require-numbers "
            "--require-uppercase-characters --require-lowercase-characters "
            "--max-password-age 90 --password-reuse-prevention 24",
            "reversible": True,
        }],
    )


# --- Policy:IAMUser/RootCredentialUsage & ShortTermRootCredentialUsage ------


def _is_root(ev: ParsedEvent) -> bool:
    return _identity(ev).get("type") == "Root"


def _is_short_term_root(ev: ParsedEvent) -> bool:
    """Root used via temporary/session credentials (short-term root).

    Temporary credentials carry a ``sessionContext`` and an ``ASIA`` access-key
    prefix; long-term root console/key use does not.
    """
    ui = _identity(ev)
    if ui.get("type") != "Root":
        return False
    if isinstance(ui.get("sessionContext"), dict):
        return True
    akid = ui.get("accessKeyId") or ""
    return isinstance(akid, str) and akid.startswith("ASIA")


def root_credential_usage(ctx: IncidentContext) -> None:
    root_events = [ev for ev in _events(ctx) if _is_root(ev)]
    # Short-term root is reported by its own step; long-term root is the rest.
    short_term = [ev for ev in root_events if _is_short_term_root(ev)]
    ctx.cache["root_short_term"] = short_term
    long_term = [ev for ev in root_events if ev not in short_term]
    if not root_events:
        _quiet(ctx, "root_credential_usage",
                "No API calls by the root identity in the window.")
        return
    reported = long_term or root_events
    _fire(
        ctx, "root_credential_usage", Severity.MEDIUM,
        f"Root identity used ({len(root_events)} event(s))",
        "AWS API calls were made with the account root identity. Root should be "
        "used only for the few tasks that require it; routine use is a strong "
        "misuse signal. Lock root away behind MFA and use IAM roles instead.",
        reported,
        gd_types=["Policy:IAMUser/RootCredentialUsage"],
        gd_default_severity="low",
        containment=[{
            "action": "Secure the root user",
            "why": "Root use (or its compromise) is the highest-impact exposure.",
            "cli": "# Root console -> change password; rotate/remove any root "
            "access keys; confirm hardware MFA; prefer IAM roles for all tasks",
            "reversible": True,
        }],
    )


def short_term_root_credential_usage(ctx: IncidentContext) -> None:
    short_term = ctx.cache.get("root_short_term", [])
    if not short_term:
        _quiet(ctx, "short_term_root_credential_usage",
               "No root usage via temporary/session (short-term) credentials.")
        return
    _fire(
        ctx, "short_term_root_credential_usage", Severity.MEDIUM,
        f"Short-term root credential use ({len(short_term)} event(s))",
        "The root identity was used via temporary/session credentials (an "
        "ASIA session key or a sessionContext). This is the centralized "
        "root-access / AssumeRoot path; confirm the session was a sanctioned, "
        "time-boxed root task and not an attacker minting restricted root "
        "credentials.",
        short_term,
        gd_types=["Policy:IAMUser/ShortTermRootCredentialUsage"],
        gd_default_severity="low",
        containment=[{
            "action": "Review centralized / short-term root access",
            "why": "Restricted root sessions should be rare, logged, and expected.",
            "cli": "# Review Organizations centralized root access and any "
            "sts:AssumeRoot use; confirm who initiated the session and why",
            "reversible": True,
        }],
    )


# --- PenTest:{IAMUser,S3}/{Kali,Parrot,Pentoo}Linux ------------------------


def _pentest_distro(ev: ParsedEvent) -> str | None:
    ua = (ev.user_agent or "").lower()
    for distro in _PENTEST_AGENTS:
        if distro in ua:
            return distro
    return None


def pentest_user_agent(ctx: IncidentContext) -> None:
    s3_hits: list[ParsedEvent] = []
    iam_hits: list[ParsedEvent] = []
    for ev in _events(ctx):
        if _pentest_distro(ev) is None:
            continue
        (s3_hits if _event_source_is_s3(ev) else iam_hits).append(ev)

    gd_names = {"kali": "KaliLinux", "parrot": "ParrotLinux", "pentoo": "PentooLinux"}
    extra = lambda e: {"distro": _pentest_distro(e)}

    if iam_hits:
        distros = sorted({gd_names[_pentest_distro(e)] for e in iam_hits})
        _fire(
            ctx, "pentest_user_agent", Severity.MEDIUM,
            f"{len(iam_hits)} API call(s) from a pentest Linux distro",
            "API calls were made with a user agent matching a penetration-testing "
            "Linux distribution (Kali/Parrot/Pentoo). These distros are rarely "
            "used for legitimate automation; the credentials may be in an "
            "attacker's hands. Note: user-agent matching is an approximation of "
            "GuardDuty's (undocumented) detection.",
            iam_hits,
            gd_types=[f"PenTest:IAMUser/{d}" for d in distros],
            gd_default_severity="medium",
            extra=extra,
            containment=[{
                "action": "Investigate and rotate the principal's credentials",
                "why": "A pentest-distro user agent on real credentials suggests "
                "misuse; rotate and review what the principal did.",
                "cli": "aws iam update-access-key --access-key-id <KEY_ID> "
                "--user-name <USERNAME> --status Inactive",
                "reversible": True,
            }],
        )
    if s3_hits:
        distros = sorted({gd_names[_pentest_distro(e)] for e in s3_hits})
        _fire(
            ctx, "pentest_user_agent_s3", Severity.MEDIUM,
            f"{len(s3_hits)} S3 API call(s) from a pentest Linux distro",
            "S3 management-API calls were made with a user agent matching a "
            "penetration-testing Linux distribution (Kali/Parrot/Pentoo). Note: "
            "user-agent matching is an approximation of GuardDuty's detection, "
            "and GuardDuty's PenTest:S3 types also cover S3 data events, which "
            "this (management-event) engine does not see.",
            s3_hits,
            gd_types=[f"PenTest:S3/{d}" for d in distros],
            gd_default_severity="medium",
            extra=extra,
            containment=[{
                "action": "Investigate and rotate the principal's credentials",
                "why": "A pentest-distro user agent on real credentials suggests "
                "misuse; rotate and review the S3 access.",
                "cli": "aws iam update-access-key --access-key-id <KEY_ID> "
                "--user-name <USERNAME> --status Inactive",
                "reversible": True,
            }],
        )
    if not iam_hits and not s3_hits:
        _quiet(ctx, "pentest_user_agent",
               "No calls with a Kali/Parrot/Pentoo user agent in the window.")


# --- Policy:S3/{Account,Bucket}BlockPublicAccessDisabled -------------------


def _bpa_disabled(ev: ParsedEvent) -> bool:
    rp = _request_params(ev)
    cfg = _ci_get(rp, "PublicAccessBlockConfiguration")
    if not isinstance(cfg, dict):
        # Some events nest it differently; treat a bare toggle set false as disable.
        cfg = rp
    for key in _BPA_KEYS:
        val = _ci_get(cfg, key)
        if val is False or (isinstance(val, str) and val.strip().lower() == "false"):
            return True
    return False


def s3_block_public_access_disabled(ctx: IncidentContext) -> None:
    account_hits: list[ParsedEvent] = []
    bucket_hits: list[ParsedEvent] = []
    for ev in _events(ctx):
        name = ev.name or ""
        if not (name.startswith("Put") and name.endswith("PublicAccessBlock")):
            continue
        if not _bpa_disabled(ev):
            continue
        src = ev.event_source or ""
        if "Account" in name or src.startswith("s3-control") or src.startswith("s3-outposts"):
            account_hits.append(ev)
        else:
            bucket_hits.append(ev)
    matched = account_hits + bucket_hits
    if not matched:
        _quiet(ctx, "s3_block_public_access_disabled",
               "No S3 Block Public Access toggles set to disabled in the window.")
        return
    gd_types = []
    if account_hits:
        gd_types.append("Policy:S3/AccountBlockPublicAccessDisabled")
    if bucket_hits:
        gd_types.append("Policy:S3/BucketBlockPublicAccessDisabled")
    succeeded, failed = signals.split_by_outcome(matched)
    base_detail = (
        "S3 Block Public Access was turned off at the account and/or bucket "
        "level (one of BlockPublicAcls/IgnorePublicAcls/BlockPublicPolicy/"
        "RestrictPublicBuckets set false). This does not by itself make data "
        "public, but it removes the guardrail that prevents a public ACL or "
        "policy from taking effect. Re-enable it unless the change was intended."
    )
    if succeeded:
        severity = Severity.MEDIUM
        title = f"S3 Block Public Access disabled ({len(succeeded)} change(s))"
        detail = base_detail + _denied_suffix(failed)
        shown = succeeded + failed
    else:
        severity = _DOWNGRADE[Severity.MEDIUM]
        title = f"S3 Block Public Access disable ({len(failed)} change(s))" + _ATTEMPT_TITLE
        detail = base_detail + _ATTEMPT_DESC
        shown = failed
    _fire(
        ctx, "s3_block_public_access_disabled", severity,
        title, detail,
        shown,
        gd_types=gd_types,
        gd_default_severity="low",
        extra=lambda e: {"level": "account" if e in account_hits else "bucket"},
        extra_evidence={"account_level_count": len(account_hits),
                        "bucket_level_count": len(bucket_hits)},
        containment=[{
            "action": "Re-enable S3 Block Public Access",
            "why": "Restores the guardrail against public ACLs/policies taking effect.",
            "cli": "aws s3api put-public-access-block --bucket <BUCKET> "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,"
            "BlockPublicPolicy=true,RestrictPublicBuckets=true",
            "reversible": True,
            "caution": "For account-level, use "
            "'aws s3control put-public-access-block --account-id <ACCOUNT_ID>'.",
        }],
    )


# --- Policy:S3/Bucket{Public,Anonymous}AccessGranted -----------------------


def _acl_grantees(rp: dict[str, Any]) -> list[str]:
    """Collect grantee URIs from a PutBucketAcl request's AccessControlPolicy."""
    uris: list[str] = []
    acp = _ci_get(rp, "AccessControlPolicy")
    if not isinstance(acp, dict):
        return uris
    acl = _ci_get(acp, "AccessControlList")
    if not isinstance(acl, dict):
        return uris
    grants = _ci_get(acl, "Grant")
    if isinstance(grants, dict):
        grants = [grants]
    if not isinstance(grants, list):
        return uris
    for grant in grants:
        grantee = _ci_get(grant, "Grantee") if isinstance(grant, dict) else None
        uri = _ci_get(grantee, "URI") if isinstance(grantee, dict) else None
        if isinstance(uri, str):
            uris.append(uri)
    return uris


def _policy_is_wildcard_public(rp: dict[str, Any]) -> bool:
    """A bucket policy that Allows a wildcard Principal (approximate public)."""
    doc = _ci_get(rp, "bucketPolicy", "policy")
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except (ValueError, TypeError):
            return False
    if not isinstance(doc, dict):
        return False
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False
    for st in statements:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal")
        if principal == "*":
            return True
        if isinstance(principal, dict):
            aws = principal.get("AWS")
            if aws == "*" or (isinstance(aws, list) and "*" in aws):
                return True
    return False


def s3_public_access_granted(ctx: IncidentContext) -> None:
    anonymous: list[ParsedEvent] = []  # AllUsers / internet
    public: list[ParsedEvent] = []     # AuthenticatedUsers / all AWS users
    for ev in _events(ctx):
        if ev.name == "PutBucketAcl":
            rp = _request_params(ev)
            uris = _acl_grantees(rp)
            canned = _ci_get(rp, "x-amz-acl", "xAmzAcl", "cannedAcl")
            canned = canned.lower() if isinstance(canned, str) else ""
            if _ACL_ALL_USERS in uris or canned in _CANNED_ANONYMOUS:
                anonymous.append(ev)
            elif _ACL_AUTH_USERS in uris or canned in _CANNED_PUBLIC:
                public.append(ev)
        elif ev.name == "PutBucketPolicy":
            if _policy_is_wildcard_public(_request_params(ev)):
                anonymous.append(ev)
    matched = anonymous + public
    if not matched:
        _quiet(ctx, "s3_public_access_granted",
               "No PutBucketPolicy/PutBucketAcl granting public access in the window.")
        return
    gd_types = []
    if anonymous:
        gd_types.append("Policy:S3/BucketAnonymousAccessGranted")
    if public:
        gd_types.append("Policy:S3/BucketPublicAccessGranted")
    succeeded, failed = signals.split_by_outcome(matched)
    base_detail = (
        "A bucket policy or ACL was changed to grant public access: the AllUsers "
        "group or a wildcard policy Principal (anyone on the internet -> "
        "anonymous), or the AuthenticatedUsers group (any AWS account -> "
        "public). Approximate: we match the grantee/Principal directly and do "
        "NOT run Zelkova policy reasoning or account for Block Public Access, so "
        "a conditionally-scoped wildcard may be over-flagged here."
    )
    if succeeded:
        severity = Severity.HIGH
        title = f"S3 bucket public access granted ({len(succeeded)} change(s))"
        detail = base_detail + _denied_suffix(failed)
        shown = succeeded + failed
    else:
        severity = _DOWNGRADE[Severity.HIGH]
        title = f"S3 bucket public-access grant ({len(failed)} change(s))" + _ATTEMPT_TITLE
        detail = base_detail + _ATTEMPT_DESC
        shown = failed
    _fire(
        ctx, "s3_public_access_granted", severity,
        title, detail,
        shown,
        gd_types=gd_types,
        gd_default_severity="high",
        extra=lambda e: {"exposure": "anonymous/internet" if e in anonymous
                         else "all-aws-users"},
        extra_evidence={"anonymous_count": len(anonymous), "public_count": len(public)},
        containment=[{
            "action": "Remove the public grant and re-enable Block Public Access",
            "why": "Public ACLs/policies expose bucket data; revert and guardrail.",
            "cli": "aws s3api put-public-access-block --bucket <BUCKET> "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,"
            "BlockPublicPolicy=true,RestrictPublicBuckets=true",
            "reversible": True,
            "caution": "Also revert the specific bucket policy/ACL change; "
            "confirm no legitimate static-hosting use before locking down.",
        }],
    )


# --- Stealth:S3/ServerAccessLoggingDisabled --------------------------------


def _logging_disabled(ev: ParsedEvent) -> bool:
    """PutBucketLogging whose status has no LoggingEnabled block (disables)."""
    rp = _request_params(ev)
    status = _ci_get(rp, "BucketLoggingStatus")
    if status is None:
        # No status at all in the request -> treat as a disable.
        return "LoggingEnabled".lower() not in {k.lower() for k in rp}
    if not isinstance(status, dict):
        return False
    enabled = _ci_get(status, "LoggingEnabled")
    return enabled is None or enabled == {} or enabled == ""


def s3_server_access_logging_disabled(ctx: IncidentContext) -> None:
    matched = [ev for ev in _events(ctx) if ev.name == "PutBucketLogging" and _logging_disabled(ev)]
    if not matched:
        _quiet(ctx, "s3_server_access_logging_disabled",
               "No PutBucketLogging that disables server access logging in the window.")
        return
    succeeded, failed = signals.split_by_outcome(matched)
    base_detail = (
        "S3 server access logging was turned off for a bucket (PutBucketLogging "
        "with an empty status). This removes the web-request access log for the "
        "bucket -- an evidence-destruction / stealth move. Note: CloudTrail S3 "
        "data events, if enabled, still record object access independently."
    )
    if succeeded:
        severity = Severity.LOW
        title = f"S3 server access logging disabled ({len(succeeded)} bucket change(s))"
        detail = base_detail + _denied_suffix(failed)
        shown = succeeded + failed
    else:
        severity = _DOWNGRADE[Severity.LOW]  # already LOW (floored)
        title = (f"S3 server access logging disable ({len(failed)} bucket change(s))"
                 + _ATTEMPT_TITLE)
        detail = base_detail + _ATTEMPT_DESC
        shown = failed
    _fire(
        ctx, "s3_server_access_logging_disabled", severity,
        title, detail,
        shown,
        gd_types=["Stealth:S3/ServerAccessLoggingDisabled"],
        gd_default_severity="low",
        containment=[{
            "action": "Re-enable S3 server access logging",
            "why": "Restores the per-bucket web-request access log.",
            "cli": "aws s3api put-bucket-logging --bucket <BUCKET> "
            "--bucket-logging-status "
            "'{\"LoggingEnabled\":{\"TargetBucket\":\"<LOG_BUCKET>\","
            "\"TargetPrefix\":\"<BUCKET>/\"}}'",
            "reversible": True,
        }],
    )


# --- UnauthorizedAccess:IAMUser/{Instance,Resource}CredentialExfiltration ---


def _compute_role(ev: ParsedEvent, compute_roles: set[str]) -> tuple[str, str] | None:
    """Classify an event as compute-resource-role credential use.

    Returns ``(resource_kind, session_name)`` for an assumed-role session that
    belongs to a compute resource, else None. EC2 instance sessions are named
    ``i-...`` (reliable). ECS-task / Lambda roles are recognised only when the
    role name is in the operator-supplied ``compute_roles`` set, because
    management-event CloudTrail carries no reliable instance-identity marker for
    them.
    """
    ui = _identity(ev)
    if ui.get("type") != "AssumedRole":
        return None
    arn = ui.get("arn") or ""
    session_name = arn.rsplit("/", 1)[-1] if "/" in arn else ""
    if _INSTANCE_SESSION.match(session_name):
        return ("ec2-instance", session_name)
    # Role name is the segment after 'assumed-role/'.
    role_name = ""
    if "assumed-role/" in arn:
        role_name = arn.split("assumed-role/", 1)[1].split("/", 1)[0]
    sc = ui.get("sessionContext")
    if not role_name and isinstance(sc, dict):
        issuer = sc.get("sessionIssuer")
        if isinstance(issuer, dict):
            role_name = issuer.get("userName") or ""
    if role_name and role_name in compute_roles:
        return ("resource-role", session_name)
    return None


def _cross_account(ev: ParsedEvent, account: str | None) -> bool:
    """True if the event carries a cross-account indicator (used from another account)."""
    ui = _identity(ev)
    cred_account = ui.get("accountId")
    recipient = ev.raw.get("recipientAccountId")
    if cred_account and recipient and cred_account != recipient:
        return True
    rad = (ev.raw.get("service") or {}) if isinstance(ev.raw.get("service"), dict) else {}
    # GuardDuty-style remoteAccountDetails, if a tool enriched the raw event.
    remote = (((rad.get("action") or {}).get("awsApiCallAction") or {}).get("remoteAccountDetails")
              if isinstance(rad, dict) else None)
    if isinstance(remote, dict):
        other = remote.get("accountId")
        if other and account and other != account:
            return True
    return False


def resource_credential_exfiltration(ctx: IncidentContext) -> None:
    account = ctx.cache.get("account")
    compute_roles = set(ctx.params.get("compute_roles") or [])
    outside: list[ParsedEvent] = []
    inside: list[ParsedEvent] = []
    kinds: dict[str, str] = {}
    for ev in _events(ctx):
        classified = _compute_role(ev, compute_roles)
        if classified is None:
            continue
        kind, _session = classified
        if _is_external_source(ev.source_ip):
            outside.append(ev)
            kinds[ev.event_id] = kind
        elif _cross_account(ev, account):
            inside.append(ev)
            kinds[ev.event_id] = kind
    matched = outside + inside
    if not matched:
        _quiet(ctx, "resource_credential_exfiltration",
               "No compute-resource role credential used from outside AWS or "
               "another account in the window. (ECS/Lambda roles are checked "
               "only when named in compute_roles.)")
        return

    def gd_type(ev: ParsedEvent) -> str:
        kind = kinds.get(ev.event_id, "resource-role")
        resource = "Instance" if kind == "ec2-instance" else "Resource"
        where = "OutsideAWS" if ev in outside else "InsideAWS"
        return f"UnauthorizedAccess:IAMUser/{resource}CredentialExfiltration.{where}"

    gd_types = sorted({gd_type(e) for e in matched})
    _fire(
        ctx, "resource_credential_exfiltration", Severity.HIGH,
        f"Compute-resource role credentials used off-resource ({len(matched)} call(s))",
        "Credentials vended to an EC2 instance (or an operator-named ECS/Lambda "
        "role) were used from a non-AWS source IP (.OutsideAWS) or from another "
        "AWS account (.InsideAWS) -- a strong credential-theft / exfiltration "
        "signal. Note: NAT-gateway egress legitimately shows a shared IP; verify "
        "source IPs against known egress addresses. The EC2 case is exact; "
        "ECS/Lambda attribution needs the role to be named in compute_roles.",
        matched,
        gd_types=gd_types,
        gd_default_severity="high",
        extra=lambda e: {"resource_kind": kinds.get(e.event_id),
                         "direction": "OutsideAWS" if e in outside else "InsideAWS"},
        extra_evidence={"outside_aws_count": len(outside), "inside_aws_count": len(inside)},
        containment=[{
            "action": "Revoke the role's sessions and rotate the resource",
            "why": "Off-resource use means the role credentials are compromised; "
            "revoke issued sessions and rebuild/rotate the compute resource.",
            "cli": "aws iam put-role-policy --role-name <ROLE> "
            "--policy-name RevokeOldSessions "
            "--policy-document file://revoke-older-sessions.json",
            "reversible": True,
            "caution": "Use an aws:TokenIssueTime deny set to now; snapshot the "
            "instance/task for forensics before terminating.",
        }],
    )


# --- assembly --------------------------------------------------------------


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("collect_activity", collect_activity),
        Step("allowlist_suppressed", allowlist_suppressed),
        Step("cloudtrail_logging_disabled", cloudtrail_logging_disabled),
        Step("password_policy_weakened", password_policy_weakened),
        Step("root_credential_usage", root_credential_usage),
        Step("short_term_root_credential_usage", short_term_root_credential_usage),
        Step("pentest_user_agent", pentest_user_agent),
        Step("s3_block_public_access_disabled", s3_block_public_access_disabled),
        Step("s3_public_access_granted", s3_public_access_granted),
        Step("s3_server_access_logging_disabled", s3_server_access_logging_disabled),
        Step("resource_credential_exfiltration", resource_credential_exfiltration),
    ]


def run(
    session: Any,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    compute_roles: list[str] | None = None,
    allowlist: dict[str, Any] | None = None,
) -> EvidenceBundle:
    params = {
        "lookback_days": lookback_days,
        "region": region or "us-east-1",
        "regions": regions,
        "compute_roles": compute_roles,
        "allowlist": allowlist,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)
