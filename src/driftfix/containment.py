"""Containment operator.

Turns an evidence bundle from any scenario into recommended containment steps,
each with the exact AWS CLI a responder would run. It is strictly **advisory**:
it makes no AWS calls and executes nothing. The server never mutates an
account -- the recommended CLI is for a human to review and run.

The mapping is deterministic: a fixed registry keyed on (scenario, step)
produces the same recommendations for the same findings every time. Where a
resource identifier is known from the bundle (access key, instance, account)
it is filled into the CLI; otherwise an explicit <PLACEHOLDER> is left for the
responder. Recommendations prefer the least-destructive effective action (e.g.
deactivate a key rather than delete it).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable


@dataclass
class Action:
    action: str
    why: str
    cli: str
    reversible: bool
    caution: str = ""

    def rendered(self, ctx: dict[str, str]) -> dict[str, Any]:
        cli = self.cli
        for key, value in ctx.items():
            cli = cli.replace("{" + key + "}", value)
        return {
            "action": self.action,
            "why": self.why,
            "cli": cli,
            "reversible": self.reversible,
            "caution": self.caution,
        }


# Deterministic registry: (scenario, step) -> ordered containment actions.
REGISTRY: dict[tuple[str, str], list[Action]] = {
    # --- compromised_credential ---
    ("compromised_credential", "identify_principal"): [
        Action(
            "Deactivate the suspect access key",
            "Stops the key from being used while you investigate, without "
            "destroying evidence (reversible, unlike deletion).",
            "aws iam update-access-key --access-key-id {access_key_id} "
            "--user-name {username} --status Inactive",
            reversible=True,
        ),
    ],
    ("compromised_credential", "persistence_check"): [
        Action(
            "Review and disable attacker-created principals/keys",
            "Foothold credentials created by the key must be neutralised or the "
            "attacker keeps access after the original key is revoked.",
            "aws iam update-access-key --access-key-id <NEW_KEY_ID> "
            "--user-name <CREATED_USER> --status Inactive",
            reversible=True,
            caution="Enumerate created users/keys from the findings first; "
            "prefer Inactive over deletion until forensics are complete.",
        ),
    ],
    ("compromised_credential", "privilege_escalation"): [
        Action(
            "Detach policies granted during the incident",
            "Removes standing privilege the key attached.",
            "aws iam detach-user-policy --user-name {username} "
            "--policy-arn <POLICY_ARN>",
            reversible=True,
        ),
    ],
    ("compromised_credential", "lateral_movement"): [
        Action(
            "Revoke active role sessions",
            "Federation/AssumeRole sessions outlive a key change; revoke by "
            "denying credentials issued before now.",
            "aws iam put-role-policy --role-name <ROLE> "
            "--policy-name RevokeOldSessions --policy-document "
            "file://revoke-older-sessions.json",
            reversible=True,
            caution="Use an aws:TokenIssueTime deny condition set to the "
            "current time (AWSRevokeOlderSessions pattern).",
        ),
    ],
    # --- hunter ---
    ("hunter", "account_posture"): [
        Action(
            "Remove root access keys",
            "Root access keys should never exist; delete them from the root "
            "account console session.",
            "# Sign in as root -> My Security Credentials -> delete access keys",
            reversible=False,
            caution="This is done in the root console, not via an IAM user.",
        ),
        Action(
            "Enable MFA on the root user",
            "Protects the most privileged identity in the account.",
            "# Root console -> My Security Credentials -> assign MFA device",
            reversible=True,
        ),
    ],
    ("hunter", "root_activity"): [
        Action(
            "Rotate root credentials and enforce MFA",
            "Observed root use (or failed logins / AssumeRoot) warrants rotating "
            "the root password and confirming MFA.",
            "# Root console -> change password; verify MFA; review org AssumeRoot",
            reversible=True,
        ),
    ],
    # --- foothold ---
    ("foothold", "new_principals"): [
        Action(
            "Disable attacker-created users/roles",
            "New principals are a foothold; neutralise before deleting so "
            "evidence is preserved.",
            "aws iam attach-user-policy --user-name <CREATED_USER> "
            "--policy-arn arn:aws:iam::aws:policy/AWSDenyAll",
            reversible=True,
        ),
    ],
    ("foothold", "credential_implants"): [
        Action(
            "Remove implanted login profiles / keys",
            "Console access or new keys the attacker added keep them in.",
            "aws iam delete-login-profile --user-name <USER>",
            reversible=False,
            caution="Confirm the user did not legitimately have console access "
            "before deleting the login profile.",
        ),
    ],
    ("foothold", "privilege_grants"): [
        Action(
            "Detach over-broad policies (e.g. AdministratorAccess)",
            "Removes the standing privilege the attacker granted.",
            "aws iam detach-user-policy --user-name <USER> "
            "--policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
            reversible=True,
        ),
    ],
    ("foothold", "trust_and_federation"): [
        Action(
            "Revert role trust policy and revoke sessions",
            "Trust-policy backdoors and federation tokens must be undone.",
            "aws iam update-assume-role-policy --role-name <ROLE> "
            "--policy-document file://known-good-trust.json",
            reversible=True,
        ),
    ],
    ("foothold", "lambda_backdoor"): [
        Action(
            "Disable the backdoor Lambda and its trigger",
            "A Lambda that mints IAM principals is persistence-as-a-service; "
            "cut it off at the function and the API Gateway/event source.",
            "aws lambda put-function-concurrency --function-name <FN> "
            "--reserved-concurrent-executions 0",
            reversible=True,
            caution="Then remove the trigger / API route and detach the "
            "function's role policies.",
        ),
    ],
    ("foothold", "identity_center"): [
        Action(
            "Revert Identity Center changes and re-enforce MFA",
            "Remove attacker SSO users/permission sets and restore MFA "
            "enforcement.",
            "# Identity Center console -> remove user/permission set; "
            "re-enable MFA enforcement",
            reversible=True,
        ),
    ],
    ("foothold", "control_tampering"): [
        Action(
            "Re-enable CloudTrail logging",
            "Restore the detective control the attacker disabled.",
            "aws cloudtrail start-logging --name <TRAIL_NAME>",
            reversible=True,
        ),
    ],
    # --- imds ---
    ("imds", "imds_posture"): [
        Action(
            "Require IMDSv2 and set hop limit to 1",
            "Closes the IMDSv1/SSRF path to instance-role credentials.",
            "aws ec2 modify-instance-metadata-options --instance-id {instance_id} "
            "--http-tokens required --http-put-response-hop-limit 1 "
            "--http-endpoint enabled --region {region}",
            reversible=True,
            caution="Hop limit 1 can break container workloads that need 2; "
            "confirm before applying fleet-wide.",
        ),
    ],
    ("imds", "instance_credential_use"): [
        Action(
            "Isolate the instance and revoke its role sessions",
            "Stolen instance-role credentials used off-box mean the instance "
            "role is compromised; isolate and revoke issued sessions.",
            "aws ec2 modify-instance-attribute --instance-id {instance_id} "
            "--groups <ISOLATION_SG> --region {region}",
            reversible=True,
            caution="Snapshot the instance/volumes for forensics before any "
            "stop/terminate; revoke the role's older sessions too.",
        ),
    ],
    ("imds", "anonymous_access"): [
        Action(
            "Lock down public resource access",
            "Anonymous access indicates a public resource; restrict its policy "
            "and enable account-level public-access blocks.",
            "aws s3api put-public-access-block --bucket <BUCKET> "
            "--public-access-block-configuration "
            "BlockPublicAcls=true,IgnorePublicAcls=true,"
            "BlockPublicPolicy=true,RestrictPublicBuckets=true",
            reversible=True,
        ),
    ],
}


# Cap how many per-instance CLIs one finding expands to, so an account-wide
# finding cannot produce an unbounded recommendation block.
MAX_CONTAINMENT_HOSTS = 25


def _instance_targets(finding: dict[str, Any]) -> list[tuple[str, str | None]]:
    """Ordered, de-duplicated ``(instance_id, region)`` pairs a finding references.

    A finding can list many instances (e.g. every host still allowing IMDSv1);
    the containment CLI must be filled for each, not just the first.
    """
    seen: set[str] = set()
    targets: list[tuple[str, str | None]] = []
    for block in finding.get("evidence", []):
        if not isinstance(block, dict):
            continue
        for key in ("instances", "calls"):
            for row in block.get(key, []) or []:
                if not isinstance(row, dict):
                    continue
                iid = row.get("instance_id")
                if iid and iid not in seen:
                    seen.add(iid)
                    targets.append((iid, row.get("region")))
    return targets


def _inline_actions(finding: dict[str, Any]) -> list[Action] | None:
    """Containment carried inline by a spec-driven finding, if any."""
    for block in finding.get("evidence", []):
        if isinstance(block, dict) and isinstance(block.get("containment"), list):
            return [
                Action(
                    action=str(c.get("action", "")),
                    why=str(c.get("why", "")),
                    cli=str(c.get("cli", "")),
                    reversible=bool(c.get("reversible", False)),
                    caution=str(c.get("caution", "")),
                )
                for c in block["containment"]
            ]
    return None


def recommend(bundle: dict[str, Any]) -> dict[str, Any]:
    """Map an evidence bundle to deterministic containment recommendations."""
    scenario = bundle.get("scenario", "")
    subject = bundle.get("subject") or {}
    base_ctx = {
        "access_key_id": str(subject.get("access_key_id") or "<ACCESS_KEY_ID>"),
        "username": str(subject.get("username") or "<USERNAME>"),
        "account": str(subject.get("account") or "<ACCOUNT_ID>"),
        "region": str(subject.get("region") or "<REGION>"),
        "instance_id": "<INSTANCE_ID>",
    }

    recommendations: list[dict[str, Any]] = []
    for finding in bundle.get("findings", []):
        step = finding.get("step", "")
        severity = finding.get("severity", "")
        if severity == "info":
            continue  # nothing was found for this step
        # Spec-driven findings carry their containment inline; hardcoded
        # scenarios look theirs up in the registry.
        actions = _inline_actions(finding) or REGISTRY.get((scenario, step))
        if not actions:
            continue
        targets = _instance_targets(finding)
        rendered_actions: list[dict[str, Any]] = []
        truncated = False
        for action in actions:
            if "{instance_id}" in action.cli and targets:
                # Fill every instance the finding named (each with its own
                # region), not just the first, so no host is silently skipped.
                if len(targets) > MAX_CONTAINMENT_HOSTS:
                    truncated = True
                for iid, region in targets[:MAX_CONTAINMENT_HOSTS]:
                    ctx = dict(base_ctx)
                    ctx["instance_id"] = iid
                    if region:
                        ctx["region"] = region
                    rendered_actions.append(action.rendered(ctx))
            else:
                rendered_actions.append(action.rendered(base_ctx))
        rec: dict[str, Any] = {
            "step": step,
            "severity": severity,
            "finding": finding.get("title", ""),
            "actions": rendered_actions,
        }
        if truncated:
            rec["note"] = (
                f"Finding lists more than {MAX_CONTAINMENT_HOSTS} instances; a CLI is "
                f"shown for the first {MAX_CONTAINMENT_HOSTS}. Apply the same action to "
                "the remaining instances listed in the finding's evidence."
            )
        recommendations.append(rec)

    return {
        "scenario": scenario,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "advisory": (
            "Advisory only. This server executes nothing. Review each step and "
            "run the CLI yourself. Prefer the least-destructive option and "
            "preserve evidence (snapshots, Inactive over Delete) until forensics "
            "are complete."
        ),
        "subject": subject,
        "recommendation_count": len(recommendations),
        "recommendations": recommendations,
    }
