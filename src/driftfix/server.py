"""MCP server entry point.

Exposes each incident-response scenario as a single MCP tool. A tool call
builds a read-only guarded session (using whatever credentials the server was
deployed with) and runs the scenario's deterministic playbook, returning the
structured evidence bundle -- findings, timeline, and the audit trail of every
AWS call made and why.
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from . import containment, coverage, spec
from .aws_client import GuardedSession
from . import ssm_executor
from .scenarios import (
    compromised_credential,
    foothold,
    guardduty_signatures,
    hunter,
    imds,
    service_playbook,
    ssm_host,
)

mcp = MCPServer("driftfix")


@mcp.tool()
def investigate_compromised_credential(
    access_key_id: str,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    allowlist: dict[str, Any] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Investigate a suspected-compromised IAM access key (read-only).

    Runs a fixed playbook: identify the owning principal, sweep the CloudTrail
    management events attributed to the key across every enabled region
    (us-east-1 first, where global IAM/STS events surface), analyse source IPs,
    and check for persistence, privilege escalation, and lateral movement.

    Args:
        access_key_id: The suspect access key ID (e.g. "AKIA...").
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: AWS region for the IAM client and the default used to enumerate
            regions. Defaults to the session's configured region.
        regions: Explicit regions to sweep for the key's activity; when omitted,
            the account's enabled regions are enumerated automatically. The sweep
            always visits us-east-1 first, so global IAM/STS activity is not
            missed even when another region is the default.
        allowlist: Optional known-benign actors to suppress (reduce noise). A dict
            with any of "principals" (user/role name or ARN substrings),
            "source_ips" (exact IPs or CIDRs), "user_agents" (substrings), and
            "pairs" (scoped {"principal": sub, "actions": [EventName, ...]} entries
            that only suppress those actions for that principal). Events
            attributable only to an allowlisted actor are recorded under
            allowlist_suppressed but excluded from the analysis steps.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: findings (with severity), a chronological
        timeline, the audit trail of AWS calls made, and any per-step errors.
    """
    session = GuardedSession(region=region, profile=profile)
    bundle = compromised_credential.run(
        session, access_key_id, lookback_days, region, regions, allowlist
    )
    return bundle.to_dict()


@mcp.tool()
def baseline_account(
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Baseline an AWS account from scratch (the "hunter" scenario, read-only).

    Runs a fixed, service-by-service playbook: establish the operating identity
    (STS), read account-wide IAM posture, sweep CloudTrail across every enabled
    region, then derive a service inventory, root-usage check, source-IP
    footprint, non-standard-endpoint check, and an error/anomaly profile.
    Useful when you have no specific lead and need to understand what an account
    does and what deviates.

    Args:
        lookback_days: How far back to baseline CloudTrail (max 90 days).
        region: Home region for global-service and ec2:DescribeRegions calls.
            Global events (IAM, STS, root console sign-in) are recorded in
            us-east-1, the default when unset.
        regions: Explicit list of regions to sweep. When omitted, the account's
            enabled regions are enumerated automatically (threat actors pivot
            across regions, so the sweep is multi-region by default).
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: findings (with severity), a timeline of
        notable events, the audit trail of AWS calls made, and any errors.
    """
    effective_region = region or hunter.DEFAULT_REGION
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = hunter.run(session, lookback_days, effective_region, regions)
    return bundle.to_dict()


@mcp.tool()
def detect_foothold(
    lookback_days: int = 14,
    region: str | None = None,
    allowlist: dict[str, Any] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Detect how an attacker is maintaining a foothold on the account (read-only).

    Runs a fixed, IAM-focused playbook over CloudTrail: new IAM principals, new
    access keys / login profiles, admin-policy grants, role trust-policy edits
    and federation tokens, IAM writes driven from Lambda, Identity Center (SSO)
    config / MFA weakening, and tampering with CloudTrail or Organizations
    trusted access. Use it to find standing access an attacker has set up.

    Args:
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: AWS region for the clients. Global-service events (IAM, STS,
            Organizations, Identity Center) are recorded in us-east-1, which is
            the default when unset.
        allowlist: Optional known-benign actors to suppress (reduce noise). A dict
            with any of "principals" (user/role name or ARN substrings, e.g.
            ["ci-deployer"]), "source_ips" (exact IPs or CIDRs), "user_agents"
            (substrings, e.g. ["terraform"]), and "pairs" (scoped
            {"principal": sub, "actions": [EventName, ...]} entries that suppress
            only those actions for that principal). Events attributable only to an
            allowlisted actor are recorded under allowlist_suppressed but excluded
            from the foothold analysis.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: findings (with severity), a timeline of
        foothold actions, the audit trail of AWS calls made, and any errors.
    """
    effective_region = region or foothold.DEFAULT_REGION
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = foothold.run(session, lookback_days, effective_region, allowlist)
    return bundle.to_dict()


@mcp.tool()
def investigate_imds_exposure(
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Investigate IMDS exposure and instance-credential theft (read-only).

    Runs a fixed, multi-region playbook: find instances that allow IMDSv1
    (HttpTokens=optional) or a metadata hop limit >= 2 (reachable by containers
    / SSRF), then correlate CloudTrail against EC2 to flag instance-role
    credentials used from an IP that is not the owning instance's, plus
    unauthenticated (anonymous) recon. Targets the surface abused by recent
    AI/agentic campaigns.

    Args:
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: Home region for global calls and region enumeration. Defaults
            to us-east-1 when unset.
        regions: Explicit regions to sweep; when omitted, enabled regions are
            enumerated automatically.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: findings (with severity), a timeline, the
        audit trail of AWS calls made, and any errors.
    """
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = imds.run(session, lookback_days, effective_region, regions)
    return bundle.to_dict()


@mcp.tool()
def detect_guardduty_signatures(
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    compute_roles: list[str] | None = None,
    allowlist: dict[str, Any] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Match GuardDuty-equivalent signatures in CloudTrail management events (read-only).

    Runs a fixed battery of deterministic, exact-field-match detections that
    reproduce the Amazon GuardDuty finding types whose signal lives entirely in
    CloudTrail management events (no ML, no baselines, no IOC feed):

      - Stealth:IAMUser/CloudTrailLoggingDisabled (StopLogging/DeleteTrail/
        coverage-reducing UpdateTrail)
      - Stealth:IAMUser/PasswordPolicyChange (Update/DeleteAccountPasswordPolicy
        weakening; stateless -- flags a weak resulting policy)
      - Policy:IAMUser/RootCredentialUsage (userIdentity.type == Root)
      - Policy:IAMUser/ShortTermRootCredentialUsage (root via temporary creds)
      - PenTest:IAMUser/* and PenTest:S3/* (Kali/Parrot/Pentoo user agent;
        approximate)
      - Policy:S3/{Account,Bucket}BlockPublicAccessDisabled (Put*PublicAccessBlock
        disabling)
      - Policy:S3/Bucket{Public,Anonymous}AccessGranted (PutBucketPolicy/
        PutBucketAcl public grant; approximate, no Zelkova)
      - Stealth:S3/ServerAccessLoggingDisabled (PutBucketLogging disabling)
      - UnauthorizedAccess:IAMUser/{Instance,Resource}CredentialExfiltration.
        {Inside,Outside}AWS (compute-role credentials used off-resource)

    Each fired finding records the GuardDuty finding type(s) it reproduces, its
    GuardDuty default severity, the matched events, and inline containment, so
    passing the result to recommend_containment yields remediation guidance.

    Args:
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: Home region for global calls / region enumeration (default us-east-1).
        regions: Explicit regions to sweep; omitted enumerates enabled regions.
        compute_roles: Optional IAM role names that are ECS-task / Lambda
            execution roles. Naming them lets the credential-exfiltration check
            cover ResourceCredentialExfiltration for those roles; the EC2
            instance case is always covered.
        allowlist: Optional known-benign actors to suppress (reduce noise). A dict
            with any of "principals" (user/role name or ARN substrings),
            "source_ips" (exact IPs or CIDRs), "user_agents" (substrings, e.g.
            ["aws-cloudformation"]), and "pairs" (scoped {"principal": sub,
            "actions": [EventName, ...]} entries that suppress only those actions
            for that principal). Events attributable only to an allowlisted
            actor are recorded under allowlist_suppressed but excluded from
            signature evaluation.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle (findings with severity, timeline, audit
        trail, errors).
    """
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = guardduty_signatures.run(
        session, lookback_days, effective_region, regions, compute_roles, allowlist
    )
    return bundle.to_dict()


@mcp.tool()
def investigate_ec2_host(
    instance_ids: list[str] | None = None,
    region: str | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Assess host-level reach to EC2 instance(s) via SSM and plan collection (read-only).

    Answers "can we investigate what is happening *on* this EC2 host?". The logs
    show what the API did; this shows whether SSM can reach the box, what SSM has
    already collected about it, and -- as a reviewable plan, never executed -- the
    exact command we would run to gather host evidence.

    Runs a fixed, read-only playbook:
      - discover which instances are SSM-managed and Online (reachable now);
      - read the host software/network inventory SSM already holds (no execution);
      - list SSM Run Command history on the host (prior IR, or an attacker's RCE);
      - emit a host-collection PLAN: the exact `ssm:SendCommand` (read-only shell /
        PowerShell commands -- processes, network, accounts, SSH keys, cron/tasks,
        services, recent files, logs) a responder would issue.

    Honest about reach: an instance with no SSM Agent, or not Online, is reported
    as out of reach -- there is no host visibility without the agent, and this tool
    says so rather than implying a clean host.

    Strictly read-only: it makes only Describe/List SSM calls and NEVER runs a
    command. `ssm:SendCommand` is refused by the read-only guard; the plan is data
    for a human to review and run. To actually execute the fixed read-only
    collection, use the separate, opt-in `collect_ec2_host` tool (see
    docs/ssm-host-response.md).

    Args:
        instance_ids: The EC2 instance IDs to investigate (e.g. ["i-0abc..."]).
            Omit to assess every SSM-managed instance in the swept regions.
        region: Home region for region enumeration (default us-east-1).
        regions: Explicit regions to sweep; omitted enumerates enabled regions.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: reachability, read inventory, prior command
        history, the (unexecuted) collection plan, the audit trail, and any errors.
    """
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = ssm_host.run(session, instance_ids, effective_region, regions)
    return bundle.to_dict()


@mcp.tool()
def collect_ec2_host(
    instance_ids: list[str],
    confirm: bool = False,
    region: str | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """EXECUTE the fixed read-only host collection on EC2 instance(s) via SSM.

    This is the ONE tool in driftfix that is not read-only against AWS: it issues
    a real `ssm:SendCommand`. It is safe-by-construction nonetheless -- it runs
    ONLY the predefined, read-only collection command set (processes, network,
    accounts, SSH authorized_keys, cron/scheduled tasks, services, recent files,
    logs), never caller-supplied commands, and it changes nothing on the host. Use
    it after `investigate_ec2_host` has confirmed reach and you want the host-side
    evidence rather than just the plan.

    How it is gated:
      - `instance_ids` is REQUIRED and explicit -- there is no account-wide run.
      - `confirm` must be True -- a safeguard against an accidental execution.
      - Only Online SSM-managed targets are touched; anything out of reach is
        reported and skipped.
      - Every SendCommand and GetCommandInvocation is recorded in the audit trail.

    It sends the collection, polls until each command reaches a terminal status,
    and returns the collected output. That output (accounts, keys, logs) is
    SENSITIVE and SSM truncates stdout to 24,000 chars; for a full forensic
    capture, route Run Command output to S3/CloudWatch or snapshot the EBS volume.

    Args:
        instance_ids: The EC2 instance IDs to collect from (e.g. ["i-0abc..."]).
            Required; no default sweep.
        confirm: Must be True to execute. False returns a refusal without acting.
        region: Home region for region enumeration (default us-east-1).
        regions: Explicit regions to sweep for the targets; omitted enumerates
            enabled regions.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: reachability, the executed collection and its
        output per host, the audit trail of every call made, and any errors. If a
        precondition is not met, a refusal dict (no command is sent).
    """
    targets = [str(i) for i in (instance_ids or []) if i]
    if not targets:
        return {
            "scenario": ssm_executor.SCENARIO,
            "refused": True,
            "reason": "instance_ids is required; collect_ec2_host will not run an "
                      "account-wide host collection. Name the instance(s) to collect.",
        }
    if not confirm:
        return {
            "scenario": ssm_executor.SCENARIO,
            "refused": True,
            "reason": "This tool executes a real ssm:SendCommand on the host(s) "
                      f"{targets}. Re-call with confirm=True to proceed.",
            "would_target": targets,
        }
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = ssm_executor.run(session, targets, effective_region, regions, True)
    return bundle.to_dict()


@mcp.tool()
def recommend_containment(evidence: dict[str, Any]) -> dict[str, Any]:
    """Recommend containment steps for a scenario's findings (advisory only).

    Pass the evidence bundle returned by any investigate_* / baseline tool.
    Returns a deterministic set of recommended containment actions, each with
    the exact AWS CLI a responder would run and whether it is reversible.

    This server executes nothing and makes no AWS calls here: the recommended
    CLI is for a human to review and run. Recommendations prefer the
    least-destructive effective action and preserve evidence.

    Args:
        evidence: An evidence bundle (the dict returned by a scenario tool).

    Returns:
        A dict with the scenario, an advisory notice, and a list of
        recommendations keyed to the findings, each with ordered actions.
    """
    return containment.recommend(evidence)


@mcp.tool()
def list_service_playbooks() -> dict[str, Any]:
    """List the AWS services that have a per-service playbook spec.

    Each service has a spec of behavioural scenarios (common abuses,
    hypothetical abuses, and anomalies), the API-action family to hunt for
    each, and containment steps. Use run_service_playbook to run one.

    Returns:
        A dict with the available service keys and, per service, its scenario
        count and titles.
    """
    catalog: dict[str, Any] = {}
    for service in spec.available_services():
        s = spec.load_spec(service)
        catalog[service] = {
            "display_name": s["display_name"],
            "event_source": s["event_source"],
            "scenarios": [sc["title"] for sc in s["scenarios"]],
        }
    return {"services": spec.available_services(), "catalog": catalog}


@mcp.tool()
def run_service_playbook(
    service: str,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
    check_coverage: bool = True,
    allowlist: dict[str, Any] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Run one service's behavioural playbook against CloudTrail (read-only).

    Collects management events multi-region, filters to the service's event
    source, and fires each scenario whose behavioural API-action family appears.
    Deterministic. Each fired finding carries its containment inline, so passing
    the result to recommend_containment yields remediation guidance.

    Also assesses logging coverage first (unless check_coverage is false), so the
    result labels which scenarios are covered vs blind -- a quiet result for a
    blind scenario means its logging is off, not that nothing happened.

    Args:
        service: Service key from list_service_playbooks (e.g. "iam", "s3", "ec2").
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: Home region for global calls / region enumeration (default us-east-1).
        regions: Explicit regions to sweep; omitted enumerates enabled regions.
        check_coverage: Assess logging posture and label coverage (default true).
        allowlist: Optional known-benign actors to suppress (reduce noise from
            routine automation). A dict with any of: "principals" (role/user name
            or ARN substrings, e.g. ["ci-deployer"]), "source_ips" (exact IPs or
            CIDRs, e.g. ["10.0.0.0/8"]), "user_agents" (substrings, e.g.
            ["terraform", "aws-cloudformation"]), and "pairs" (scoped
            {"principal": sub, "actions": [EventName, ...]} entries that suppress
            only those actions for that principal). Events attributable only to an
            allowlisted actor are recorded but do not raise a finding; a
            partially-allowlisted scenario is scored on its remaining events.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle (findings with severity, timeline, audit
        trail, errors).
    """
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = service_playbook.run(
        session, service, lookback_days, effective_region, regions,
        check_coverage, allowlist,
    )
    return bundle.to_dict()


@mcp.tool()
def assess_logging_coverage(
    region: str | None = None,
    regions: list[str] | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Assess the account's logging coverage across all playbooks (read-only).

    Enumerates the logging posture -- CloudTrail trails, their logging status and
    event selectors (management vs data events, read/write type, multi-region),
    and AWS Config recorder status -- then derives, per service scenario, whether
    it is covered (its events would be logged) or blind (required logging off).
    Labels reflect trail configuration; LookupEvents, which the playbooks read,
    returns 90 days of management events even without a trail. Makes only Describe/Get/List calls.

    Args:
        region: Home region for global calls / region enumeration (default us-east-1).
        regions: Explicit regions (reserved; discovery is posture-level).
        profile: Optional named AWS profile to use for credentials.

    Returns:
        An evidence bundle: the logging posture, per-service covered/blind counts,
        and the specific blind scenarios with the reason each is blind.
    """
    effective_region = region or "us-east-1"
    session = GuardedSession(region=effective_region, profile=profile)
    bundle = coverage.run_assessment(session, effective_region, regions)
    return bundle.to_dict()


def main() -> None:
    """Run the MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
