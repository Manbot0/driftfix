"""Scenario: host-level reach for an EC2 investigation via SSM (read-only).

When someone asks "can someone investigate this EC2 host?", the logs answer what
the *API* did; they do not answer what is happening *on the box*. AWS Systems
Manager (SSM) is the bridge -- **if** the SSM Agent is deployed and the instance
is a managed, reachable node. This scenario establishes that reach and gathers
what SSM can tell us **without executing anything**, then emits a *plan* of the
host-collection commands a responder would run.

Deliberately split along the read-only line the whole family holds:

    1. caller_identity   (STS)                      operating account/principal
    2. discover_ssm       (ssm:DescribeInstanceInformation)  which instances are
                                                     managed + Online (reachable)
    3. read_inventory     (ssm:ListInventoryEntries) host software/network SSM has
                                                     ALREADY collected (no run)
    4. recent_commands    (ssm:ListCommands)         commands already run on the
                                                     host (prior IR or attacker)
    5. collection_plan    (derived, no API call)     the exact SendCommand we WOULD
                                                     issue to collect host evidence

Honesty, same ethos as the GuardDuty coverage map: **no SSM Agent = no host
reach.** A requested instance that is not an SSM managed node, or is not Online,
is reported as out of reach -- we never imply we can see a host we cannot.

The read-only line: steps 2-4 make only ``Describe``/``List`` SSM calls, which the
read-only guard permits. Step 5 **builds** a ``SendCommand`` request as data and
returns it as a plan; it never issues it. ``ssm:SendCommand`` is a mutating
("Send") operation that the guard refuses outright, so execution cannot happen
through this server even by accident. Turning the plan into an actual collection
is an explicit, opt-in decision documented in ``docs/ssm-host-response.md`` and
left to the operator.
"""

from __future__ import annotations

from typing import Any

from ..cloudtrail import MAX_PAGES, resolve_regions
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "ssm_host"

MAX_SAMPLE = 50
# Cap how many hosts we generate a full collection plan for, so an account-wide
# sweep cannot produce an unbounded bundle. Targeted instance_ids are never capped.
MAX_PLAN_HOSTS = 25

# Ping statuses from ssm:DescribeInstanceInformation. Only "Online" means the
# agent is reachable right now; the others are explicitly *not* reachable.
PING_ONLINE = "Online"

# Read-only host-collection command sets. Every command only *reads* host state
# (process/network/account/persistence/log enumeration); none modifies the host.
# These are what the plan (step 5) would run, and the ceiling of what an opt-in
# executor would ever run.
LINUX_COLLECTION: tuple[str, ...] = (
    "uname -a; cat /etc/os-release 2>/dev/null",
    "id; who; w; last -n 50 2>/dev/null",
    "ps auxww",
    "ss -tulpnae 2>/dev/null || netstat -tulpnae 2>/dev/null",
    "ip a 2>/dev/null; ip route 2>/dev/null",
    "cat /etc/passwd; cat /etc/group",
    "for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do "
    "echo \"== $f ==\"; cat \"$f\" 2>/dev/null; done",
    "cat /etc/crontab 2>/dev/null; ls -la /etc/cron.* 2>/dev/null; "
    "for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u \"$u\" 2>/dev/null; done",
    "systemctl list-timers --all 2>/dev/null; "
    "systemctl list-units --type=service --state=running 2>/dev/null",
    "ls -la /tmp /var/tmp /dev/shm 2>/dev/null",
    "lsmod 2>/dev/null",
    "find / -newermt '-24 hours' -type f 2>/dev/null | head -n 500",
    "tail -n 200 /var/log/auth.log 2>/dev/null; tail -n 200 /var/log/secure 2>/dev/null",
)
WINDOWS_COLLECTION: tuple[str, ...] = (
    "Get-CimInstance Win32_OperatingSystem | Format-List",
    "Get-Process | Sort-Object CPU -Descending | Select-Object -First 100 "
    "Id,ProcessName,Path,StartTime | Format-Table -Auto",
    "Get-NetTCPConnection -State Listen,Established | "
    "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess",
    "Get-LocalUser | Format-Table; Get-LocalGroupMember Administrators",
    "Get-ScheduledTask | Where-Object State -ne 'Disabled' | "
    "Select-Object TaskName,TaskPath,State",
    "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User",
    "Get-ChildItem Env: ; ipconfig /all",
    "Get-WinEvent -LogName Security -MaxEvents 200 2>$null | "
    "Select-Object TimeCreated,Id,Message",
)

# SSM-managed documents that run the above, per platform.
LINUX_DOCUMENT = "AWS-RunShellScript"
WINDOWS_DOCUMENT = "AWS-RunPowerShellScript"


# --- helpers ---------------------------------------------------------------


def _targets(ctx: IncidentContext) -> set[str]:
    ids = ctx.params.get("instance_ids") or []
    return {str(i) for i in ids if i}


def _managed(ctx: IncidentContext) -> list[dict[str, Any]]:
    return ctx.cache.get("managed", [])


def _is_windows(platform_type: str | None) -> bool:
    return (platform_type or "").lower() == "windows"


def _paginate(op, *, result_key: str, **kwargs) -> list[dict[str, Any]]:
    """Page a bounded SSM list call, returning all rows up to ``MAX_PAGES`` pages.

    ``op`` is the bound client method (e.g. ``ssm.list_commands``); ``result_key``
    is the response field that holds the rows (``Entries`` / ``Commands``). Paging
    follows ``NextToken`` and stops at ``MAX_PAGES`` so a noisy host cannot produce
    an unbounded read. Both SSM list APIs accept ``MaxResults`` 1-50 and return a
    ``NextToken`` (verified against the AWS API reference).
    """
    rows: list[dict[str, Any]] = []
    token = None
    pages = 0
    while True:
        if token:
            kwargs["NextToken"] = token
        resp = op(**kwargs)
        rows.extend(resp.get(result_key, []) or [])
        token = resp.get("NextToken")
        pages += 1
        if not token or pages >= MAX_PAGES:
            break
    return rows


# --- steps -----------------------------------------------------------------


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call("sts", "GetCallerIdentity", {}, "Establish the operating account/principal.")
    ident = sts.get_caller_identity()
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
        "region": ctx.params.get("region"),
        "target_instances": sorted(_targets(ctx)) or "all managed",
    }
    ctx.bundle.add_finding(
        "caller_identity", Severity.INFO, "Operating identity established",
        f"Assessing SSM host reach in account {ident.get('Account')}.",
        evidence=[ctx.bundle.subject],
    )


def discover_ssm(ctx: IncidentContext) -> None:
    """Which instances are SSM-managed and Online -- i.e. reachable for host work."""
    regions = ctx.cache.get("regions") or resolve_regions(ctx)
    ctx.cache["regions"] = regions
    targets = _targets(ctx)

    managed: list[dict[str, Any]] = []
    for region in regions:
        ssm = ctx.client("ssm", region=region)
        ctx.record_call(
            "ssm", "DescribeInstanceInformation", {"region": region},
            f"List SSM-managed instances and their agent ping status in {region}.",
        )
        token = None
        pages = 0
        while True:
            kwargs: dict[str, Any] = {"MaxResults": 50}
            if token:
                kwargs["NextToken"] = token
            resp = ssm.describe_instance_information(**kwargs)
            for info in resp.get("InstanceInformationList", []):
                managed.append({
                    "instance_id": info.get("InstanceId"),
                    "region": region,
                    "ping_status": info.get("PingStatus"),
                    "platform_type": info.get("PlatformType"),
                    "platform_name": info.get("PlatformName"),
                    "platform_version": info.get("PlatformVersion"),
                    "agent_version": info.get("AgentVersion"),
                    "ip_address": info.get("IPAddress"),
                    "computer_name": info.get("ComputerName"),
                    "last_ping": str(info.get("LastPingDateTime", "")),
                })
            token = resp.get("NextToken")
            pages += 1
            if not token or pages >= MAX_PAGES:
                break

    managed.sort(key=lambda m: (m.get("region") or "", m.get("instance_id") or ""))
    ctx.cache["managed"] = managed
    managed_ids = {m["instance_id"] for m in managed}
    online_ids = {m["instance_id"] for m in managed if m.get("ping_status") == PING_ONLINE}

    ctx.bundle.add_finding(
        "discover_ssm",
        Severity.INFO if managed else Severity.MEDIUM,
        f"{len(managed)} SSM-managed instance(s), {len(online_ids)} Online",
        (f"{len(managed)} instance(s) are SSM-managed across {len(regions)} region(s); "
         f"{len(online_ids)} are Online and reachable for live host collection. "
         "Only Online instances can be reached right now."
         if managed else
         "No SSM-managed instances were found. Without the SSM Agent deployed and "
         "an instance registered as a managed node, this server has no host-level "
         "reach to an EC2 instance -- only its API activity (CloudTrail) and "
         "control-plane posture are visible."),
        evidence=[{"managed": managed[:MAX_SAMPLE], "managed_count": len(managed),
                   "online_count": len(online_ids)}],
    )

    # Honest coverage for explicitly requested instances that we cannot reach.
    if targets:
        not_managed = sorted(targets - managed_ids)
        managed_not_online = sorted(
            t for t in targets if t in managed_ids and t not in online_ids
        )
        if not_managed:
            ctx.bundle.add_finding(
                "discover_ssm", Severity.MEDIUM,
                f"{len(not_managed)} requested instance(s) are NOT SSM-managed",
                "These requested instances are not SSM managed nodes, so there is "
                "NO host-level reach to them through SSM (no agent, or it is not "
                "registered/permitted). Investigate them via CloudTrail, VPC Flow "
                "Logs, EBS snapshot forensics, or console/SSH out-of-band.",
                evidence=[{"instances": not_managed}],
            )
        if managed_not_online:
            ctx.bundle.add_finding(
                "discover_ssm", Severity.MEDIUM,
                f"{len(managed_not_online)} requested instance(s) are managed but not Online",
                "These instances are SSM-managed but their agent is not Online "
                "(ConnectionLost/Inactive), so commands cannot reach them right "
                "now. Confirm the instance is running and the agent/endpoints are "
                "healthy before relying on live collection.",
                evidence=[{"instances": managed_not_online}],
            )


def _reachable(ctx: IncidentContext) -> list[dict[str, Any]]:
    """Managed + Online instances, restricted to targets when any were named."""
    targets = _targets(ctx)
    online = [m for m in _managed(ctx) if m.get("ping_status") == PING_ONLINE]
    if targets:
        online = [m for m in online if m.get("instance_id") in targets]
    return online


def read_inventory(ctx: IncidentContext) -> None:
    """Read host software/network inventory SSM has ALREADY collected (no run)."""
    reachable = _reachable(ctx)
    if not reachable:
        ctx.bundle.add_finding(
            "read_inventory", Severity.INFO, "No reachable host to read inventory from",
            "No Online SSM-managed target instance to read inventory for.",
        )
        return

    collected: list[dict[str, Any]] = []
    for host in reachable[:MAX_SAMPLE]:
        iid = host["instance_id"]
        region = host["region"]
        ssm = ctx.client("ssm", region=region)
        entry: dict[str, Any] = {"instance_id": iid, "region": region}
        for type_name, key in (("AWS:Application", "applications"),
                               ("AWS:Network", "network")):
            ctx.record_call(
                "ssm", "ListInventoryEntries",
                {"InstanceId": iid, "TypeName": type_name, "region": region},
                f"Read already-collected {type_name} inventory for {iid} (no execution).",
            )
            rows = _paginate(
                ssm.list_inventory_entries, result_key="Entries",
                InstanceId=iid, TypeName=type_name, MaxResults=50,
            )
            entry[key + "_count"] = len(rows)
            entry[key] = rows[:MAX_SAMPLE]
        collected.append(entry)

    ctx.bundle.add_finding(
        "read_inventory", Severity.INFO,
        f"Read SSM inventory for {len(collected)} host(s)",
        "Host software and network inventory that SSM has already collected, read "
        "without running anything on the instance. Review installed applications "
        "and listening/known network config for anything unexpected; this is "
        "point-in-time inventory, not live state (step 5 plans live collection).",
        evidence=[{"hosts": collected}],
    )


def recent_commands(ctx: IncidentContext) -> None:
    """Commands already run on the reachable hosts (prior IR -- or an attacker)."""
    reachable = _reachable(ctx)
    if not reachable:
        ctx.bundle.add_finding(
            "recent_commands", Severity.INFO, "No reachable host to list commands for",
            "No Online SSM-managed target instance to list prior commands for.",
        )
        return

    rows: list[dict[str, Any]] = []
    for host in reachable[:MAX_SAMPLE]:
        iid = host["instance_id"]
        region = host["region"]
        ssm = ctx.client("ssm", region=region)
        ctx.record_call(
            "ssm", "ListCommands", {"InstanceId": iid, "region": region},
            f"List SSM commands previously run on {iid} (surfaces prior Run Command use).",
        )
        for cmd in _paginate(ssm.list_commands, result_key="Commands",
                             InstanceId=iid, MaxResults=50):
            rows.append({
                "instance_id": iid,
                "region": region,
                "command_id": cmd.get("CommandId"),
                "document": cmd.get("DocumentName"),
                "comment": cmd.get("Comment"),
                "status": cmd.get("Status"),
                "requested": str(cmd.get("RequestedDateTime", "")),
            })
    rows.sort(key=lambda r: (r.get("requested") or "", r.get("command_id") or ""))

    # RunShellScript / RunPowerShellScript runs arbitrary commands; prior use on a
    # host under investigation is worth a closer look (could be the intrusion).
    arbitrary = [r for r in rows if (r.get("document") or "") in
                 (LINUX_DOCUMENT, WINDOWS_DOCUMENT)]
    severity = Severity.MEDIUM if arbitrary else Severity.INFO
    ctx.bundle.add_finding(
        "recent_commands", severity,
        f"{len(rows)} prior SSM command(s) on the reachable host(s)"
        + (f"; {len(arbitrary)} ran an arbitrary-command document" if arbitrary else ""),
        "SSM Run Command history for the hosts under investigation. Prior use of "
        "AWS-RunShellScript / AWS-RunPowerShellScript (arbitrary commands) is worth "
        "scrutiny -- it is both the normal IR mechanism and a lateral-movement / RCE "
        "technique; correlate each CommandId with who invoked it in CloudTrail "
        "(SendCommand)."
        if rows else "No prior SSM Run Command history on the reachable host(s).",
        evidence=[{"commands": rows[:MAX_SAMPLE], "command_count": len(rows),
                   "arbitrary_command_count": len(arbitrary)}],
    )


def collection_plan(ctx: IncidentContext) -> None:
    """Emit the exact SendCommand we WOULD run to collect host evidence. No execution."""
    reachable = _reachable(ctx)
    if not reachable:
        ctx.bundle.add_finding(
            "collection_plan", Severity.INFO, "No reachable host to plan collection for",
            "No Online SSM-managed target instance, so there is no host to plan "
            "live collection for. (No SSM reach = investigate out-of-band.)",
        )
        return

    plans: list[dict[str, Any]] = []
    for host in reachable[:MAX_PLAN_HOSTS]:
        iid = host["instance_id"]
        windows = _is_windows(host.get("platform_type"))
        document = WINDOWS_DOCUMENT if windows else LINUX_DOCUMENT
        commands = list(WINDOWS_COLLECTION if windows else LINUX_COLLECTION)
        # The exact request a responder (or an opt-in executor) would issue.
        send_command_request = {
            "InstanceIds": [iid],
            "DocumentName": document,
            "Comment": "driftfix host evidence collection (read-only commands)",
            "Parameters": {"commands": commands},
            "TimeoutSeconds": 600,
        }
        plans.append({
            "instance_id": iid,
            "region": host["region"],
            "platform": host.get("platform_type") or "Linux (assumed)",
            "document": document,
            "artifacts": "processes, network connections, logged-in users, accounts, "
                         "SSH authorized_keys, cron/scheduled tasks, services/timers, "
                         "world-writable & recently-modified files, kernel modules, auth logs",
            "send_command_request": send_command_request,
            "cli_preview": (
                f"aws ssm send-command --region {host['region']} "
                f"--instance-ids {iid} --document-name {document} "
                "--comment 'driftfix host evidence collection (read-only commands)' "
                "--parameters commands=<the commands listed above>"
            ),
        })

    ctx.bundle.add_finding(
        "collection_plan", Severity.INFO,
        f"Host-collection plan ready for {len(plans)} instance(s) (NOT executed)",
        "This is a PLAN, not an action. driftfix is read-only and does NOT run "
        "commands on hosts: ssm:SendCommand is a mutating operation the read-only "
        "guard refuses. Below is the exact SendCommand a responder would issue to "
        "collect host-side evidence with read-only commands. Review it, then run it "
        "yourself (or via the opt-in executor described in docs/ssm-host-response.md). "
        "Note: Run Command output lands in the command's S3/CloudWatch output or the "
        "API response -- treat collected logs/keys as sensitive, and prefer "
        "snapshotting the volume for anything you must preserve forensically.",
        evidence=[{"plan": plans, "planned_host_count": len(plans),
                   "note": "send_command_request is provided as data only; this "
                           "server never calls SendCommand."}],
    )


# --- assembly --------------------------------------------------------------


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("discover_ssm", discover_ssm),
        Step("read_inventory", read_inventory),
        Step("recent_commands", recent_commands),
        Step("collection_plan", collection_plan),
    ]


def run(
    session: Any,
    instance_ids: list[str] | None = None,
    region: str | None = None,
    regions: list[str] | None = None,
) -> EvidenceBundle:
    params = {
        "instance_ids": instance_ids,
        "region": region or "us-east-1",
        "regions": regions,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)
