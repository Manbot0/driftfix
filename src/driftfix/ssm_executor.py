"""Host-response executor: run the fixed, read-only SSM collection on a host.

This is the family's ONE opt-in exception to the strictly-read-only contract, and
it is deliberately narrow. ``investigate_ec2_host`` (read-only) assesses reach and
emits a *plan*; this module turns that plan into an actual collection by issuing
``ssm:SendCommand`` -- but only to run the **fixed, read-only** command sets
defined in :mod:`driftfix.scenarios.ssm_host` (``LINUX_COLLECTION`` /
``WINDOWS_COLLECTION``), which only enumerate host state and change nothing.

What keeps this safe-by-construction:

* **The guard is never weakened.** ``SendCommand`` is permitted only inside the
  :func:`~driftfix.readonly_guard.permit_execution` grant opened around the single
  send call below; everywhere else in the server it is refused like any mutation.
  ``GetCommandInvocation`` used to fetch results is read-only (``Get``) already.
* **No caller-supplied commands, ever.** The command set is fixed in code. This is
  a host-evidence collector, not an arbitrary-RCE tool.
* **Explicit and bounded.** The entry point requires ``confirm=True`` and explicit
  ``instance_ids`` (no account-wide default), and only Online SSM-managed targets
  are touched -- anything out of reach is reported and skipped.
* **Fully audited.** Every ``SendCommand`` and ``GetCommandInvocation`` is logged
  via ``ctx.record_call(...)`` before it is issued, like every read in the family.

Collected output (process lists, accounts, SSH ``authorized_keys``, logs) is
sensitive: it is returned in the evidence bundle and should be handled as such.
``GetCommandInvocation`` returns only the first 24,000 chars of stdout; for a full
forensic capture, direct Run Command output to S3/CloudWatch or snapshot the EBS
volume.
"""

from __future__ import annotations

import time
from typing import Any

from .evidence import EvidenceBundle, Severity
from .readonly_guard import permit_execution
from .runner import IncidentContext, Step, run_playbook
from .scenarios import ssm_host

SCENARIO = "ssm_collect"

# Comment attached to every SendCommand this executor issues, so the action is
# self-identifying in CloudTrail and SSM Run Command history.
EXECUTOR_COMMENT = "driftfix host evidence collection (fixed read-only commands)"

# Terminal SSM command-invocation statuses (per the SSM API). Anything else
# (Pending/InProgress/Delayed) means keep polling.
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"Success", "Cancelled", "TimedOut", "Failed"}
)

# Bounded poll: GetCommandInvocation every POLL_DELAY_SECONDS up to MAX_POLLS
# times (default ceiling ~= the 600s SendCommand TimeoutSeconds). Run Command is
# eventually consistent, so the first poll can report the invocation as not yet
# present; that is treated as "still running".
POLL_DELAY_SECONDS = 5.0
MAX_POLLS = 120

# Indirection so tests can run the poll loop without real sleeps.
_sleep = time.sleep


def _collection_for(host: dict[str, Any]) -> tuple[str, list[str]]:
    """The fixed document + read-only command set for a host's platform."""
    windows = ssm_host._is_windows(host.get("platform_type"))
    document = ssm_host.WINDOWS_DOCUMENT if windows else ssm_host.LINUX_DOCUMENT
    commands = list(ssm_host.WINDOWS_COLLECTION if windows else ssm_host.LINUX_COLLECTION)
    return document, commands


def _await_result(
    ctx: IncidentContext, ssm: Any, command_id: str, iid: str, region: str
) -> dict[str, Any]:
    """Poll GetCommandInvocation until the invocation reaches a terminal status."""
    status = "Pending"
    invocation: dict[str, Any] = {}
    last_error: str | None = None
    for attempt in range(MAX_POLLS):
        ctx.record_call(
            "ssm", "GetCommandInvocation",
            {"CommandId": command_id, "InstanceId": iid, "region": region},
            f"Retrieve the host-collection result for {iid} (read-only).",
        )
        try:
            invocation = ssm.get_command_invocation(
                CommandId=command_id, InstanceId=iid
            )
        except Exception as exc:  # noqa: BLE001
            # Eventual consistency: the invocation may not be queryable for a
            # moment after SendCommand. Treat as "still running" and retry.
            last_error = f"{type(exc).__name__}: {exc}"
            invocation = {}
            status = "Pending"
        else:
            status = invocation.get("Status", "Pending")
            if status in TERMINAL_STATUSES:
                break
        if attempt < MAX_POLLS - 1:
            _sleep(POLL_DELAY_SECONDS)

    return {
        "command_id": command_id,
        "instance_id": iid,
        "region": region,
        "status": status,
        "response_code": invocation.get("ResponseCode"),
        "stdout": invocation.get("StandardOutputContent", ""),
        "stderr": invocation.get("StandardErrorContent", ""),
        "status_details": invocation.get("StatusDetails"),
        "poll_error": last_error,
    }


# --- steps -----------------------------------------------------------------


def execute_collection(ctx: IncidentContext) -> None:
    """Send the fixed read-only collection to each reachable target, collect output."""
    reachable = ssm_host._reachable(ctx)
    if not reachable:
        ctx.bundle.add_finding(
            "execute_collection", Severity.INFO,
            "No reachable host in scope -- nothing executed",
            "None of the requested instances are Online SSM-managed nodes, so no "
            "command was sent. The reachability findings above explain why; "
            "investigate out-of-band (CloudTrail, VPC Flow Logs, EBS snapshot).",
        )
        return

    results: list[dict[str, Any]] = []
    succeeded = 0
    for host in reachable[: ssm_host.MAX_PLAN_HOSTS]:
        iid = host["instance_id"]
        region = host["region"]
        document, commands = _collection_for(host)
        request = {
            "InstanceIds": [iid],
            "DocumentName": document,
            "Comment": EXECUTOR_COMMENT,
            "Parameters": {"commands": commands},
            "TimeoutSeconds": 600,
        }

        ssm = ctx.client("ssm", region=region)
        ctx.record_call(
            "ssm", "SendCommand",
            {"InstanceIds": [iid], "DocumentName": document, "region": region,
             "command_count": len(commands), "comment": EXECUTOR_COMMENT},
            f"Execute the fixed read-only host-collection command set on {iid}.",
        )
        # The single, deliberate mutation the family permits -- scoped to this call.
        with permit_execution("SendCommand"):
            resp = ssm.send_command(**request)
        command_id = (resp.get("Command") or {}).get("CommandId") or ""

        ctx.bundle.add_timeline(
            str(host.get("last_ping") or ""),
            f"SendCommand issued to {iid}",
            detail=f"{document} ({len(commands)} read-only commands), command {command_id}",
        )

        outcome = _await_result(ctx, ssm, command_id, iid, region)
        outcome["document"] = document
        results.append(outcome)

        ok = outcome["status"] == "Success" and (outcome["response_code"] in (0, None))
        if ok:
            succeeded += 1
        ctx.bundle.add_finding(
            "execute_collection",
            Severity.INFO if ok else Severity.MEDIUM,
            f"Host collection on {iid}: {outcome['status']}"
            + ("" if ok else " (incomplete)"),
            (f"Collected host evidence from {iid} with the fixed read-only command "
             f"set ({document}). Output below is sensitive (accounts, SSH keys, "
             "logs); stdout is truncated by SSM to 24,000 characters -- snapshot the "
             "volume or route Run Command output to S3/CloudWatch for a full capture."
             if ok else
             f"Collection on {iid} did not complete cleanly (status "
             f"{outcome['status']}, response code {outcome['response_code']}). "
             "The agent may have gone offline or the command timed out; re-check "
             "reachability and consider out-of-band collection."),
            evidence=[outcome],
        )

    ctx.bundle.add_finding(
        "execute_collection",
        Severity.INFO if succeeded == len(results) else Severity.MEDIUM,
        f"Executed host collection on {len(results)} instance(s); {succeeded} succeeded",
        "Ran the fixed, read-only SSM collection on the reachable target(s). This "
        "is the only path in driftfix that executes on a host, and it runs only "
        "these predefined read-only commands -- never caller-supplied input. Every "
        "SendCommand and GetCommandInvocation is in the audit trail above.",
        evidence=[{"executed": [
            {"instance_id": r["instance_id"], "command_id": r["command_id"],
             "status": r["status"], "response_code": r["response_code"]}
            for r in results]}],
    )


def build_playbook() -> list[Step]:
    # Reuse the read-only recon from ssm_host (identity + reachability), then the
    # one executing step. Reachability populates ctx.cache["managed"], which
    # execute_collection reads via ssm_host._reachable.
    return [
        Step("caller_identity", ssm_host.caller_identity),
        Step("discover_ssm", ssm_host.discover_ssm),
        Step("execute_collection", execute_collection),
    ]


def run(
    session: Any,
    instance_ids: list[str] | None = None,
    region: str | None = None,
    regions: list[str] | None = None,
    confirm: bool = False,
) -> EvidenceBundle:
    """Execute host collection on explicit, confirmed EC2 instance(s).

    Precondition-gated by design: ``instance_ids`` must be given (no account-wide
    execution) and ``confirm`` must be True (this issues a real ``ssm:SendCommand``).
    """
    targets = [str(i) for i in (instance_ids or []) if i]
    if not targets:
        raise ValueError(
            "collect_ec2_host requires explicit instance_ids; it will not run an "
            "account-wide host collection."
        )
    if not confirm:
        raise ValueError(
            "collect_ec2_host executes a real ssm:SendCommand on the target host(s); "
            "pass confirm=True to proceed."
        )
    params = {
        "instance_ids": targets,
        "region": region or "us-east-1",
        "regions": regions,
        "confirm": True,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)
