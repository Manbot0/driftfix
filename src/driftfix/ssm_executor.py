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

# Error codes from GetCommandInvocation that mean "not available yet" rather than
# a real failure -- only these are retried. Run Command is eventually consistent,
# so the invocation can be briefly unqueryable right after SendCommand. Any other
# error (AccessDenied, ValidationException, ...) is reported, not retried.
TRANSIENT_POLL_ERROR_CODES: frozenset[str] = frozenset(
    {"InvocationDoesNotExist"}
)

# Bounded poll: GetCommandInvocation every POLL_DELAY_SECONDS up to MAX_POLLS
# times (per-host ceiling ~= the 600s SendCommand TimeoutSeconds).
POLL_DELAY_SECONDS = 5.0
MAX_POLLS = 120

# Whole-run safety ceilings so a synchronous tool call cannot block unbounded:
# collect at most this many hosts per call, and stop the run after this many
# seconds of wall-clock (remaining hosts are reported as not collected).
EXECUTOR_MAX_HOSTS = 10
MAX_TOTAL_RUNTIME_SECONDS = 900.0

# Indirection so tests can drive timing without real sleeps / clocks.
_sleep = time.sleep
_now = time.monotonic


def _is_transient_poll_error(exc: Exception) -> bool:
    """True if a GetCommandInvocation error just means 'not available yet'."""
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return False
    return response.get("Error", {}).get("Code") in TRANSIENT_POLL_ERROR_CODES


def _collection_for(host: dict[str, Any]) -> tuple[str, list[str]]:
    """The fixed document + read-only command set for a host's platform."""
    windows = ssm_host._is_windows(host.get("platform_type"))
    document = ssm_host.WINDOWS_DOCUMENT if windows else ssm_host.LINUX_DOCUMENT
    commands = list(ssm_host.WINDOWS_COLLECTION if windows else ssm_host.LINUX_COLLECTION)
    return document, commands


def _await_result(
    ctx: IncidentContext, ssm: Any, command_id: str, iid: str, region: str, deadline: float
) -> dict[str, Any]:
    """Poll GetCommandInvocation until terminal, a hard error, or the deadline.

    The poll is recorded once (not per attempt, which would bloat the audit trail
    with identical entries). Only a transient "not available yet" error is retried;
    any other error stops the poll and is surfaced. ``deadline`` is a wall-clock
    ceiling (``_now()`` units) that bounds the total wait.
    """
    ctx.record_call(
        "ssm", "GetCommandInvocation",
        {"CommandId": command_id, "InstanceId": iid, "region": region},
        f"Poll the host-collection result for {iid} until terminal (read-only).",
    )
    status = "Pending"
    invocation: dict[str, Any] = {}
    last_error: str | None = None
    polls = 0
    for attempt in range(MAX_POLLS):
        if _now() >= deadline:
            last_error = last_error or "stopped: run time budget reached before a terminal status"
            break
        polls += 1
        try:
            invocation = ssm.get_command_invocation(
                CommandId=command_id, InstanceId=iid
            )
        except Exception as exc:  # noqa: BLE001
            last_error = f"{type(exc).__name__}: {exc}"
            if _is_transient_poll_error(exc):
                # Eventual consistency only: the invocation is not queryable yet.
                invocation = {}
                status = "Pending"
            else:
                # A real error (permissions, validation, ...). Do not retry.
                status = "QueryFailed"
                break
        else:
            status = invocation.get("Status", "Pending")
            if status in TERMINAL_STATUSES:
                break
        if attempt < MAX_POLLS - 1 and _now() < deadline:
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
        "poll_count": polls,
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

    hosts = reachable[:EXECUTOR_MAX_HOSTS]
    deadline = _now() + MAX_TOTAL_RUNTIME_SECONDS
    results: list[dict[str, Any]] = []
    succeeded = 0
    skipped: list[str] = []

    for idx, host in enumerate(hosts):
        iid = host["instance_id"]
        region = host["region"]

        # Whole-run time budget: stop before sending to further hosts.
        if _now() >= deadline:
            skipped = [h["instance_id"] for h in hosts[idx:]]
            break

        # Isolate each host: one host's send/poll failure must not abort the rest.
        try:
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

            outcome = _await_result(ctx, ssm, command_id, iid, region, deadline)
            outcome["document"] = document
        except Exception as exc:  # noqa: BLE001 - one host's failure is per-host
            results.append({"instance_id": iid, "command_id": None,
                            "status": "Error", "response_code": None})
            ctx.bundle.add_finding(
                "execute_collection", Severity.MEDIUM,
                f"Host collection on {iid} failed to run",
                f"Issuing or retrieving the collection for {iid} errored "
                f"({type(exc).__name__}: {exc}). Other hosts are unaffected; "
                "re-check reachability and the executor's IAM permissions.",
                evidence=[{"instance_id": iid, "error": f"{type(exc).__name__}: {exc}"}],
            )
            continue

        results.append(outcome)
        # A clean success is an explicit zero exit; anything else (including an
        # absent response code) is reported as incomplete, not silently passed.
        ok = outcome["status"] == "Success" and outcome["response_code"] == 0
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
             f"{outcome['status']}, response code {outcome['response_code']!r}). "
             "The agent may have gone offline, the command timed out, or the result "
             "could not be read; re-check reachability and consider out-of-band "
             "collection."),
            evidence=[outcome],
        )

    if skipped:
        ctx.bundle.add_finding(
            "execute_collection", Severity.MEDIUM,
            f"{len(skipped)} instance(s) not collected: run time budget reached",
            "The executor stopped after its overall time budget to avoid an "
            "unbounded synchronous call. Re-run collect_ec2_host for the remaining "
            "instance(s).",
            evidence=[{"not_collected": skipped}],
        )

    ctx.bundle.add_finding(
        "execute_collection",
        Severity.INFO if (succeeded == len(results) and not skipped) else Severity.MEDIUM,
        f"Executed host collection on {len(results)} instance(s); {succeeded} succeeded"
        + (f"; {len(skipped)} skipped (time budget)" if skipped else ""),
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
