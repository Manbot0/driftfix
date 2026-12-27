# Project guide for Claude Code

## Architecture

Three layers:

- **Scenario tools** (`scenarios/`) — what the agent picks.
- **Runner** (`runner.py`) — executes a scenario's fixed, ordered steps and
  assembles the `EvidenceBundle`.
- **AWS primitives** (`aws_client.py`, `cloudtrail.py`) — thin, guarded,
  read-only boto3 access.

## Non-negotiables

- **Read-only.** Never add a mutating AWS call. The guard in `readonly_guard.py`
  will raise `ReadOnlyViolation` if you try; do not weaken it to a denylist.
  - **The one sanctioned exception** is the opt-in host-collection executor
    (`ssm_executor.py`, tool `collect_ec2_host`), which issues `ssm:SendCommand`.
    It does **not** weaken the guard: `SendCommand` is refused everywhere except
    inside an explicit `permit_execution(...)` grant scoped to the single send
    call, and `EXECUTABLE_OPERATIONS` is a closed allowlist (`{"SendCommand"}`)
    checked at grant time. The commands are fixed in code (read-only host
    enumeration only), and the tool requires explicit `instance_ids` and
    `confirm=True`. Do not add any other executable operation, and do not treat
    this as licence to add mutating calls elsewhere — it is the sole exception.
- **Deterministic.** Scenarios are fixed step sequences. The agent selects a
  scenario; it does not decide the next API call.
- **Transparent.** Every AWS call must be logged via `ctx.record_call(...)`
  before it is issued (service, operation, params, purpose).
- **Documented APIs.** Verify AWS API shapes and parameters against the current
  AWS/boto3 docs rather than from memory before relying on them.
- **Least privilege.** When a scenario needs a new permission, add it to
  `policies/readonly-iam-policy.json` and document it in `policies/README.md`.
  A non-read-only permission (only the executor's, currently) never goes in that
  read-only policy: it lives in a separate, clearly-labelled policy file
  (`policies/executor-ssm-collect-policy.json`) an operator attaches deliberately.

## Tests

`pytest` — hermetic, no AWS credentials or network. Add fake-client tests for
each new scenario and keep `tests/test_readonly_guard.py` green.
