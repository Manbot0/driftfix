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
- **Deterministic.** Scenarios are fixed step sequences. The agent selects a
  scenario; it does not decide the next API call.
- **Transparent.** Every AWS call must be logged via `ctx.record_call(...)`
  before it is issued (service, operation, params, purpose).
- **Documented APIs.** Verify AWS API shapes and parameters against the current
  AWS/boto3 docs rather than from memory before relying on them.
- **Least privilege.** When a scenario needs a new permission, add it to
  `policies/readonly-iam-policy.json` and document it in `policies/README.md`.

## Tests

`pytest` — hermetic, no AWS credentials or network. Add fake-client tests for
each new scenario and keep `tests/test_readonly_guard.py` green.
