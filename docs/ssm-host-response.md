# Host response via SSM: the read-only reach, and the executor we have NOT built

## Why this exists

Logs tell you what the AWS API did. They do not tell you what is running *on* an
EC2 instance. For a host-based compromise ("can someone look at this box?"), the
reach is AWS Systems Manager (SSM) Run Command — **if** the SSM Agent is deployed,
the instance is a managed node, and it is Online.

`investigate_ec2_host` (scenario `ssm_host`) gives that reach within the family's
read-only contract:

1. **Reachability** — `DescribeInstanceInformation`: which instances are managed
   and Online. An instance with no agent, or not Online, is reported as **out of
   reach** — we never imply we can see a host we cannot.
2. **Already-collected inventory** — `ListInventoryEntries` (applications,
   network): what SSM already knows, read without running anything.
3. **Prior command history** — `ListCommands`: has anyone already run commands
   here (your prior IR — or the attacker's RCE)?
4. **A collection plan** — the exact `ssm:SendCommand` a responder would issue to
   gather host evidence, returned **as data**. Nothing is executed.

## The read-only line (and why the executor is a separate decision)

The whole family is strictly read-only. `ssm:SendCommand` is a **mutating**
operation: it runs code on the instance. The read-only guard
(`readonly_guard.py`) refuses any operation that is not `Describe`/`Get`/`List`/…,
so `SendCommand` is refused *outright* — the server cannot run a command on a host
even by accident. That is deliberate: remote command execution across a fleet is
one of the most consequential actions in AWS (it is, after all, exactly what the
`ssm.json` playbook hunts for as an **attack** technique).

So `ssm_host` stops at the plan. Turning the plan into an actual collection is an
**opt-in decision for the operator**, not something this server does on its own.

## If we build an executor (design — NOT implemented)

This is the design to review before any code is written. It mirrors the one other
fenced exception in the family (the opt-in Athena bootstrap in
`deadreckon-extended`): off by default, loudly gated, and narrow.

- **Separate module, separate guard.** Never weaken `readonly_guard.py`. An
  executor would use its own session whose guard permits exactly one extra
  operation — `ssm:SendCommand` — and nothing else, plus the read-only
  `GetCommandInvocation` to retrieve results. A write-guarded allowlist of one.
- **Fixed documents, fixed commands.** Only `AWS-RunShellScript` /
  `AWS-RunPowerShellScript`, and only the **read-only** collection command sets
  defined in `ssm_host.py` (`LINUX_COLLECTION` / `WINDOWS_COLLECTION`). No
  caller-supplied commands, ever — that would be an arbitrary-RCE tool.
- **Explicit confirmation.** `confirm=True` required, per invocation, naming the
  exact instance IDs. No account-wide default; no implicit "all managed".
- **Evidence-preserving by default.** Prefer directing output to a defined S3
  bucket / CloudWatch log group over the API response; recommend an EBS snapshot
  for anything that must be preserved forensically before touching the host.
- **Fully audited.** Every `SendCommand` recorded via `ctx.record_call(...)` with
  the instance, document, and command set, like every other call.
- **Additional IAM (only if enabled):** `ssm:SendCommand` (scoped by resource/tag
  where possible) and `ssm:GetCommandInvocation`. These stay OUT of
  `readonly-iam-policy.json`; they would live in a separate, clearly-labelled
  policy that an operator attaches only when they want the executor.

### Open questions for the operator

- Do you want an executor at all, or is plan-only (responder runs the CLI) enough?
- Resource scoping: restrict `SendCommand` to tagged instances (e.g.
  `ir:collect=allowed`) so it can never target the whole fleet?
- Output: S3 bucket + KMS key for collected artifacts (which can contain
  `authorized_keys`, `/etc/passwd`, logs — treat as sensitive)?

Until those are answered and the design is approved, the executor is intentionally
absent. The plan is the product.
