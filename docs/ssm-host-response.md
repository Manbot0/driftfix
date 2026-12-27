# Host response via SSM: the read-only reach, and the opt-in executor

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
**opt-in decision for the operator** — now available as the `collect_ec2_host`
tool (module `ssm_executor`), built to the design below.

## The executor (`collect_ec2_host`) — built

It follows the family's rule for any opt-in exception: off by default, loudly
gated, and narrow. As shipped:

- **One guard, one scoped grant — never weakened.** `readonly_guard.py` is
  unchanged in posture. `ssm:SendCommand` is refused everywhere, *except* inside
  the `permit_execution("SendCommand")` context the executor opens around the
  single send call. `EXECUTABLE_OPERATIONS` is a closed allowlist (`{"SendCommand"}`)
  checked when a grant is opened, so a grant can never widen it. The read-only
  `GetCommandInvocation` used to fetch results needs no grant (it is a `Get`).
- **Fixed documents, fixed commands.** Only `AWS-RunShellScript` /
  `AWS-RunPowerShellScript`, and only the **read-only** collection command sets
  defined in `ssm_host.py` (`LINUX_COLLECTION` / `WINDOWS_COLLECTION`). No
  caller-supplied commands, ever — that would be an arbitrary-RCE tool.
- **Explicit and bounded.** `confirm=True` is required, and `instance_ids` must be
  given explicitly — there is no account-wide default and no implicit "all managed".
  Only Online SSM-managed targets are collected; anything out of reach is reported
  and skipped (the executor reuses `ssm_host`'s read-only reachability step).
- **Executes on call.** With the preconditions met, the tool issues the
  `SendCommand` immediately, then polls `GetCommandInvocation` to a terminal status
  and returns the collected output. It does not stage a second confirmation.
- **Fully audited.** Every `SendCommand` and `GetCommandInvocation` is recorded via
  `ctx.record_call(...)` with the instance, document, and command count, before it
  is issued — like every read in the family.
- **Separate IAM.** `ssm:SendCommand` and `ssm:GetCommandInvocation` stay OUT of
  `readonly-iam-policy.json`; they live in
  [`executor-ssm-collect-policy.json`](../policies/executor-ssm-collect-policy.json),
  which an operator attaches only when they want host collection.

### Handling collected evidence

`GetCommandInvocation` returns only the **first 24,000 characters** of stdout, so
the API response is a triage view, not a forensic capture. Collected content
(accounts, `/etc/passwd`, SSH `authorized_keys`, logs) is **sensitive**: it is
returned in the evidence bundle and should be handled accordingly. For a full or
preservable capture, direct Run Command output to an S3 bucket / CloudWatch log
group, or snapshot the EBS volume before touching the host.

### Optional hardening the operator may add

- **Resource scoping.** The shipped policy uses `Resource: "*"`. To ensure the
  executor can never target the whole fleet, scope `ssm:SendCommand` to tagged
  instances (e.g. `ir:collect=allowed`) in your copy of the executor policy.
- **Output to S3 + KMS.** Add `OutputS3BucketName` / `CloudWatchOutputConfig` to
  the send (and the matching IAM) if you want artifacts captured outside the API
  response under a key you control.
