# Least-privilege IAM policy

`readonly-iam-policy.json` grants exactly the read-only permissions the server's
scenarios need, and nothing else. Attach it to whatever principal the server
runs as -- a dedicated IAM user with static keys, your own credentials, or an
assumed role all work, since the server uses the standard boto3 credential
chain.

A **second, optional** policy — `executor-ssm-collect-policy.json` — grants the
two extra permissions the opt-in `collect_ec2_host` executor needs. Attach it
**only** if you want host collection; the read-only policy alone never permits
`ssm:SendCommand`. See [Opt-in executor policy](#opt-in-executor-policy) below.

## Permissions and why each is needed

| Action | Scenario | Purpose |
| --- | --- | --- |
| `cloudtrail:LookupEvents` | compromised_credential, hunter, foothold, imds, guardduty_signatures, service playbooks | Read the last 90 days of management events (for a key, or account-wide). |
| `iam:GetAccessKeyLastUsed` | compromised_credential | Identify the key's owner and last use. |
| `iam:ListAccessKeys` | compromised_credential | Detect attacker-created sibling keys. |
| `sts:GetCallerIdentity` | hunter, foothold, imds, guardduty_signatures, ssm_host, service playbooks, coverage | Establish which account/principal the server operates as. |
| `iam:GetAccountSummary` | hunter | Read account-wide posture (root MFA, root access keys, counts). |
| `ec2:DescribeRegions` | hunter, imds, guardduty_signatures, ssm_host, service playbooks | Enumerate enabled regions to sweep multi-region. |
| `ec2:DescribeInstances` | imds | Read instance metadata options (IMDSv1/hop limit) and instance IPs. |
| `cloudtrail:DescribeTrails` | coverage | List trails to assess logging coverage. |
| `cloudtrail:GetTrailStatus` | coverage | Check whether each trail is actively logging. |
| `cloudtrail:GetEventSelectors` | coverage | Read management/data event selectors and read/write type. |
| `config:DescribeConfigurationRecorderStatus` | coverage | Check whether Config is recording. |
| `ssm:DescribeInstanceInformation` | ssm_host | Find which EC2 instances are SSM-managed and Online (reachable for host work). |
| `ssm:ListInventoryEntries` | ssm_host | Read the host software/network inventory SSM already holds (no execution). |
| `ssm:ListCommands` | ssm_host | List SSM Run Command history on a host (prior IR, or an attacker's RCE). |

The `foothold` scenario reads entirely from CloudTrail plus `GetCallerIdentity`,
so it needs no permissions beyond those above.
The statement `Sid` names in the JSON are labels only; several permissions are
shared by more scenarios than the name suggests. The `guardduty_signatures`
scenario (GuardDuty-equivalent management-event matches) likewise reads only
CloudTrail management events, plus `GetCallerIdentity` and `DescribeRegions` for
the multi-region sweep -- it adds **no new permission** to the policy.

The `ssm_host` scenario (`investigate_ec2_host`) adds only the three read-only
SSM actions above. It deliberately does **not** request `ssm:SendCommand`: it
produces a host-collection *plan* and never runs a command. The opt-in executor
that actually issues `SendCommand` lives behind a separate policy, documented
next.

All actions in this policy are read-only. The server additionally enforces
read-only at the API layer (see `readonly_guard.py`), so even a broader policy
could not be used to mutate the account — the single exception is a scoped,
explicit grant for `ssm:SendCommand`, described below.

## Opt-in executor policy

`executor-ssm-collect-policy.json` is **separate and optional**. Attach it only
when you want the `collect_ec2_host` tool to actually collect host evidence; it
grants:

| Action | Tool | Purpose |
| --- | --- | --- |
| `ssm:SendCommand` | collect_ec2_host | Run the **fixed, read-only** host-collection command set on a named, Online instance. The one non-read-only action in the server. |
| `ssm:GetCommandInvocation` | collect_ec2_host | Read back the collected output per instance (read-only). |

Why this is still safe-by-construction:

- `ssm:SendCommand` is **not** in `readonly-iam-policy.json`, and the read-only
  guard refuses it everywhere except inside the executor's explicit
  `permit_execution("SendCommand")` grant (`EXECUTABLE_OPERATIONS` is a closed
  allowlist of exactly that one op). Without this policy attached, the tool cannot
  send even so.
- The commands are fixed in code (`LINUX_COLLECTION` / `WINDOWS_COLLECTION`),
  never caller-supplied, so the permission can only run read-only host enumeration.
- `collect_ec2_host` requires explicit `instance_ids` and `confirm=True`.

`Resource` is `"*"` for simplicity. To ensure the executor can never target the
whole fleet, scope `ssm:SendCommand` here to tagged instances (e.g.
`ir:collect=allowed`). See `docs/ssm-host-response.md` for the full design.

## Tightening further

`Resource` is `"*"` for simplicity. `iam:*` actions can be scoped to specific
user ARNs (e.g. `arn:aws:iam::<account-id>:user/*`) if you want to constrain
which principals can be investigated. `cloudtrail:LookupEvents` does not support
resource-level permissions.

## Roadmap

As each new scenario lands, its exact permissions are added here so the policy
always reflects precisely what the server uses -- least privilege, documented.
