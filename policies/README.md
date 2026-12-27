# Least-privilege IAM policy

`readonly-iam-policy.json` grants exactly the permissions the server's current
scenarios need, and nothing else. Attach it to whatever principal the server
runs as -- a dedicated IAM user with static keys, your own credentials, or an
assumed role all work, since the server uses the standard boto3 credential
chain.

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
produces a host-collection *plan* and never runs a command. An opt-in executor
that actually issues `SendCommand` (plus `ssm:GetCommandInvocation` to read
results) is intentionally unbuilt; if it is ever added, those two permissions go
in a **separate** policy an operator attaches deliberately, never in this
read-only one. See `docs/ssm-host-response.md`.

All actions are read-only. The server additionally enforces read-only at the
API layer (see `readonly_guard.py`), so even a broader policy could not be used
to mutate the account.

## Tightening further

`Resource` is `"*"` for simplicity. `iam:*` actions can be scoped to specific
user ARNs (e.g. `arn:aws:iam::<account-id>:user/*`) if you want to constrain
which principals can be investigated. `cloudtrail:LookupEvents` does not support
resource-level permissions.

## Roadmap

As each new scenario lands, its exact permissions are added here so the policy
always reflects precisely what the server uses -- least privilege, documented.
