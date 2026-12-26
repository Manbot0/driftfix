# Least-privilege IAM policy

`readonly-iam-policy.json` grants exactly the permissions the server's current
scenarios need, and nothing else. Attach it to whatever principal the server
runs as -- a dedicated IAM user with static keys, your own credentials, or an
assumed role all work, since the server uses the standard boto3 credential
chain.

## Permissions and why each is needed

| Action | Scenario | Purpose |
| --- | --- | --- |
| `cloudtrail:LookupEvents` | compromised_credential | Read the last 90 days of management events for a key. |
| `iam:GetAccessKeyLastUsed` | compromised_credential | Identify the key's owner and last use. |
| `iam:ListAccessKeys` | compromised_credential | Detect attacker-created sibling keys. |

All actions are read-only. The server additionally enforces read-only at the
API layer (see `readonly_guard.py`), so even a broader policy could not be used
to mutate the account.

## Tightening further

`Resource` is `"*"` for simplicity. `iam:*` actions can be scoped to specific
user ARNs (e.g. `arn:aws:iam::<account-id>:user/*`) if you want to constrain
which principals can be investigated. `cloudtrail:LookupEvents` does not support
resource-level permissions.

## Roadmap

Additional scenarios (e.g. the `hunter` account-baseline) will require more read
actions. As each lands, its exact permissions are added here so the policy
always reflects precisely what the server uses -- least privilege, documented.
