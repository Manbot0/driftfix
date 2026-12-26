# aws-ir-mcp

A read-only, scenario-driven [Model Context Protocol](https://modelcontextprotocol.io)
server for AWS incident response.

The agent picks a **scenario**, not a sequence of API calls. Each scenario is a
deterministic playbook of ordered, read-only steps, so every investigation is
reproducible, cheap on the model, and safe to point at a live account.

## Design principles

- **Strictly read-only.** Every AWS client is wrapped by a guard
  (`readonly_guard.py`) that refuses any operation whose name is not a
  read-only verb (Describe/Get/List/Lookup/...). Enforcement is at the botocore
  layer, so it covers paginators and waiters too and fires before any request
  leaves the machine. Mutating an account is impossible by construction.
- **Deterministic over free-form.** The model chooses a scenario; the API call
  sequence is fixed in code. Less token burn, fewer wrong turns, reproducible
  evidence.
- **Transparent.** Every run returns an audit trail of each AWS call made, its
  parameters, and why -- alongside findings and a merged timeline.
- **Flexible auth.** Uses the standard boto3 credential chain: static access
  keys, a named profile, environment variables, or an assumed role.

## Scenarios

### `investigate_compromised_credential`

Given a suspected-leaked access key, walks the canonical leaked-credential
attack chain:

1. **identify_principal** — whose key is it, last used when/where?
2. **collect_activity** — every CloudTrail event attributed to the key.
3. **source_analysis** — distinct source IPs / user agents (fan-out signal).
4. **persistence_check** — new users / keys / login profiles created.
5. **privilege_escalation** — policy attachments and permission grants.
6. **lateral_movement** — AssumeRole / federation / session-token use.

Returns a structured evidence bundle with per-finding severity.

### `baseline_account` (the "hunter")

Baselines an account from scratch when you have no specific lead, working
service-by-service:

1. **caller_identity** (STS) — who/what are we running as?
2. **account_posture** (IAM) — root MFA, root access keys, entity counts.
3. **collect_activity** (EC2 + CloudTrail) — enumerate the account's enabled
   regions (`ec2:DescribeRegions`), then sweep CloudTrail across all of them so
   a region pivot isn't missed (global events land in us-east-1).
4. **service_inventory** — which services are actually in use, derived from
   observed event sources rather than probing every API.
5. **root_activity** — root-identity use (console login high, root changes
   critical), plus `sts:AssumeRoot` (critical) and failed root console logins
   (high — a root password-spraying signal).
6. **source_profile** — external source-IP footprint and recon signals.
7. **endpoint_anomaly** — calls from non-standard API endpoints (event sources
   outside `<service>.amazonaws.com`).
8. **anomaly_profile** — denied/unauthorized-call profile and top actors.

> Detection references: Elastic Security Labs (AWS STS AssumeRoot) and Datadog
> Security Labs (non-production endpoints; root password-spraying).

### `detect_foothold`

Detects how an attacker is maintaining access on the account, IAM-focused, over
the us-east-1 global event stream:

1. **caller_identity** (STS) — operating account/principal.
2. **collect_activity** (CloudTrail) — management-event history.
3. **new_principals** — new IAM users/roles created.
4. **credential_implants** — new access keys / login profiles (console access).
5. **privilege_grants** — policy attachments (AdministratorAccess → critical).
6. **trust_and_federation** — role trust-policy edits, `GetFederationToken`.
7. **lambda_backdoor** — IAM writes driven from Lambda (`exec-env/AWS_Lambda`).
8. **identity_center** — SSO config changes / MFA weakening.
9. **control_tampering** — CloudTrail (`StopLogging`/`DeleteTrail`) and
   Organizations trusted-access tampering.

> Detection reference: Datadog Security Labs, "Tales from the cloud trenches:
> the attacker doth persist too much."

### `investigate_imds_exposure`

Investigates instance-metadata (IMDS) exposure and theft of EC2 instance-role
credentials — the surface abused by recent AI/agentic campaigns. Multi-region,
deterministic (hard conditions, no scoring):

1. **caller_identity** (STS) — operating account/principal.
2. **imds_posture** (EC2 `DescribeInstances`) — instances allowing IMDSv1
   (`HttpTokens=optional`) or a metadata hop limit ≥ 2 (reachable by
   containers / SSRF even under IMDSv2).
3. **collect_activity** (CloudTrail) — management-event history.
4. **instance_credential_use** — an EC2 instance-role session carries the
   instance ID as its session name, so each call's source IP is compared
   against that instance's own IPs (from `DescribeInstances`); credentials
   used from a non-instance IP are flagged (NAT-egress caveat noted).
5. **anonymous_access** — unauthenticated (anonymous) requests, a recon
   pattern seen before any credential is used.

> Sourcing: IMDS posture rules from the AWS EC2 metadata-options docs; the
> off-box-credential and anonymous-recon signals from the ARTEX writeup's
> hunting guidance (the ARTEX article itself contains no IMDS specifics).

### `recommend_containment`

Turns the evidence bundle from any scenario above into recommended containment
steps — **advisory only**. It makes no AWS calls and executes nothing; the
server never mutates an account. For each non-info finding it emits an ordered
set of actions with the exact AWS CLI a responder would run, whether the action
is reversible, and a caution where one applies. The mapping is deterministic (a
fixed registry keyed on scenario + finding), and recommendations prefer the
least-destructive effective option (e.g. deactivate a key rather than delete
it) and preserve evidence. Known identifiers (access key, instance, account)
are filled into the CLI; unknown ones are left as explicit `<PLACEHOLDER>`s.

## Install

```bash
pip install -e .
```

## AWS permissions

Attach the least-privilege policy in [`policies/`](policies/README.md). All
permissions are read-only and documented per scenario.

## Run

```bash
aws-ir-mcp
```

The server speaks MCP over stdio. Example client config:

```json
{
  "mcpServers": {
    "aws-ir": {
      "command": "aws-ir-mcp",
      "env": { "AWS_PROFILE": "ir-readonly", "AWS_REGION": "us-east-1" }
    }
  }
}
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

Tests are hermetic — no AWS credentials or network required.
