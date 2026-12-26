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

> More scenarios are on the roadmap, including a `hunter` account-baseline that
> enumerates services in use and profiles activity to surface deviations.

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
