# Service-playbook spec schema

**Version: 1.0 — locked 2026-12-26.** This is a stable contract. The library
scales by *adding* spec files against this schema, not by changing it.

Stability guarantees for v1.0:

- Field names and meanings do not change.
- New capability is added only as **backward-compatible optional fields**, so
  every existing spec stays valid.
- Any breaking change bumps the major version (2.0) and is called out here.

A spec may declare `"schema_version": "1.0"` at the top level (optional). When
present it must equal the locked version; when omitted, v1.0 is assumed.

Each file in this directory is one AWS service's incident-response playbook,
expressed as **structured data** so the engine stays generic and every spec is
machine-validatable and testable. One file per service: `<service>.json`, where
`<service>` matches the top-level `service` field.

Detection is **behavioural and IOC-independent**: a scenario is defined by the
family of AWS API actions (CloudTrail `eventName`s) that make it up, never by IP
addresses, user agents, or other transient indicators. Matching is deterministic
— the same events always produce the same findings.

## Top-level object

| Field | Type | Req | Notes |
|---|---|---|---|
| `schema_version` | string | no | If present, must equal the locked version (`1.0`). Omitted = assume `1.0`. |
| `service` | string | yes | Lowercase service key; must equal the filename stem. |
| `event_source` | string | yes | CloudTrail `eventSource`, e.g. `iam.amazonaws.com`. |
| `display_name` | string | yes | Human name of the service. |
| `description` | string | yes | One line on the service's IR relevance. |
| `scenarios` | array | yes | One or more scenario objects (see below). |

## Scenario object

| Field | Type | Req | Notes |
|---|---|---|---|
| `id` | string | yes | Unique within the spec; becomes the finding `step`. |
| `title` | string | yes | Short human title. |
| `kind` | enum | yes | `common` \| `hypothetical` \| `anomaly`. |
| `severity` | enum | yes | `critical` \| `high` \| `medium` \| `low` \| `info`. |
| `log_source` | enum | no | `management` (default) \| `data`. `data` scenarios need data-event logging (e.g. S3 object-level); absence of matches may mean logging is off, not absence of activity. |
| `rationale` | string | yes | The behaviour being detected and why it matters. |
| `hunt` | object | yes | How to match events (see below). |
| `references` | array | no | URLs / doc references. |
| `containment` | array | yes | One or more containment actions (see below). |

### `hunt` object

| Field | Type | Req | Notes |
|---|---|---|---|
| `actions` | array of string | yes | Exact CloudTrail `eventName`s in the behavioural family. |
| `prefixes` | array of string | no | Event-name prefixes to also match (e.g. `Authorize`). |
| `mode` | enum | no | `any` (default): scenario fires if **any** listed action/prefix is seen. `all`: fires only if **every** `actions` entry appears at least once (combination/sequence). |

A single event matches when its `eventName` is in `actions` **or** starts with
any entry in `prefixes`. In `all` mode the scenario fires only when each
`actions` entry is present among the matched events.

### `containment` action object

Mirrors the containment operator's action shape, so spec-driven findings flow
through `recommend_containment` unchanged.

| Field | Type | Req | Notes |
|---|---|---|---|
| `action` | string | yes | What to do. |
| `why` | string | yes | Why it contains the behaviour. |
| `cli` | string | yes | Exact AWS CLI; use `<PLACEHOLDER>` for responder-supplied IDs. |
| `reversible` | bool | yes | Whether the action can be undone. |
| `caution` | string | no | Risk / evidence-preservation note. |

Recommendations should prefer the least-destructive effective option and
preserve evidence (deactivate over delete, snapshot before stop/terminate).

## Invariants (enforced by `validate_spec`)

- All required fields present and correctly typed.
- `service` equals the filename stem.
- `kind`, `severity`, `log_source`, `hunt.mode` within their enums.
- Scenario `id`s unique; `hunt.actions` non-empty; `containment` non-empty.
