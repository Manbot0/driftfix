# Architecture

This document describes where the project is today and the target architecture:
**three focused MCP servers behind one thin orchestrator agent.** It is a design
reference, not a changelog — it should stay true as the pieces land.

## Principles (unchanged across every layer)

- **Read-only by construction.** Mutation is blocked at the botocore layer, not
  by a denylist. Every layer inherits this guard.
- **Deterministic.** The agent selects a scenario; it does not decide the next
  API call. The same events always produce the same findings — hard set/prefix
  matching, no scoring or thresholds.
- **Behavioural, IOC-independent.** Detections key on families of API actions /
  behaviours that are stable over time, never on IPs, user agents, or other
  transient indicators.
- **Transparent.** Every call is recorded (service, operation, params, purpose)
  before it is issued, and surfaces in the evidence bundle's audit trail.
- **Honest about coverage.** A quiet result is only meaningful if the relevant
  log was on and is *readable by that engine*. Each layer states what it cannot
  see rather than implying all-clear.
- **Least privilege.** Each server ships its own minimal read-only IAM policy.

## Why three servers, not one

The split is drawn along **log backends**, because that is the real constraint —
each backend needs a different collection mechanism, IAM surface, and cost model.
Collapsing them into one mega-server would blur those boundaries and force the
widest-possible IAM policy on every call.

```
                          ┌──────────────────────────────┐
                          │     Thin orchestrator agent    │
                          │  (one read-only boto3 session) │
                          │  route → merge → correlate →   │
                          │         export                 │
                          └───────────────┬────────────────┘
                 ┌──────────────────────── │ ───────────────────────┐
                 ▼                          ▼                         ▼
   ┌───────────────────────┐  ┌───────────────────────┐  ┌────────────────────────┐
   │  deadreckon (this repo)│  │  data-event / CW       │  │  make-shift GuardDuty   │
   │  CloudTrail MANAGEMENT  │  │  query-backend         │  │  detection layer        │
   │  events via LookupEvents│  │  (planned)             │  │  (planned)              │
   ├───────────────────────┤  ├───────────────────────┤  ├────────────────────────┤
   │ • per-service playbooks │  │ • reads trail's S3      │  │ • impossible travel     │
   │   (spec library)        │  │   data-event destination│  │ • new-region / new-ASN  │
   │ • scenario tools        │  │ • CloudWatch Logs       │  │   sign-in               │
   │ • logging-coverage      │  │   Insights (EKS audit/  │  │ • credential-use        │
   │   discovery             │  │   authenticator, …)     │  │   anomalies             │
   │ • containment operator  │  │ • S3/RDS Data API/SNS/  │  │ • all deterministic,    │
   │                         │  │   AgentCore/Mantle      │  │   no ML                 │
   │                         │  │   invoke data events    │  │                         │
   └───────────────────────┘  └───────────────────────┘  └────────────────────────┘
```

### 1. `deadreckon` — CloudTrail management-event engine (this repo, live)

- **Collection:** CloudTrail `LookupEvents` (90-day, multi-region sweep).
- **Hard limit:** `LookupEvents` returns **management events only**. Data events
  are never returned by it, enabled or not.
- **Contents:** the spec-driven per-service playbook library, the hand-built
  scenario tools (compromised credential, foothold, IMDS, account baseline), the
  logging-coverage discovery step, and the advisory containment operator.
- **Coverage honesty:** data-plane scenarios are catalogued here (`log_source:
  data`) with full containment, but coverage reports them as *needs data-event
  backend* — they are owned at runtime by server 2.

### 2. Data-event / CloudWatch query-backend (planned, separate repo)

The home for everything `LookupEvents` structurally cannot see:

- **CloudTrail data events** read from the **trail's S3 destination** (Athena /
  CloudTrail Lake / `SELECT`-only): S3 object access, RDS Data API
  (`AWS::RDS::DBCluster`), SNS `Publish` (`AWS::SNS::Topic`), AgentCore
  `InvokeAgentRuntime` / Gateway / WebSearch, and **Bedrock Mantle**
  `CreateInference` (event source `bedrock-mantle.amazonaws.com` — missed by any
  `bedrock.amazonaws.com` detection).
- **CloudWatch Logs** sources that are not CloudTrail at all: EKS control-plane
  logs (`api | audit | authenticator | controllerManager | scheduler`).
- **Guard:** query backends are read-only by a `SELECT`-only guard, mirroring the
  botocore guard here.
- **Why separate:** different collection (query a log store vs. an API), a
  different IAM surface (Athena/Glue/S3 read, CloudWatch Logs read), and a
  different cost model (data events and log scanning are billed).

### 3. Make-shift GuardDuty — deterministic detection layer (planned, separate repo)

Deterministic behavioural anomaly detection over sign-in / credential-use
activity, without GuardDuty enabled and without ML:

- impossible travel, new-region / new-ASN sign-in, credential-use anomalies.
- Fixed rules and thresholds expressed as data, same determinism contract.

## The thin orchestrator agent

One small agent is the "single thing that hooks it all together" for the user:

1. **One read-only session.** Owns a single guarded boto3 session and passes
   scoped credentials to each server — one least-privilege identity, not three
   sets of keys.
2. **Route.** Maps a request (a service, an incident type, "sweep everything") to
   the server(s) that can answer it.
3. **Merge.** Combines each server's `EvidenceBundle` into one timeline and one
   containment set.
4. **Correlate.** Links findings that share an actor / principal / resource
   across servers into a single incident (e.g. a management-event IAM change here
   + a data-event S3 read from server 2 + an impossible-travel sign-in from
   server 3 = one story).
5. **Export.** Emits a JSON / Markdown incident timeline for handoff.

The orchestrator stays *thin*: no detection logic of its own, so the per-engine
boundaries and determinism are preserved.

## What to add beyond the three servers

- **Shared evidence/schema package.** A small library all three servers depend on
  so they speak one `Finding` / `EvidenceBundle` / coverage shape. Today's
  `evidence.py` is the seed; it should be extracted so correlation and export are
  trivial and every server stays consistent.
- **Correlation keys.** A documented set of join keys (principalId, accessKeyId,
  sourceIPAddress where present, resource ARN, time window) so the orchestrator's
  correlation is itself deterministic.
- **Export format.** A stable JSON timeline plus a readable Markdown report, so an
  incident can be handed to a human or another tool.
- **Per-scenario data-resource type (optional, backward-compatible).** When
  server 2 exists, an optional scenario field naming the exact data-event
  resource type (e.g. `AWS::BedrockAgentCore::Gateway`) lets coverage and the
  query-backend target precisely. Added as an optional field so the v1.0 spec
  schema stays intact.

## Public-readiness gate

Before going public, every layer must clear:

1. **Coverage** — the spec library spans the services that matter, and coverage
   discovery reports blind spots honestly.
2. **Live validation** — detections confirmed against real CloudTrail / data-event
   / CloudWatch logs, and every action name confirmed against a live log sample
   (not just docs).
3. **Clean-room pass** — no secrets, and no identifying metadata anywhere in code,
   history, or commit authorship.
