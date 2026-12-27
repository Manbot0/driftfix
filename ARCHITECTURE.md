# Architecture

This document describes where the project is today and the target architecture:
**three focused MCP servers behind one thin orchestrator agent.** It is a design
reference, not a changelog — it should stay true as the pieces land.

The family:

| Repo | Role | Status |
|---|---|---|
| **`driftfix`** | CloudTrail management-event engine (playbooks + coverage + containment) | live (this repo) |
| **`driftfix-extended`** | Extended coverage — the logs you must *enable*: CloudTrail data events + CloudWatch Logs, queryable via Athena, CloudWatch Logs Insights, or local files | planned |
| **`driftfix-detection`** | Behavioural & stateful detection — GuardDuty-style and beyond (impossible travel, new-ASN sign-in, credential anomalies); thresholds/baselines allowed, still no ML | planned |

## Principles (unchanged across every layer)

- **Read-only by construction.** Mutation is blocked at the botocore layer, not
  by a denylist. Every layer inherits this guard.
- **Deterministic.** The agent selects a scenario; it does not decide the next
  API call. The same events always produce the same findings — hard set/prefix
  matching, no scoring or thresholds.
- **Behavioural, IOC-independent.** Detections key on families of API actions /
  behaviours that are stable over time, not on feeds of known-bad IPs or other
  transient indicators (a few checks also read source IP or user agent).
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
   │  driftfix (this repo)│  │  driftfix-extended    │  │  driftfix-detection  │
   │  CloudTrail MANAGEMENT  │  │  (planned)              │  │  (planned)              │
   │  events via LookupEvents│  │  logs you must ENABLE   │  │  behavioural detection │
   ├───────────────────────┤  ├───────────────────────┤  ├────────────────────────┤
   │ • per-service playbooks │  │ • CloudTrail data events│  │ • impossible travel     │
   │   (spec library)        │  │   + CloudWatch Logs     │  │ • new-region / new-ASN  │
   │ • scenario tools        │  │ • query via: Athena,    │  │   sign-in               │
   │ • logging-coverage      │  │   CW Logs Insights, or  │  │ • credential-use        │
   │   discovery             │  │   LOCAL FILES (offline) │  │   anomalies             │
   │ • containment operator  │  │ • S3/RDS/SNS/AgentCore/ │  │ • GuardDuty & beyond,   │
   │                         │  │   Mantle · EKS audit    │  │   no ML                 │
   └───────────────────────┘  └───────────────────────┘  └────────────────────────┘
```

### 1. `driftfix` — CloudTrail management-event engine (this repo, live)

- **Collection:** CloudTrail `LookupEvents` (90-day, multi-region sweep).
- **Hard limit:** `LookupEvents` returns **management events only**. Data events
  are never returned by it, enabled or not.
- **Contents:** the spec-driven per-service playbook library, the hand-built
  scenario tools (compromised credential, foothold, IMDS, account baseline,
  GuardDuty-equivalent signatures, SSM host reach), the
  logging-coverage discovery step, and the advisory containment operator.
- **Coverage honesty:** data-plane scenarios are catalogued here (`log_source:
  data`) with full containment, but coverage reports them as *needs data-event
  backend* — they are owned at runtime by `driftfix-extended`.

### 2. `driftfix-extended` — the logs you must enable (planned, separate repo)

The home for everything `LookupEvents` structurally cannot see — the sources that
only exist once you *turn them on*, which is exactly why a dedicated engine earns
its keep:

- **CloudTrail data events** (delivered to the trail's S3 destination): S3 object
  access, RDS Data API (`AWS::RDS::DBCluster`), SNS `Publish` (`AWS::SNS::Topic`),
  AgentCore `InvokeAgentRuntime` / Gateway / WebSearch, and **Bedrock Mantle**
  `CreateInference` (event source `bedrock-mantle.amazonaws.com` — missed by any
  `bedrock.amazonaws.com` detection).
- **CloudWatch Logs** sources that are not CloudTrail at all: EKS control-plane
  logs (`api | audit | authenticator | controllerManager | scheduler`).

**Three interchangeable query modes, same deterministic scenarios on top:**

- **a) Athena** — query CloudTrail data events in S3 (and CloudTrail Lake).
- **b) CloudWatch Logs Insights** — EKS control-plane logs and anything vended to
  CloudWatch.
- **c) Local files** — point it at exported log files on disk and run the same
  playbooks **offline**. This matters for real IR: logs are often pulled to a
  forensics box with no live credentials, and the detections still work air-gapped.

**Guard:** read-only by a `SELECT`-only guard, mirroring core's botocore guard.
**Why separate:** different collection (query a log store / read files vs. call an
API), a different IAM surface (Athena/Glue/S3 read, CloudWatch Logs read, or none
at all in local mode), and a different cost model (data events and log scanning
are billed).

### 3. `driftfix-detection` — behavioural & stateful detection, GuardDuty & beyond (planned, separate repo)

Behavioural & stateful anomaly detection over sign-in / credential-use
activity — what GuardDuty does and more — without GuardDuty enabled and without ML:

- impossible travel, new-region / new-ASN sign-in, credential-use anomalies.
- Fixed rules and thresholds expressed as data, same determinism contract: the
  same history always yields the same detections, with the reasoning shown.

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
   across servers into a single incident (e.g. a management-event IAM change from
   `driftfix` + a data-event S3 read from `driftfix-extended` + an
   impossible-travel sign-in from `driftfix-detection` = one story).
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
  `driftfix-extended` exists, an optional scenario field naming the exact data-event
  resource type (e.g. `AWS::BedrockAgentCore::Gateway`) lets coverage and the
  query-backend target precisely. Added as an optional field so the v1.0 spec
  schema stays intact.

## Public-readiness gate

Before going public, every layer must clear:

1. **Coverage** — the spec library spans the services that matter, and coverage
   discovery reports blind spots honestly.
2. **Validation** — a hermetic regression suite (`validation/`,
   `python -m validation.run_validation`, also run under pytest) confirms each
   detection path turns a known set of CloudTrail records into the expected
   findings, with positive and negative controls. Those records are
   representative, not a live pentest: confirming detections against a real
   account's logs (and every action name against a live log sample, not just
   docs) remains an operator step, which the suite's fixture format is built to
   accept.
3. **Clean-room pass** — no secrets, and no identifying metadata anywhere in code,
   history, or commit authorship.
