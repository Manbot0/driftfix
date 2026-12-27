# Design: a query backend past the LookupEvents 2,000-event cap

Status: **proposed / scoping** (not built). This document scopes an optional
large-scale event source — Amazon Athena over CloudTrail logs in S3, with
CloudTrail Lake as a secondary option — that lets an investigation reach beyond
the bounded `LookupEvents` sweep. It records the design tensions (read-only
guard, determinism, cost, honesty) and a phased plan. No code changes ship with
this document.

All AWS API facts below were checked against the official API / IAM references
on 2026-12-27; the unverified points are called out in "Open questions".

## 1. Why

Today every scenario collects events with CloudTrail `LookupEvents`
(`cloudtrail.py`). That API is deliberately bounded and has hard documented
limits:

- **90-day** management-event history only (CloudTrail API Reference,
  `LookupEvents`).
- **50 results per page**, and **2 requests/second per account per Region**
  (same reference). A wide multi-Region sweep is therefore slow.
- No server-side filtering beyond a single `LookupAttributes` key, and **no
  SQL / aggregation**.

On top of that the engine caps a sweep at `MAX_EVENTS = 2000` and `MAX_PAGES =
20` per Region (`cloudtrail.py`) so a single investigation cannot run unbounded.
That cap is **our own design choice**, not an AWS limit — but combined with the
90-day window it means a large or older incident is only ever partially sampled.
The engine is honest about this (`collect_management_events` surfaces
`truncated` / `regions_skipped` / `budget_exhausted`), but honesty about a
partial view is not the same as being able to see the whole thing.

A query backend addresses the cases LookupEvents cannot:

- incidents older than 90 days (data events and management events retained in S3
  or a Lake event data store);
- "needle" queries across millions of events (one `errorCode`, one principal,
  one source IP) that a bounded page-walk would miss;
- aggregation the scenarios currently do in Python over a truncated sample
  (counts, first-seen, per-principal rollups) pushed down to SQL over the full
  history.

## 2. What (the two backends)

### 2a. Amazon Athena over CloudTrail logs in S3 — the primary option

CloudTrail delivers logs to S3; an Athena table (CloudTrail even offers a
one-click table creation) makes them queryable with SQL. Async model, confirmed
from the Athena API Reference:

1. `athena:StartQueryExecution(QueryString, WorkGroup | ResultConfiguration)` →
   returns `QueryExecutionId` only (asynchronous).
2. `athena:GetQueryExecution(QueryExecutionId)` → poll `Status.State` until
   `SUCCEEDED | FAILED | CANCELLED`.
3. `athena:GetQueryResults(QueryExecutionId, MaxResults<=1000, NextToken)` →
   `ResultSet` with `ResultSetMetadata.ColumnInfo` (column names!) and
   `Rows[].Data[].VarCharValue`, paginated by `NextToken`.
4. `athena:StopQueryExecution(QueryExecutionId)` to cancel.

Results also land as a file in the workgroup's S3 output location; reading them
needs `s3:GetObject` on that location.

Forward-looking because it is **not** subject to the CloudTrail Lake customer
closure (below), and most orgs already have a CloudTrail→S3 trail.

### 2b. CloudTrail Lake — secondary, existing customers only

> **Closure:** the CloudTrail `StartQuery` / `GetQueryResults` reference pages
> and the Lake user guide state Lake "will no longer be open to new customers
> starting May 31, 2026." So the backend must **not** assume Lake is available;
> it is only usable where an event data store already exists.

Async model, confirmed from the CloudTrail API Reference:

1. `cloudtrail:StartQuery(QueryStatement)` → `QueryId` (async; no rows).
   `MaxConcurrentQueriesException` caps concurrency at 10.
2. `cloudtrail:DescribeQuery(QueryId)` → `QueryStatus`
   (`QUEUED|RUNNING|FINISHED|FAILED|CANCELLED|TIMED_OUT`) plus `QueryStatistics`
   (`BytesScanned`, `EventsMatched`, `EventsScanned`).
3. `cloudtrail:GetQueryResults(QueryId, MaxQueryResults<=1000, NextToken)` →
   `QueryResultRows` (array of arrays of string→string maps; **no column
   metadata** — unlike Athena), paginated.
4. `cloudtrail:CancelQuery(QueryId)`.

Discovery: `cloudtrail:ListEventDataStores` / `GetEventDataStore` (confirmed as
IAM action names; API shapes not fetched).

## 3. The hard part: this does not fit the read-only guard

`readonly_guard.py` is a botocore `before-call` **allow-list** keyed on the
operation-name prefix (`Describe/Get/List/Lookup/...`). Both query-start
operations are classified **Write** by AWS IAM, confirmed from the service
authorization reference:

- `cloudtrail:StartQuery` → access level **Write**.
- `athena:StartQueryExecution` → access level **Write**.

So `StartQuery` and `StartQueryExecution` **would be refused** by the guard, by
design. They are not mutations of security posture — they run a read-only SQL
query — but they are not read-only *verbs* either, and they do have side
effects worth respecting: Athena writes results + metadata to an S3 output
location, and both **cost money** (section 4).

This is the same shape as the SSM host-collection executor (`ssm_executor.py`),
which the project already sanctions as its one non-read-only path. The design
reuses that exact pattern rather than weakening the guard:

- A **closed allow-list** of query operations, analogous to
  `EXECUTABLE_OPERATIONS`, e.g.
  `QUERYABLE_OPERATIONS = {"StartQuery", "StartQueryExecution",
  "StopQueryExecution", "CancelQuery"}` (the `Get*/Describe*/List*` polling and
  result calls already pass the read-only guard unchanged).
- A **scoped grant** context manager, analogous to `permit_execution(...)`,
  wrapping only the start/stop call and validated against the closed list at
  grant time; the `ContextVar` resets in `finally`.
- The guard stays an allow-list: a non-read-only op passes **only** if it is in
  the closed query list **and** inside an active grant.

`CLAUDE.md` already documents the SSM executor as "the one sanctioned
exception"; adding a query backend means updating that non-negotiable to name a
**second** sanctioned, opt-in exception under the same rules — not loosening the
rule. That edit is part of the build, not assumed here.

Least privilege: the query permissions go in their **own** policy file (e.g.
`policies/query-backend-athena-policy.json`), never in
`policies/readonly-iam-policy.json`, matching the executor precedent. Required
actions (confirmed from IAM references): `athena:StartQueryExecution`,
`athena:GetQueryExecution`, `athena:GetQueryResults`, `athena:StopQueryExecution`,
`athena:GetWorkGroup`, `s3:GetObject` (results location) **and** `s3:PutObject`
(Athena must write results there), plus Glue catalog reads
(`glue:GetTable`/`GetDatabase` — exact set to confirm). For Lake:
`cloudtrail:StartQuery`, `DescribeQuery`, `GetQueryResults`, `CancelQuery`,
`ListEventDataStores`, `GetEventDataStore`.

## 4. Cost — a first-class concern, not a footnote

Unlike `LookupEvents`, queries are billed:

- **CloudTrail Lake**: "you pay based upon the amount of data scanned"
  (compressed/optimized); the docs advise bounding every query with a start/end
  `eventTime`. Event data stores also carry separate ingestion + retention
  charges.
- **Athena**: billed per data scanned (the Athena *pricing* page is outside
  `docs.aws.amazon.com` and was not fetched — **confirm before quoting**).

So the backend must be **cost-bounded by construction**:

- Every generated query carries an explicit time-window predicate (the
  investigation's `lookback`/incident window), partition-pruned where the table
  is partitioned by date/region.
- An explicit `LIMIT` on row count, and `ORDER BY eventtime` for determinism
  (section 5).
- A **bytes-scanned ceiling**: for Athena, set the workgroup
  `BytesScannedCutoffPerQuery` (or refuse if the configured workgroup lacks a
  cutoff); for Lake, read `QueryStatistics.BytesScanned` from `DescribeQuery` and
  record it in the bundle. Surface scanned bytes in the evidence so the operator
  sees the cost of each query.
- The whole backend is **opt-in and confirmed**, like `collect_ec2_host`
  (`confirm=True`), because it both costs money and uses a Write-classified
  action. Default remains `LookupEvents`.

## 5. Determinism and the parser boundary

The project is deterministic (same inputs → same findings). SQL makes that a
design constraint, not a given:

- Result ordering is **undefined without `ORDER BY`**. Every generated query
  ends `ORDER BY eventtime, eventid` so repeated runs yield identical ordering.
- Query results are **eventually consistent** with log delivery (S3 delivery lag
  for Athena; ingestion lag for Lake). The backend states the window it actually
  covered, the same way the LookupEvents path surfaces truncation.
- Rows must map back to the existing `ParsedEvent` shape so every scenario works
  unchanged. Athena gives column metadata (`ColumnInfo`) — map columns to
  `ParsedEvent` fields. Lake gives **string→string maps with no column names** —
  the mapper keys on the map's own keys. A single `rows_to_parsed_events()`
  adapter isolates this so scenarios never see SQL.

## 6. Shape: a pluggable event source, default unchanged

Introduce an `EventSource` seam so collection is swappable without touching
scenario logic:

- `LookupEventsSource` — today's behaviour, the **default**, free, bounded,
  90-day.
- `AthenaSource` / `CloudTrailLakeSource` — opt-in, cost-bounded, wider.

`collect_management_events(ctx, ...)` selects the source from params
(default = LookupEvents). Scenarios keep calling the same collection helper and
keep reasoning over `list[ParsedEvent]`; only the source changes. Transparency
is preserved: every query-backend call (`StartQuery*`, `Describe*/Get*` polls)
goes through `ctx.record_call(...)` before it is issued, so the audit trail
shows the exact SQL, the query id, and the bytes scanned.

## 7. Non-goals

- Not a replacement for `LookupEvents` — it is an opt-in widening for the cases
  the bounded sweep cannot cover. The default path stays free and read-only.
- No new mutating capability beyond running a query (no table/partition/event-
  data-store creation — those are operator setup steps, done outside this tool).
- No ML/behavioural scoring here; that lives in the sibling engines.

## 8. Phased plan

1. **Guard + grant**: add the closed `QUERYABLE_OPERATIONS` list and a
   `permit_query(...)` scoped grant to `readonly_guard.py`, mirroring
   `permit_execution`; update the `CLAUDE.md` non-negotiable to name the second
   sanctioned exception; add guard tests (refused without grant, allowed inside,
   reset on raise, cannot grant outside the list).
2. **AthenaSource**: start/poll/paginate + `rows_to_parsed_events()`; workgroup
   bytes-scanned cutoff; time-window + LIMIT + ORDER BY in generated SQL;
   opt-in + confirm; separate policy file; hermetic fake-Athena tests.
3. **EventSource seam**: route `collect_management_events` through the selected
   source; keep LookupEvents the default; validation samples that replay recorded
   Athena `ResultSet` fixtures through the adapter.
4. **CloudTrailLakeSource** (optional, existing-customer only): same seam, with
   the Lake async calls and the string-map row mapper; guard the closure.

## Open questions (confirm before building)

- **Athena pricing** specifics and any per-query minimum — the pricing page is
  off `docs.aws.amazon.com`; confirm from the official pricing page.
- Whether Athena `ResultConfiguration.OutputLocation` is mandatory or always
  supplied by the workgroup (the API page marks it "Required: No").
- Exact Glue catalog action set Athena needs for the CloudTrail table
  (`glue:GetTable`/`GetDatabase`/`GetPartitions`).
- CloudTrail Lake `ListEventDataStores` / `GetEventDataStore` / `ListQueries`
  request/response shapes (confirmed as IAM names only).
- The CloudTrail-logs Athena table schema / partition projection to target
  (one-click creation vs. a managed table), which fixes the SQL column mapping.
