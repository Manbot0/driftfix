# Validation suite

Reproducible, hermetic validation of the detection paths. Each sample in
[`samples/`](samples) describes one scenario run — the AWS responses and
CloudTrail events to replay, and the findings the engine is expected to
produce — and the runner executes it through the **real** scenario code (the
same `run()` the MCP tools call), with no network and no credentials.

```bash
pip install -e .
python -m validation.run_validation      # prints a PASS/FAIL table, exits non-zero on any failure
```

It also runs under pytest (`tests/test_validation.py`), so a regression in a
detection path fails CI.

The samples cover all four behavioural scenarios — `compromised_credential`,
`foothold`, `imds`, `guardduty_signatures` — with success chains, an
incident-shaped case per scenario (IAM persistence, Lambda backdoor + log
tamper, SSRF-to-IMDS credential theft, public-S3 exposure), and outcome controls
where every call is `AccessDenied` (proving denied attempts are downgraded, not
scored as a breach).

## What this is — and is not

This is **regression validation on representative CloudTrail records**: it
proves the playbooks turn a known set of events into the expected findings, and
keeps them from silently drifting. It is **not** a live pentest, and the sample
events are synthetic (well-formed, but authored here).

Validating against a real account is an operator step. Because every bundle
records its full audit trail (which read-only calls it made, with what
parameters), you can reproduce those calls against your own account, capture the
responses, and drop them into a new sample in the fixture shape below — then
this harness checks your real data deterministically.

## Sample format

```jsonc
{
  "name": "short-id",
  "description": "what this exercises",
  "scenario": "compromised_credential",      // compromised_credential | foothold | imds | guardduty_signatures
  "params": { "access_key_id": "AKIA…", "lookback_days": 14, "regions": ["us-east-1"] },
  "responses": {                              // keyed "service:boto_operation"
    "iam:get_access_key_last_used": { "...": "..." }
  },
  "events_by_region": {                       // compact CloudTrail events, per region
    "us-east-1": [
      { "name": "CreateAccessKey", "ip": "198.51.100.5", "time": "2026-12-21T02:01:00+00:00" },
      { "name": "StopLogging", "source": "cloudtrail.amazonaws.com", "time": "…" },
      { "name": "ConsoleLogin", "identity": { "type": "Root" }, "time": "…" }
    ]
  },
  "expect": {
    "highest_severity": "critical",
    "findings": { "persistence_check": "high", "privilege_escalation": "critical" }
  }
}
```

A fixture event is expanded into the real `CloudTrailEvent` blob by
`replay.to_raw_event`, so it flows through the production parser. Optional event
keys: `source` (eventSource), `error` (errorCode), `identity` (userIdentity),
`request_parameters`, `agent`, `username`, `region`, `id`.

`expect.findings` maps a finding's `step` to its expected `severity`; only the
listed steps are checked. `highest_severity` checks the bundle's worst finding.
By default a sample also fails if any step raised an error (set
`"no_errors": false` to allow it).
