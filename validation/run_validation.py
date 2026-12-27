"""Run the scenario validation suite against recorded sample logs.

Usage (from the repo root, after ``pip install -e .``):

    python -m validation.run_validation

Each JSON file in ``validation/samples/`` describes one scenario run: the
recorded AWS responses and CloudTrail events to replay, and the findings the
engine is expected to produce. The runner executes every sample through the
real scenario code (no network, no credentials) and reports any mismatch. It
exits non-zero if any sample fails, so it drops straight into CI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

try:  # works whether run as a module or a plain script
    from .replay import ReplaySession
except ImportError:  # pragma: no cover - script invocation
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from replay import ReplaySession

from driftfix.scenarios import (
    compromised_credential,
    foothold,
    guardduty_signatures,
    imds,
    service_playbook,
)

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"


def _dispatch(sample: dict, session: ReplaySession):
    """Run the scenario a sample names and return its evidence bundle."""
    name = sample["scenario"]
    p = sample.get("params", {})
    if name == "compromised_credential":
        return compromised_credential.run(
            session,
            p["access_key_id"],
            p.get("lookback_days", 14),
            p.get("region"),
            p.get("regions"),
            p.get("allowlist"),
        )
    if name == "guardduty_signatures":
        return guardduty_signatures.run(
            session,
            p.get("lookback_days", 14),
            p.get("region"),
            p.get("regions"),
            p.get("compute_roles"),
            p.get("allowlist"),
        )
    if name == "foothold":
        return foothold.run(
            session,
            p.get("lookback_days", 14),
            p.get("region"),
            p.get("allowlist"),
        )
    if name == "imds":
        return imds.run(
            session,
            p.get("lookback_days", 14),
            p.get("region"),
            p.get("regions"),
        )
    if name == "service_playbook":
        return service_playbook.run(
            session,
            p["service"],
            p.get("lookback_days", 14),
            p.get("region"),
            p.get("regions"),
            p.get("check_coverage", False),
            p.get("allowlist"),
        )
    raise ValueError(f"validation: unknown scenario {name!r}")


def check_sample(sample: dict) -> list[str]:
    """Run one sample and return a list of human-readable failures (empty = pass)."""
    session = ReplaySession(
        responses=sample.get("responses"),
        events_by_region=sample.get("events_by_region"),
        region=(sample.get("params", {}).get("region") or "us-east-1"),
    )
    bundle = _dispatch(sample, session).to_dict()
    expect = sample.get("expect", {})
    failures: list[str] = []

    want_sev = expect.get("highest_severity")
    if want_sev and bundle["highest_severity"] != want_sev:
        failures.append(
            f"highest_severity: expected {want_sev}, got {bundle['highest_severity']}"
        )

    got = {f["step"]: f["severity"] for f in bundle["findings"]}
    for step, sev in expect.get("findings", {}).items():
        if got.get(step) != sev:
            failures.append(f"{step}: expected {sev}, got {got.get(step)}")

    if expect.get("no_errors", True) and bundle["errors"]:
        failures.append(f"unexpected step errors: {bundle['errors']}")

    return failures


def load_samples() -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(SAMPLES_DIR.glob("*.json"))]


def main() -> int:
    samples = load_samples()
    failed = 0
    for sample in samples:
        failures = check_sample(sample)
        status = "PASS" if not failures else "FAIL"
        print(f"[{status}] {sample['name']}: {sample.get('description', '')}")
        for line in failures:
            print(f"         - {line}")
        failed += bool(failures)
    print(f"\n{len(samples) - failed}/{len(samples)} samples passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
