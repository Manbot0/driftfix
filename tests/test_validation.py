"""Executes the validation suite (``validation/``) in CI, hermetically.

The suite in ``validation/`` doubles as a standalone CLI
(``python -m validation.run_validation``); this wrapper runs the same samples
under pytest so a regression in a detection path fails the test run.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from validation import run_validation  # noqa: E402


def test_samples_are_present():
    assert run_validation.load_samples(), "no validation samples found"


@pytest.mark.parametrize(
    "sample", run_validation.load_samples(), ids=lambda s: s["name"]
)
def test_sample_matches_expected_findings(sample):
    failures = run_validation.check_sample(sample)
    assert not failures, "; ".join(failures)
