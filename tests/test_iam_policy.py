"""The shipped IAM policy must match the AWS calls the code makes. Hermetic.

Every AWS call is announced with ``record_call(service, operation, ...)`` before
it is issued, so those literals are the list of permissions the server needs.
This reads the source rather than running it.
"""

import ast
import json
from pathlib import Path

from driftfix.readonly_guard import is_read_only

ROOT = Path(__file__).resolve().parents[1]


def _recorded_calls():
    calls = set()
    for path in (ROOT / "src" / "driftfix").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "attr", None) == "record_call"):
                continue
            service, operation = node.args[0], node.args[1]
            assert isinstance(service, ast.Constant) and isinstance(operation, ast.Constant), (
                f"{path.name}:{node.lineno}: service and operation must be literals")
            calls.add(f"{service.value}:{operation.value}")
    return calls


def _policy_actions():
    policy = json.loads(
        (ROOT / "policies" / "readonly-iam-policy.json").read_text(encoding="utf-8"))
    return {a for statement in policy["Statement"] for a in statement["Action"]}


def test_policy_grants_every_call_the_code_makes():
    assert _recorded_calls() - _policy_actions() == set()


def test_every_recorded_call_passes_the_read_only_guard():
    assert all(is_read_only(c.split(":")[1]) for c in _recorded_calls())


def test_policy_contains_only_read_only_actions():
    assert all(is_read_only(a.split(":")[1]) for a in _policy_actions())


def test_policy_grants_nothing_the_code_does_not_call():
    assert _policy_actions() - _recorded_calls() == set()
