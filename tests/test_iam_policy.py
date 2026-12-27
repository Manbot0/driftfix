"""The shipped IAM policies must match the AWS calls the code makes. Hermetic.

Every AWS call is announced with ``record_call(service, operation, ...)`` before
it is issued, so those literals are the list of permissions the server needs.
This reads the source rather than running it.

Two policies, two postures:
  * ``readonly-iam-policy.json`` -- the read-only engine. Every action in it is
    read-only, and every read the code makes is granted by it.
  * ``executor-ssm-collect-policy.json`` -- the opt-in ``collect_ec2_host``
    executor. It adds exactly the permissions for the one deliberate exception
    (``ssm:SendCommand`` plus the read-only ``ssm:GetCommandInvocation``), and an
    operator attaches it only when they want host collection.
Together the two must grant every recorded call and nothing more, and the only
non-read-only action anywhere is one the guard's ``EXECUTABLE_OPERATIONS`` allows.
"""

import ast
import json
from pathlib import Path

from driftfix.readonly_guard import EXECUTABLE_OPERATIONS, is_read_only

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


def _actions(policy_file):
    policy = json.loads((ROOT / "policies" / policy_file).read_text(encoding="utf-8"))
    return {a for statement in policy["Statement"] for a in statement["Action"]}


def _readonly_actions():
    return _actions("readonly-iam-policy.json")


def _executor_actions():
    return _actions("executor-ssm-collect-policy.json")


def _all_actions():
    return _readonly_actions() | _executor_actions()


def test_policies_grant_every_call_the_code_makes():
    assert _recorded_calls() - _all_actions() == set()


def test_policies_grant_nothing_the_code_does_not_call():
    assert _all_actions() - _recorded_calls() == set()


def test_every_recorded_call_is_read_only_or_an_allowed_executable():
    # The read-only guard permits a recorded call only if it reads, or if it is
    # one of the explicitly executable operations run under a scoped grant.
    for call in _recorded_calls():
        op = call.split(":")[1]
        assert is_read_only(op) or op in EXECUTABLE_OPERATIONS, call


def test_readonly_policy_contains_only_read_only_actions():
    assert all(is_read_only(a.split(":")[1]) for a in _readonly_actions())


def test_readonly_policy_excludes_executable_operations():
    # The one mutating op must never leak into the read-only policy.
    assert not any(a.split(":")[1] in EXECUTABLE_OPERATIONS for a in _readonly_actions())


def test_executor_policy_is_only_executables_plus_their_readonly_results():
    # The executor policy may grant an EXECUTABLE_OPERATIONS op (SendCommand) and
    # the read-only call used to fetch its result (GetCommandInvocation) -- nothing
    # that is neither.
    for action in _executor_actions():
        op = action.split(":")[1]
        assert op in EXECUTABLE_OPERATIONS or is_read_only(op), action
    # And it must actually carry the one executable op, or it is pointless.
    assert any(a.split(":")[1] in EXECUTABLE_OPERATIONS for a in _executor_actions())
