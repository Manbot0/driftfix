"""Tests for the read-only guard -- the safety core of the server."""

import pytest

from driftfix.readonly_guard import (
    EXECUTABLE_OPERATIONS,
    ReadOnlyViolation,
    _EXECUTION_GRANT,
    _before_call,
    is_read_only,
    permit_execution,
    register_read_only_guard,
)


class _Model:
    def __init__(self, name):
        self.name = name


READ_ONLY_OPS = [
    "DescribeInstances",
    "GetAccessKeyLastUsed",
    "ListAccessKeys",
    "LookupEvents",
    "ListAttachedUserPolicies",
    "GetBucketPolicy",
    "GetBucketAcl",
    "BatchGetTraces",
    "HeadObject",
    "ListUsers",
]

MUTATING_OPS = [
    "CreateUser",
    "DeleteUser",
    "CreateAccessKey",
    "PutUserPolicy",
    "AttachUserPolicy",
    "UpdateAssumeRolePolicy",
    "RunInstances",
    "TerminateInstances",
    "PutObject",
    "DeleteObject",
    "AssumeRole",
    "AuthorizeSecurityGroupIngress",
    "ModifyInstanceAttribute",
]


@pytest.mark.parametrize("op", READ_ONLY_OPS)
def test_read_only_ops_allowed(op):
    assert is_read_only(op) is True


@pytest.mark.parametrize("op", MUTATING_OPS)
def test_mutating_ops_blocked(op):
    assert is_read_only(op) is False


def test_empty_operation_is_not_read_only():
    assert is_read_only("") is False


def test_before_call_passes_read_only():
    # Should not raise for a read-only operation.
    _before_call(model=_Model("LookupEvents"), params={})


@pytest.mark.parametrize("op", MUTATING_OPS)
def test_before_call_blocks_mutations(op):
    with pytest.raises(ReadOnlyViolation):
        _before_call(model=_Model(op), params={})


def test_guard_registered_on_real_client_blocks_mutation():
    """Integration: a real boto3 client with the guard refuses a mutation
    before any network call. Skips cleanly if boto3 is unavailable."""
    boto3 = pytest.importorskip("boto3")
    client = boto3.client(
        "iam",
        aws_access_key_id="AKIAFAKE",
        aws_secret_access_key="fake",
        region_name="us-east-1",
    )
    register_read_only_guard(client)
    with pytest.raises(ReadOnlyViolation):
        client.delete_user(UserName="anyone")


# --- scoped execution grants (the one deliberate, opt-in exception) --------


def test_send_command_is_refused_without_a_grant():
    assert is_read_only("SendCommand") is False
    with pytest.raises(ReadOnlyViolation):
        _before_call(model=_Model("SendCommand"), params={})


def test_send_command_passes_inside_its_grant():
    # Inside a permit_execution grant the executable op is allowed; nothing else is.
    with permit_execution("SendCommand"):
        _before_call(model=_Model("SendCommand"), params={})  # does not raise
        with pytest.raises(ReadOnlyViolation):
            _before_call(model=_Model("TerminateInstances"), params={})


def test_grant_does_not_leak_after_the_block():
    with permit_execution("SendCommand"):
        pass
    assert _EXECUTION_GRANT.get() == frozenset()
    with pytest.raises(ReadOnlyViolation):
        _before_call(model=_Model("SendCommand"), params={})


def test_grant_is_reset_even_if_the_block_raises():
    with pytest.raises(RuntimeError):
        with permit_execution("SendCommand"):
            raise RuntimeError("boom")
    assert _EXECUTION_GRANT.get() == frozenset()


def test_cannot_grant_an_operation_outside_the_executable_allowlist():
    # A grant can never widen the closed set of executable operations.
    assert "TerminateInstances" not in EXECUTABLE_OPERATIONS
    with pytest.raises(ReadOnlyViolation):
        with permit_execution("TerminateInstances"):
            pass


def test_read_only_ops_still_pass_inside_a_grant():
    with permit_execution("SendCommand"):
        _before_call(model=_Model("LookupEvents"), params={})
        _before_call(model=_Model("GetCommandInvocation"), params={})
