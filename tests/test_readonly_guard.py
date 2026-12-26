"""Tests for the read-only guard -- the safety core of the server."""

import pytest

from aws_ir_mcp.readonly_guard import (
    ReadOnlyViolation,
    _before_call,
    is_read_only,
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
