"""Tests for the shared behavioural signal matchers (family coverage)."""

import pytest

from deadreckon import signals


@pytest.mark.parametrize("name", [
    "AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML",
])
def test_role_assumption_family(name):
    assert signals.is_role_assumption(name)
    assert signals.is_trust_or_federation(name)


@pytest.mark.parametrize("name", ["GetFederationToken", "GetSessionToken"])
def test_federation_tokens(name):
    assert signals.is_federation_token(name)
    assert signals.is_trust_or_federation(name)


def test_trust_policy_edit_is_trust():
    assert signals.is_trust_or_federation("UpdateAssumeRolePolicy")


@pytest.mark.parametrize("name", [
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
    "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
    "CreatePolicyVersion", "SetDefaultPolicyVersion", "AddUserToGroup",
])
def test_policy_grant_family(name):
    assert signals.is_policy_grant(name)
    assert signals.is_iam_write(name)


@pytest.mark.parametrize("name", [
    "CreateUser", "CreateRole", "CreateSAMLProvider", "CreateOpenIDConnectProvider",
])
def test_principal_creation_family(name):
    assert signals.is_principal_creation(name)
    assert signals.is_iam_write(name)


@pytest.mark.parametrize("name", [
    "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile",
    "CreateServiceSpecificCredential",
])
def test_credential_implant_family(name):
    assert signals.is_credential_implant(name)
    assert signals.is_iam_write(name)


@pytest.mark.parametrize("name", [
    "DescribeInstances", "GetRole", "ListUsers", "GetCallerIdentity", "ListBuckets",
])
def test_recon_and_reads_are_not_foothold_signals(name):
    # Read/recon calls (e.g. GetRole) must NOT be treated as foothold actions.
    assert not signals.is_iam_write(name)
    assert not signals.is_trust_or_federation(name)
