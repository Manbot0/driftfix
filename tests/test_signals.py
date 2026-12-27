"""Tests for the shared behavioural signal matchers (family coverage)."""

import pytest

from driftfix import signals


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


class _Ev:
    def __init__(self, error_code=None):
        self.error_code = error_code


def test_call_succeeded_is_true_only_without_error_code():
    assert signals.call_succeeded(_Ev(None)) is True
    assert signals.call_succeeded(_Ev("")) is True
    assert signals.call_succeeded(_Ev("AccessDenied")) is False
    assert signals.call_succeeded(_Ev("ValidationException")) is False


def test_is_access_denied_distinguishes_denial_from_benign_failure():
    assert signals.is_access_denied(_Ev("AccessDenied"))
    assert signals.is_access_denied(_Ev("UnauthorizedOperation"))
    assert signals.is_access_denied(_Ev("s3:AccessDenied"))      # suffix form
    # A benign (non-permission) failure is NOT an access denial.
    assert not signals.is_access_denied(_Ev("ThrottlingException"))
    assert not signals.is_access_denied(_Ev(None))


def test_split_by_outcome_partitions_on_error_code():
    evs = [_Ev(None), _Ev("AccessDenied"), _Ev(None), _Ev("LimitExceeded")]
    succeeded, failed = signals.split_by_outcome(evs)
    assert len(succeeded) == 2 and len(failed) == 2
    assert all(s.error_code in (None, "") for s in succeeded)
