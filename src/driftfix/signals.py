"""Shared behavioural signal matchers.

Detections match AWS activity by *family* (prefix/suffix), not by hardcoded
event names, so every variant of a behaviour is captured rather than a slice.
For example, role assumption covers ``AssumeRole``, ``AssumeRoleWithWebIdentity``
and ``AssumeRoleWithSAML``; a policy grant covers ``AttachUserPolicy``,
``AttachRolePolicy`` and ``AttachGroupPolicy`` alike.

Matching is behaviour-first: we key on the API action family, which is stable,
rather than on IOCs (names, IPs) that come and go.
"""

from __future__ import annotations

# Short-lived-credential minting (not role assumption).
_FEDERATION_TOKEN_EVENTS = frozenset({"GetFederationToken", "GetSessionToken"})

# Creating a federated identity provider is a durable trust foothold.
_IDP_CREATION_EVENTS = frozenset({"CreateSAMLProvider", "CreateOpenIDConnectProvider"})

# Console-access / long-lived-credential implants on a principal.
_CREDENTIAL_IMPLANT_EVENTS = frozenset(
    {
        "CreateAccessKey",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "CreateServiceSpecificCredential",
    }
)


def is_role_assumption(name: str) -> bool:
    """AssumeRole and every variant (WebIdentity, SAML, ...)."""
    return name.startswith("AssumeRole")


def is_federation_token(name: str) -> bool:
    """GetFederationToken / GetSessionToken."""
    return name in _FEDERATION_TOKEN_EVENTS


def is_trust_or_federation(name: str) -> bool:
    """Role assumption, federation/session tokens, or a trust-policy edit."""
    return (
        is_role_assumption(name)
        or is_federation_token(name)
        or name == "UpdateAssumeRolePolicy"
    )


def is_principal_creation(name: str) -> bool:
    """New IAM principals or federated identity providers."""
    return name in {"CreateUser", "CreateRole"} or name in _IDP_CREATION_EVENTS


def is_credential_implant(name: str) -> bool:
    """New access keys / login profiles / service-specific credentials."""
    return name in _CREDENTIAL_IMPLANT_EVENTS


def is_policy_grant(name: str) -> bool:
    """Any policy attach/put across user/role/group, plus version and group-add.

    Matches ``Attach*Policy`` and ``Put*Policy`` by family so user/role/group
    variants are all covered, rather than listing each name.
    """
    if name.startswith("Attach") and name.endswith("Policy"):
        return True
    if name.startswith("Put") and name.endswith("Policy"):
        return True
    return name in {"CreatePolicyVersion", "SetDefaultPolicyVersion", "AddUserToGroup"}


def is_iam_write(name: str) -> bool:
    """Any IAM-modifying action we treat as foothold-relevant."""
    return (
        is_principal_creation(name)
        or is_credential_implant(name)
        or is_policy_grant(name)
    )


# --- Call outcome: did the action actually take effect? --------------------
#
# CloudTrail stamps a failed call with an ``errorCode``; an empty/absent code
# means the API call succeeded and the action took effect. A denied or failed
# attempt is still signal -- a compromised principal probing what its key can
# reach -- but it changed nothing, so it must never be scored at the same
# severity as a completed action. Matching on the event name alone (ignoring
# errorCode) makes a wall of AccessDenied look identical to a real compromise.

# Codes that specifically mean "the principal lacked permission" (an attacker
# probing), as opposed to a benign failure (throttling, already-exists, ...).
_DENIED_ERROR_CODES = frozenset(
    {
        "AccessDenied",
        "AccessDeniedException",
        "Client.UnauthorizedOperation",
        "UnauthorizedOperation",
        "Client.AuthFailure",
    }
)


def call_succeeded(event: object) -> bool:
    """True when the event carries no errorCode -- i.e. the action took effect."""
    return not getattr(event, "error_code", None)


def is_access_denied(event: object) -> bool:
    """True when the event failed specifically because access was denied."""
    code = getattr(event, "error_code", None) or ""
    return code in _DENIED_ERROR_CODES or code.endswith("AccessDenied")


def split_by_outcome(events: list) -> tuple[list, list]:
    """Partition events into ``(succeeded, failed)`` by presence of an errorCode."""
    succeeded: list = []
    failed: list = []
    for ev in events:
        (succeeded if call_succeeded(ev) else failed).append(ev)
    return succeeded, failed
