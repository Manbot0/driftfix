"""Read-only enforcement for AWS API calls.

This module is the safety core of the server. It guarantees that no tool can
ever mutate a live AWS account, which matters when the server is pointed at an
account in the middle of an active incident.

Enforcement happens at the botocore ``before-call`` layer, so it covers *every*
API call a client makes -- direct method calls and calls issued by paginators
or waiters alike -- and it fires before any network request leaves the machine.

The policy is a conservative allowlist of operation-name prefixes. An operation
is permitted only if its name begins with one of the read-only verbs below.
Everything else (Create/Delete/Put/Update/Attach/Assume/Run/...) is refused.
If a genuinely read-only operation is ever rejected, extend ``READ_ONLY_PREFIXES``
or ``EXPLICIT_READ_ONLY`` -- never loosen this to a denylist.
"""

from __future__ import annotations

# AWS operation names are PascalCase (e.g. "LookupEvents", "DescribeInstances").
# Only operations starting with one of these verbs are treated as read-only.
READ_ONLY_PREFIXES: tuple[str, ...] = (
    "Describe",
    "Get",
    "List",
    "Lookup",
    "BatchGet",
    "BatchDescribe",
    "Head",
    "Search",
    "Select",
    "Count",
    "View",
)

# Exact operation names that are read-only but do not match a prefix above.
# Kept explicit so each exception is a deliberate, reviewable decision.
EXPLICIT_READ_ONLY: frozenset[str] = frozenset()


class ReadOnlyViolation(RuntimeError):
    """Raised when a tool attempts a non-read-only AWS operation.

    This is a programming error, not a condition to be handled at runtime: it
    means code tried to mutate an account it must only observe. The playbook
    runner deliberately does not swallow it.
    """


def is_read_only(operation_name: str) -> bool:
    """Return True if ``operation_name`` is a permitted read-only AWS operation."""
    if not operation_name:
        return False
    if operation_name in EXPLICIT_READ_ONLY:
        return True
    return operation_name.startswith(READ_ONLY_PREFIXES)


def _before_call(model=None, **kwargs) -> None:
    """botocore ``before-call`` handler. Raises on any non-read-only operation."""
    operation_name = getattr(model, "name", None)
    if not is_read_only(operation_name or ""):
        raise ReadOnlyViolation(
            f"Refused non-read-only AWS operation: {operation_name!r}. "
            "This server is strictly read-only."
        )


def register_read_only_guard(client) -> None:
    """Attach the read-only guard to a botocore/boto3 client in place."""
    client.meta.events.register("before-call", _before_call)
