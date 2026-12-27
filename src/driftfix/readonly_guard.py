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

**The one deliberate exception: scoped execution grants.** A single non-read-only
operation, ``ssm:SendCommand``, can be permitted -- but *only* for the duration of
an explicit :func:`permit_execution` context opened by the host-response executor
(:mod:`driftfix.ssm_executor`), and only to run the fixed read-only collection
commands that module owns. Outside such a grant the operation is refused exactly
like any other mutation, so the default posture is unchanged: nothing executes
unless a caller deliberately, and visibly, opens a grant for it. This is still an
allowlist, not a denylist -- ``EXECUTABLE_OPERATIONS`` is the whole, closed set of
operations a grant can ever cover, and it is checked at grant time.
"""

from __future__ import annotations

import contextlib
import contextvars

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

# The ONLY non-read-only operations a scoped execution grant may ever permit.
# This is a closed allowlist, checked when a grant is opened: a grant can cover
# nothing outside this set. Keeping it to exactly ssm:SendCommand means the
# host-response executor can collect host evidence but can never, for example,
# terminate an instance or detach a policy. Nothing here is permitted unless a
# caller is currently inside a permit_execution(...) for it.
EXECUTABLE_OPERATIONS: frozenset[str] = frozenset({"SendCommand"})

# Operations the current call stack is explicitly permitted to execute despite
# not being read-only. Default empty: the guard refuses every non-read-only
# operation until a caller opens a grant. A ContextVar (not a global) so a grant
# is confined to the stack that opened it and cannot leak to other work.
_EXECUTION_GRANT: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "driftfix_execution_grant", default=frozenset()
)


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


@contextlib.contextmanager
def permit_execution(*operations: str):
    """Permit specific non-read-only operations for the duration of this block.

    This is the sole, deliberate way a mutating operation can reach AWS through
    the guard. It exists for the host-response executor to issue
    ``ssm:SendCommand`` (running the fixed read-only collection commands) and
    nothing else. Usage, confined to the ``with`` body and the current stack::

        with permit_execution("SendCommand"):
            ssm.send_command(**request)   # permitted; recorded by the caller

    Every requested operation must be in :data:`EXECUTABLE_OPERATIONS`, or the
    grant is refused before any client is touched -- a grant can never widen the
    set of executable operations. On exit the prior grant is restored, so the
    permission cannot outlive the block even if it raises.
    """
    requested = frozenset(operations)
    outside = requested - EXECUTABLE_OPERATIONS
    if outside:
        raise ReadOnlyViolation(
            f"Refused to grant execution for non-executable operation(s): "
            f"{sorted(outside)!r}. Only {sorted(EXECUTABLE_OPERATIONS)!r} may ever "
            "be executed, and only via an explicit grant."
        )
    token = _EXECUTION_GRANT.set(_EXECUTION_GRANT.get() | requested)
    try:
        yield
    finally:
        _EXECUTION_GRANT.reset(token)


def _before_call(model=None, **kwargs) -> None:
    """botocore ``before-call`` handler. Raises on any non-read-only operation.

    Read-only operations always pass. A non-read-only operation passes only if it
    is in :data:`EXECUTABLE_OPERATIONS` *and* the current stack is inside a
    :func:`permit_execution` grant for it; otherwise it is refused.
    """
    operation_name = getattr(model, "name", None) or ""
    if is_read_only(operation_name):
        return
    if operation_name in EXECUTABLE_OPERATIONS and operation_name in _EXECUTION_GRANT.get():
        return
    raise ReadOnlyViolation(
        f"Refused non-read-only AWS operation: {operation_name!r}. "
        "This server is strictly read-only (a non-read-only operation runs only "
        "inside an explicit permit_execution grant for it)."
    )


def register_read_only_guard(client) -> None:
    """Attach the read-only guard to a botocore/boto3 client in place."""
    client.meta.events.register("before-call", _before_call)
