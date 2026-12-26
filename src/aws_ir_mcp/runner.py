"""Deterministic playbook runner.

A playbook is an ordered list of :class:`Step`s. The runner executes them in
order, giving each a shared :class:`IncidentContext` to read parameters, call
guarded AWS clients, cache intermediate results, and append findings/timeline.

The agent chooses a *scenario*, never a sequence of API calls. The sequence is
fixed here in code, which makes every run reproducible and keeps the agent's
job to interpreting evidence rather than orchestrating AWS.

A per-step exception is recorded in ``bundle.errors`` and the playbook carries
on -- one failed step should not abort an investigation. The sole exception is
:class:`ReadOnlyViolation`, which indicates a bug (a mutating call slipped in)
and is re-raised loudly.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .evidence import EvidenceBundle
from .readonly_guard import ReadOnlyViolation


class IncidentContext:
    """Shared state passed to every step of a playbook."""

    def __init__(self, session: Any, bundle: EvidenceBundle, params: dict[str, Any]):
        self.session = session
        self.bundle = bundle
        self.params = params
        self.cache: dict[str, Any] = {}

    def client(self, service: str, region: str | None = None):
        """Return a guarded, read-only AWS client for ``service``.

        ``region`` targets a specific region (used for multi-region sweeps);
        when omitted the session default is used.
        """
        if region is None:
            return self.session.client(service)
        return self.session.client(service, region=region)

    def record_call(
        self, service: str, operation: str, parameters: dict[str, Any], purpose: str
    ) -> None:
        """Log an AWS call to the bundle's audit trail (service, op, params, why).

        Call this immediately before issuing the corresponding read so the
        output is a transparent record of exactly what was looked up and why.
        """
        self.bundle.add_action(service, operation, parameters, purpose)


@dataclass
class Step:
    name: str
    run: Callable[[IncidentContext], None]


def run_playbook(
    scenario: str,
    steps: list[Step],
    session: Any,
    params: dict[str, Any],
    subject: dict[str, Any] | None = None,
) -> EvidenceBundle:
    """Run ``steps`` in order and return the assembled evidence bundle."""
    bundle = EvidenceBundle(scenario=scenario, subject=subject or {})
    ctx = IncidentContext(session, bundle, params)
    for step in steps:
        try:
            step.run(ctx)
        except ReadOnlyViolation:
            # Never swallow a guard violation: it is a defect, not a finding.
            raise
        except Exception as exc:  # noqa: BLE001 - deliberately resilient per step
            bundle.errors.append(f"{step.name}: {type(exc).__name__}: {exc}")
    return bundle
