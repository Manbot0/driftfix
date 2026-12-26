"""Structured output types for incident-response playbooks.

Playbooks never return prose. They return an :class:`EvidenceBundle`: a
machine-readable set of findings, a merged timeline, and any per-step errors.
The MCP layer serialises this to a dict for the calling agent to reason over.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

# Severity ordered low -> high so we can compute the worst finding in a bundle.
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self.value)


@dataclass
class Finding:
    """A single observation from one playbook step."""

    step: str
    severity: Severity
    title: str
    detail: str
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class TimelineEntry:
    """A single dated event, used to reconstruct what happened and when."""

    timestamp: str  # ISO-8601
    event: str
    source_ip: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "event": self.event,
            "source_ip": self.source_ip,
            "detail": self.detail,
        }


@dataclass
class AuditAction:
    """A record of one AWS API call a playbook made, for full transparency.

    Every read the server performs is logged here -- the service, the exact
    operation, the parameters sent, and the reason -- so the output doubles as
    an auditable trail of precisely what was looked up and why.
    """

    service: str
    operation: str
    parameters: dict[str, Any]
    purpose: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "operation": self.operation,
            "parameters": self.parameters,
            "purpose": self.purpose,
        }


@dataclass
class EvidenceBundle:
    """The full result of running one playbook."""

    scenario: str
    subject: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineEntry] = field(default_factory=list)
    actions: list[AuditAction] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def add_finding(
        self,
        step: str,
        severity: Severity,
        title: str,
        detail: str,
        evidence: list[dict[str, Any]] | None = None,
    ) -> Finding:
        finding = Finding(step, severity, title, detail, evidence or [])
        self.findings.append(finding)
        return finding

    def add_timeline(
        self, timestamp: str, event: str, source_ip: str | None = None, detail: str = ""
    ) -> None:
        self.timeline.append(TimelineEntry(timestamp, event, source_ip, detail))

    def add_action(
        self, service: str, operation: str, parameters: dict[str, Any], purpose: str
    ) -> None:
        self.actions.append(AuditAction(service, operation, parameters, purpose))

    def highest_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        # Timeline is sorted chronologically; unknown timestamps sort last.
        ordered = sorted(self.timeline, key=lambda e: (e.timestamp == "", e.timestamp))
        return {
            "scenario": self.scenario,
            "generated_at": self.generated_at,
            "subject": self.subject,
            "highest_severity": self.highest_severity().value,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "timeline": [e.to_dict() for e in ordered],
            "actions": [a.to_dict() for a in self.actions],
            "errors": self.errors,
        }
