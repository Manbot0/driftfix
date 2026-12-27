"""Operator-supplied allowlist: suppress known-benign actors deterministically.

The engine is stateless and deterministic, so it does not *learn* a baseline of
normal behaviour (that statistical job belongs to the sibling detection engine).
Instead an operator supplies an allowlist of actors they already know are
benign -- a CI/CD deploy role, an automation source network, a change-management
user-agent -- and events attributable to those actors are marked **expected** and
kept out of the set that drives a finding's severity.

Nothing is dropped. Expected events are still recorded in the evidence, with the
allowlist rule that matched each one, so an allowlisted-but-compromised actor is
*visible*, not hidden. Suppression only changes how a finding is scored:

- A scenario fires on its **flagged** (non-expected) events, with the existing
  outcome-aware severity logic applied to those.
- If every matched event is expected, the scenario does not fire a real finding;
  it emits an INFO note recording what was suppressed and why.

Matching is conservative and case-aware:

- ``principals``: case-sensitive substring match against the event's ``userName``
  and the user-identity ARN / assumed-role issuer ARN (so a full
  ``arn:aws:iam::...:role/ci-deployer`` or a bare ``ci-deployer`` both work).
- ``source_ips``: exact IP match, or CIDR membership when the entry is a network
  (e.g. ``10.0.0.0/8``).
- ``user_agents``: case-insensitive substring match against the event
  ``userAgent`` (e.g. ``terraform`` or ``aws-cloudformation``).
- ``pairs``: a scoped ``(principal, actions)`` allowlist. Each entry is a dict
  ``{"principal": <substring>, "actions": [<EventName>, ...]}``. A pair expects
  an event only when the principal substring matches (as for ``principals``)
  **and** the event's name is one of the listed actions. This lets an operator
  say "the deploy role is benign *only* for ``AttachRolePolicy`` and
  ``PutRolePolicy``" without blanket-trusting it for, say, ``StopLogging``.
  Action names match case-insensitively; ``"*"`` in an entry's actions expects
  every action for that principal (equivalent to a bare ``principals`` entry).

An event is expected if it matches **any** dimension. The ``pairs`` dimension is
the most specific, so it is checked first for reason attribution. An empty
allowlist (the default) expects nothing, so behaviour is unchanged unless an
operator opts in.
"""

from __future__ import annotations

import ipaddress
from typing import Any


def _identity_haystack(ev: Any) -> str:
    """The identity strings a principal entry is matched against."""
    parts: list[str] = []
    username = getattr(ev, "username", None)
    if username:
        parts.append(str(username))
    raw = getattr(ev, "raw", None) or {}
    ident = raw.get("userIdentity", {}) if isinstance(raw, dict) else {}
    if isinstance(ident, dict):
        arn = ident.get("arn")
        if arn:
            parts.append(str(arn))
        session = ident.get("sessionContext", {})
        issuer = session.get("sessionIssuer", {}) if isinstance(session, dict) else {}
        issuer_arn = issuer.get("arn") if isinstance(issuer, dict) else None
        if issuer_arn:
            parts.append(str(issuer_arn))
    return "\n".join(parts)


class Allowlist:
    """A set of known-benign actor patterns, built from operator input."""

    def __init__(
        self,
        principals: list[str] | None = None,
        source_ips: list[str] | None = None,
        user_agents: list[str] | None = None,
        pairs: list[Any] | None = None,
    ) -> None:
        self.principals = [p for p in (principals or []) if p]
        self.user_agents = [ua.lower() for ua in (user_agents or []) if ua]
        self._exact_ips: set[str] = set()
        self._networks: list[Any] = []
        for entry in source_ips or []:
            if not entry:
                continue
            try:
                if "/" in entry:
                    self._networks.append(ipaddress.ip_network(entry, strict=False))
                else:
                    self._exact_ips.add(entry)
            except ValueError:
                # A malformed IP/CIDR fails closed: keep it as an exact string so
                # it matches nothing real rather than raising on operator typo.
                self._exact_ips.add(entry)
        # Scoped (principal, actions) entries. Stored as (substring, frozenset of
        # lower-cased action names); "*" means every action for that principal.
        self._pairs: list[tuple[str, frozenset[str]]] = []
        for entry in pairs or []:
            if not isinstance(entry, dict):
                continue
            principal = entry.get("principal")
            raw_actions = entry.get("actions")
            if isinstance(raw_actions, str):
                raw_actions = [raw_actions]
            if not principal or not raw_actions:
                # A pair with no principal or no actions expects nothing (fail
                # closed) rather than silently widening to a bare principal.
                continue
            actions = frozenset(
                str(a).lower() for a in raw_actions if a
            )
            if actions:
                self._pairs.append((str(principal), actions))

    @classmethod
    def from_params(cls, raw: Any) -> "Allowlist":
        """Build from an ``allowlist`` param dict; tolerant of None / junk."""
        if not isinstance(raw, dict):
            return cls()
        return cls(
            principals=raw.get("principals"),
            source_ips=raw.get("source_ips"),
            user_agents=raw.get("user_agents"),
            pairs=raw.get("pairs"),
        )

    @property
    def is_empty(self) -> bool:
        return not (
            self.principals
            or self._exact_ips
            or self._networks
            or self.user_agents
            or self._pairs
        )

    def _ip_matches(self, ip: str | None) -> bool:
        if not ip:
            return False
        if ip in self._exact_ips:
            return True
        if not self._networks:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self._networks)

    def match_reason(self, ev: Any) -> str | None:
        """Short reason string if ``ev`` is expected (allowlisted), else None."""
        if self.is_empty:
            return None
        hay = _identity_haystack(ev)
        if self._pairs:
            name = str(getattr(ev, "name", None) or "")
            name_l = name.lower()
            for principal, actions in self._pairs:
                if principal in hay and ("*" in actions or name_l in actions):
                    return f"pair~{principal}:{name}"
        for p in self.principals:
            if p in hay:
                return f"principal~{p}"
        ip = getattr(ev, "source_ip", None)
        if self._ip_matches(ip):
            return f"source_ip={ip}"
        ua = (getattr(ev, "user_agent", None) or "").lower()
        for needle in self.user_agents:
            if needle in ua:
                return f"user_agent~{needle}"
        return None

    def is_expected(self, ev: Any) -> bool:
        return self.match_reason(ev) is not None

    def partition(self, events: list[Any]) -> tuple[list[Any], list[Any]]:
        """Split events into (flagged, expected), order preserved."""
        flagged: list[Any] = []
        expected: list[Any] = []
        for ev in events:
            (expected if self.is_expected(ev) else flagged).append(ev)
        return flagged, expected

    def reason_counts(self, events: list[Any]) -> dict[str, int]:
        """Count events by the allowlist rule that matched each (sorted)."""
        counts: dict[str, int] = {}
        for ev in events:
            reason = self.match_reason(ev) or "unknown"
            counts[reason] = counts.get(reason, 0) + 1
        return dict(sorted(counts.items()))
