"""Guarded AWS session.

Wraps a boto3 session so every client it hands out has the read-only guard
attached. Credentials come from the standard boto3 resolution chain, so the
server works unchanged with static access keys, a named profile, environment
variables, or an assumed role -- whatever the operator deploys it with.
"""

from __future__ import annotations

from typing import Any

from .readonly_guard import register_read_only_guard


class GuardedSession:
    """A boto3 session whose clients are all read-only enforced and cached."""

    def __init__(
        self,
        session: Any = None,
        region: str | None = None,
        profile: str | None = None,
    ):
        if session is None:
            import boto3  # imported lazily so tests can inject fakes without boto3

            session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self._session = session
        self._region = region
        self._clients: dict[str, Any] = {}

    def client(self, service: str, region: str | None = None):
        """Return a guarded client for ``service``.

        ``region`` overrides the session default, so callers can reach a
        specific region (e.g. to sweep CloudTrail across every enabled region).
        """
        effective = region or self._region
        key = f"{service}:{effective or ''}"
        if key not in self._clients:
            client = self._session.client(service, region_name=effective)
            register_read_only_guard(client)
            self._clients[key] = client
        return self._clients[key]
