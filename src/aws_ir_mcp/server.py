"""MCP server entry point.

Exposes each incident-response scenario as a single MCP tool. A tool call
builds a read-only guarded session (using whatever credentials the server was
deployed with) and runs the scenario's deterministic playbook, returning the
structured evidence bundle -- findings, timeline, and the audit trail of every
AWS call made and why.
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from .aws_client import GuardedSession
from .scenarios import compromised_credential

mcp = MCPServer("aws-ir-mcp")


@mcp.tool()
def investigate_compromised_credential(
    access_key_id: str,
    lookback_days: int = 14,
    region: str | None = None,
    profile: str | None = None,
) -> dict[str, Any]:
    """Investigate a suspected-compromised IAM access key (read-only).

    Runs a fixed playbook: identify the owning principal, pull every CloudTrail
    event attributed to the key, analyse source IPs, and check for persistence,
    privilege escalation, and lateral movement.

    Args:
        access_key_id: The suspect access key ID (e.g. "AKIA...").
        lookback_days: How far back to search CloudTrail (max 90 days).
        region: AWS region for the CloudTrail/IAM clients. Defaults to the
            session's configured region.
        profile: Optional named AWS profile to use for credentials.

    Returns:
        A structured evidence bundle: findings (with severity), a chronological
        timeline, the audit trail of AWS calls made, and any per-step errors.
    """
    session = GuardedSession(region=region, profile=profile)
    bundle = compromised_credential.run(session, access_key_id, lookback_days, region)
    return bundle.to_dict()


def main() -> None:
    """Run the MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
