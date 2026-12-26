"""Read-only AWS incident-response MCP server.

Scenario-driven playbooks over read-only AWS APIs. The agent selects a
scenario; the sequence of API calls is fixed deterministically in code, every
call is logged for transparency, and a guard makes any non-read-only operation
impossible.
"""

__version__ = "0.1.0"
