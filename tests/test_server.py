"""Tests for the MCP tool layer (``server.py``). Hermetic.

Checks which tools are registered, and that each thin wrapper builds a guarded
session with the right region/profile and hands its arguments to the scenario
unchanged. The scenario functions and the session are replaced by recorders, so
no AWS client is ever created.
"""

import asyncio
import json
import re
from pathlib import Path

import pytest

from driftfix import server, spec
from driftfix.evidence import EvidenceBundle

TOOLS = {
    "investigate_compromised_credential",
    "baseline_account",
    "detect_foothold",
    "investigate_imds_exposure",
    "detect_guardduty_signatures",
    "investigate_ec2_host",
    "recommend_containment",
    "collect_ec2_host",
    "list_service_playbooks",
    "run_service_playbook",
    "assess_logging_coverage",
}


class RecordingSession:
    def __init__(self, session=None, region=None, profile=None):
        self.region = region
        self.profile = profile


@pytest.fixture
def calls(monkeypatch):
    """Record (session, args) for whichever scenario entry point is invoked."""
    seen = []
    monkeypatch.setattr(server, "GuardedSession", RecordingSession)
    for module, attr in (
        (server.compromised_credential, "run"),
        (server.hunter, "run"),
        (server.foothold, "run"),
        (server.imds, "run"),
        (server.guardduty_signatures, "run"),
        (server.ssm_host, "run"),
        (server.ssm_executor, "run"),
        (server.service_playbook, "run"),
        (server.coverage, "run_assessment"),
    ):
        def fake(session, *args, _name=module.__name__.rsplit(".", 1)[-1]):
            seen.append((_name, session, args))
            return EvidenceBundle(scenario=_name)

        monkeypatch.setattr(module, attr, fake)
    return seen


def test_registered_tools_are_exactly_the_documented_set():
    registered = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert registered == TOOLS


def test_every_tool_has_a_description():
    for tool in asyncio.run(server.mcp.list_tools()):
        assert tool.description and tool.description.strip(), tool.name


@pytest.mark.parametrize(
    "tool, kwargs, scenario, region, args",
    [
        ("investigate_compromised_credential", {"access_key_id": "AKIAEXAMPLE"},
         "compromised_credential", None, ("AKIAEXAMPLE", 14, None, None, None)),
        ("baseline_account", {}, "hunter", "us-east-1", (14, "us-east-1", None)),
        ("detect_foothold", {"lookback_days": 30}, "foothold", "us-east-1",
         (30, "us-east-1", None)),
        ("investigate_imds_exposure", {"regions": ["eu-west-1"]}, "imds",
         "us-east-1", (14, "us-east-1", ["eu-west-1"])),
        ("detect_guardduty_signatures", {"compute_roles": ["task-role"]},
         "guardduty_signatures", "us-east-1", (14, "us-east-1", None, ["task-role"], None)),
        ("investigate_ec2_host", {"instance_ids": ["i-0abc"], "region": "eu-west-1"},
         "ssm_host", "eu-west-1", (["i-0abc"], "eu-west-1", None)),
        ("collect_ec2_host",
         {"instance_ids": ["i-0abc"], "confirm": True, "region": "eu-west-1"},
         "ssm_executor", "eu-west-1", (["i-0abc"], "eu-west-1", None, True)),
        ("run_service_playbook", {"service": "iam", "check_coverage": False},
         "service_playbook", "us-east-1", ("iam", 14, "us-east-1", None, False, None)),
        ("assess_logging_coverage", {}, "coverage", "us-east-1", ("us-east-1", None)),
    ],
)
def test_wrapper_passes_arguments_through(calls, tool, kwargs, scenario, region, args):
    result = getattr(server, tool)(profile="ir", **kwargs)
    [(name, session, seen_args)] = calls
    assert name == scenario
    assert (session.region, session.profile) == (region, "ir")
    assert seen_args == args
    assert result["scenario"] == scenario  # the bundle is returned as a dict


def test_list_service_playbooks_covers_every_spec():
    out = server.list_service_playbooks()
    assert out["services"] == spec.available_services()
    for service in out["services"]:
        titles = [sc["title"] for sc in spec.load_spec(service)["scenarios"]]
        assert out["catalog"][service]["scenarios"] == titles


def test_recommend_containment_tool_handles_an_empty_bundle():
    assert server.recommend_containment({})["recommendation_count"] == 0


def test_readme_has_a_valid_usage_example_for_every_tool():
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    examples = dict(re.findall(r"^#### `(\w+)`\n.*?```json\n(.*?)```", readme, re.M | re.S))
    assert set(examples) == TOOLS
    schemas = {t.name: t.input_schema for t in asyncio.run(server.mcp.list_tools())}
    for name, block in examples.items():
        arguments = json.loads(block)
        assert set(arguments) <= set(schemas[name].get("properties", {})), name
        assert set(schemas[name].get("required", [])) <= set(arguments), name
