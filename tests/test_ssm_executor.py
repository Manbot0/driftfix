"""Tests for the opt-in host-collection executor (collect_ec2_host). Hermetic.

Covers the one deliberate exception to the read-only contract: it DOES issue
ssm:SendCommand -- but only inside the guard's scoped grant, only the fixed
read-only command set, only on reachable named hosts, and only with confirm=True.
No AWS client is created; a fake SSM asserts the grant is open at send time.
"""

import pytest

from driftfix.readonly_guard import _EXECUTION_GRANT
from driftfix import ssm_executor
from driftfix.scenarios import ssm_host

ACCOUNT = "123456789012"


def _info(iid, ping="Online", platform="Linux", region="us-east-1"):
    return {
        "InstanceId": iid,
        "PingStatus": ping,
        "PlatformType": platform,
        "PlatformName": "Amazon Linux" if platform == "Linux" else "Windows Server",
        "PlatformVersion": "2023",
        "AgentVersion": "3.2.0.0",
        "IPAddress": "10.0.0.5",
        "ComputerName": iid,
        "LastPingDateTime": "2026-12-26T10:00:00+00:00",
    }


class FakeClientError(Exception):
    """Stands in for botocore ClientError: carries a response.Error.Code."""

    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir", "UserId": "AIDA"}


class FakeSSM:
    def __init__(self, infos, status="Success", response_code=0, stdout="ok-output",
                 get_side_effects=None, send_error=None):
        self._infos = infos
        self._status = status
        self._response_code = response_code
        self._stdout = stdout
        # Per-call behaviour for get_command_invocation: an Exception is raised,
        # anything else is ignored and the normal result returned.
        self._side = list(get_side_effects or [])
        self._send_error = send_error
        self.sends = []          # recorded SendCommand kwargs
        self.invocations = []    # recorded GetCommandInvocation (CommandId, InstanceId)

    def describe_instance_information(self, **kwargs):
        return {"InstanceInformationList": self._infos}

    def send_command(self, **kwargs):
        # The executor MUST open a scoped grant around this call; prove it.
        assert "SendCommand" in _EXECUTION_GRANT.get(), (
            "SendCommand was issued outside a permit_execution grant"
        )
        if self._send_error is not None:
            raise self._send_error
        self.sends.append(kwargs)
        return {"Command": {"CommandId": f"cmd-{len(self.sends)}"}}

    def get_command_invocation(self, CommandId, InstanceId, **kwargs):
        self.invocations.append((CommandId, InstanceId))
        if self._side:
            item = self._side.pop(0)
            if isinstance(item, Exception):
                raise item
        return {
            "Status": self._status,
            "ResponseCode": self._response_code,
            "StandardOutputContent": self._stdout,
            "StandardErrorContent": "",
            "StatusDetails": self._status,
        }


class FakeSession:
    def __init__(self, ssm):
        self._ssm = ssm
        self._sts = FakeSTS()

    def client(self, service, region=None):
        return self._ssm if service == "ssm" else self._sts


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(ssm_executor, "_sleep", lambda *_a, **_k: None)


def _run(ssm, instance_ids, confirm=True):
    return ssm_executor.run(
        FakeSession(ssm), instance_ids=instance_ids, regions=["us-east-1"], confirm=confirm
    ).to_dict()


def _step(bundle, step, sev=None):
    found = [f for f in bundle["findings"] if f["step"] == step]
    return [f for f in found if f["severity"] == sev] if sev else found


# --- preconditions ---------------------------------------------------------


def test_requires_confirm():
    with pytest.raises(ValueError, match="confirm=True"):
        _run(FakeSSM([_info("i-aaa")]), ["i-aaa"], confirm=False)


def test_requires_explicit_instance_ids():
    with pytest.raises(ValueError, match="explicit instance_ids"):
        _run(FakeSSM([_info("i-aaa")]), [])


# --- the execution ---------------------------------------------------------


def test_executes_fixed_readonly_collection_and_collects_output():
    ssm = FakeSSM([_info("i-aaa")])
    bundle = _run(ssm, ["i-aaa"])

    # Exactly one SendCommand, carrying the FIXED read-only command set (not input).
    assert len(ssm.sends) == 1
    sent = ssm.sends[0]
    assert sent["InstanceIds"] == ["i-aaa"]
    assert sent["DocumentName"] == ssm_host.LINUX_DOCUMENT
    assert sent["Parameters"]["commands"] == list(ssm_host.LINUX_COLLECTION)

    # Output collected into a finding.
    done = _step(bundle, "execute_collection", "info")
    assert any("i-aaa" in f["title"] and "Success" in f["title"] for f in done)
    outcome = [f for f in done if f["evidence"] and
               f["evidence"][0].get("instance_id") == "i-aaa"][0]["evidence"][0]
    assert outcome["stdout"] == "ok-output"
    assert outcome["status"] == "Success"


def test_send_command_and_get_invocation_are_audited():
    ssm = FakeSSM([_info("i-aaa")])
    bundle = _run(ssm, ["i-aaa"])
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("ssm", "SendCommand") in ops
    assert ("ssm", "GetCommandInvocation") in ops
    assert all(a["purpose"] for a in bundle["actions"])


def test_grant_is_closed_again_after_the_run():
    ssm = FakeSSM([_info("i-aaa")])
    _run(ssm, ["i-aaa"])
    assert _EXECUTION_GRANT.get() == frozenset()


def test_windows_host_uses_powershell_document():
    ssm = FakeSSM([_info("i-win", platform="Windows")])
    _run(ssm, ["i-win"])
    assert ssm.sends[0]["DocumentName"] == ssm_host.WINDOWS_DOCUMENT
    assert ssm.sends[0]["Parameters"]["commands"] == list(ssm_host.WINDOWS_COLLECTION)


# --- reachability gating (never execute against an unreachable host) -------


def test_offline_host_is_not_executed_against():
    ssm = FakeSSM([_info("i-aaa", ping="ConnectionLost")])
    bundle = _run(ssm, ["i-aaa"])
    assert ssm.sends == []
    assert _step(bundle, "execute_collection", "info")
    assert "nothing executed" in _step(bundle, "execute_collection")[0]["title"].lower()


def test_unmanaged_requested_host_is_not_executed_against():
    ssm = FakeSSM([_info("i-aaa")])
    bundle = _run(ssm, ["i-ghost"])
    assert ssm.sends == []
    # out-of-reach is reported by the reused reachability step
    assert [f for f in _step(bundle, "discover_ssm", "medium")
            if "NOT SSM-managed" in f["title"]]


def test_failed_invocation_is_medium():
    ssm = FakeSSM([_info("i-aaa")], status="Failed", response_code=1)
    bundle = _run(ssm, ["i-aaa"])
    assert ssm.sends  # it did send
    assert _step(bundle, "execute_collection", "medium")


# --- robustness of the poll / collection loop ------------------------------


def test_transient_invocation_error_is_retried_then_succeeds():
    # First poll: invocation not available yet (eventual consistency) -> retry.
    ssm = FakeSSM([_info("i-aaa")],
                  get_side_effects=[FakeClientError("InvocationDoesNotExist")])
    bundle = _run(ssm, ["i-aaa"])
    assert ssm.invocations and len(ssm.invocations) == 2   # retried once, then ok
    assert [f for f in _step(bundle, "execute_collection", "info")
            if "Success" in f["title"]]


def test_permanent_poll_error_is_not_retried():
    # AccessDenied is a real error, not eventual consistency: poll once and stop.
    ssm = FakeSSM([_info("i-aaa")],
                  get_side_effects=[FakeClientError("AccessDeniedException")] * 5)
    bundle = _run(ssm, ["i-aaa"])
    assert len(ssm.invocations) == 1                       # did NOT retry 120x
    done = _step(bundle, "execute_collection", "medium")
    assert any("i-aaa" in f["title"] for f in done)


def test_one_host_send_failure_does_not_abort_the_others():
    # send_command raises; the step must record a per-host error and not propagate.
    ssm = FakeSSM([_info("i-aaa")], send_error=FakeClientError("InvalidInstanceId"))
    bundle = _run(ssm, ["i-aaa"])
    assert ssm.sends == []                                 # the send raised
    assert _EXECUTION_GRANT.get() == frozenset()           # grant still released
    assert any("failed to run" in f["title"] for f in _step(bundle, "execute_collection", "medium"))


def test_time_budget_skips_remaining_hosts(monkeypatch):
    # Force the clock past the deadline before the first send.
    ticks = iter([0.0] + [ssm_executor.MAX_TOTAL_RUNTIME_SECONDS + 1.0] * 50)
    monkeypatch.setattr(ssm_executor, "_now", lambda: next(ticks))
    ssm = FakeSSM([_info("i-aaa"), _info("i-bbb")])
    bundle = _run(ssm, ["i-aaa", "i-bbb"])
    assert ssm.sends == []                                 # budget hit before sending
    assert any("not collected" in f["title"] for f in _step(bundle, "execute_collection", "medium"))


def test_success_requires_zero_response_code():
    # Status Success but a missing/non-zero response code is NOT a clean success.
    ssm = FakeSSM([_info("i-aaa")], status="Success", response_code=None)
    bundle = _run(ssm, ["i-aaa"])
    assert not _step(bundle, "execute_collection", "info") or \
        all("incomplete" not in f["title"] for f in _step(bundle, "execute_collection", "info"))
    assert [f for f in _step(bundle, "execute_collection", "medium")
            if "i-aaa" in f["title"] and "incomplete" in f["title"]]


def test_poll_is_recorded_once_per_host_not_per_attempt():
    # One GetCommandInvocation audit entry per host, even if it polled several times.
    ssm = FakeSSM([_info("i-aaa")],
                  get_side_effects=[FakeClientError("InvocationDoesNotExist")] * 3)
    bundle = _run(ssm, ["i-aaa"])
    gets = [a for a in bundle["actions"]
            if (a["service"], a["operation"]) == ("ssm", "GetCommandInvocation")]
    assert len(gets) == 1
    assert len(ssm.invocations) == 4   # 3 transient + 1 success: polled, but logged once


# --- shape -----------------------------------------------------------------


def test_playbook_reuses_recon_then_executes():
    assert [s.name for s in ssm_executor.build_playbook()] == [
        "caller_identity",
        "discover_ssm",
        "execute_collection",
    ]
