"""Tests for the SSM host-reach playbook (investigate_ec2_host). Hermetic.

Covers reachability (managed/Online vs out-of-reach), reading already-collected
inventory and prior command history, and the plan-only collection step -- plus
the invariant that matters most: the server NEVER issues ssm:SendCommand.
"""

from deadreckon.readonly_guard import is_read_only
from deadreckon.scenarios import ssm_host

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


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir", "UserId": "AIDA"}


class FakeSSM:
    def __init__(self, infos, inventory=None, commands=None):
        self._infos = infos
        self._inventory = inventory or {}      # {(iid, type_name): [rows]}
        self._commands = commands or {}        # {iid: [commands]}
        self.send_command_called = False

    def describe_instance_information(self, **kwargs):
        return {"InstanceInformationList": self._infos}

    def list_inventory_entries(self, InstanceId, TypeName, **kwargs):
        return {"Entries": self._inventory.get((InstanceId, TypeName), [])}

    def list_commands(self, InstanceId, **kwargs):
        return {"Commands": self._commands.get(InstanceId, [])}

    # Must never be called by a read-only server. If it ever is, fail loudly.
    def send_command(self, **kwargs):  # pragma: no cover - guard-of-last-resort
        self.send_command_called = True
        raise AssertionError("ssm_host must never call SendCommand")


class FakeSession:
    def __init__(self, ssm):
        self._ssm = ssm
        self._sts = FakeSTS()

    def client(self, service, region=None):
        return self._ssm if service == "ssm" else self._sts


def _run(ssm, instance_ids=None):
    return ssm_host.run(
        FakeSession(ssm), instance_ids=instance_ids, regions=["us-east-1"]
    ).to_dict()


def _step(bundle, step, sev=None):
    found = [f for f in bundle["findings"] if f["step"] == step]
    return [f for f in found if f["severity"] == sev] if sev else found


# --- the read-only invariant ----------------------------------------------


def test_ssm_reads_are_allowed_send_command_is_not():
    # The ops the scenario uses are read-only; SendCommand is refused by the guard.
    assert is_read_only("DescribeInstanceInformation")
    assert is_read_only("ListInventoryEntries")
    assert is_read_only("ListCommands")
    assert not is_read_only("SendCommand")


def test_never_issues_send_command():
    ssm = FakeSSM([_info("i-aaa")])
    bundle = _run(ssm, ["i-aaa"])
    assert ssm.send_command_called is False
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("ssm", "SendCommand") not in ops
    # and no step errored trying to
    assert not any("SendCommand" in e for e in bundle["errors"])


# --- reachability ----------------------------------------------------------


def test_no_managed_instances_is_flagged_as_no_reach():
    bundle = _run(FakeSSM([]))
    disc = _step(bundle, "discover_ssm", "medium")
    assert disc and "No SSM-managed" in disc[0]["detail"]
    # Nothing reachable -> the later steps say so, not silently pass.
    assert _step(bundle, "collection_plan", "info")
    assert "No Online" in _step(bundle, "collection_plan")[0]["detail"]


def test_requested_instance_not_managed_is_medium():
    # i-aaa is managed; i-ghost is requested but absent.
    bundle = _run(FakeSSM([_info("i-aaa")]), ["i-ghost"])
    hits = [f for f in _step(bundle, "discover_ssm", "medium")
            if "NOT SSM-managed" in f["title"]]
    assert hits and "i-ghost" in hits[0]["evidence"][0]["instances"]


def test_requested_instance_managed_but_offline_is_medium():
    bundle = _run(FakeSSM([_info("i-aaa", ping="ConnectionLost")]), ["i-aaa"])
    hits = [f for f in _step(bundle, "discover_ssm", "medium")
            if "not Online" in f["title"]]
    assert hits and "i-aaa" in hits[0]["evidence"][0]["instances"]
    # offline -> not reachable -> no plan
    assert "No Online" in _step(bundle, "collection_plan")[0]["detail"]


# --- read-only collection of existing data ---------------------------------


def test_reads_inventory_and_commands():
    ssm = FakeSSM(
        [_info("i-aaa")],
        inventory={("i-aaa", "AWS:Application"): [{"Name": "nginx", "Version": "1.0"}],
                   ("i-aaa", "AWS:Network"): [{"Name": "eth0"}]},
        commands={"i-aaa": [{"CommandId": "c1", "DocumentName": "AWS-GatherSoftwareInventory",
                             "Status": "Success", "RequestedDateTime": "2026-12-20T00:00:00Z"}]},
    )
    bundle = _run(ssm, ["i-aaa"])
    inv = _step(bundle, "read_inventory", "info")
    assert inv and inv[0]["evidence"][0]["hosts"][0]["applications_count"] == 1
    cmds = _step(bundle, "recent_commands")
    assert cmds and cmds[0]["evidence"][0]["command_count"] == 1


def test_prior_arbitrary_command_is_medium():
    ssm = FakeSSM(
        [_info("i-aaa")],
        commands={"i-aaa": [{"CommandId": "c1", "DocumentName": "AWS-RunShellScript",
                             "Status": "Success", "RequestedDateTime": "2026-12-20T00:00:00Z"}]},
    )
    bundle = _run(ssm, ["i-aaa"])
    assert _step(bundle, "recent_commands", "medium")


# --- the plan (not executed) -----------------------------------------------


def test_linux_plan_uses_shell_document():
    bundle = _run(FakeSSM([_info("i-aaa", platform="Linux")]), ["i-aaa"])
    plan = _step(bundle, "collection_plan", "info")[0]["evidence"][0]["plan"]
    assert plan and plan[0]["document"] == "AWS-RunShellScript"
    req = plan[0]["send_command_request"]
    assert req["DocumentName"] == "AWS-RunShellScript"
    assert req["InstanceIds"] == ["i-aaa"]
    assert req["Parameters"]["commands"]  # the read-only command set is present


def test_windows_plan_uses_powershell_document():
    bundle = _run(FakeSSM([_info("i-win", platform="Windows")]), ["i-win"])
    plan = _step(bundle, "collection_plan", "info")[0]["evidence"][0]["plan"]
    assert plan[0]["document"] == "AWS-RunPowerShellScript"


def test_plan_is_marked_not_executed():
    bundle = _run(FakeSSM([_info("i-aaa")]), ["i-aaa"])
    title = _step(bundle, "collection_plan", "info")[0]["title"]
    assert "NOT executed" in title


# --- shape / audit ---------------------------------------------------------


def test_playbook_order_and_audit_trail():
    bundle = _run(FakeSSM([_info("i-aaa")]), ["i-aaa"])
    ops = {(a["service"], a["operation"]) for a in bundle["actions"]}
    assert ("sts", "GetCallerIdentity") in ops
    assert ("ssm", "DescribeInstanceInformation") in ops
    assert ("ssm", "ListInventoryEntries") in ops
    assert ("ssm", "ListCommands") in ops
    assert all(a["purpose"] for a in bundle["actions"])
    assert [s.name for s in ssm_host.build_playbook()] == [
        "caller_identity",
        "discover_ssm",
        "read_inventory",
        "recent_commands",
        "collection_plan",
    ]
