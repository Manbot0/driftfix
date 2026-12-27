"""Tests for logging-coverage discovery and covered/blind derivation. Hermetic."""

from driftfix import coverage, spec

ACCOUNT = "123456789012"


class FakeSTS:
    def get_caller_identity(self):
        return {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/ir"}


class FakeCloudTrail:
    def __init__(self, trails, logging=True, mgmt=True, rw="All", data_types=None):
        self._trails = trails
        self._logging = logging
        self._mgmt = mgmt
        self._rw = rw
        self._data = data_types or []

    def describe_trails(self, **kwargs):
        return {"trailList": self._trails}

    def get_trail_status(self, **kwargs):
        return {"IsLogging": self._logging}

    def get_event_selectors(self, **kwargs):
        es = {"ReadWriteType": self._rw, "IncludeManagementEvents": self._mgmt,
              "DataResources": [{"Type": t, "Values": []} for t in self._data]}
        return {"EventSelectors": [es]}


class FakeConfig:
    def __init__(self, recording=True):
        self._recording = recording

    def describe_configuration_recorder_status(self, **kwargs):
        return {"ConfigurationRecordersStatus": [{"recording": self._recording}]}


class FakeSession:
    def __init__(self, cloudtrail, config=None):
        self._ct = cloudtrail
        self._config = config or FakeConfig()

    def client(self, service, region=None):
        return {"sts": FakeSTS(), "cloudtrail": self._ct, "config": self._config}[service]


class Ctx:
    """Minimal IncidentContext stand-in for discover_posture."""
    def __init__(self, session, region="us-east-1"):
        self.session = session
        self.params = {"region": region}
        self.cache = {}
        self.actions = []

    def client(self, service, region=None):
        return self.session.client(service, region=region)

    def record_call(self, *a, **k):
        self.actions.append(a)


MULTIREGION_MGMT = [{"Name": "org", "TrailARN": "arn:...:trail/org",
                     "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}]


def _posture(cloudtrail, config=None, region="us-east-1"):
    return coverage.discover_posture(Ctx(FakeSession(cloudtrail, config), region))


def test_posture_reports_management_logging():
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, rw="All"))
    assert p["management_events_logged"] is True
    assert p["multi_region_logging"] is True
    assert "All" in p["management_read_write"]


def test_management_scenario_covered_when_trail_logs():
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, rw="All"))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("iam"))}
    assert cov["privilege_escalation"]["covered"] is True


def test_management_scenario_readable_even_without_a_trail():
    # No trail logging management events: still readable via the 90-day event
    # history, with a retention caveat -- never a blind spot for this engine.
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=False))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("iam"))}
    assert cov["privilege_escalation"]["covered"] is True
    reason = cov["privilege_escalation"]["reason"]
    assert "90 days" in reason
    assert "Retention caveat" in reason
    assert "BLIND" not in reason


def test_s3_data_scenario_blind_without_data_events():
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True))  # no data resource types
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("s3"))}
    assert cov["data_exfiltration"]["covered"] is False
    assert "BLIND" in cov["data_exfiltration"]["reason"]
    assert "AWS::S3::Object" in cov["data_exfiltration"]["reason"]
    # a management scenario on the same spec is still covered
    assert cov["bucket_exposure"]["covered"] is True


def test_s3_data_scenario_not_readable_even_with_data_events():
    # Data events enabled => recorded, but LookupEvents can't read them, so the
    # scenario is still not covered by this engine -- and the reason says so.
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, data_types=["AWS::S3::Object"]))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("s3"))}
    assert cov["data_exfiltration"]["covered"] is False
    assert "NEEDS DATA-EVENT BACKEND" in cov["data_exfiltration"]["reason"]


def test_rdsdata_scenario_always_needs_backend():
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, data_types=["AWS::RDS::DBCluster"]))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("rdsdata"))}
    assert cov["data_api_access"]["covered"] is False
    assert "AWS::RDS::DBCluster" in cov["data_api_access"]["reason"]


def test_write_only_trail_adds_read_caveat():
    p = _posture(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, rw="WriteOnly"))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("secretsmanager"))}
    # still "covered", but the read-type caveat is surfaced
    assert cov["secret_exfiltration"]["covered"] is True
    assert "read-type" in cov["secret_exfiltration"]["reason"]


def test_single_region_trail_adds_region_caveat():
    single = [{"Name": "local", "TrailARN": "arn:...:trail/local",
               "HomeRegion": "us-east-1", "IsMultiRegionTrail": False}]
    p = _posture(FakeCloudTrail(single, mgmt=True, rw="All"))
    cov = {c["scenario"]: c for c in coverage.coverage_for_spec(p, spec.load_spec("iam"))}
    assert "single-region" in cov["privilege_escalation"]["reason"]


def test_assessment_runs_across_all_specs():
    bundle = coverage.run_assessment(
        FakeSession(FakeCloudTrail(MULTIREGION_MGMT, mgmt=True, rw="All"))
    ).to_dict()
    summary = [f for f in bundle["findings"] if f["step"] == "coverage_summary"]
    assert summary
    # S3 data scenario should be counted blind (no data events configured)
    blind_block = [b for b in summary[0]["evidence"] if "blind_scenarios" in b][0]
    services_blind = {row["service"] for row in blind_block["blind_scenarios"]}
    assert "s3" in services_blind


def test_discovery_defensive_when_no_trails():
    class Broken:
        def describe_trails(self, **k):
            raise RuntimeError("denied")
    p = _posture(Broken())
    assert p["management_events_logged"] is False
    assert p["errors"]
