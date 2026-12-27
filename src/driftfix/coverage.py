"""Logging-coverage discovery.

Before trusting a quiet result, find out whether the logs that would reveal the
activity are even on. This module enumerates the account's logging posture
(CloudTrail trails + their status and event selectors, and AWS Config recorder
status) using only read-only calls, then derives -- deterministically -- whether
each scenario in a service spec is **readable** by this engine within the 90-day
window (with any retention caveat) or **blind** (this engine cannot read it at
all, so a quiet result proves nothing).

Key facts this encodes:
- This engine reads management events through CloudTrail ``LookupEvents`` / event
  history, which is on by default and holds the last 90 days of management events
  in every Region, independent of any trail. So a management-event scenario is
  readable within 90 days even when no trail exists. Trail posture (whether a
  trail logs management events, write-only vs all, single- vs multi-region) is
  surfaced as a *retention* caveat -- what is kept beyond 90 days -- not as a
  blind spot in what the playbooks can read right now.
- A data-event scenario (log_source=data) is never readable by this engine:
  ``LookupEvents`` returns management events only. It is reported blind, and the
  reason distinguishes whether the data is at least being recorded (data events
  enabled, so the ``-extended`` Athena path could read it) from not logged at all.

Discovery is defensive: any call that fails is recorded and the posture is
marked partially unavailable rather than raising.
"""

from __future__ import annotations

from typing import Any

from .evidence import EvidenceBundle, Severity
from .runner import IncidentContext, Step, run_playbook
from .spec import available_services, load_spec

# Service key -> the CloudTrail data-event resource type that records that
# service's data-source scenarios. Only types verified against AWS docs are
# listed; others fall through to "not auto-detected". NOTE: CloudTrail
# LookupEvents (this engine) returns management events only -- data events are
# never returned by it, enabled or not. These mappings tell us whether the data
# is being *recorded* (to the trail's S3/CloudWatch destination); actually
# *reading* it requires the separate data-event backend.
DATA_RESOURCE_TYPE: dict[str, str] = {
    "s3": "AWS::S3::Object",
    "lambda": "AWS::Lambda::Function",
    "dynamodb": "AWS::DynamoDB::Table",
    "rdsdata": "AWS::RDS::DBCluster",
    "sns": "AWS::SNS::Topic",
}


def _parse_selectors(sel: dict[str, Any]) -> tuple[bool, set[str], set[str]]:
    """Return (management_logged, read_write_types, data_resource_types)."""
    mgmt = False
    rw: set[str] = set()
    data_types: set[str] = set()

    for es in sel.get("EventSelectors", []) or []:
        if es.get("IncludeManagementEvents"):
            mgmt = True
            rw.add(es.get("ReadWriteType", "All"))
        for dr in es.get("DataResources", []) or []:
            if dr.get("Type"):
                data_types.add(dr["Type"])

    for aes in sel.get("AdvancedEventSelectors", []) or []:
        fields = {
            f.get("Field"): [str(v) for v in (f.get("Equals") or [])]
            for f in aes.get("FieldSelectors", []) or []
        }
        categories = fields.get("eventCategory", [])
        if "Management" in categories:
            mgmt = True
            read_only = fields.get("readOnly")
            if read_only == ["true"]:
                rw.add("ReadOnly")
            elif read_only == ["false"]:
                rw.add("WriteOnly")
            else:
                rw.add("All")
        if "Data" in categories:
            for rt in fields.get("resources.type", []):
                data_types.add(rt)

    return mgmt, rw, data_types


def discover_posture(ctx: Any) -> dict[str, Any]:
    """Enumerate the logging posture with read-only calls. Never raises."""
    home = ctx.params.get("region") or "us-east-1"
    errors: list[str] = []
    trails: list[dict[str, Any]] = []
    mgmt_logged = False
    read_write: set[str] = set()
    data_types: set[str] = set()
    multi_region_logging = False

    try:
        ct = ctx.client("cloudtrail", region=home)
        ctx.record_call("cloudtrail", "DescribeTrails", {"region": home},
                        "Enumerate CloudTrail trails to assess logging coverage.")
        described = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DescribeTrails: {type(exc).__name__}: {exc}")
        described = []

    seen: set[str] = set()
    for t in described:
        arn = t.get("TrailARN") or t.get("Name")
        if not arn or arn in seen:
            continue
        seen.add(arn)
        trail_home = t.get("HomeRegion") or home
        is_multi = bool(t.get("IsMultiRegionTrail"))
        is_logging = False
        t_mgmt = False
        t_rw: set[str] = set()
        t_data: set[str] = set()
        try:
            ctr = ctx.client("cloudtrail", region=trail_home)
            ctx.record_call("cloudtrail", "GetTrailStatus", {"trail": arn},
                            "Check whether the trail is actively logging.")
            is_logging = bool(ctr.get_trail_status(Name=arn).get("IsLogging"))
            ctx.record_call("cloudtrail", "GetEventSelectors", {"trail": arn},
                            "Read the trail's event selectors (management/data coverage).")
            t_mgmt, t_rw, t_data = _parse_selectors(ctr.get_event_selectors(TrailName=arn))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{arn}: {type(exc).__name__}: {exc}")
        trails.append({
            "name": t.get("Name"), "home_region": trail_home,
            "is_multi_region": is_multi, "is_logging": is_logging,
            "management_events": t_mgmt, "read_write_types": sorted(t_rw),
            "data_resource_types": sorted(t_data),
        })
        if is_logging:
            if t_mgmt:
                mgmt_logged = True
                read_write |= t_rw
                if is_multi:
                    multi_region_logging = True
            data_types |= t_data

    config_recording: bool | None = None
    try:
        cfg = ctx.client("config", region=home)
        ctx.record_call("config", "DescribeConfigurationRecorderStatus", {"region": home},
                        "Check whether AWS Config is recording in the home region.")
        statuses = cfg.describe_configuration_recorder_status().get(
            "ConfigurationRecordersStatus", [])
        config_recording = any(s.get("recording") for s in statuses)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DescribeConfigurationRecorderStatus: {type(exc).__name__}: {exc}")

    return {
        "available": not errors or bool(trails),
        "trails": trails,
        "management_events_logged": mgmt_logged,
        "management_read_write": sorted(read_write),
        "data_event_resource_types": sorted(data_types),
        "multi_region_logging": multi_region_logging,
        "config_recording_home_region": config_recording,
        "errors": errors,
    }


def coverage_for_spec(posture: dict[str, Any], spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Derive per-scenario coverage. Deterministic given the posture."""
    results: list[dict[str, Any]] = []
    mgmt_logged = posture.get("management_events_logged", False)
    rw = set(posture.get("management_read_write", []))
    data_types = set(posture.get("data_event_resource_types", []))
    multi_region = posture.get("multi_region_logging", False)
    service = spec.get("service", "")

    for sc in spec.get("scenarios", []):
        sid = sc.get("id", "")
        log_source = sc.get("log_source", "management")
        if log_source == "data":
            # CloudTrail LookupEvents (this engine) returns management events
            # only, so a data scenario is never readable here -- covered is
            # always False. The reason distinguishes whether the data is at
            # least being recorded (data events enabled) from not logged at all.
            rtype = DATA_RESOURCE_TYPE.get(service)
            covered = False
            if not rtype:
                reason = (
                    f"NEEDS DATA-EVENT BACKEND: {service} data activity is not a "
                    "management event; its resource type could not be auto-detected.")
            elif rtype in data_types:
                reason = (
                    f"NEEDS DATA-EVENT BACKEND: data events for {rtype} are enabled "
                    "and recorded, but LookupEvents returns management events only; "
                    "reading them requires the data-event backend.")
            else:
                reason = (
                    f"BLIND: data events for {rtype} are not enabled, and this "
                    "engine reads management events only.")
        else:
            # Management events for the last 90 days are always readable here via
            # event history -- trail or no trail. Trail posture only governs what
            # is retained beyond that 90-day window.
            covered = True
            reason = (
                "Readable: CloudTrail event history (LookupEvents) returns the last "
                "90 days of management events per Region, on by default and "
                "independent of any trail."
            )
            caveats = []
            if not mgmt_logged:
                caveats.append("no trail is logging management events, so nothing is "
                               "retained beyond the 90-day event-history window")
            elif rw == {"WriteOnly"}:
                caveats.append("the logging trail(s) are write-only, so read-type "
                               "management events are kept only within the 90-day window")
            if not multi_region:
                caveats.append("trail logging is single-region, so beyond 90 days only "
                               "its home Region is retained")
            if caveats:
                reason += " Retention caveat: " + "; ".join(caveats) + "."
        results.append({
            "scenario": sid, "kind": sc.get("kind"), "severity": sc.get("severity"),
            "covered": covered, "reason": reason,
        })
    return results


def add_coverage_finding(ctx: Any, spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Discover posture, derive coverage for one spec, and add a finding."""
    posture = discover_posture(ctx)
    ctx.cache["posture"] = posture
    coverage = coverage_for_spec(posture, spec)
    ctx.cache["coverage"] = {c["scenario"]: c for c in coverage}

    blind = [c for c in coverage if not c["covered"]]
    severity = Severity.MEDIUM if blind else Severity.INFO
    if posture.get("errors") and not posture.get("trails"):
        # Could not read the logging posture at all (likely missing permissions);
        # management events are still readable, but retention can't be confirmed.
        severity = max(severity, Severity.LOW, key=lambda s: s.rank)
    title = (f"{len(blind)} of {len(coverage)} scenario(s) are blind to this engine"
             if blind else "All scenarios are readable within the 90-day window")
    ctx.bundle.add_finding(
        "logging_coverage", severity, title,
        "What these detections can see. Management scenarios are readable for the "
        "last 90 days via CloudTrail event history regardless of trails; scenarios "
        "marked BLIND (data-event scenarios) cannot be read by this engine at all, "
        "so a quiet result for them does not mean all-clear.",
        evidence=[
            {"posture": {
                "management_events_logged": posture.get("management_events_logged"),
                "management_read_write": posture.get("management_read_write"),
                "data_event_resource_types": posture.get("data_event_resource_types"),
                "multi_region_logging": posture.get("multi_region_logging"),
                "config_recording_home_region": posture.get("config_recording_home_region"),
                "trail_count": len(posture.get("trails", [])),
                "discovery_errors": posture.get("errors", []),
            }},
            {"coverage": coverage},
        ],
    )
    return coverage


# --- Standalone account-wide coverage assessment -------------------------------

def _assessment_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call("sts", "GetCallerIdentity", {}, "Establish the operating account/principal.")
    ident = sts.get_caller_identity()
    ctx.bundle.subject = {"account": ident.get("Account"), "arn": ident.get("Arn")}


def _assessment_all(ctx: IncidentContext) -> None:
    posture = discover_posture(ctx)
    ctx.cache["posture"] = posture

    per_service: dict[str, Any] = {}
    total = 0
    blind_total = 0
    blind_detail: list[dict[str, Any]] = []
    for service in available_services():
        spec = load_spec(service)
        cov = coverage_for_spec(posture, spec)
        total += len(cov)
        blind = [c for c in cov if not c["covered"]]
        blind_total += len(blind)
        per_service[service] = {"covered": len(cov) - len(blind), "blind": len(blind)}
        for c in blind:
            blind_detail.append({"service": service, **c})

    if not posture.get("trails"):
        severity = Severity.HIGH
        title = "Logging posture could not be determined"
    elif blind_total:
        severity = Severity.MEDIUM
        title = f"{blind_total} of {total} scenario(s) across {len(per_service)} services are blind"
    else:
        severity = Severity.INFO
        title = f"All {total} scenario(s) across {len(per_service)} services are covered"

    ctx.bundle.add_finding(
        "coverage_summary", severity, title,
        "Account-wide logging coverage. BLIND scenarios have their required "
        "logging turned off; enabling it (a management trail; data events for the "
        "listed resource types) is the way to close each gap.",
        evidence=[
            {"posture": {
                "management_events_logged": posture.get("management_events_logged"),
                "management_read_write": posture.get("management_read_write"),
                "data_event_resource_types": posture.get("data_event_resource_types"),
                "multi_region_logging": posture.get("multi_region_logging"),
                "config_recording_home_region": posture.get("config_recording_home_region"),
                "trails": posture.get("trails"),
                "discovery_errors": posture.get("errors"),
            }},
            {"per_service": per_service},
            {"blind_scenarios": blind_detail},
        ],
    )


def run_assessment(
    session: Any, region: str | None = None, regions: list[str] | None = None
) -> EvidenceBundle:
    """Assess logging coverage across every service spec (read-only)."""
    params = {"region": region or "us-east-1", "regions": regions}
    return run_playbook(
        "logging_coverage_assessment",
        [Step("caller_identity", _assessment_identity), Step("assess", _assessment_all)],
        session, params,
    )
