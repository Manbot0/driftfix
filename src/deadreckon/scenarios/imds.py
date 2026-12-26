"""Scenario: IMDS exposure and instance-credential theft.

Investigates instance-metadata (IMDS) exposure and the theft of EC2
instance-role credentials -- the surface abused by recent AI/agentic campaigns
(e.g. ARTEX, whose own hunting guidance flags "instance-role credentials used
from a non-AWS IP"). Read-only, multi-region, and deterministic: every rule is
a hard condition, so the same inputs always yield the same findings.

    1. caller_identity        - (STS)             operating account/principal
    2. imds_posture           - (EC2 Describe)    IMDSv1-usable / hop-limit>=2
    3. collect_activity       - (CloudTrail)      management-event history
    4. instance_credential_use- (derived)         instance-role creds off-box
    5. anonymous_access       - (derived)         unauthenticated recon

Sourcing note: the IMDS posture rules come from the AWS EC2 metadata-options
docs (HttpTokens/HttpEndpoint/HttpPutResponseHopLimit). The off-box-credential
and anonymous-recon signals come from the ARTEX writeup's hunting guidance.

Determinism: step 4 correlates by exact match -- an EC2 instance-role session
carries the instance ID as its session name, so we compare the call's source
IP against that instance's own IPs from DescribeInstances. No scores, no
thresholds.
"""

from __future__ import annotations

from typing import Any

from ..cloudtrail import (
    MAX_PAGES,
    ParsedEvent,
    collect_management_events,
    resolve_regions,
)
from ..evidence import EvidenceBundle, Severity
from ..runner import IncidentContext, Step, run_playbook

SCENARIO = "imds"


def _events(ctx: IncidentContext) -> list[ParsedEvent]:
    return ctx.cache.get("events", [])


def _identity(ev: ParsedEvent) -> dict[str, Any]:
    ui = ev.raw.get("userIdentity")
    return ui if isinstance(ui, dict) else {}


def caller_identity(ctx: IncidentContext) -> None:
    sts = ctx.client("sts")
    ctx.record_call("sts", "GetCallerIdentity", {}, "Establish the operating account/principal.")
    ident = sts.get_caller_identity()
    ctx.bundle.subject = {
        "account": ident.get("Account"),
        "arn": ident.get("Arn"),
        "user_id": ident.get("UserId"),
    }
    ctx.bundle.add_finding(
        "caller_identity", Severity.INFO, "Operating identity established",
        f"Investigating IMDS exposure in account {ident.get('Account')}.",
        evidence=[ctx.bundle.subject],
    )


def _describe_instances(ctx: IncidentContext, regions: list[str]) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
    for region in regions:
        ec2 = ctx.client("ec2", region=region)
        ctx.record_call(
            "ec2", "DescribeInstances", {"region": region},
            f"Read instance metadata options and IPs in {region}.",
        )
        token = None
        pages = 0
        while True:
            kwargs: dict[str, Any] = {"MaxResults": 100}
            if token:
                kwargs["NextToken"] = token
            resp = ec2.describe_instances(**kwargs)
            for reservation in resp.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    inst["_region"] = region
                    instances.append(inst)
            token = resp.get("NextToken")
            pages += 1
            if not token or pages >= MAX_PAGES:
                break
    return instances


def _instance_ips(inst: dict[str, Any]) -> set[str]:
    ips: set[str] = set()
    for key in ("PrivateIpAddress", "PublicIpAddress"):
        if inst.get(key):
            ips.add(inst[key])
    for nic in inst.get("NetworkInterfaces", []):
        for pa in nic.get("PrivateIpAddresses", []):
            if pa.get("PrivateIpAddress"):
                ips.add(pa["PrivateIpAddress"])
            assoc = pa.get("Association") or {}
            if assoc.get("PublicIp"):
                ips.add(assoc["PublicIp"])
    return ips


def imds_posture(ctx: IncidentContext) -> None:
    regions = resolve_regions(ctx)
    ctx.cache["regions"] = regions
    instances = _describe_instances(ctx, regions)

    ip_map: dict[str, set[str]] = {}
    v1_usable: list[dict[str, Any]] = []
    hop_exposed: list[dict[str, Any]] = []
    for inst in instances:
        iid = inst.get("InstanceId")
        if iid:
            ip_map[iid] = _instance_ips(inst)
        opts = inst.get("MetadataOptions") or {}
        if opts.get("HttpEndpoint") != "enabled":
            continue  # metadata endpoint off -> not reachable, not exposed
        record = {
            "instance_id": iid,
            "region": inst.get("_region"),
            "http_tokens": opts.get("HttpTokens"),
            "hop_limit": opts.get("HttpPutResponseHopLimit"),
        }
        if opts.get("HttpTokens") == "optional":
            v1_usable.append(record)
        hop = opts.get("HttpPutResponseHopLimit")
        if isinstance(hop, int) and hop >= 2:
            hop_exposed.append(record)

    ctx.cache["instance_ips"] = ip_map

    if v1_usable:
        ctx.bundle.add_finding(
            "imds_posture", Severity.HIGH,
            f"{len(v1_usable)} instance(s) allow IMDSv1",
            "These instances have HttpTokens=optional, so IMDSv1 is usable. "
            "IMDSv1 is reachable via SSRF and is the classic path to stealing "
            "instance-role credentials. Require IMDSv2 (HttpTokens=required).",
            evidence=[{"instances": v1_usable}],
        )
    if hop_exposed:
        ctx.bundle.add_finding(
            "imds_posture", Severity.MEDIUM,
            f"{len(hop_exposed)} instance(s) have IMDS hop limit >= 2",
            "A metadata hop limit of 2 or more lets containers or a proxied "
            "request reach IMDS (and its credentials) even when IMDSv2 is "
            "required. Set HttpPutResponseHopLimit=1 unless containers need it.",
            evidence=[{"instances": hop_exposed}],
        )
    if not v1_usable and not hop_exposed:
        ctx.bundle.add_finding(
            "imds_posture", Severity.INFO, "No IMDS exposure found",
            f"Checked {len(instances)} instance(s); none allow IMDSv1 or a hop "
            "limit >= 2.",
            evidence=[{"instance_count": len(instances)}],
        )


def collect_activity(ctx: IncidentContext) -> None:
    lookback = ctx.params["lookback_days"]
    regions = ctx.cache.get("regions") or resolve_regions(ctx)
    events = collect_management_events(ctx, lookback_days=lookback, regions=regions)
    ctx.cache["events"] = events
    ctx.bundle.add_finding(
        "collect_activity", Severity.INFO, "Activity collected",
        f"Collected {len(events)} management events across {len(regions)} "
        f"region(s) over the last {lookback} day(s) (bounded sample).",
        evidence=[{"event_count": len(events)}],
    )


def instance_credential_use(ctx: IncidentContext) -> None:
    ip_map: dict[str, set[str]] = ctx.cache.get("instance_ips", {})
    off_box: list[dict[str, Any]] = []
    uncorrelated: list[dict[str, Any]] = []

    for ev in _events(ctx):
        ident = _identity(ev)
        if ident.get("type") != "AssumedRole":
            continue
        arn = ident.get("arn") or ""
        session_name = arn.rsplit("/", 1)[-1] if "/" in arn else ""
        if not session_name.startswith("i-"):
            continue  # not an EC2 instance-role session
        src = ev.source_ip
        if not src or src == "AWS Internal" or src.endswith("amazonaws.com"):
            continue  # service/internal call, not an external use
        row = {
            "instance_id": session_name,
            "source_ip": src,
            "event": ev.name,
            "time": ev.time,
            "role_arn": arn,
        }
        known = ip_map.get(session_name)
        if known is None:
            uncorrelated.append(row)
        elif src not in known:
            off_box.append(row)

    if off_box:
        ctx.bundle.add_finding(
            "instance_credential_use", Severity.HIGH,
            f"{len(off_box)} instance-role call(s) from a non-instance IP",
            "EC2 instance-role credentials were used from a source IP that is "
            "not one of the instance's own IPs -- a strong sign the credentials "
            "were stolen from IMDS and used off-box. Note: instances that egress "
            "through a NAT gateway legitimately show the NAT IP; verify these "
            "source IPs against your known NAT/egress addresses.",
            evidence=[{"calls": off_box}],
        )
    if uncorrelated:
        ctx.bundle.add_finding(
            "instance_credential_use", Severity.MEDIUM,
            f"{len(uncorrelated)} instance-role call(s) could not be correlated",
            "These calls used an EC2 instance-role session whose instance was "
            "not found in DescribeInstances (terminated, or in a region not "
            "swept). Confirm the instance existed and owned these credentials.",
            evidence=[{"calls": uncorrelated}],
        )
    if not off_box and not uncorrelated:
        ctx.bundle.add_finding(
            "instance_credential_use", Severity.INFO,
            "No off-box instance-role credential use",
            "Every instance-role call came from the owning instance's own IPs.",
        )


def anonymous_access(ctx: IncidentContext) -> None:
    hits: list[dict[str, Any]] = []
    for ev in _events(ctx):
        ident = _identity(ev)
        account = str(ident.get("accountId", "")).lower()
        if ident.get("type") == "AWSAccount" and account == "anonymous":
            hits.append({"event": ev.name, "time": ev.time, "source_ip": ev.source_ip})

    sev = Severity.MEDIUM if hits else Severity.INFO
    ctx.bundle.add_finding(
        "anonymous_access", sev,
        f"{len(hits)} unauthenticated request(s)" if hits else "No anonymous access",
        "Unauthenticated (anonymous) requests were recorded -- a recon pattern "
        "seen in agentic campaigns probing public resources before using any "
        "credential."
        if hits else "No unauthenticated (anonymous) requests in the window.",
        evidence=[{"events": hits}],
    )


def build_playbook() -> list[Step]:
    return [
        Step("caller_identity", caller_identity),
        Step("imds_posture", imds_posture),
        Step("collect_activity", collect_activity),
        Step("instance_credential_use", instance_credential_use),
        Step("anonymous_access", anonymous_access),
    ]


def run(
    session: Any,
    lookback_days: int = 14,
    region: str | None = None,
    regions: list[str] | None = None,
) -> EvidenceBundle:
    params = {
        "lookback_days": lookback_days,
        "region": region or "us-east-1",
        "regions": regions,
    }
    return run_playbook(SCENARIO, build_playbook(), session, params)
