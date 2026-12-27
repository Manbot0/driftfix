"""Tests for the containment operator (advisory, deterministic, no AWS calls)."""

from driftfix import containment


def _bundle(scenario, findings, subject=None):
    return {
        "scenario": scenario,
        "subject": subject or {},
        "findings": findings,
    }


def _finding(step, severity, title="t", evidence=None):
    return {"step": step, "severity": severity, "title": title, "evidence": evidence or []}


def test_info_findings_produce_no_recommendations():
    bundle = _bundle("imds", [_finding("imds_posture", "info")])
    out = containment.recommend(bundle)
    assert out["recommendation_count"] == 0
    assert out["recommendations"] == []


def test_unmapped_step_is_skipped():
    bundle = _bundle("imds", [_finding("collect_activity", "info")])
    assert containment.recommend(bundle)["recommendation_count"] == 0


def test_imds_posture_recommends_require_imdsv2():
    bundle = _bundle("imds", [_finding("imds_posture", "high")])
    out = containment.recommend(bundle)
    assert out["recommendation_count"] == 1
    action = out["recommendations"][0]["actions"][0]
    assert "modify-instance-metadata-options" in action["cli"]
    assert "--http-tokens required" in action["cli"]
    assert action["reversible"] is True


def test_instance_id_is_filled_from_evidence():
    finding = _finding(
        "instance_credential_use", "high",
        evidence=[{"calls": [{"instance_id": "i-0abc123", "source_ip": "203.0.113.9"}]}],
    )
    out = containment.recommend(_bundle("imds", [finding]))
    cli = out["recommendations"][0]["actions"][0]["cli"]
    assert "i-0abc123" in cli
    assert "{instance_id}" not in cli


def test_all_instance_ids_filled_for_a_multi_instance_finding():
    finding = _finding(
        "imds_posture", "high",
        evidence=[{"instances": [
            {"instance_id": "i-0aaa", "region": "us-east-1"},
            {"instance_id": "i-0bbb", "region": "eu-west-1"},
        ]}],
    )
    out = containment.recommend(_bundle("imds", [finding]))
    clis = [a["cli"] for a in out["recommendations"][0]["actions"]]
    # one CLI per instance, each carrying its own id and region
    assert any("i-0aaa" in c and "us-east-1" in c for c in clis)
    assert any("i-0bbb" in c and "eu-west-1" in c for c in clis)
    assert "{instance_id}" not in " ".join(clis)


def test_access_key_filled_from_subject():
    bundle = _bundle(
        "compromised_credential",
        [_finding("identify_principal", "high")],
        subject={"access_key_id": "AKIAEXAMPLE", "username": "dev"},
    )
    cli = containment.recommend(bundle)["recommendations"][0]["actions"][0]["cli"]
    assert "AKIAEXAMPLE" in cli
    assert "--user-name dev" in cli
    assert "Inactive" in cli  # least-destructive: deactivate, not delete


def test_missing_identifiers_leave_placeholder():
    bundle = _bundle("compromised_credential", [_finding("identify_principal", "high")])
    cli = containment.recommend(bundle)["recommendations"][0]["actions"][0]["cli"]
    assert "<ACCESS_KEY_ID>" in cli


def test_advisory_notice_present_and_executes_nothing():
    out = containment.recommend(_bundle("foothold", [_finding("privilege_grants", "critical")]))
    assert "Advisory only" in out["advisory"]
    assert "executes nothing" in out["advisory"]


def test_deterministic_same_input_same_actions():
    bundle = _bundle("foothold", [_finding("control_tampering", "critical")])
    a = containment.recommend(bundle)["recommendations"]
    b = containment.recommend(bundle)["recommendations"]
    assert a == b  # identical findings -> identical recommendations


def test_order_follows_finding_order():
    bundle = _bundle(
        "foothold",
        [
            _finding("new_principals", "high"),
            _finding("privilege_grants", "critical"),
            _finding("control_tampering", "critical"),
        ],
    )
    steps = [r["step"] for r in containment.recommend(bundle)["recommendations"]]
    assert steps == ["new_principals", "privilege_grants", "control_tampering"]
