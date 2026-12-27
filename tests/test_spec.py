"""Tests for the service-playbook spec loader and validator."""

import copy

import pytest

from driftfix import spec


def test_all_shipped_specs_validate():
    specs = spec.load_all_specs()
    assert {"iam", "s3", "ec2"}.issubset(specs.keys())


def test_available_services_includes_core():
    services = spec.available_services()
    assert "iam" in services and "s3" in services and "ec2" in services


def test_filename_stem_must_match_service():
    s = spec.load_spec("iam")
    bad = copy.deepcopy(s)
    bad["service"] = "notiam"
    problems = spec.validate_spec(bad, stem="iam")
    assert any("filename stem" in p for p in problems)


def test_missing_containment_is_invalid():
    s = copy.deepcopy(spec.load_spec("s3"))
    s["scenarios"][0]["containment"] = []
    assert any("containment" in p for p in spec.validate_spec(s, stem="s3"))


def test_bad_severity_is_invalid():
    s = copy.deepcopy(spec.load_spec("ec2"))
    s["scenarios"][0]["severity"] = "catastrophic"
    assert any("severity" in p for p in spec.validate_spec(s, stem="ec2"))


def test_duplicate_scenario_id_is_invalid():
    s = copy.deepcopy(spec.load_spec("iam"))
    s["scenarios"][1]["id"] = s["scenarios"][0]["id"]
    assert any("duplicate id" in p for p in spec.validate_spec(s, stem="iam"))


def test_empty_hunt_actions_is_invalid():
    s = copy.deepcopy(spec.load_spec("iam"))
    s["scenarios"][0]["hunt"]["actions"] = []
    assert any("hunt.actions" in p for p in spec.validate_spec(s, stem="iam"))


def test_reversible_must_be_boolean():
    s = copy.deepcopy(spec.load_spec("s3"))
    s["scenarios"][0]["containment"][0]["reversible"] = "yes"
    assert any("reversible" in p for p in spec.validate_spec(s, stem="s3"))


def test_schema_version_absent_is_valid():
    s = spec.load_spec("iam")
    assert "schema_version" not in s or s["schema_version"] == spec.SCHEMA_VERSION
    assert spec.validate_spec(s, stem="iam") == []


def test_declared_schema_version_must_match_lock():
    s = copy.deepcopy(spec.load_spec("iam"))
    s["schema_version"] = spec.SCHEMA_VERSION
    assert spec.validate_spec(s, stem="iam") == []
    s["schema_version"] = "2.0"
    assert any("schema_version" in p for p in spec.validate_spec(s, stem="iam"))


def test_load_unknown_service_raises():
    with pytest.raises(FileNotFoundError):
        spec.load_spec("does-not-exist")


def test_core_specs_use_known_event_sources():
    expected = {
        "iam": "iam.amazonaws.com",
        "s3": "s3.amazonaws.com",
        "ec2": "ec2.amazonaws.com",
        "ses": "ses.amazonaws.com",
        "cognito": "cognito-idp.amazonaws.com",
        "bedrock": "bedrock.amazonaws.com",
        "lambda": "lambda.amazonaws.com",
        "sts": "sts.amazonaws.com",
        "kms": "kms.amazonaws.com",
        "secretsmanager": "secretsmanager.amazonaws.com",
        "rds": "rds.amazonaws.com",
        "dynamodb": "dynamodb.amazonaws.com",
        "cloudtrail": "cloudtrail.amazonaws.com",
        "guardduty": "guardduty.amazonaws.com",
        "sns": "sns.amazonaws.com",
        "sqs": "sqs.amazonaws.com",
        "eks": "eks.amazonaws.com",
        "ecs": "ecs.amazonaws.com",
        "ecr": "ecr.amazonaws.com",
        "efs": "elasticfilesystem.amazonaws.com",
        "route53": "route53.amazonaws.com",
        "cloudformation": "cloudformation.amazonaws.com",
        "ssm": "ssm.amazonaws.com",
        "organizations": "organizations.amazonaws.com",
        "config": "config.amazonaws.com",
        "glue": "glue.amazonaws.com",
        "athena": "athena.amazonaws.com",
        "redshift": "redshift.amazonaws.com",
        "sagemaker": "sagemaker.amazonaws.com",
        "apigateway": "apigateway.amazonaws.com",
        "cloudfront": "cloudfront.amazonaws.com",
        "elb": "elasticloadbalancing.amazonaws.com",
        "backup": "backup.amazonaws.com",
        "acm": "acm.amazonaws.com",
        "datasync": "datasync.amazonaws.com",
        "emr": "elasticmapreduce.amazonaws.com",
        "connect": "connect.amazonaws.com",
        "pcs": "pcs.amazonaws.com",
        "rekognition": "rekognition.amazonaws.com",
        "rdsdata": "rdsdata.amazonaws.com",
        "agentcore": "bedrock-agentcore.amazonaws.com",
        "bedrockmantle": "bedrock-mantle.amazonaws.com",
        "eventbridge": "events.amazonaws.com",
        "cloudwatchlogs": "logs.amazonaws.com",
        "securityhub": "securityhub.amazonaws.com",
        "macie": "macie2.amazonaws.com",
        "codebuild": "codebuild.amazonaws.com",
        "codepipeline": "codepipeline.amazonaws.com",
        "transfer": "transfer.amazonaws.com",
        "inspector2": "inspector2.amazonaws.com",
    }
    for service, source in expected.items():
        assert spec.load_spec(service)["event_source"] == source
