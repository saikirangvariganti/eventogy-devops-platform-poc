"""
test_poc.py — 90+ pytest tests for eventogy-devops-platform-poc.

Tests cover:
  - aws_infra: EC2, RDS, S3, IAM, VPC, Route53, CloudFront, CloudWatch,
               cost optimisation, AWS Backup
  - cicd_pipeline: GitHub Actions, CodePipeline, CodeBuild, promotion logic
  - security_compliance: ISO 27001, Cyber Essentials, patch management,
                         access control, secret scanning, GDPR
  - docker_terraform: Dockerfile analysis, Terraform stubs, plan parsing, DR
"""

from __future__ import annotations

import sys
from pathlib import Path
from datetime import date, timedelta

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.aws_infra import (
    EC2Instance,
    RDSInstance,
    S3Bucket,
    IAMPolicy,
    validate_cidr,
    generate_vpc_config,
    subnet_cidrs,
    build_route53_record,
    build_cloudfront_distribution,
    build_cloudwatch_alarm,
    recommend_rightsizing,
    build_backup_plan,
    INSTANCE_MONTHLY_COST_USD,
)
from src.cicd_pipeline import (
    GHAWorkflow,
    build_php_deploy_workflow,
    extract_secrets_from_workflow,
    build_codepipeline_config,
    build_codebuild_project,
    next_environment,
    can_promote,
    PROMOTION_ORDER,
)
from src.security_compliance import (
    ComplianceControl,
    build_iso27001_checklist,
    calculate_compliance_score,
    CyberEssentialsAssessment,
    PatchRecord,
    check_patch_compliance,
    UserAccount,
    review_access,
    scan_for_hardcoded_secrets,
    hash_secret_value,
    classify_data,
    retention_policy_days,
)
from src.docker_terraform import (
    parse_dockerfile,
    generate_php_dockerfile,
    DockerfileAnalysis,
    terraform_aws_instance,
    terraform_aws_s3_bucket,
    terraform_aws_rds,
    terraform_aws_ecs_service,
    parse_terraform_plan_summary,
    is_destructive_plan,
    DRConfig,
    build_eventogy_dr_config,
    store_secret,
    retrieve_secret,
    delete_secret,
)

import pytest


# ===========================================================================
# EC2Instance tests (8 tests)
# ===========================================================================

def test_ec2_instance_is_running():
    inst = EC2Instance("i-001", "t3.medium", state="running")
    assert inst.is_running() is True


def test_ec2_instance_stopped_not_running():
    inst = EC2Instance("i-002", "t3.medium", state="stopped")
    assert inst.is_running() is False


def test_ec2_instance_to_dict_keys():
    inst = EC2Instance("i-003", "m5.large", tags={"Env": "prod"})
    d = inst.to_dict()
    assert "instance_id" in d
    assert "instance_type" in d
    assert "state" in d
    assert "tags" in d
    assert "ami_id" in d


def test_ec2_instance_to_dict_values():
    inst = EC2Instance("i-004", "c5.xlarge", state="running", tags={"Name": "web"})
    d = inst.to_dict()
    assert d["instance_id"] == "i-004"
    assert d["instance_type"] == "c5.xlarge"
    assert d["tags"]["Name"] == "web"


def test_ec2_instance_default_state_running():
    inst = EC2Instance("i-005", "t3.micro")
    assert inst.state == "running"


def test_ec2_instance_default_ami():
    inst = EC2Instance("i-006", "t3.micro")
    assert inst.ami_id.startswith("ami-")


def test_ec2_instance_pending_not_running():
    inst = EC2Instance("i-007", "t3.micro", state="pending")
    assert inst.is_running() is False


def test_ec2_instance_tags_empty_by_default():
    inst = EC2Instance("i-008", "t3.micro")
    assert inst.tags == {}


# ===========================================================================
# RDSInstance tests (6 tests)
# ===========================================================================

def test_rds_backup_enabled_when_retention_positive():
    rds = RDSInstance("db-01", "mysql", "8.0.32", "db.t3.micro", backup_retention_period=7)
    assert rds.is_backup_enabled() is True


def test_rds_backup_disabled_when_retention_zero():
    rds = RDSInstance("db-02", "mysql", "8.0.32", "db.t3.micro", backup_retention_period=0)
    assert rds.is_backup_enabled() is False


def test_rds_compliant_when_all_flags_set():
    rds = RDSInstance("db-03", "postgres", "14.7", "db.t3.medium",
                      multi_az=True, backup_retention_period=7, storage_encrypted=True)
    assert rds.is_compliant() is True


def test_rds_not_compliant_without_multi_az():
    rds = RDSInstance("db-04", "mysql", "8.0.32", "db.t3.micro",
                      multi_az=False, backup_retention_period=7, storage_encrypted=True)
    assert rds.is_compliant() is False


def test_rds_not_compliant_without_encryption():
    rds = RDSInstance("db-05", "postgres", "14.7", "db.t3.micro",
                      multi_az=True, backup_retention_period=7, storage_encrypted=False)
    assert rds.is_compliant() is False


def test_rds_not_compliant_without_backup():
    rds = RDSInstance("db-06", "mysql", "8.0.32", "db.t3.micro",
                      multi_az=True, backup_retention_period=0, storage_encrypted=True)
    assert rds.is_compliant() is False


# ===========================================================================
# S3Bucket tests (6 tests)
# ===========================================================================

def test_s3_dr_ready_when_versioning_and_replication():
    b = S3Bucket("my-bucket", versioning_enabled=True, cross_region_replication=True)
    assert b.is_dr_ready() is True


def test_s3_not_dr_ready_without_replication():
    b = S3Bucket("my-bucket", versioning_enabled=True, cross_region_replication=False)
    assert b.is_dr_ready() is False


def test_s3_secure_when_public_blocked_and_encrypted():
    b = S3Bucket("my-bucket", public_access_blocked=True, server_side_encryption=True)
    assert b.is_secure() is True


def test_s3_not_secure_without_encryption():
    b = S3Bucket("my-bucket", public_access_blocked=True, server_side_encryption=False)
    assert b.is_secure() is False


def test_s3_not_secure_without_public_block():
    b = S3Bucket("my-bucket", public_access_blocked=False, server_side_encryption=True)
    assert b.is_secure() is False


def test_s3_default_region():
    b = S3Bucket("my-bucket")
    assert b.region == "eu-west-2"


# ===========================================================================
# IAMPolicy tests (5 tests)
# ===========================================================================

def test_iam_wildcard_action_detected():
    policy = IAMPolicy("test", {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::*"}]})
    assert policy.has_wildcard_action() is True


def test_iam_no_wildcard_action():
    policy = IAMPolicy("test", {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::*"}]})
    assert policy.has_wildcard_action() is False


def test_iam_wildcard_resource_detected():
    policy = IAMPolicy("test", {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert policy.has_wildcard_resource() is True


def test_iam_no_wildcard_resource():
    policy = IAMPolicy("test", {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket/*"}]})
    assert policy.has_wildcard_resource() is False


def test_iam_empty_statement_no_wildcards():
    policy = IAMPolicy("empty", {"Statement": []})
    assert policy.has_wildcard_action() is False
    assert policy.has_wildcard_resource() is False


# ===========================================================================
# VPC / CIDR tests (6 tests)
# ===========================================================================

def test_validate_cidr_valid():
    assert validate_cidr("10.0.0.0/16") is True


def test_validate_cidr_invalid():
    assert validate_cidr("999.999.999.999/99") is False


def test_validate_cidr_single_host():
    assert validate_cidr("192.168.1.1/32") is True


def test_generate_vpc_config_keys():
    cfg = generate_vpc_config("10.0.0.0/16", "eventogy-vpc")
    assert cfg["vpc_name"] == "eventogy-vpc"
    assert cfg["enable_dns_support"] is True
    assert cfg["enable_dns_hostnames"] is True


def test_generate_vpc_config_invalid_cidr():
    with pytest.raises(ValueError):
        generate_vpc_config("not-a-cidr", "bad-vpc")


def test_subnet_cidrs_count():
    subnets = subnet_cidrs("10.0.0.0/16", count=3)
    assert len(subnets) == 3
    assert all("/" in s for s in subnets)


# ===========================================================================
# Route53 tests (4 tests)
# ===========================================================================

def test_route53_record_structure():
    rec = build_route53_record("Z1234", "api.eventogy.com", "A", "1.2.3.4")
    assert "HostedZoneId" in rec
    assert rec["HostedZoneId"] == "Z1234"


def test_route53_record_type_in_batch():
    rec = build_route53_record("Z5678", "www.eventogy.com", "CNAME", "lb.amazonaws.com")
    change = rec["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert change["Type"] == "CNAME"


def test_route53_invalid_record_type():
    with pytest.raises(ValueError):
        build_route53_record("Z1234", "x.com", "BOGUS", "1.1.1.1")


def test_route53_record_ttl():
    rec = build_route53_record("Z1234", "test.com", "TXT", '"v=spf1 include:example.com ~all"')
    change = rec["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
    assert change["TTL"] == 300


# ===========================================================================
# CloudFront tests (3 tests)
# ===========================================================================

def test_cloudfront_distribution_enabled():
    dist = build_cloudfront_distribution("eventogy.s3.amazonaws.com")
    assert dist["Enabled"] is True


def test_cloudfront_https_redirect():
    dist = build_cloudfront_distribution("origin.eventogy.com")
    assert dist["DefaultCacheBehavior"]["ViewerProtocolPolicy"] == "redirect-to-https"


def test_cloudfront_http2():
    dist = build_cloudfront_distribution("origin.eventogy.com")
    assert dist["HttpVersion"] == "http2"


# ===========================================================================
# CloudWatch alarm tests (5 tests)
# ===========================================================================

def test_cloudwatch_alarm_structure():
    alarm = build_cloudwatch_alarm("high-cpu", "CPUUtilization", "AWS/EC2", 80.0)
    assert alarm["AlarmName"] == "high-cpu"
    assert alarm["Threshold"] == 80.0


def test_cloudwatch_alarm_default_comparison():
    alarm = build_cloudwatch_alarm("high-cpu", "CPUUtilization", "AWS/EC2", 80.0)
    assert alarm["ComparisonOperator"] == "GreaterThanThreshold"


def test_cloudwatch_alarm_invalid_comparison():
    with pytest.raises(ValueError):
        build_cloudwatch_alarm("bad", "CPUUtilization", "AWS/EC2", 80.0, comparison="IsEqual")


def test_cloudwatch_alarm_has_actions():
    alarm = build_cloudwatch_alarm("cpu", "CPUUtilization", "AWS/EC2", 70.0)
    assert len(alarm["AlarmActions"]) == 1


def test_cloudwatch_alarm_treat_missing_data():
    alarm = build_cloudwatch_alarm("mem", "MemoryUtilization", "CWAgent", 90.0)
    assert alarm["TreatMissingData"] == "notBreaching"


# ===========================================================================
# Cost optimisation tests (5 tests)
# ===========================================================================

def test_recommend_rightsizing_low_cpu_suggests_downsize():
    result = recommend_rightsizing("m5.xlarge", 10.0)
    assert result["recommendation"] == "downsize"
    assert result["suggested_instance"] == "m5.large"


def test_recommend_rightsizing_high_cpu_no_change():
    result = recommend_rightsizing("m5.xlarge", 75.0)
    assert result["recommendation"] == "no_change"


def test_recommend_rightsizing_monthly_saving_positive():
    result = recommend_rightsizing("m5.xlarge", 5.0)
    assert result["monthly_saving_usd"] > 0


def test_recommend_rightsizing_invalid_cpu():
    with pytest.raises(ValueError):
        recommend_rightsizing("m5.large", 110.0)


def test_recommend_rightsizing_unknown_instance():
    result = recommend_rightsizing("x1.32xlarge", 5.0)
    assert result["recommendation"] == "no_change"


# ===========================================================================
# Backup plan tests (3 tests)
# ===========================================================================

def test_backup_plan_structure():
    plan = build_backup_plan("daily-backup", "0 2 * * ? *", 30)
    assert "BackupPlan" in plan
    assert plan["BackupPlan"]["BackupPlanName"] == "daily-backup"


def test_backup_plan_retention():
    plan = build_backup_plan("weekly", "0 3 ? * SUN *", 90)
    rule = plan["BackupPlan"]["Rules"][0]
    assert rule["Lifecycle"]["DeleteAfterDays"] == 90


def test_backup_plan_invalid_retention():
    with pytest.raises(ValueError):
        build_backup_plan("bad", "0 * * * ? *", 0)


# ===========================================================================
# GitHub Actions workflow tests (8 tests)
# ===========================================================================

def test_gha_workflow_valid():
    wf = GHAWorkflow("deploy", ["push"], {"build": {"runs-on": "ubuntu-latest", "steps": []}})
    assert wf.is_valid() is True


def test_gha_workflow_no_name_invalid():
    wf = GHAWorkflow("", ["push"], {"build": {"steps": []}})
    errors = wf.validate()
    assert any("name" in e.lower() for e in errors)


def test_gha_workflow_invalid_trigger():
    wf = GHAWorkflow("test", ["bogus_event"], {"build": {"steps": []}})
    errors = wf.validate()
    assert any("bogus_event" in e for e in errors)


def test_gha_workflow_no_jobs_invalid():
    wf = GHAWorkflow("deploy", ["push"], {})
    errors = wf.validate()
    assert any("job" in e.lower() for e in errors)


def test_build_php_deploy_workflow_dev():
    wf = build_php_deploy_workflow("dev")
    assert wf.is_valid() is True
    assert "deploy" in wf.jobs


def test_build_php_deploy_workflow_production():
    wf = build_php_deploy_workflow("production")
    assert wf.jobs["deploy"]["environment"] == "production"


def test_build_php_deploy_workflow_invalid_env():
    with pytest.raises(ValueError):
        build_php_deploy_workflow("qa")


def test_extract_secrets_from_workflow():
    wf = build_php_deploy_workflow("staging")
    d = wf.to_yaml_dict()
    import json
    raw = json.dumps(d)
    # Inject a fake secret ref
    raw_with_secret = raw.replace('"ubuntu-latest"', '"ubuntu-latest"').replace(
        "eventogy-app", "eventogy-app-${{ secrets.DEPLOY_TOKEN }}"
    )
    # Direct call
    secrets = extract_secrets_from_workflow({"run": "${{ secrets.AWS_ACCESS_KEY_ID }} and ${{ secrets.AWS_SECRET_ACCESS_KEY }}"})
    assert "AWS_ACCESS_KEY_ID" in secrets
    assert "AWS_SECRET_ACCESS_KEY" in secrets


# ===========================================================================
# CodePipeline / CodeBuild tests (6 tests)
# ===========================================================================

def test_codepipeline_config_stages():
    cfg = build_codepipeline_config("eventogy-pipe", "artifacts-bucket", "staging")
    stages = cfg["pipeline"]["stages"]
    stage_names = [s["name"] for s in stages]
    assert "Source" in stage_names
    assert "Build" in stage_names
    assert "Deploy" in stage_names


def test_codepipeline_empty_name_raises():
    with pytest.raises(ValueError):
        build_codepipeline_config("", "bucket", "dev")


def test_codepipeline_artifact_store():
    cfg = build_codepipeline_config("pipe1", "my-bucket", "dev")
    assert cfg["pipeline"]["artifactStore"]["location"] == "my-bucket"


def test_codebuild_project_structure():
    proj = build_codebuild_project("eventogy-build")
    assert proj["name"] == "eventogy-build"
    assert proj["environment"]["privilegedMode"] is True


def test_codebuild_project_default_buildspec():
    proj = build_codebuild_project("proj")
    assert proj["source"]["buildspec"] == "buildspec.yml"


def test_codebuild_project_custom_buildspec():
    proj = build_codebuild_project("proj", "ci/buildspec.yml")
    assert proj["source"]["buildspec"] == "ci/buildspec.yml"


# ===========================================================================
# Promotion logic tests (5 tests)
# ===========================================================================

def test_next_environment_dev_to_staging():
    assert next_environment("dev") == "staging"


def test_next_environment_staging_to_production():
    assert next_environment("staging") == "production"


def test_next_environment_production_returns_none():
    assert next_environment("production") is None


def test_next_environment_unknown_raises():
    with pytest.raises(ValueError):
        next_environment("qa")


def test_can_promote_with_approval():
    result = can_promote("staging", test_pass=True, approval_granted=True)
    assert result["can_promote"] is True
    assert result["next_env"] == "production"


# ===========================================================================
# ISO 27001 tests (6 tests)
# ===========================================================================

def test_iso27001_checklist_length():
    checklist = build_iso27001_checklist()
    assert len(checklist) == 14


def test_iso27001_control_not_implemented_by_default():
    checklist = build_iso27001_checklist()
    assert all(not c.implemented for c in checklist)


def test_iso27001_compliance_score_zero():
    checklist = build_iso27001_checklist()
    assert calculate_compliance_score(checklist) == 0.0


def test_iso27001_compliance_score_full():
    checklist = build_iso27001_checklist()
    for c in checklist:
        c.implemented = True
    assert calculate_compliance_score(checklist) == 100.0


def test_iso27001_audit_ready_with_evidence():
    ctrl = ComplianceControl("A.9", "Access control", implemented=True, evidence=["policy_doc.pdf"])
    assert ctrl.is_audit_ready() is True


def test_iso27001_not_audit_ready_without_evidence():
    ctrl = ComplianceControl("A.9", "Access control", implemented=True, evidence=[])
    assert ctrl.is_audit_ready() is False


# ===========================================================================
# Cyber Essentials tests (6 tests)
# ===========================================================================

def test_cyber_essentials_passed_all_controls():
    assessment = CyberEssentialsAssessment(
        boundary_firewalls=True,
        secure_configuration=True,
        access_control=True,
        malware_protection=True,
        patch_management=True,
    )
    assert assessment.passed() is True


def test_cyber_essentials_fails_missing_patch_management():
    assessment = CyberEssentialsAssessment(
        boundary_firewalls=True,
        secure_configuration=True,
        access_control=True,
        malware_protection=True,
        patch_management=False,
    )
    assert assessment.passed() is False


def test_cyber_essentials_failing_controls_list():
    assessment = CyberEssentialsAssessment(patch_management=False, access_control=False)
    failing = assessment.failing_controls()
    assert "patch_management" in failing
    assert "access_control" in failing


def test_cyber_essentials_score_full():
    a = CyberEssentialsAssessment(True, True, True, True, True)
    assert a.score() == 5


def test_cyber_essentials_score_partial():
    a = CyberEssentialsAssessment(True, True, False, False, False)
    assert a.score() == 2


def test_cyber_essentials_default_all_false():
    a = CyberEssentialsAssessment()
    assert a.passed() is False
    assert a.score() == 0


# ===========================================================================
# Patch management tests (5 tests)
# ===========================================================================

def test_patch_overdue_critical():
    today = date(2024, 3, 1)
    patch = PatchRecord("CVE-001", "critical", date(2024, 1, 1), applied_date=None)
    assert patch.days_overdue(today) > 0


def test_patch_not_overdue_when_applied():
    today = date(2024, 3, 1)
    patch = PatchRecord("CVE-002", "high", date(2024, 2, 1), applied_date=date(2024, 2, 15))
    assert patch.days_overdue(today) == 0


def test_patch_compliance_all_applied():
    today = date(2024, 3, 1)
    patches = [
        PatchRecord("P1", "medium", date(2024, 1, 1), applied_date=date(2024, 1, 10)),
        PatchRecord("P2", "low", date(2024, 2, 1), applied_date=date(2024, 2, 5)),
    ]
    result = check_patch_compliance(patches, today)
    assert result["compliant"] is True
    assert result["overdue"] == 0


def test_patch_compliance_with_overdue():
    today = date(2024, 6, 1)
    patches = [
        PatchRecord("P3", "critical", date(2024, 1, 1), applied_date=None),
    ]
    result = check_patch_compliance(patches, today)
    assert result["compliant"] is False
    assert "P3" in result["overdue_patch_ids"]


def test_patch_record_is_applied():
    p = PatchRecord("P4", "low", date(2024, 1, 1), applied_date=date(2024, 1, 5))
    assert p.is_applied() is True


# ===========================================================================
# Access control tests (4 tests)
# ===========================================================================

def test_review_access_no_mfa_flagged():
    accounts = [UserAccount("alice", ["developer"], mfa_enabled=False)]
    result = review_access(accounts)
    assert "alice" in result["no_mfa_users"]


def test_review_access_compliant_when_mfa_enabled():
    accounts = [UserAccount("bob", ["developer"], mfa_enabled=True, last_login_days_ago=10)]
    result = review_access(accounts)
    assert result["compliant"] is True


def test_review_access_inactive_user_flagged():
    accounts = [UserAccount("charlie", ["viewer"], mfa_enabled=True, last_login_days_ago=120)]
    result = review_access(accounts)
    assert "charlie" in result["inactive_users"]


def test_review_access_privileged_users():
    accounts = [UserAccount("dba", ["admin", "rds"], mfa_enabled=True)]
    result = review_access(accounts)
    assert "dba" in result["privileged_users"]


# ===========================================================================
# Secret scanning tests (4 tests)
# ===========================================================================

def test_scan_detects_password():
    code = "password = 'mySecret123'"
    found = scan_for_hardcoded_secrets(code)
    assert len(found) > 0


def test_scan_detects_aws_key():
    code = "key = 'AKIAIOSFODNN7EXAMPLE'"
    found = scan_for_hardcoded_secrets(code)
    assert len(found) > 0


def test_scan_clean_code():
    code = "result = compute_hash(value)"
    found = scan_for_hardcoded_secrets(code)
    assert len(found) == 0


def test_hash_secret_value_deterministic():
    h1 = hash_secret_value("my-secret")
    h2 = hash_secret_value("my-secret")
    assert h1 == h2
    assert len(h1) == 64  # SHA-256 hex


# ===========================================================================
# GDPR / data classification tests (4 tests)
# ===========================================================================

def test_classify_payment_info():
    assert classify_data("payment_info") == "restricted"


def test_classify_attendee_email():
    assert classify_data("attendee_email") == "confidential"


def test_classify_event_names():
    assert classify_data("event_names") == "public"


def test_retention_policy_restricted():
    assert retention_policy_days("restricted") == 365


# ===========================================================================
# Dockerfile analysis tests (8 tests)
# ===========================================================================

def test_parse_dockerfile_base_image():
    dockerfile = "FROM php:8.1-fpm-alpine\nRUN apk add curl\n"
    analysis = parse_dockerfile(dockerfile)
    assert analysis.base_image == "php:8.1-fpm-alpine"


def test_parse_dockerfile_exposed_port():
    dockerfile = "FROM php:8.1\nEXPOSE 80\n"
    analysis = parse_dockerfile(dockerfile)
    assert 80 in analysis.exposed_ports


def test_parse_dockerfile_no_healthcheck():
    dockerfile = "FROM php:8.1\nRUN echo hello\n"
    analysis = parse_dockerfile(dockerfile)
    assert analysis.has_healthcheck is False


def test_parse_dockerfile_runs_as_root_no_user():
    dockerfile = "FROM php:8.1\nEXPOSE 80\n"
    analysis = parse_dockerfile(dockerfile)
    assert analysis.runs_as_root is True


def test_parse_dockerfile_not_root_with_user():
    dockerfile = "FROM php:8.1\nUSER appuser\nEXPOSE 80\n"
    analysis = parse_dockerfile(dockerfile)
    assert analysis.runs_as_root is False


def test_parse_dockerfile_multi_stage():
    dockerfile = "FROM php:8.1 AS builder\nRUN composer install\nFROM php:8.1\nCOPY --from=builder /app .\n"
    analysis = parse_dockerfile(dockerfile)
    assert analysis.multi_stage is True


def test_generate_php_dockerfile_contains_healthcheck():
    df = generate_php_dockerfile()
    assert "HEALTHCHECK" in df


def test_dockerfile_security_issues_latest_tag():
    analysis = DockerfileAnalysis(
        base_image="php:latest",
        exposed_ports=[80],
        has_healthcheck=True,
        runs_as_root=False,
        multi_stage=True,
        env_vars=[],
    )
    issues = analysis.security_issues()
    assert any("latest" in i for i in issues)


# ===========================================================================
# Terraform stub tests (5 tests)
# ===========================================================================

def test_terraform_aws_instance_contains_resource():
    hcl = terraform_aws_instance("web", "ami-12345", "t3.medium")
    assert 'resource "aws_instance"' in hcl
    assert "t3.medium" in hcl


def test_terraform_aws_instance_with_tags():
    hcl = terraform_aws_instance("web", "ami-12345", "t3.medium", tags={"Env": "prod"})
    assert "Env" in hcl
    assert "prod" in hcl


def test_terraform_aws_s3_bucket_versioning():
    hcl = terraform_aws_s3_bucket("assets", "eventogy-assets")
    assert "versioning" in hcl
    assert "enabled = true" in hcl


def test_terraform_aws_rds_encrypted():
    hcl = terraform_aws_rds("db", "eventogy-db")
    assert "storage_encrypted    = true" in hcl


def test_terraform_aws_ecs_service_fargate():
    hcl = terraform_aws_ecs_service("app-service", "eventogy-cluster", "eventogy-app:1")
    assert "FARGATE" in hcl
    assert "desired_count   = 2" in hcl


# ===========================================================================
# Terraform plan parser tests (4 tests)
# ===========================================================================

def test_parse_plan_summary_add():
    plan_text = "Plan: 5 to add, 2 to change, 0 to destroy."
    summary = parse_terraform_plan_summary(plan_text)
    assert summary["add"] == 5
    assert summary["change"] == 2
    assert summary["destroy"] == 0


def test_parse_plan_summary_destroy():
    plan_text = "Plan: 0 to add, 0 to change, 3 to destroy."
    summary = parse_terraform_plan_summary(plan_text)
    assert summary["destroy"] == 3


def test_is_destructive_plan_true():
    summary = {"add": 0, "change": 0, "destroy": 1}
    assert is_destructive_plan(summary) is True


def test_is_destructive_plan_false():
    summary = {"add": 3, "change": 1, "destroy": 0}
    assert is_destructive_plan(summary) is False


# ===========================================================================
# Disaster Recovery tests (5 tests)
# ===========================================================================

def test_dr_config_meets_rto():
    dr = DRConfig(240, 60, ["eu-west-1"], 24, tested=True)
    assert dr.meets_rto(200) is True


def test_dr_config_fails_rto():
    dr = DRConfig(240, 60, ["eu-west-1"], 24, tested=True)
    assert dr.meets_rto(300) is False


def test_dr_config_meets_rpo():
    dr = DRConfig(240, 60, ["eu-west-1"], 24, tested=True)
    assert dr.meets_rpo(30) is True


def test_dr_compliant_when_tested():
    dr = build_eventogy_dr_config()
    assert dr.is_dr_compliant() is True


def test_dr_not_compliant_when_not_tested():
    dr = DRConfig(240, 60, ["eu-west-1"], 24, tested=False)
    assert dr.is_dr_compliant() is False


# ===========================================================================
# Secrets Manager stub tests (4 tests)
# ===========================================================================

def test_store_and_retrieve_secret():
    arn = store_secret("db/password", "s3cr3t!")
    assert "secretsmanager" in arn
    assert retrieve_secret("db/password") == "s3cr3t!"


def test_retrieve_nonexistent_secret_returns_none():
    assert retrieve_secret("nonexistent/key") is None


def test_delete_secret_returns_true():
    store_secret("temp/key", "value")
    assert delete_secret("temp/key") is True


def test_delete_nonexistent_secret_returns_false():
    assert delete_secret("ghost/key") is False


# ===========================================================================
# Integration-style tests (4 tests)
# ===========================================================================

def test_full_vpc_and_subnets():
    cfg = generate_vpc_config("172.16.0.0/16", "prod-vpc")
    subnets = subnet_cidrs(cfg["cidr_block"], count=2)
    assert len(subnets) == 2
    assert all(validate_cidr(s) for s in subnets)


def test_pipeline_promotion_dev_to_prod():
    assert next_environment("dev") == "staging"
    assert next_environment("staging") == "production"
    assert next_environment("production") is None


def test_compliance_workflow():
    checklist = build_iso27001_checklist()
    for c in checklist[:7]:
        c.implemented = True
        c.evidence.append("evidence.pdf")
    score = calculate_compliance_score(checklist)
    assert score == pytest.approx(50.0, abs=1.0)


def test_docker_and_terraform_integration():
    df_content = generate_php_dockerfile("8.2", 9000)
    analysis = parse_dockerfile(df_content)
    assert analysis.has_healthcheck is True
    assert not analysis.runs_as_root
    hcl = terraform_aws_ecs_service("php-svc", "eventogy-cluster", "eventogy-php:latest")
    assert "php-svc" in hcl
