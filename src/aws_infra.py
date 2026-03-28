"""
aws_infra.py — AWS infrastructure helpers for Eventogy DevOps POC.

Simulates interactions with EC2, RDS, S3, IAM, VPC, Route53, CloudFront,
CloudWatch, and AWS Backup — all without live API calls.
"""

from __future__ import annotations

import json
import re
import ipaddress
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class EC2Instance:
    instance_id: str
    instance_type: str
    state: str = "running"
    tags: Dict[str, str] = field(default_factory=dict)
    ami_id: str = "ami-0abcdef1234567890"

    def is_running(self) -> bool:
        return self.state == "running"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "instance_type": self.instance_type,
            "state": self.state,
            "tags": self.tags,
            "ami_id": self.ami_id,
        }


@dataclass
class RDSInstance:
    db_instance_id: str
    engine: str  # "mysql" or "postgres"
    engine_version: str
    db_instance_class: str
    multi_az: bool = False
    backup_retention_period: int = 7
    storage_encrypted: bool = True

    def is_backup_enabled(self) -> bool:
        return self.backup_retention_period > 0

    def is_compliant(self) -> bool:
        """Returns True if instance meets Eventogy security baseline."""
        return self.storage_encrypted and self.multi_az and self.is_backup_enabled()


@dataclass
class S3Bucket:
    bucket_name: str
    region: str = "eu-west-2"
    versioning_enabled: bool = False
    server_side_encryption: bool = False
    public_access_blocked: bool = True
    cross_region_replication: bool = False

    def is_dr_ready(self) -> bool:
        return self.versioning_enabled and self.cross_region_replication

    def is_secure(self) -> bool:
        return self.public_access_blocked and self.server_side_encryption


@dataclass
class IAMPolicy:
    policy_name: str
    policy_document: Dict[str, Any]

    def has_wildcard_action(self) -> bool:
        for stmt in self.policy_document.get("Statement", []):
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            if any(a == "*" for a in actions):
                return True
        return False

    def has_wildcard_resource(self) -> bool:
        for stmt in self.policy_document.get("Statement", []):
            resources = stmt.get("Resource", [])
            if isinstance(resources, str):
                resources = [resources]
            if stmt.get("Effect") == "Allow" and any(r == "*" for r in resources):
                return True
        return False


# ---------------------------------------------------------------------------
# VPC helpers
# ---------------------------------------------------------------------------

def validate_cidr(cidr: str) -> bool:
    """Return True if the string is a valid IPv4 CIDR."""
    try:
        ipaddress.IPv4Network(cidr, strict=False)
        return True
    except ValueError:
        return False


def generate_vpc_config(cidr: str, name: str) -> Dict[str, Any]:
    if not validate_cidr(cidr):
        raise ValueError(f"Invalid CIDR: {cidr}")
    return {
        "vpc_name": name,
        "cidr_block": cidr,
        "enable_dns_support": True,
        "enable_dns_hostnames": True,
        "tags": {"Name": name, "ManagedBy": "Terraform"},
    }


def subnet_cidrs(vpc_cidr: str, count: int = 3) -> List[str]:
    """Split a VPC CIDR into `count` /24 subnets (first `count` subnets)."""
    network = ipaddress.IPv4Network(vpc_cidr, strict=False)
    subnets = list(network.subnets(new_prefix=24))
    return [str(s) for s in subnets[:count]]


# ---------------------------------------------------------------------------
# Route 53
# ---------------------------------------------------------------------------

def build_route53_record(hosted_zone_id: str, name: str, record_type: str, value: str) -> Dict[str, Any]:
    allowed_types = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "ALIAS"}
    if record_type not in allowed_types:
        raise ValueError(f"Unsupported record type: {record_type}")
    return {
        "HostedZoneId": hosted_zone_id,
        "ChangeBatch": {
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": name,
                        "Type": record_type,
                        "TTL": 300,
                        "ResourceRecords": [{"Value": value}],
                    },
                }
            ]
        },
    }


# ---------------------------------------------------------------------------
# CloudFront
# ---------------------------------------------------------------------------

def build_cloudfront_distribution(origin_domain: str, enabled: bool = True) -> Dict[str, Any]:
    return {
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "primary-origin",
                    "DomainName": origin_domain,
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                }
            ],
        },
        "DefaultCacheBehavior": {
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]},
            "CachePolicyId": "658327ea-f89d-4fab-a63d-7e88639e58f6",
        },
        "Enabled": enabled,
        "HttpVersion": "http2",
    }


# ---------------------------------------------------------------------------
# CloudWatch alarms
# ---------------------------------------------------------------------------

def build_cloudwatch_alarm(
    alarm_name: str,
    metric_name: str,
    namespace: str,
    threshold: float,
    comparison: str = "GreaterThanThreshold",
    evaluation_periods: int = 2,
    period: int = 300,
    sns_arn: str = "arn:aws:sns:eu-west-2:123456789012:eventogy-alerts",
) -> Dict[str, Any]:
    valid_comparisons = {
        "GreaterThanThreshold",
        "GreaterThanOrEqualToThreshold",
        "LessThanThreshold",
        "LessThanOrEqualToThreshold",
    }
    if comparison not in valid_comparisons:
        raise ValueError(f"Invalid comparison operator: {comparison}")
    return {
        "AlarmName": alarm_name,
        "MetricName": metric_name,
        "Namespace": namespace,
        "Threshold": threshold,
        "ComparisonOperator": comparison,
        "EvaluationPeriods": evaluation_periods,
        "Period": period,
        "AlarmActions": [sns_arn],
        "OKActions": [sns_arn],
        "TreatMissingData": "notBreaching",
    }


# ---------------------------------------------------------------------------
# Cost optimisation helpers
# ---------------------------------------------------------------------------

INSTANCE_VCPUS = {
    "t3.micro": 2,
    "t3.small": 2,
    "t3.medium": 2,
    "t3.large": 2,
    "m5.large": 2,
    "m5.xlarge": 4,
    "m5.2xlarge": 8,
    "c5.large": 2,
    "c5.xlarge": 4,
}

INSTANCE_MONTHLY_COST_USD = {
    "t3.micro": 7.59,
    "t3.small": 15.18,
    "t3.medium": 30.37,
    "t3.large": 60.74,
    "m5.large": 70.08,
    "m5.xlarge": 140.16,
    "m5.2xlarge": 280.32,
    "c5.large": 62.05,
    "c5.xlarge": 124.10,
}


def recommend_rightsizing(instance_type: str, avg_cpu_pct: float) -> Dict[str, Any]:
    """Suggest a smaller instance if average CPU utilisation is below 20%."""
    if avg_cpu_pct < 0 or avg_cpu_pct > 100:
        raise ValueError("avg_cpu_pct must be between 0 and 100")
    current_cost = INSTANCE_MONTHLY_COST_USD.get(instance_type, 0.0)
    recommendation = "no_change"
    suggested = instance_type
    if avg_cpu_pct < 20:
        downsizes = {
            "m5.xlarge": "m5.large",
            "m5.2xlarge": "m5.xlarge",
            "c5.xlarge": "c5.large",
            "t3.large": "t3.medium",
            "t3.medium": "t3.small",
        }
        suggested = downsizes.get(instance_type, instance_type)
        recommendation = "downsize" if suggested != instance_type else "no_change"
    suggested_cost = INSTANCE_MONTHLY_COST_USD.get(suggested, current_cost)
    return {
        "current_instance": instance_type,
        "suggested_instance": suggested,
        "recommendation": recommendation,
        "monthly_saving_usd": round(current_cost - suggested_cost, 2),
        "avg_cpu_pct": avg_cpu_pct,
    }


# ---------------------------------------------------------------------------
# AWS Backup helpers
# ---------------------------------------------------------------------------

def build_backup_plan(plan_name: str, schedule_cron: str, retention_days: int) -> Dict[str, Any]:
    if retention_days < 1:
        raise ValueError("retention_days must be at least 1")
    return {
        "BackupPlan": {
            "BackupPlanName": plan_name,
            "Rules": [
                {
                    "RuleName": f"{plan_name}-rule",
                    "TargetBackupVaultName": "Default",
                    "ScheduleExpression": f"cron({schedule_cron})",
                    "Lifecycle": {"DeleteAfterDays": retention_days},
                }
            ],
        }
    }
