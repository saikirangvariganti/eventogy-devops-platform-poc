"""
docker_terraform.py — Docker and Terraform IaC helpers for Eventogy DevOps POC.

Provides utilities for validating Dockerfiles, generating Terraform resource
stubs, parsing Terraform plan outputs, and disaster-recovery configuration.
"""

from __future__ import annotations

import re
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Dockerfile analysis
# ---------------------------------------------------------------------------

@dataclass
class DockerfileAnalysis:
    base_image: str
    exposed_ports: List[int]
    has_healthcheck: bool
    runs_as_root: bool
    multi_stage: bool
    env_vars: List[str]

    def is_production_ready(self) -> bool:
        return (
            not self.runs_as_root
            and self.has_healthcheck
            and self.multi_stage
        )

    def security_issues(self) -> List[str]:
        issues = []
        if self.runs_as_root:
            issues.append("Container runs as root")
        if not self.has_healthcheck:
            issues.append("No HEALTHCHECK instruction")
        if "latest" in self.base_image:
            issues.append("Base image uses :latest tag")
        return issues


def parse_dockerfile(content: str) -> DockerfileAnalysis:
    lines = content.splitlines()
    from_lines = [l for l in lines if l.strip().upper().startswith("FROM")]
    base_image = from_lines[-1].split()[-1] if from_lines else "unknown"
    exposed_ports = []
    for l in lines:
        m = re.match(r"EXPOSE\s+(\d+)", l.strip(), re.IGNORECASE)
        if m:
            exposed_ports.append(int(m.group(1)))
    has_healthcheck = any("HEALTHCHECK" in l.upper() for l in lines)
    runs_as_root = not any(l.strip().upper().startswith("USER") for l in lines)
    multi_stage = len(from_lines) > 1
    env_vars = []
    for l in lines:
        m = re.match(r"ENV\s+(\w+)", l.strip(), re.IGNORECASE)
        if m:
            env_vars.append(m.group(1))
    return DockerfileAnalysis(
        base_image=base_image,
        exposed_ports=exposed_ports,
        has_healthcheck=has_healthcheck,
        runs_as_root=runs_as_root,
        multi_stage=multi_stage,
        env_vars=env_vars,
    )


def generate_php_dockerfile(php_version: str = "8.1", port: int = 80) -> str:
    return f"""# Build stage
FROM php:{php_version}-fpm-alpine AS builder
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --optimize-autoloader

# Runtime stage
FROM php:{php_version}-fpm-alpine
WORKDIR /app
COPY --from=builder /app/vendor ./vendor
COPY . .
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser
EXPOSE {port}
HEALTHCHECK --interval=30s --timeout=5s CMD php-fpm -t || exit 1
"""


# ---------------------------------------------------------------------------
# Terraform resource stubs
# ---------------------------------------------------------------------------

def terraform_aws_instance(
    resource_name: str,
    ami: str,
    instance_type: str,
    tags: Optional[Dict[str, str]] = None,
) -> str:
    tags_str = ""
    if tags:
        tag_lines = "\n".join(f'    {k} = "{v}"' for k, v in tags.items())
        tags_str = f"\n  tags = {{\n{tag_lines}\n  }}"
    return f"""resource "aws_instance" "{resource_name}" {{
  ami           = "{ami}"
  instance_type = "{instance_type}"{tags_str}
}}"""


def terraform_aws_s3_bucket(resource_name: str, bucket: str, versioning: bool = True) -> str:
    versioning_block = ""
    if versioning:
        versioning_block = '\n  versioning {\n    enabled = true\n  }'
    return f"""resource "aws_s3_bucket" "{resource_name}" {{
  bucket = "{bucket}"{versioning_block}
  server_side_encryption_configuration {{
    rule {{
      apply_server_side_encryption_by_default {{
        sse_algorithm = "AES256"
      }}
    }}
  }}
}}"""


def terraform_aws_rds(
    resource_name: str,
    identifier: str,
    engine: str = "mysql",
    instance_class: str = "db.t3.micro",
) -> str:
    return f"""resource "aws_db_instance" "{resource_name}" {{
  identifier           = "{identifier}"
  engine               = "{engine}"
  instance_class       = "{instance_class}"
  allocated_storage    = 20
  storage_encrypted    = true
  multi_az             = true
  backup_retention_period = 7
  skip_final_snapshot  = false
}}"""


def terraform_aws_ecs_service(
    resource_name: str,
    cluster_name: str,
    task_def: str,
    desired_count: int = 2,
) -> str:
    return f"""resource "aws_ecs_service" "{resource_name}" {{
  name            = "{resource_name}"
  cluster         = "{cluster_name}"
  task_definition = "{task_def}"
  desired_count   = {desired_count}
  launch_type     = "FARGATE"
  network_configuration {{
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.ecs_sg.id]
    assign_public_ip = false
  }}
}}"""


# ---------------------------------------------------------------------------
# Terraform plan output parser
# ---------------------------------------------------------------------------

def parse_terraform_plan_summary(plan_output: str) -> Dict[str, int]:
    """Extract add/change/destroy counts from `terraform plan` text output."""
    result = {"add": 0, "change": 0, "destroy": 0}
    patterns = {
        "add": re.compile(r"(\d+) to add"),
        "change": re.compile(r"(\d+) to change"),
        "destroy": re.compile(r"(\d+) to destroy"),
    }
    for key, pattern in patterns.items():
        m = pattern.search(plan_output)
        if m:
            result[key] = int(m.group(1))
    return result


def is_destructive_plan(summary: Dict[str, int]) -> bool:
    return summary.get("destroy", 0) > 0


# ---------------------------------------------------------------------------
# Disaster recovery config
# ---------------------------------------------------------------------------

@dataclass
class DRConfig:
    rto_minutes: int  # Recovery Time Objective
    rpo_minutes: int  # Recovery Point Objective
    backup_regions: List[str]
    backup_frequency_hours: int
    tested: bool = False
    last_test_date: Optional[str] = None

    def meets_rto(self, actual_recovery_minutes: int) -> bool:
        return actual_recovery_minutes <= self.rto_minutes

    def meets_rpo(self, data_loss_minutes: int) -> bool:
        return data_loss_minutes <= self.rpo_minutes

    def is_dr_compliant(self) -> bool:
        return self.tested and len(self.backup_regions) >= 1


def build_eventogy_dr_config() -> DRConfig:
    return DRConfig(
        rto_minutes=240,
        rpo_minutes=60,
        backup_regions=["eu-west-1"],
        backup_frequency_hours=24,
        tested=True,
        last_test_date="2024-01-15",
    )


# ---------------------------------------------------------------------------
# Secrets Manager stub
# ---------------------------------------------------------------------------

_SECRETS_STORE: Dict[str, str] = {}


def store_secret(secret_name: str, secret_value: str) -> str:
    """Simulate storing a secret; returns ARN-like string."""
    _SECRETS_STORE[secret_name] = secret_value
    return f"arn:aws:secretsmanager:eu-west-2:123456789012:secret:{secret_name}"


def retrieve_secret(secret_name: str) -> Optional[str]:
    return _SECRETS_STORE.get(secret_name)


def delete_secret(secret_name: str) -> bool:
    if secret_name in _SECRETS_STORE:
        del _SECRETS_STORE[secret_name]
        return True
    return False
