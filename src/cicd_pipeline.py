"""
cicd_pipeline.py — CI/CD pipeline helpers for Eventogy DevOps POC.

Models GitHub Actions workflows and AWS CodePipeline / CodeBuild configurations
without any live API calls.
"""

from __future__ import annotations

import re
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# GitHub Actions workflow model
# ---------------------------------------------------------------------------

VALID_TRIGGER_EVENTS = {"push", "pull_request", "workflow_dispatch", "schedule", "release"}
VALID_ENVIRONMENTS = {"dev", "staging", "production"}


@dataclass
class GHAWorkflow:
    name: str
    triggers: List[str]
    jobs: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def validate(self) -> List[str]:
        errors: List[str] = []
        if not self.name:
            errors.append("Workflow name is required")
        for trigger in self.triggers:
            if trigger not in VALID_TRIGGER_EVENTS:
                errors.append(f"Unknown trigger event: {trigger}")
        if not self.jobs:
            errors.append("At least one job is required")
        return errors

    def is_valid(self) -> bool:
        return len(self.validate()) == 0

    def to_yaml_dict(self) -> Dict[str, Any]:
        on_block: Dict[str, Any] = {}
        for t in self.triggers:
            if t == "workflow_dispatch":
                on_block[t] = {}
            elif t == "push":
                on_block[t] = {"branches": ["main", "develop"]}
            elif t == "pull_request":
                on_block[t] = {"branches": ["main"]}
            else:
                on_block[t] = {}
        return {"name": self.name, "on": on_block, "jobs": self.jobs}


def build_php_deploy_workflow(environment: str) -> GHAWorkflow:
    if environment not in VALID_ENVIRONMENTS:
        raise ValueError(f"Invalid environment: {environment}")
    jobs = {
        "test": {
            "runs-on": "ubuntu-latest",
            "steps": [
                {"uses": "actions/checkout@v3"},
                {"name": "Install PHP", "uses": "shivammathur/setup-php@v2",
                 "with": {"php-version": "8.1"}},
                {"name": "Run tests", "run": "composer install && ./vendor/bin/phpunit"},
            ],
        },
        "docker-build": {
            "needs": "test",
            "runs-on": "ubuntu-latest",
            "steps": [
                {"uses": "actions/checkout@v3"},
                {"name": "Build Docker image",
                 "run": "docker build -t eventogy-app:${{ github.sha }} ."},
                {"name": "Push to ECR",
                 "run": "aws ecr get-login-password | docker login --username AWS --password-stdin $ECR_REGISTRY"},
            ],
        },
        "deploy": {
            "needs": "docker-build",
            "runs-on": "ubuntu-latest",
            "environment": environment,
            "steps": [
                {"name": "Deploy to ECS",
                 "run": f"aws ecs update-service --cluster eventogy-{environment} --service eventogy-app --force-new-deployment"},
            ],
        },
    }
    return GHAWorkflow(
        name=f"Deploy to {environment.title()}",
        triggers=["push", "workflow_dispatch"],
        jobs=jobs,
    )


def extract_secrets_from_workflow(workflow_dict: Dict[str, Any]) -> List[str]:
    """Find all ${{ secrets.VAR }} references in workflow dict."""
    raw = json.dumps(workflow_dict)
    return re.findall(r"\$\{\{\s*secrets\.(\w+)\s*\}\}", raw)


# ---------------------------------------------------------------------------
# AWS CodePipeline / CodeBuild helpers
# ---------------------------------------------------------------------------

def build_codepipeline_config(pipeline_name: str, source_bucket: str, environment: str) -> Dict[str, Any]:
    if not pipeline_name:
        raise ValueError("pipeline_name is required")
    return {
        "pipeline": {
            "name": pipeline_name,
            "roleArn": f"arn:aws:iam::123456789012:role/{pipeline_name}-role",
            "artifactStore": {
                "type": "S3",
                "location": source_bucket,
            },
            "stages": [
                {
                    "name": "Source",
                    "actions": [
                        {
                            "name": "SourceAction",
                            "actionTypeId": {
                                "category": "Source",
                                "owner": "AWS",
                                "provider": "CodeStarSourceConnection",
                                "version": "1",
                            },
                            "configuration": {
                                "ConnectionArn": "arn:aws:codestar-connections:eu-west-2:123456789012:connection/abc",
                                "FullRepositoryId": "eventogy/app",
                                "BranchName": "main",
                            },
                        }
                    ],
                },
                {
                    "name": "Build",
                    "actions": [
                        {
                            "name": "BuildAction",
                            "actionTypeId": {
                                "category": "Build",
                                "owner": "AWS",
                                "provider": "CodeBuild",
                                "version": "1",
                            },
                            "configuration": {"ProjectName": f"{pipeline_name}-build"},
                        }
                    ],
                },
                {
                    "name": "Deploy",
                    "actions": [
                        {
                            "name": "DeployAction",
                            "actionTypeId": {
                                "category": "Deploy",
                                "owner": "AWS",
                                "provider": "ECS",
                                "version": "1",
                            },
                            "configuration": {
                                "ClusterName": f"eventogy-{environment}",
                                "ServiceName": "eventogy-app",
                            },
                        }
                    ],
                },
            ],
        }
    }


def build_codebuild_project(project_name: str, buildspec_path: str = "buildspec.yml") -> Dict[str, Any]:
    return {
        "name": project_name,
        "source": {
            "type": "CODEPIPELINE",
            "buildspec": buildspec_path,
        },
        "environment": {
            "type": "LINUX_CONTAINER",
            "image": "aws/codebuild/standard:6.0",
            "computeType": "BUILD_GENERAL1_SMALL",
            "privilegedMode": True,
        },
        "artifacts": {"type": "CODEPIPELINE"},
        "serviceRole": f"arn:aws:iam::123456789012:role/{project_name}-role",
    }


# ---------------------------------------------------------------------------
# Deployment promotion logic
# ---------------------------------------------------------------------------

PROMOTION_ORDER = ["dev", "staging", "production"]


def next_environment(current: str) -> Optional[str]:
    if current not in PROMOTION_ORDER:
        raise ValueError(f"Unknown environment: {current}")
    idx = PROMOTION_ORDER.index(current)
    if idx + 1 >= len(PROMOTION_ORDER):
        return None  # already at production
    return PROMOTION_ORDER[idx + 1]


def can_promote(current: str, test_pass: bool, approval_granted: bool) -> Dict[str, Any]:
    """Decide whether a build can be promoted to the next environment."""
    nxt = next_environment(current)
    if nxt is None:
        return {"can_promote": False, "reason": "Already at production", "next_env": None}
    if not test_pass:
        return {"can_promote": False, "reason": "Tests must pass", "next_env": nxt}
    if nxt == "production" and not approval_granted:
        return {"can_promote": False, "reason": "Production requires manual approval", "next_env": nxt}
    return {"can_promote": True, "reason": "OK", "next_env": nxt}
