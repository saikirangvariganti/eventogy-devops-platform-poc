"""
security_compliance.py — ISO 27001 and Cyber Essentials compliance helpers.

Models security controls, audit evidence collection, patch management checks,
and access control reviews for Eventogy's compliance posture.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# ISO 27001 controls
# ---------------------------------------------------------------------------

ISO27001_CONTROLS = {
    "A.5": "Information security policies",
    "A.6": "Organisation of information security",
    "A.7": "Human resource security",
    "A.8": "Asset management",
    "A.9": "Access control",
    "A.10": "Cryptography",
    "A.11": "Physical and environmental security",
    "A.12": "Operations security",
    "A.13": "Communications security",
    "A.14": "System acquisition, development and maintenance",
    "A.15": "Supplier relationships",
    "A.16": "Information security incident management",
    "A.17": "Business continuity management",
    "A.18": "Compliance",
}


@dataclass
class ComplianceControl:
    control_id: str
    description: str
    implemented: bool = False
    evidence: List[str] = field(default_factory=list)
    last_reviewed: Optional[date] = None

    def is_audit_ready(self) -> bool:
        return self.implemented and len(self.evidence) > 0

    def days_since_review(self, today: date) -> Optional[int]:
        if self.last_reviewed is None:
            return None
        return (today - self.last_reviewed).days


def build_iso27001_checklist() -> List[ComplianceControl]:
    return [
        ComplianceControl(control_id=cid, description=desc)
        for cid, desc in ISO27001_CONTROLS.items()
    ]


def calculate_compliance_score(controls: List[ComplianceControl]) -> float:
    if not controls:
        return 0.0
    implemented = sum(1 for c in controls if c.implemented)
    return round(implemented / len(controls) * 100, 2)


# ---------------------------------------------------------------------------
# Cyber Essentials controls
# ---------------------------------------------------------------------------

CYBER_ESSENTIALS_CONTROLS = [
    "boundary_firewalls",
    "secure_configuration",
    "access_control",
    "malware_protection",
    "patch_management",
]


@dataclass
class CyberEssentialsAssessment:
    boundary_firewalls: bool = False
    secure_configuration: bool = False
    access_control: bool = False
    malware_protection: bool = False
    patch_management: bool = False

    def passed(self) -> bool:
        return all([
            self.boundary_firewalls,
            self.secure_configuration,
            self.access_control,
            self.malware_protection,
            self.patch_management,
        ])

    def failing_controls(self) -> List[str]:
        failing = []
        for ctrl in CYBER_ESSENTIALS_CONTROLS:
            if not getattr(self, ctrl):
                failing.append(ctrl)
        return failing

    def score(self) -> int:
        return sum([
            self.boundary_firewalls,
            self.secure_configuration,
            self.access_control,
            self.malware_protection,
            self.patch_management,
        ])


# ---------------------------------------------------------------------------
# Patch management
# ---------------------------------------------------------------------------

@dataclass
class PatchRecord:
    patch_id: str
    severity: str  # "critical", "high", "medium", "low"
    released_date: date
    applied_date: Optional[date] = None

    def is_applied(self) -> bool:
        return self.applied_date is not None

    def days_overdue(self, today: date) -> int:
        """Return days overdue based on severity SLA. 0 means not overdue."""
        sla_days = {"critical": 14, "high": 30, "medium": 60, "low": 90}
        deadline = self.released_date + timedelta(days=sla_days.get(self.severity, 90))
        if self.is_applied():
            return 0
        overdue = (today - deadline).days
        return max(0, overdue)


def check_patch_compliance(patches: List[PatchRecord], today: date) -> Dict[str, Any]:
    overdue = [p for p in patches if p.days_overdue(today) > 0]
    applied = [p for p in patches if p.is_applied()]
    return {
        "total": len(patches),
        "applied": len(applied),
        "overdue": len(overdue),
        "compliant": len(overdue) == 0,
        "overdue_patch_ids": [p.patch_id for p in overdue],
    }


# ---------------------------------------------------------------------------
# Access control review
# ---------------------------------------------------------------------------

@dataclass
class UserAccount:
    username: str
    roles: List[str]
    mfa_enabled: bool = False
    last_login_days_ago: Optional[int] = None
    is_service_account: bool = False


def review_access(accounts: List[UserAccount], inactive_threshold_days: int = 90) -> Dict[str, Any]:
    no_mfa = [a.username for a in accounts if not a.mfa_enabled and not a.is_service_account]
    inactive = [
        a.username for a in accounts
        if a.last_login_days_ago is not None and a.last_login_days_ago > inactive_threshold_days
    ]
    privileged = [a.username for a in accounts if "admin" in a.roles or "root" in a.roles]
    return {
        "no_mfa_users": no_mfa,
        "inactive_users": inactive,
        "privileged_users": privileged,
        "compliant": len(no_mfa) == 0 and len(inactive) == 0,
    }


# ---------------------------------------------------------------------------
# Secret / credential hygiene
# ---------------------------------------------------------------------------

HARDCODED_SECRET_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]{4,}['\"]"),
    re.compile(r"(?i)(api_key|apikey|secret|token)\s*=\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS Access Key ID pattern
]


def scan_for_hardcoded_secrets(code: str) -> List[str]:
    """Return list of patterns found (by pattern description)."""
    found = []
    for i, pattern in enumerate(HARDCODED_SECRET_PATTERNS):
        if pattern.search(code):
            found.append(f"pattern_{i+1}")
    return found


def hash_secret_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# GDPR / data classification
# ---------------------------------------------------------------------------

DATA_CLASSES = ["public", "internal", "confidential", "restricted"]


def classify_data(data_type: str) -> str:
    classifications = {
        "event_names": "public",
        "attendee_count": "internal",
        "attendee_email": "confidential",
        "payment_info": "restricted",
        "health_data": "restricted",
        "ip_address": "confidential",
    }
    return classifications.get(data_type, "internal")


def retention_policy_days(classification: str) -> int:
    policies = {
        "public": 365 * 5,
        "internal": 365 * 3,
        "confidential": 365 * 2,
        "restricted": 365,
    }
    if classification not in policies:
        raise ValueError(f"Unknown classification: {classification}")
    return policies[classification]
