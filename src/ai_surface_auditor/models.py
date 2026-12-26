"""Core data models, severity definitions, redaction, and fingerprinting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.5,
    Severity.INFO: 0.2,
}


class Disposition(str, Enum):
    LIVE_VERIFIED = "LIVE_VERIFIED"
    HIGH_CONFIDENCE_REAL = "HIGH_CONFIDENCE_REAL"
    NEEDS_VERIFICATION = "NEEDS_VERIFICATION"
    LIKELY_PLACEHOLDER = "LIKELY_PLACEHOLDER"
    INVALID_OR_REVOKED = "INVALID_OR_REVOKED"
    EXPOSED_SURFACE = "EXPOSED_SURFACE"
    INFO_ONLY = "INFO_ONLY"


class TriageStatus(str, Enum):
    OPEN = "open"
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    REMEDIATED = "remediated"
    DETECTION_GAP = "detection_gap"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_prefix(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:length]


def redact_secret(secret: str) -> str:
    """Return a masked representation that never exposes the full credential."""
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    if len(cleaned) <= 14:
        return f"{cleaned[:2]}...{cleaned[-2:]}"
    return f"{cleaned[:6]}...{cleaned[-4:]}"


def redact_line(line: str, secret: str) -> str:
    """Replace any occurrence of secret inside a snippet line before storage/output."""
    if not secret:
        return line[:240]
    masked = line.replace(secret, f"<REDACTED:{redact_secret(secret)}>")
    if len(masked) > 240:
        return masked[:237] + "..."
    return masked


def compute_fingerprint(rule_id: str, asset: str, location: str, discriminator: str = "") -> str:
    payload = "|".join([rule_id.strip(), asset.strip(), location.strip(), discriminator.strip()])
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:24]


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    category: str
    asset: str
    location: str
    severity: Severity
    confidence: float
    disposition: Disposition
    description: str
    remediation: str
    cwe: str = ""
    owasp: str = ""
    mitre: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    discriminator: str = ""
    status: TriageStatus = TriageStatus.OPEN
    fingerprint: str = ""

    def __post_init__(self) -> None:
        self.confidence = round(max(0.0, min(1.0, float(self.confidence))), 2)
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                self.rule_id, self.asset, self.location, self.discriminator
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "asset": self.asset,
            "location": self.location,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "disposition": self.disposition.value,
            "status": self.status.value,
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "mitre": self.mitre,
            "evidence": self.evidence,
        }

    def evidence_json(self) -> str:
        return json.dumps(self.evidence, sort_keys=True, ensure_ascii=True)


@dataclass(slots=True)
class ScanRecord:
    scan_id: str
    scan_type: str
    target: str
    started_at: str
    completed_at: str
    authorized: bool
    allow_private: bool
    metadata: dict[str, Any] = field(default_factory=dict)
    finding_count: int = 0
