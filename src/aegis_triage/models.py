"""Core data models shared across scanners, triage, and remediation."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Normalized severity levels. Scanner-specific levels are mapped into these."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, raw: str | None) -> Severity:
        """Best-effort mapping from arbitrary scanner strings."""
        if not raw:
            return cls.UNKNOWN
        r = raw.strip().lower()
        # Trivy uses UPPERCASE, Checkov uses HIGH/MEDIUM/LOW, Semgrep uses ERROR/WARNING/INFO
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "error": cls.HIGH,
            "important": cls.HIGH,  # Red Hat / Amazon Linux vendor severity
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "warning": cls.MEDIUM,
            "warn": cls.MEDIUM,
            "low": cls.LOW,
            "negligible": cls.LOW,  # Trivy / Debian
            "info": cls.INFO,
            "informational": cls.INFO,
            "note": cls.INFO,  # SARIF
            "none": cls.INFO,
            "unknown": cls.UNKNOWN,
        }
        return mapping.get(r, cls.UNKNOWN)


class Location(BaseModel):
    """Where in the target repo the finding lives."""

    path: str
    line_start: int | None = None
    line_end: int | None = None


class Finding(BaseModel):
    """A single normalized finding from any scanner."""

    model_config = ConfigDict(frozen=False)

    id: str = Field(description="Stable ID; usually {scanner}:{rule_id}:{path}:{line}")
    scanner: str
    rule_id: str
    title: str
    description: str = ""
    severity: Severity = Severity.UNKNOWN
    location: Location
    fixed_version: str | None = None
    cve: str | None = None
    references: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict, repr=False)


class TriageDecision(StrEnum):
    KEEP = "keep"
    DROP_FALSE_POSITIVE = "drop_false_positive"
    DROP_UNREACHABLE = "drop_unreachable"
    DEFER = "defer"


class TriageResult(BaseModel):
    """LLM triage output attached to a Finding."""

    finding_id: str
    decision: TriageDecision
    reranked_severity: Severity
    reasoning: str
    suggested_fix: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)


class Report(BaseModel):
    """Full run output."""

    run_id: str
    started_at: datetime
    finished_at: datetime | None = None
    target_repo: str
    findings: list[Finding] = Field(default_factory=list)
    triage_results: list[TriageResult] = Field(default_factory=list)
