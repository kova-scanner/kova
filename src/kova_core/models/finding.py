"""Unified finding schema and data models for the Kova pipeline.

Every scanner normalizes its output into these models. Each agent enriches
findings progressively through the pipeline.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, computed_field


# ── Enums ────────────────────────────────────────────────────────────────────


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """Parse severity from various scanner output formats."""
        normalized = value.strip().upper()
        mapping = {
            "CRITICAL": cls.CRITICAL,
            "CRIT": cls.CRITICAL,
            "HIGH": cls.HIGH,
            "IMPORTANT": cls.HIGH,
            "ERROR": cls.HIGH,
            "MEDIUM": cls.MEDIUM,
            "MED": cls.MEDIUM,
            "MODERATE": cls.MEDIUM,
            "WARNING": cls.MEDIUM,
            "WARN": cls.MEDIUM,
            "LOW": cls.LOW,
            "MINOR": cls.LOW,
            "INFO": cls.INFO,
            "INFORMATIONAL": cls.INFO,
            "NOTE": cls.INFO,
            "NONE": cls.INFO,
        }
        return mapping.get(normalized, cls.UNKNOWN)

    def numeric(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}[
            self.value
        ]

    def __ge__(self, other: "Severity") -> bool:
        return self.numeric() >= other.numeric()

    def __gt__(self, other: "Severity") -> bool:
        return self.numeric() > other.numeric()

    def __le__(self, other: "Severity") -> bool:
        return self.numeric() <= other.numeric()

    def __lt__(self, other: "Severity") -> bool:
        return self.numeric() < other.numeric()


class ScanCategory(str, Enum):
    SAST = "sast"
    SCA = "sca"
    SECRETS = "secrets"
    IAC = "iac"
    CUSTOM = "custom"


class Exploitability(str, Enum):
    PROVEN = "proven"
    LIKELY = "likely"
    UNLIKELY = "unlikely"
    NONE = "none"
    UNKNOWN = "unknown"


class FixStrategy(str, Enum):
    TEMPLATE = "template"
    LLM_GENERATED = "llm_generated"
    DEPENDENCY_UPGRADE = "dependency_upgrade"
    MANUAL = "manual"
    NONE = "none"


class PolicyAction(str, Enum):
    BLOCK = "block"
    AUTO_FIX = "auto_fix"
    WARN = "warn"
    IGNORE = "ignore"
    DEFER = "defer"


class BreakingRisk(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


# ── Location Models ──────────────────────────────────────────────────────────


class Location(BaseModel):
    """Where a finding was detected in the codebase."""

    file: str
    start_line: int
    end_line: int
    start_col: int = 0
    end_col: int = 0
    function: Optional[str] = None
    class_name: Optional[str] = None
    snippet: str = ""
    language: str = "unknown"


class DependencyInfo(BaseModel):
    """Dependency metadata for SCA findings."""

    name: str
    version: str = ""
    fixed_in: Optional[str] = None
    manifest: Optional[str] = None
    direct: bool = True
    cves: list[str] = Field(default_factory=list)
    ecosystem: str = ""


# ── Agent Enrichment Models ──────────────────────────────────────────────────


class GitBlame(BaseModel):
    author: str = ""
    last_modified: Optional[datetime] = None
    commit: str = ""


class ContextEnrichment(BaseModel):
    """Added by the Context Agent."""

    reachable: Optional[bool] = None
    call_chain: list[str] = Field(default_factory=list)
    data_flow: Optional[str] = None
    service: Optional[str] = None
    endpoint: Optional[str] = None
    data_classes: list[str] = Field(default_factory=list)
    is_test_code: bool = False
    is_generated: bool = False
    git_blame: Optional[GitBlame] = None


class TriageEnrichment(BaseModel):
    """Added by the Triage Agent."""

    is_false_positive: bool = False
    fp_reason: Optional[str] = None
    adjusted_severity: Severity = Severity.UNKNOWN
    confidence: float = 0.0
    exploitability: Exploitability = Exploitability.UNKNOWN
    reasoning: str = ""
    similar_findings: list[str] = Field(default_factory=list)


class FixEnrichment(BaseModel):
    """Added by the Fix Generation Agent."""

    available: bool = False
    strategy: FixStrategy = FixStrategy.NONE
    patch: str = ""
    explanation: str = ""
    validated: bool = False
    test_case: Optional[str] = None
    breaking_risk: BreakingRisk = BreakingRisk.UNKNOWN
    auto_applicable: bool = False


class PolicyEnrichment(BaseModel):
    """Added by the Policy Agent."""

    action: PolicyAction = PolicyAction.WARN
    rule_matched: str = ""
    sla_deadline: Optional[datetime] = None
    exception_id: Optional[str] = None
    compliance: list[str] = Field(default_factory=list)


# ── Core Finding Model ───────────────────────────────────────────────────────


class Finding(BaseModel):
    """Unified finding model used across the entire pipeline.

    Created by scanner plugins, then progressively enriched by each agent.
    """

    # Identity
    source_scanner: str
    source_rule: str = ""
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))

    # Classification
    type: str = ""  # CWE ID e.g. "CWE-89"
    owasp: list[str] = Field(default_factory=list)
    title: str
    description: str = ""
    raw_severity: Severity = Severity.UNKNOWN
    category: ScanCategory = ScanCategory.SAST

    # Location
    location: Location

    # Dependency (SCA only)
    dependency: Optional[DependencyInfo] = None

    # Agent enrichments (populated progressively)
    context: Optional[ContextEnrichment] = None
    triage: Optional[TriageEnrichment] = None
    fix: Optional[FixEnrichment] = None
    policy: Optional[PolicyEnrichment] = None

    # Threat intelligence (populated by orchestrator)
    threat_profile: dict[str, Any] = Field(default_factory=dict)

    # Metadata
    metadata: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[misc]
    @property
    def id(self) -> str:
        """Deterministic fingerprint for deduplication and tracking."""
        content = f"{self.source_scanner}:{self.source_rule}:{self.type}:{self.location.file}:{self.location.start_line}:{self.title}"
        if self.source_scanner == "native":
            content += ":" + str(self.metadata.get("resource", ""))
            if self.metadata.get("related"):
                content += json.dumps(self.metadata["related"], sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    @computed_field  # type: ignore[misc]
    @property
    def effective_severity(self) -> Severity:
        """Return triage-adjusted severity if available, else raw."""
        if self.triage and self.triage.adjusted_severity != Severity.UNKNOWN:
            return self.triage.adjusted_severity
        return self.raw_severity

    def is_actionable(self) -> bool:
        """Whether this finding requires developer attention."""
        if self.triage and self.triage.is_false_positive:
            return False
        if self.policy and self.policy.action == PolicyAction.IGNORE:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dict with all enrichments."""
        return json.loads(self.model_dump_json())


# ── Scan Models ──────────────────────────────────────────────────────────────


class ScanTarget(BaseModel):
    """What to scan."""

    path: str
    changed_files: list[str] = Field(default_factory=list)
    base_ref: Optional[str] = None
    head_ref: Optional[str] = None
    incremental: bool = False


class ScanConfig(BaseModel):
    """How to scan."""

    severity_threshold: Severity = Severity.LOW
    categories: list[ScanCategory] = Field(
        default_factory=lambda: list(ScanCategory)
    )
    exclude_paths: list[str] = Field(default_factory=list)
    include_paths: list[str] = Field(default_factory=list)
    max_findings: int = 1000
    timeout_seconds: int = 300
    scanner_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)


class ScanMetadata(BaseModel):
    """Results metadata for reports."""

    tool_name: str = "kova"
    tool_version: str = "1.0.0rc1"
    baseline: dict[str, int] = Field(default_factory=dict)
    execution_errors: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    duration_ms: int = 0
    target_path: str = ""
    languages_detected: list[str] = Field(default_factory=list)
    scanners_used: list[str] = Field(default_factory=list)
    total_files_scanned: int = 0
    total_findings: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    config: Optional[ScanConfig] = None


class ScanResult(BaseModel):
    """Complete scan result with findings and metadata."""

    findings: list[Finding] = Field(default_factory=list)
    metadata: ScanMetadata = Field(default_factory=ScanMetadata)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    compliance_summary: dict[str, Any] = Field(default_factory=dict)
    attack_surface: dict[str, Any] = Field(default_factory=dict)
    depth_analysis: dict[str, Any] = Field(default_factory=dict)

    def actionable_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.is_actionable()]

    def findings_above_threshold(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.findings if f.effective_severity >= threshold]
