"""Compliance mapper — resolves findings to framework control violations.

Given a Finding with a CWE, category, and severity, returns a list of
compliance violations across all enabled frameworks.
"""

from __future__ import annotations

import logging
from typing import Optional

from kova_core.compliance.frameworks import (
    CATEGORY_TO_CONTROLS,
    CIS_CONTROLS,
    CWE_TO_CONTROLS,
    HIPAA_CONTROLS,
    ISO_27001_CONTROLS,
    NIST_CONTROLS,
    PCI_DSS_CONTROLS,
    SOC2_CONTROLS,
    ComplianceControl,
    ComplianceViolation,
    Framework,
)
from kova_core.models.finding import Finding, Severity

logger = logging.getLogger(__name__)

# Consolidated control registry: framework name → {control_id → ComplianceControl}
ALL_CONTROLS: dict[str, dict[str, ComplianceControl]] = {
    "PCI-DSS-4.0": PCI_DSS_CONTROLS,
    "SOC-2": SOC2_CONTROLS,
    "NIST-800-53": NIST_CONTROLS,
    "CIS-v8": CIS_CONTROLS,
    "HIPAA": HIPAA_CONTROLS,
    "ISO-27001:2022": ISO_27001_CONTROLS,
}


class ComplianceMapper:
    """Maps security findings to compliance framework violations.

    Supports: PCI-DSS 4.0, SOC 2, NIST 800-53, CIS Controls v8,
    HIPAA, ISO 27001:2022, and OWASP ASVS 4.0.

    Usage:
        mapper = ComplianceMapper()
        violations = mapper.map_finding(finding)
        # Returns list of ComplianceViolation objects

        summary = mapper.generate_summary(findings)
        # Returns compliance posture summary across all frameworks
    """

    def __init__(
        self,
        enabled_frameworks: list[str] | None = None,
        min_severity: Severity = Severity.LOW,
    ):
        """Initialize the compliance mapper.

        Args:
            enabled_frameworks: List of framework names to map against.
                               None = all frameworks enabled.
            min_severity: Minimum finding severity to map. Findings below
                         this threshold get no compliance mappings.
        """
        if enabled_frameworks:
            self.enabled_frameworks = set(enabled_frameworks)
        else:
            self.enabled_frameworks = {f.value for f in Framework}
        self.min_severity = min_severity

    def map_finding(self, finding: Finding) -> list[ComplianceViolation]:
        """Map a single finding to compliance violations.

        Resolution order:
        1. CWE-specific mappings (highest confidence)
        2. Category-level mappings (when no CWE match)
        3. De-duplicate across sources

        Args:
            finding: The enriched Finding to map

        Returns:
            List of ComplianceViolation objects
        """
        # Skip findings below severity threshold
        if finding.effective_severity < self.min_severity:
            return []

        # Skip false positives
        if finding.triage and finding.triage.is_false_positive:
            return []

        violations: list[ComplianceViolation] = []
        seen_controls: set[str] = set()  # Dedup key: "framework:control_id"

        # 1. CWE-specific mappings
        cwe = finding.type.strip()
        if cwe in CWE_TO_CONTROLS:
            for framework_name, mapping in CWE_TO_CONTROLS[cwe]:
                if framework_name not in self.enabled_frameworks:
                    continue
                control = self._resolve_control(framework_name, mapping["id"])
                if control:
                    dedup_key = f"{framework_name}:{mapping['id']}"
                    if dedup_key not in seen_controls:
                        seen_controls.add(dedup_key)
                        violations.append(ComplianceViolation(
                            control=control,
                            relevance=mapping.get("relevance", ""),
                            confidence=0.9,
                        ))

        # 2. Category-level fallback
        category = finding.category.value
        if category in CATEGORY_TO_CONTROLS:
            for framework_name, mapping in CATEGORY_TO_CONTROLS[category]:
                if framework_name not in self.enabled_frameworks:
                    continue
                dedup_key = f"{framework_name}:{mapping['id']}"
                if dedup_key not in seen_controls:
                    seen_controls.add(dedup_key)
                    control = self._resolve_control(framework_name, mapping["id"])
                    if control:
                        violations.append(ComplianceViolation(
                            control=control,
                            relevance=mapping.get("relevance", ""),
                            confidence=0.7,  # Lower confidence for category-level
                        ))

        return violations

    def map_findings(self, findings: list[Finding]) -> dict[str, list[ComplianceViolation]]:
        """Map multiple findings and return violations keyed by finding ID.

        Args:
            findings: List of enriched findings

        Returns:
            Dict mapping finding.id → list of ComplianceViolation
        """
        result: dict[str, list[ComplianceViolation]] = {}
        for finding in findings:
            violations = self.map_finding(finding)
            if violations:
                result[finding.id] = violations
        return result

    def generate_summary(self, findings: list[Finding]) -> ComplianceSummary:
        """Generate a compliance posture summary across all frameworks.

        Args:
            findings: All enriched findings from a scan

        Returns:
            ComplianceSummary with per-framework statistics
        """
        all_violations = self.map_findings(findings)

        # Aggregate per framework
        framework_stats: dict[str, FrameworkSummary] = {}
        for framework_name in self.enabled_frameworks:
            framework_stats[framework_name] = FrameworkSummary(
                framework=framework_name,
                controls_violated=[],
                violation_count=0,
                critical_violations=0,
                high_violations=0,
                findings_mapped=0,
            )

        for finding_id, violations in all_violations.items():
            finding = next((f for f in findings if f.id == finding_id), None)
            if not finding:
                continue

            for violation in violations:
                fw = violation.control.framework.value
                if fw not in framework_stats:
                    continue
                stats = framework_stats[fw]
                stats.violation_count += 1
                stats.findings_mapped += 1

                ctrl_key = violation.control.control_id
                if ctrl_key not in [c["id"] for c in stats.controls_violated]:
                    stats.controls_violated.append({
                        "id": ctrl_key,
                        "title": violation.control.title,
                        "section": violation.control.section,
                        "finding_count": 1,
                        "max_severity": finding.effective_severity.value,
                    })
                else:
                    for c in stats.controls_violated:
                        if c["id"] == ctrl_key:
                            c["finding_count"] += 1
                            if Severity.from_string(finding.effective_severity.value).numeric() > Severity.from_string(c["max_severity"]).numeric():
                                c["max_severity"] = finding.effective_severity.value

                sev = finding.effective_severity
                if sev == Severity.CRITICAL:
                    stats.critical_violations += 1
                elif sev == Severity.HIGH:
                    stats.high_violations += 1

        # Calculate compliance scores
        for fw_name, stats in framework_stats.items():
            total_controls = len(ALL_CONTROLS.get(fw_name, {}))
            violated_count = len(stats.controls_violated)
            if total_controls > 0:
                stats.compliance_score = round(
                    ((total_controls - violated_count) / total_controls) * 100, 1
                )
            else:
                stats.compliance_score = 100.0

        return ComplianceSummary(
            total_findings_mapped=sum(s.findings_mapped for s in framework_stats.values()) // max(len(framework_stats), 1),
            total_violations=sum(s.violation_count for s in framework_stats.values()),
            frameworks=framework_stats,
        )

    def get_finding_compliance_strings(self, finding: Finding) -> list[str]:
        """Get compliance violation strings for a finding (for the policy.compliance field).

        Returns strings like: "PCI-DSS-4.0:6.2.4", "NIST-800-53:SI-10"
        """
        violations = self.map_finding(finding)
        return [f"{v.control.framework.value}:{v.control.control_id}" for v in violations]

    def _resolve_control(
        self, framework_name: str, control_id: str
    ) -> ComplianceControl | None:
        """Look up a ComplianceControl by framework and ID."""
        framework_controls = ALL_CONTROLS.get(framework_name, {})
        return framework_controls.get(control_id)


class FrameworkSummary:
    """Per-framework compliance statistics."""

    def __init__(
        self,
        framework: str,
        controls_violated: list[dict] | None = None,
        violation_count: int = 0,
        critical_violations: int = 0,
        high_violations: int = 0,
        findings_mapped: int = 0,
        compliance_score: float = 100.0,
    ):
        self.framework = framework
        self.controls_violated = controls_violated or []
        self.violation_count = violation_count
        self.critical_violations = critical_violations
        self.high_violations = high_violations
        self.findings_mapped = findings_mapped
        self.compliance_score = compliance_score

    def to_dict(self) -> dict:
        return {
            "framework": self.framework,
            "compliance_score": self.compliance_score,
            "violation_count": self.violation_count,
            "critical_violations": self.critical_violations,
            "high_violations": self.high_violations,
            "controls_violated": self.controls_violated,
        }


class ComplianceSummary:
    """Overall compliance posture across all frameworks."""

    def __init__(
        self,
        total_findings_mapped: int = 0,
        total_violations: int = 0,
        frameworks: dict[str, FrameworkSummary] | None = None,
    ):
        self.total_findings_mapped = total_findings_mapped
        self.total_violations = total_violations
        self.frameworks = frameworks or {}

    def to_dict(self) -> dict:
        return {
            "total_findings_mapped": self.total_findings_mapped,
            "total_violations": self.total_violations,
            "frameworks": {k: v.to_dict() for k, v in self.frameworks.items()},
        }

    def get_failing_frameworks(self, threshold: float = 90.0) -> list[str]:
        """Get frameworks below the compliance score threshold."""
        return [
            name for name, stats in self.frameworks.items()
            if stats.compliance_score < threshold
        ]
