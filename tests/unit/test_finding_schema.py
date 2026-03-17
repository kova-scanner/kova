"""Tests for the core Finding model and related data models."""

import json
import pytest
from kova_core.models.finding import (
    Finding, Location, Severity, ScanCategory, DependencyInfo,
    ContextEnrichment, TriageEnrichment, FixEnrichment, PolicyEnrichment,
    FixStrategy, PolicyAction, ScanResult, ScanMetadata,
)


class TestSeverity:
    def test_from_string_standard(self):
        assert Severity.from_string("CRITICAL") == Severity.CRITICAL
        assert Severity.from_string("high") == Severity.HIGH
        assert Severity.from_string("Medium") == Severity.MEDIUM
        assert Severity.from_string("low") == Severity.LOW
        assert Severity.from_string("INFO") == Severity.INFO

    def test_from_string_aliases(self):
        assert Severity.from_string("ERROR") == Severity.HIGH
        assert Severity.from_string("WARNING") == Severity.MEDIUM
        assert Severity.from_string("WARN") == Severity.MEDIUM
        assert Severity.from_string("MODERATE") == Severity.MEDIUM
        assert Severity.from_string("MINOR") == Severity.LOW
        assert Severity.from_string("IMPORTANT") == Severity.HIGH
        assert Severity.from_string("NONE") == Severity.INFO

    def test_from_string_unknown(self):
        assert Severity.from_string("FOOBAR") == Severity.UNKNOWN
        assert Severity.from_string("") == Severity.UNKNOWN

    def test_numeric_ordering(self):
        assert Severity.CRITICAL.numeric() == 5
        assert Severity.HIGH.numeric() == 4
        assert Severity.MEDIUM.numeric() == 3
        assert Severity.LOW.numeric() == 2
        assert Severity.INFO.numeric() == 1

    def test_comparison(self):
        assert Severity.CRITICAL > Severity.HIGH
        assert Severity.HIGH >= Severity.HIGH
        assert Severity.LOW < Severity.MEDIUM
        assert Severity.INFO <= Severity.LOW


class TestFinding:
    def test_id_is_deterministic(self, sample_finding):
        id1 = sample_finding.id
        id2 = sample_finding.id
        assert id1 == id2
        assert len(id1) == 16

    def test_different_findings_different_ids(self, sample_finding, sample_sca_finding):
        assert sample_finding.id != sample_sca_finding.id

    def test_effective_severity_raw(self, sample_finding):
        assert sample_finding.effective_severity == Severity.HIGH

    def test_effective_severity_triaged(self, sample_finding):
        sample_finding.triage = TriageEnrichment(
            adjusted_severity=Severity.CRITICAL, confidence=0.9
        )
        assert sample_finding.effective_severity == Severity.CRITICAL

    def test_is_actionable_default(self, sample_finding):
        assert sample_finding.is_actionable() is True

    def test_is_actionable_false_positive(self, sample_finding):
        sample_finding.triage = TriageEnrichment(is_false_positive=True)
        assert sample_finding.is_actionable() is False

    def test_is_actionable_ignored_policy(self, sample_finding):
        sample_finding.policy = PolicyEnrichment(action=PolicyAction.IGNORE)
        assert sample_finding.is_actionable() is False

    def test_serialization(self, sample_finding):
        data = sample_finding.to_dict()
        assert isinstance(data, dict)
        assert data["source_scanner"] == "semgrep"
        assert data["title"] == "SQL Injection via string concatenation"
        assert data["location"]["file"] == "app/db.py"

    def test_json_round_trip(self, sample_finding):
        json_str = sample_finding.model_dump_json()
        parsed = json.loads(json_str)
        assert parsed["source_scanner"] == "semgrep"
        assert parsed["raw_severity"] == "high"

    def test_enriched_finding_serialization(self, enriched_finding):
        data = enriched_finding.to_dict()
        assert data["context"]["reachable"] is True
        assert data["triage"]["is_false_positive"] is False
        assert data["fix"]["available"] is True
        assert data["fix"]["strategy"] == "template"


class TestDependencyInfo:
    def test_dependency_info(self, sample_sca_finding):
        dep = sample_sca_finding.dependency
        assert dep is not None
        assert dep.name == "requests"
        assert dep.version == "2.28.0"
        assert dep.fixed_in == "2.31.0"
        assert "CVE-2023-12345" in dep.cves


class TestScanResult:
    def test_actionable_findings(self, sample_finding, sample_test_finding):
        sample_test_finding.triage = TriageEnrichment(is_false_positive=True)
        result = ScanResult(findings=[sample_finding, sample_test_finding])
        actionable = result.actionable_findings()
        assert len(actionable) == 1
        assert actionable[0].id == sample_finding.id

    def test_findings_above_threshold(self, sample_finding, sample_sca_finding):
        result = ScanResult(findings=[sample_finding, sample_sca_finding])
        critical = result.findings_above_threshold(Severity.CRITICAL)
        assert len(critical) == 1
        high_plus = result.findings_above_threshold(Severity.HIGH)
        assert len(high_plus) == 2

    def test_empty_result(self):
        result = ScanResult()
        assert len(result.findings) == 0
        assert len(result.actionable_findings()) == 0
        assert len(result.errors) == 0
