"""Tests for the compliance mapping engine."""

import pytest
from kova_core.compliance.mapper import ComplianceMapper, ComplianceSummary
from kova_core.compliance.frameworks import (
    Framework, CWE_TO_CONTROLS, CATEGORY_TO_CONTROLS,
    PCI_DSS_CONTROLS, SOC2_CONTROLS, NIST_CONTROLS,
)
from kova_core.models.finding import (
    Finding, Location, ScanCategory, Severity,
    TriageEnrichment, PolicyEnrichment, DependencyInfo,
)


@pytest.fixture
def mapper():
    return ComplianceMapper()


@pytest.fixture
def sqli_finding():
    """SQL injection finding — CWE-89."""
    return Finding(
        source_scanner="semgrep",
        source_rule="python.lang.security.audit.sqli",
        title="SQL Injection via string concatenation",
        type="CWE-89",
        raw_severity=Severity.HIGH,
        category=ScanCategory.SAST,
        location=Location(file="app/db.py", start_line=15, end_line=16, language="python",
                         snippet='query = "SELECT * FROM users WHERE name = \'" + username + "\'"'),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH, confidence=0.9),
    )


@pytest.fixture
def weak_crypto_finding():
    """Weak cryptography — CWE-327."""
    return Finding(
        source_scanner="bandit",
        source_rule="B303",
        title="Use of weak MD5 hash for security",
        type="CWE-327",
        raw_severity=Severity.HIGH,
        category=ScanCategory.SAST,
        location=Location(file="auth/hash.py", start_line=10, end_line=10, language="python",
                         snippet='hashlib.md5(password.encode())'),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH, confidence=0.85),
    )


@pytest.fixture
def hardcoded_secret_finding():
    """Hardcoded credentials — CWE-798."""
    return Finding(
        source_scanner="gitleaks",
        source_rule="generic-api-key",
        title="Hardcoded API key detected",
        type="CWE-798",
        raw_severity=Severity.HIGH,
        category=ScanCategory.SECRETS,
        location=Location(file="config.py", start_line=5, end_line=5, language="python",
                         snippet='API_KEY = "sk-prod-1234567890"'),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH, confidence=0.9),
    )


@pytest.fixture
def dependency_finding():
    """Dependency vulnerability — CWE-1395."""
    return Finding(
        source_scanner="trivy",
        source_rule="CVE-2024-12345",
        title="CVE-2024-12345: RCE in requests",
        type="CWE-1395",
        raw_severity=Severity.CRITICAL,
        category=ScanCategory.SCA,
        location=Location(file="requirements.txt", start_line=0, end_line=0, language="pip"),
        dependency=DependencyInfo(name="requests", version="2.28.0", fixed_in="2.31.0",
                                 cves=["CVE-2024-12345"], ecosystem="pip"),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.CRITICAL, confidence=0.95),
    )


@pytest.fixture
def iac_finding():
    """IaC misconfiguration (no specific CWE)."""
    return Finding(
        source_scanner="checkov",
        source_rule="CKV_AWS_18",
        title="S3 bucket missing encryption",
        type="",
        raw_severity=Severity.MEDIUM,
        category=ScanCategory.IAC,
        location=Location(file="infra/main.tf", start_line=10, end_line=15, language="terraform"),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.MEDIUM, confidence=0.8),
    )


class TestComplianceMapperCWEMappings:
    """Test CWE-specific compliance mappings."""

    def test_sqli_maps_to_pci(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        pci_ids = [v.control.control_id for v in violations if v.control.framework == Framework.PCI_DSS_4]
        assert "6.2.4" in pci_ids

    def test_sqli_maps_to_nist(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        nist_ids = [v.control.control_id for v in violations if v.control.framework == Framework.NIST_800_53]
        assert "SI-10" in nist_ids

    def test_sqli_maps_to_multiple_frameworks(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        frameworks = {v.control.framework for v in violations}
        assert Framework.PCI_DSS_4 in frameworks
        assert Framework.NIST_800_53 in frameworks
        assert Framework.CIS_V8 in frameworks
        assert Framework.ISO_27001 in frameworks

    def test_sqli_has_high_confidence(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        cwe_violations = [v for v in violations if v.confidence >= 0.9]
        assert len(cwe_violations) >= 3  # At least PCI, NIST, CIS from CWE mapping

    def test_weak_crypto_maps_to_pci_and_nist(self, mapper, weak_crypto_finding):
        violations = mapper.map_finding(weak_crypto_finding)
        framework_ids = {(v.control.framework.value, v.control.control_id) for v in violations}
        assert ("PCI-DSS-4.0", "4.2.1") in framework_ids
        assert ("NIST-800-53", "SC-13") in framework_ids

    def test_weak_crypto_maps_to_hipaa(self, mapper, weak_crypto_finding):
        violations = mapper.map_finding(weak_crypto_finding)
        hipaa_ids = [v.control.control_id for v in violations if v.control.framework == Framework.HIPAA]
        assert "164.312(a)(2)(iv)" in hipaa_ids

    def test_hardcoded_secret_maps_to_pci_862(self, mapper, hardcoded_secret_finding):
        violations = mapper.map_finding(hardcoded_secret_finding)
        pci_ids = [v.control.control_id for v in violations if v.control.framework == Framework.PCI_DSS_4]
        assert "8.6.2" in pci_ids

    def test_hardcoded_secret_maps_to_hipaa(self, mapper, hardcoded_secret_finding):
        violations = mapper.map_finding(hardcoded_secret_finding)
        hipaa_ids = [v.control.control_id for v in violations if v.control.framework == Framework.HIPAA]
        assert any("password" in v.control.title.lower() or "164.308" in v.control.control_id for v in violations if v.control.framework == Framework.HIPAA)

    def test_dependency_vuln_maps_to_pci_patching(self, mapper, dependency_finding):
        violations = mapper.map_finding(dependency_finding)
        pci_ids = [v.control.control_id for v in violations if v.control.framework == Framework.PCI_DSS_4]
        assert "6.3.1" in pci_ids
        assert "6.3.3" in pci_ids

    def test_dependency_vuln_maps_to_cis(self, mapper, dependency_finding):
        violations = mapper.map_finding(dependency_finding)
        cis_ids = [v.control.control_id for v in violations if v.control.framework == Framework.CIS_V8]
        assert "16.4" in cis_ids
        assert "7.4" in cis_ids


class TestComplianceMapperCategoryFallback:
    """Test category-level fallback mappings."""

    def test_iac_falls_back_to_category_mapping(self, mapper, iac_finding):
        violations = mapper.map_finding(iac_finding)
        assert len(violations) > 0
        nist_ids = [v.control.control_id for v in violations if v.control.framework == Framework.NIST_800_53]
        assert "CM-6" in nist_ids  # Configuration settings

    def test_category_fallback_has_lower_confidence(self, mapper, iac_finding):
        violations = mapper.map_finding(iac_finding)
        # Category-level mappings should have 0.7 confidence
        category_violations = [v for v in violations if v.confidence <= 0.7]
        assert len(category_violations) > 0

    def test_cwe_specific_higher_priority_than_category(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        # CWE-89 has specific PCI 6.2.4 mapping — should appear with 0.9 confidence
        pci_624 = [v for v in violations if v.control.control_id == "6.2.4"]
        assert len(pci_624) == 1
        assert pci_624[0].confidence == 0.9


class TestComplianceMapperFiltering:
    """Test filtering logic."""

    def test_false_positive_not_mapped(self, mapper, sqli_finding):
        sqli_finding.triage = TriageEnrichment(is_false_positive=True)
        violations = mapper.map_finding(sqli_finding)
        assert violations == []

    def test_below_severity_threshold(self):
        mapper = ComplianceMapper(min_severity=Severity.HIGH)
        finding = Finding(
            source_scanner="test", title="Low finding", type="CWE-89",
            raw_severity=Severity.LOW, category=ScanCategory.SAST,
            location=Location(file="f.py", start_line=1, end_line=1, language="python"),
        )
        violations = mapper.map_finding(finding)
        assert violations == []

    def test_framework_filtering(self, sqli_finding):
        mapper = ComplianceMapper(enabled_frameworks=["PCI-DSS-4.0", "HIPAA"])
        violations = mapper.map_finding(sqli_finding)
        frameworks = {v.control.framework.value for v in violations}
        assert "PCI-DSS-4.0" in frameworks
        assert "NIST-800-53" not in frameworks
        assert "CIS-v8" not in frameworks

    def test_single_framework_only(self, sqli_finding):
        mapper = ComplianceMapper(enabled_frameworks=["SOC-2"])
        violations = mapper.map_finding(sqli_finding)
        assert all(v.control.framework == Framework.SOC2 for v in violations)

    def test_deduplication(self, mapper, sqli_finding):
        violations = mapper.map_finding(sqli_finding)
        keys = [f"{v.control.framework.value}:{v.control.control_id}" for v in violations]
        assert len(keys) == len(set(keys))  # No duplicates


class TestComplianceSummary:
    """Test compliance summary generation."""

    def test_summary_includes_all_frameworks(self, mapper, sqli_finding, dependency_finding):
        summary = mapper.generate_summary([sqli_finding, dependency_finding])
        assert "PCI-DSS-4.0" in summary.frameworks
        assert "NIST-800-53" in summary.frameworks
        assert "SOC-2" in summary.frameworks

    def test_summary_compliance_scores(self, mapper, sqli_finding):
        summary = mapper.generate_summary([sqli_finding])
        pci = summary.frameworks.get("PCI-DSS-4.0")
        assert pci is not None
        assert 0.0 <= pci.compliance_score <= 100.0
        assert pci.compliance_score < 100.0  # Should have violations

    def test_summary_no_findings(self, mapper):
        summary = mapper.generate_summary([])
        assert summary.total_violations == 0
        for fw in summary.frameworks.values():
            assert fw.compliance_score == 100.0

    def test_summary_critical_count(self, mapper, dependency_finding):
        summary = mapper.generate_summary([dependency_finding])
        total_critical = sum(fw.critical_violations for fw in summary.frameworks.values())
        assert total_critical > 0

    def test_summary_to_dict(self, mapper, sqli_finding):
        summary = mapper.generate_summary([sqli_finding])
        data = summary.to_dict()
        assert isinstance(data, dict)
        assert "total_violations" in data
        assert "frameworks" in data
        assert "PCI-DSS-4.0" in data["frameworks"]

    def test_failing_frameworks(self, mapper, sqli_finding, dependency_finding, weak_crypto_finding):
        summary = mapper.generate_summary([sqli_finding, dependency_finding, weak_crypto_finding])
        failing = summary.get_failing_frameworks(threshold=100.0)
        assert len(failing) > 0  # At least some frameworks should be below 100%


class TestComplianceStrings:
    """Test the compliance string generation for policy enrichment."""

    def test_get_compliance_strings(self, mapper, sqli_finding):
        strings = mapper.get_finding_compliance_strings(sqli_finding)
        assert any("PCI-DSS-4.0:6.2.4" == s for s in strings)
        assert any("NIST-800-53:SI-10" == s for s in strings)

    def test_compliance_strings_format(self, mapper, sqli_finding):
        strings = mapper.get_finding_compliance_strings(sqli_finding)
        for s in strings:
            assert ":" in s
            parts = s.split(":", 1)
            assert len(parts) == 2
            assert len(parts[0]) > 0
            assert len(parts[1]) > 0


class TestFrameworkCoverage:
    """Verify framework definitions are properly structured."""

    def test_pci_controls_have_required_fields(self):
        for cid, control in PCI_DSS_CONTROLS.items():
            assert control.framework == Framework.PCI_DSS_4
            assert control.control_id == cid
            assert len(control.title) > 0

    def test_soc2_controls_have_required_fields(self):
        for cid, control in SOC2_CONTROLS.items():
            assert control.framework == Framework.SOC2
            assert control.control_id == cid
            assert len(control.title) > 0

    def test_nist_controls_have_required_fields(self):
        for cid, control in NIST_CONTROLS.items():
            assert control.framework == Framework.NIST_800_53
            assert control.control_id == cid
            assert len(control.title) > 0

    def test_cwe_mappings_reference_valid_controls(self):
        """Every CWE mapping should reference a control that exists."""
        from kova_core.compliance.mapper import ALL_CONTROLS
        for cwe, mappings in CWE_TO_CONTROLS.items():
            for fw_name, mapping in mappings:
                if fw_name in ALL_CONTROLS:
                    ctrl = ALL_CONTROLS[fw_name].get(mapping["id"])
                    assert ctrl is not None, f"CWE {cwe} references non-existent control {fw_name}:{mapping['id']}"

    def test_category_mappings_reference_valid_controls(self):
        from kova_core.compliance.mapper import ALL_CONTROLS
        for cat, mappings in CATEGORY_TO_CONTROLS.items():
            for fw_name, mapping in mappings:
                if fw_name in ALL_CONTROLS:
                    ctrl = ALL_CONTROLS[fw_name].get(mapping["id"])
                    assert ctrl is not None, f"Category '{cat}' references non-existent control {fw_name}:{mapping['id']}"

    def test_all_frameworks_have_controls(self):
        from kova_core.compliance.mapper import ALL_CONTROLS
        assert len(ALL_CONTROLS) >= 6
        for fw_name, controls in ALL_CONTROLS.items():
            assert len(controls) >= 3, f"Framework {fw_name} has too few controls"
