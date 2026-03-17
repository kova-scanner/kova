"""Tests for threat intelligence mapping (MITRE ATT&CK + OWASP) and .env loading."""

import os
import pytest
from kova_core.compliance.threat_mapper import ThreatMapper
from kova_core.compliance.threats import (
    ATTACK_TECHNIQUES, OWASP_TOP_10, CWE_THREAT_MAP, CATEGORY_THREAT_MAP,
    ThreatProfile, AttackTechnique,
)
from kova_core.models.finding import (
    Finding, Location, ScanCategory, Severity, TriageEnrichment, DependencyInfo,
)


@pytest.fixture
def threat_mapper():
    return ThreatMapper()


@pytest.fixture
def sqli_finding():
    return Finding(
        source_scanner="semgrep", source_rule="sqli", title="SQL Injection",
        type="CWE-89", raw_severity=Severity.HIGH, category=ScanCategory.SAST,
        location=Location(file="app.py", start_line=10, end_line=11, language="python",
                         snippet='query = "SELECT * FROM users WHERE id=" + uid'),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
    )


@pytest.fixture
def secret_finding():
    return Finding(
        source_scanner="gitleaks", source_rule="api-key", title="Hardcoded API key",
        type="CWE-798", raw_severity=Severity.HIGH, category=ScanCategory.SECRETS,
        location=Location(file="config.py", start_line=5, end_line=5, language="python",
                         snippet='API_KEY = "sk-prod-xyz"'),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
    )


@pytest.fixture
def dep_finding():
    return Finding(
        source_scanner="trivy", source_rule="CVE-2024-1234", title="CVE in requests",
        type="CWE-1395", raw_severity=Severity.CRITICAL, category=ScanCategory.SCA,
        location=Location(file="requirements.txt", start_line=0, end_line=0, language="pip"),
        dependency=DependencyInfo(name="requests", version="2.28.0", fixed_in="2.31.0", cves=["CVE-2024-1234"]),
        triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.CRITICAL),
    )


class TestThreatMapperATTACK:
    """MITRE ATT&CK mapping tests."""

    def test_sqli_maps_to_exploit_public_facing(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        technique_ids = [t.technique_id for t in profile.attack_techniques]
        assert "T1190" in technique_ids  # Exploit Public-Facing Application

    def test_sqli_maps_to_data_manipulation(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        technique_ids = [t.technique_id for t in profile.attack_techniques]
        assert "T1565" in technique_ids  # Data Manipulation

    def test_secret_maps_to_unsecured_credentials(self, threat_mapper, secret_finding):
        profile = threat_mapper.map_finding(secret_finding)
        technique_ids = [t.technique_id for t in profile.attack_techniques]
        assert "T1552" in technique_ids
        assert "T1552.001" in technique_ids
        assert "T1078" in technique_ids  # Valid Accounts

    def test_dependency_maps_to_supply_chain(self, threat_mapper, dep_finding):
        profile = threat_mapper.map_finding(dep_finding)
        technique_ids = [t.technique_id for t in profile.attack_techniques]
        assert "T1195" in technique_ids
        assert "T1195.002" in technique_ids

    def test_techniques_have_urls(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        for tech in profile.attack_techniques:
            assert tech.url.startswith("https://attack.mitre.org/techniques/")

    def test_techniques_have_tactic_names(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        for tech in profile.attack_techniques:
            assert len(tech.tactic_names) > 0
            assert all(isinstance(n, str) for n in tech.tactic_names)

    def test_false_positive_returns_empty(self, threat_mapper, sqli_finding):
        sqli_finding.triage = TriageEnrichment(is_false_positive=True)
        profile = threat_mapper.map_finding(sqli_finding)
        assert profile.attack_techniques == []
        assert profile.owasp_categories == []


class TestThreatMapperOWASP:
    """OWASP Top 10 mapping tests."""

    def test_sqli_maps_to_injection(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        owasp_ids = [o.owasp_id for o in profile.owasp_categories]
        assert "A05:2025" in owasp_ids  # Injection

    def test_secret_maps_to_auth_failures(self, threat_mapper, secret_finding):
        profile = threat_mapper.map_finding(secret_finding)
        owasp_ids = [o.owasp_id for o in profile.owasp_categories]
        assert "A07:2025" in owasp_ids  # Authentication Failures

    def test_dependency_maps_to_vulnerable_components(self, threat_mapper, dep_finding):
        profile = threat_mapper.map_finding(dep_finding)
        owasp_ids = [o.owasp_id for o in profile.owasp_categories]
        assert "A03:2025" in owasp_ids  # Software Supply Chain Failures

    def test_weak_crypto_maps_to_crypto_failures(self, threat_mapper):
        finding = Finding(
            source_scanner="bandit", source_rule="B303", title="Weak MD5",
            type="CWE-327", raw_severity=Severity.HIGH, category=ScanCategory.SAST,
            location=Location(file="hash.py", start_line=5, end_line=5, language="python"),
            triage=TriageEnrichment(is_false_positive=False),
        )
        profile = threat_mapper.map_finding(finding)
        owasp_ids = [o.owasp_id for o in profile.owasp_categories]
        assert "A04:2025" in owasp_ids  # Cryptographic Failures


class TestThreatProfileContent:
    """Test threat descriptions and attack scenarios."""

    def test_sqli_has_threat_description(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        assert len(profile.threat_description) > 50
        assert "sql" in profile.threat_description.lower() or "injection" in profile.threat_description.lower()

    def test_sqli_has_attack_scenario(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        assert len(profile.attack_scenario) > 50
        assert "attacker" in profile.attack_scenario.lower()

    def test_sqli_has_risk_factors(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        assert len(profile.risk_factors) >= 2
        assert any("data" in r.lower() for r in profile.risk_factors)

    def test_secret_has_scenario(self, threat_mapper, secret_finding):
        profile = threat_mapper.map_finding(secret_finding)
        assert len(profile.attack_scenario) > 30

    def test_profile_to_dict(self, threat_mapper, sqli_finding):
        profile = threat_mapper.map_finding(sqli_finding)
        d = profile.to_dict()
        assert "mitre_attack" in d
        assert "owasp_top_10" in d
        assert "threat_description" in d
        assert "attack_scenario" in d
        assert "risk_factors" in d
        assert len(d["mitre_attack"]) > 0
        assert d["mitre_attack"][0]["technique_id"] == "T1190"


class TestCategoryFallback:
    """Test category-level threat mappings."""

    def test_iac_finding_uses_category(self, threat_mapper):
        finding = Finding(
            source_scanner="checkov", source_rule="CKV_AWS_18", title="S3 no encryption",
            type="", raw_severity=Severity.MEDIUM, category=ScanCategory.IAC,
            location=Location(file="main.tf", start_line=10, end_line=15, language="terraform"),
            triage=TriageEnrichment(is_false_positive=False),
        )
        profile = threat_mapper.map_finding(finding)
        assert len(profile.attack_techniques) > 0
        owasp_ids = [o.owasp_id for o in profile.owasp_categories]
        assert "A02:2025" in owasp_ids  # Security Misconfiguration

    def test_unknown_cwe_falls_back(self, threat_mapper):
        finding = Finding(
            source_scanner="test", source_rule="r1", title="Unknown vuln",
            type="CWE-99999", raw_severity=Severity.MEDIUM, category=ScanCategory.SAST,
            location=Location(file="f.py", start_line=1, end_line=1, language="python"),
            triage=TriageEnrichment(is_false_positive=False),
        )
        profile = threat_mapper.map_finding(finding)
        assert len(profile.attack_techniques) > 0  # Category fallback


class TestAttackSurfaceSummary:
    """Test aggregate attack surface analysis."""

    def test_summary_structure(self, threat_mapper, sqli_finding, secret_finding, dep_finding):
        summary = threat_mapper.get_attack_surface_summary([sqli_finding, secret_finding, dep_finding])
        assert "mitre_attack" in summary
        assert "owasp_top_10" in summary
        assert summary["mitre_attack"]["techniques_covered"] >= 3
        assert summary["mitre_attack"]["tactics_covered"] >= 2

    def test_summary_finding_counts(self, threat_mapper, sqli_finding, secret_finding):
        summary = threat_mapper.get_attack_surface_summary([sqli_finding, secret_finding])
        techniques = summary["mitre_attack"]["techniques"]
        total_findings = sum(t["finding_count"] for t in techniques.values())
        assert total_findings >= 2

    def test_empty_findings(self, threat_mapper):
        summary = threat_mapper.get_attack_surface_summary([])
        assert summary["mitre_attack"]["techniques_covered"] == 0


class TestFrameworkDataIntegrity:
    """Verify threat data definitions are valid."""

    def test_all_cwe_techniques_exist(self):
        for cwe, mapping in CWE_THREAT_MAP.items():
            for tid in mapping["techniques"]:
                assert tid in ATTACK_TECHNIQUES, f"{cwe} references non-existent technique {tid}"

    def test_all_cwe_owasp_exist(self):
        for cwe, mapping in CWE_THREAT_MAP.items():
            for oid in mapping["owasp"]:
                assert oid in OWASP_TOP_10, f"{cwe} references non-existent OWASP {oid}"

    def test_all_category_techniques_exist(self):
        for cat, mapping in CATEGORY_THREAT_MAP.items():
            for tid in mapping["techniques"]:
                assert tid in ATTACK_TECHNIQUES, f"Category '{cat}' references non-existent technique {tid}"

    def test_all_techniques_have_tactics(self):
        for tid, tech in ATTACK_TECHNIQUES.items():
            assert len(tech.tactic_ids) >= 1, f"Technique {tid} has no tactics"

    def test_all_cwe_have_scenarios(self):
        for cwe, mapping in CWE_THREAT_MAP.items():
            assert len(mapping.get("scenario", "")) > 20, f"{cwe} missing attack scenario"
            assert len(mapping.get("threat", "")) > 20, f"{cwe} missing threat description"
            assert len(mapping.get("risk_factors", [])) >= 1, f"{cwe} missing risk factors"


class TestDotEnvLoading:
    """Test .env file configuration loading."""

    def test_env_file_loads_api_key(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("ANTHROPIC_API_KEY=sk-test-from-dotenv-123\n")

        # Clear any existing env var
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.llm.api_key == "sk-test-from-dotenv-123"

    def test_env_file_loads_provider(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("KOVA_LLM_PROVIDER=gemini\nKOVA_LLM_MODEL=gemini-2.5-flash\n")

        monkeypatch.delenv("KOVA_LLM_PROVIDER", raising=False)
        monkeypatch.delenv("KOVA_LLM_MODEL", raising=False)

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.llm.provider == "gemini"
        assert config.llm.model == "gemini-2.5-flash"

    def test_real_env_overrides_dotenv(self, tmp_path, monkeypatch):
        """Real env vars take precedence over .env file."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("ANTHROPIC_API_KEY=from-dotenv\n")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "from-real-env")

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.llm.api_key == "from-real-env"

    def test_env_file_loads_severity(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("KOVA_SEVERITY_THRESHOLD=high\n")
        monkeypatch.delenv("KOVA_SEVERITY_THRESHOLD", raising=False)

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.severity_threshold.value == "high"

    def test_env_file_loads_formats(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("KOVA_FORMATS=sarif,json,table\n")
        monkeypatch.delenv("KOVA_FORMATS", raising=False)

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.formats == ["sarif", "json", "table"]

    def test_env_file_loads_cost_budget(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("KOVA_MAX_COST_PER_SCAN=0.25\n")
        monkeypatch.delenv("KOVA_MAX_COST_PER_SCAN", raising=False)

        from kova_core.config.loader import load_config
        config = load_config(env_file=str(env_file))
        assert config.llm.max_cost_per_scan == 0.25

    def test_auto_discovery_of_env_file(self, tmp_path, monkeypatch):
        """Test that .env in project root is auto-discovered."""
        monkeypatch.chdir(tmp_path)
        env_file = tmp_path / ".env"
        env_file.write_text("KOVA_LLM_PROVIDER=ollama\n")
        monkeypatch.delenv("KOVA_LLM_PROVIDER", raising=False)

        from kova_core.config.loader import load_config
        config = load_config()  # No explicit env_file
        assert config.llm.provider == "ollama"

    def test_missing_env_file_no_error(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        from kova_core.config.loader import load_config
        config = load_config()  # Should not raise
        assert config is not None
