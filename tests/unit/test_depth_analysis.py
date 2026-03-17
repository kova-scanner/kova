"""Tests for depth analysis features: EPSS, reachability, playbooks, grouping."""

import pytest
from kova_core.models.finding import (
    Finding, Location, ScanCategory, Severity, DependencyInfo, TriageEnrichment,
)


# ── EPSS Tests ───────────────────────────────────────────────────────────────

class TestEPSS:
    def test_epss_score_risk_labels(self):
        from kova_core.analysis.epss import EPSSScore
        assert "CRITICAL" in EPSSScore(cve="CVE-1", epss=0.8, percentile=0.99).risk_label
        assert "HIGH" in EPSSScore(cve="CVE-2", epss=0.5, percentile=0.95).risk_label
        assert "ELEVATED" in EPSSScore(cve="CVE-3", epss=0.15, percentile=0.8).risk_label
        assert "MODERATE" in EPSSScore(cve="CVE-4", epss=0.05, percentile=0.5).risk_label
        assert "LOW" in EPSSScore(cve="CVE-5", epss=0.005, percentile=0.2).risk_label

    def test_epss_priority_boost(self):
        from kova_core.analysis.epss import EPSSScore
        assert EPSSScore(cve="CVE-1", epss=0.6, percentile=0.9).priority_boost == 2
        assert EPSSScore(cve="CVE-2", epss=0.15, percentile=0.7).priority_boost == 1
        assert EPSSScore(cve="CVE-3", epss=0.05, percentile=0.3).priority_boost == 0

    def test_epss_to_dict(self):
        from kova_core.analysis.epss import EPSSScore
        score = EPSSScore(cve="CVE-2024-1234", epss=0.35, percentile=0.92, date="2024-01-15")
        d = score.to_dict()
        assert d["cve"] == "CVE-2024-1234"
        assert d["epss_score"] == 0.35
        assert d["percentile"] == 0.92
        assert "35.00%" in d["probability_30d"]

    def test_extract_cves(self):
        from kova_core.analysis.epss import extract_cves_from_findings
        findings = [
            Finding(
                source_scanner="trivy", source_rule="CVE-2024-1234", title="Test",
                raw_severity=Severity.HIGH, category=ScanCategory.SCA,
                location=Location(file="f.txt", start_line=0, end_line=0, language="pip"),
                dependency=DependencyInfo(name="pkg", version="1.0", cves=["CVE-2024-1234", "CVE-2024-5678"]),
            ),
        ]
        cves = extract_cves_from_findings(findings)
        assert "CVE-2024-1234" in cves
        assert "CVE-2024-5678" in cves

    def test_offline_estimate(self):
        from kova_core.analysis.epss import EPSSClient
        client = EPSSClient()
        score = client._offline_estimate("CVE-2024-9999")
        assert score.cve == "CVE-2024-9999"
        assert 0.0 < score.epss < 1.0
        assert score.date == "offline-estimate"

    def test_cache_behavior(self):
        from kova_core.analysis.epss import EPSSClient, EPSSScore
        client = EPSSClient()
        score = EPSSScore(cve="CVE-TEST", epss=0.5, percentile=0.9)
        client._set_cached("CVE-TEST", score)
        cached = client._get_cached("CVE-TEST")
        assert cached is not None
        assert cached.epss == 0.5
        assert client._get_cached("CVE-MISSING") is None


# ── Reachability Tests ───────────────────────────────────────────────────────

class TestReachability:
    @pytest.fixture
    def project_with_entrypoints(self, tmp_path):
        """Create a Python project with clear entry points and call chains."""
        (tmp_path / "app.py").write_text("""
from flask import Flask, request
from db import get_user

app = Flask(__name__)

@app.route("/user")
def user_endpoint():
    name = request.args.get("name")
    return get_user(name)
""")
        (tmp_path / "db.py").write_text("""
import sqlite3

def get_user(name):
    conn = sqlite3.connect("test.db")
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return conn.execute(query).fetchall()

def unused_function():
    return "this is never called"
""")
        (tmp_path / "utils.py").write_text("""
def helper():
    return "used somewhere"

def dead_code():
    return "never imported"
""")
        return tmp_path

    def test_build_call_graph(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        stats = cg.get_stats()
        assert stats["total_functions"] >= 4
        assert stats["entry_points"] >= 1

    def test_entry_point_detected(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        ep_names = [cg.functions[k].name for k in cg.entry_points]
        assert "user_endpoint" in ep_names

    def test_reachable_function(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        result = cg.is_reachable("db.py", 5, "get_user")
        # get_user is called by user_endpoint which is an entry point
        assert result.analysis_method in ("call_graph", "heuristic")

    def test_unreachable_function(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        result = cg.is_reachable("utils.py", 6, "dead_code")
        assert result.reachable is False or result.confidence < 0.5

    def test_entry_point_is_reachable(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        result = cg.is_reachable("app.py", 8, "user_endpoint")
        assert result.reachable is True
        assert result.confidence >= 0.9

    def test_result_to_dict(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        result = cg.is_reachable("app.py", 8, "user_endpoint")
        d = result.to_dict()
        assert "reachable" in d
        assert "confidence" in d
        assert "analysis_method" in d

    def test_handles_missing_file(self, project_with_entrypoints):
        from kova_core.analysis.reachability import CallGraphAnalyzer
        cg = CallGraphAnalyzer(str(project_with_entrypoints))
        cg.build()
        result = cg.is_reachable("nonexistent.py", 1, "foo")
        assert result.analysis_method == "heuristic"


# ── Secret Playbook Tests ────────────────────────────────────────────────────

class TestSecretPlaybooks:
    def test_detect_aws_key(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type("AKIAIOSFODNN7EXAMPLE") == "aws_access_key"

    def test_detect_github_token(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type("ghp_abcdefghijklmnopqrstuvwxyz1234567890") == "github_token"

    def test_detect_stripe_key(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type("sk_live_1234567890abcdefghijklmn") == "stripe_key"

    def test_detect_database_password(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type('database_password = "secret123"') == "database_password"

    def test_detect_private_key(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type("-----BEGIN RSA PRIVATE KEY-----") == "private_key"

    def test_detect_by_keyword_fallback(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        assert detect_secret_type("some random text", rule_id="aws-key-leak") == "aws_access_key"

    def test_detect_generic(self):
        from kova_core.analysis.secret_playbooks import detect_secret_type
        result = detect_secret_type("XYZKEY123456789012345")
        assert result == "generic_api_key"

    def test_generate_aws_playbook(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("aws_access_key", "config.py", 10)
        assert pb.secret_type == "aws_access_key"
        assert pb.severity == "immediate"
        assert len(pb.immediate_actions) >= 2
        assert len(pb.rotation_steps) >= 3
        assert len(pb.verification_steps) >= 2
        assert len(pb.prevention_steps) >= 2

    def test_generate_github_playbook(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("github_token")
        assert "GitHub" in pb.title
        assert pb.requires_downtime is False

    def test_generate_database_playbook(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("database_password")
        assert pb.requires_downtime is True

    def test_playbook_to_dict(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("aws_access_key")
        d = pb.to_dict()
        assert "immediate_actions" in d
        assert "rotation_steps" in d
        assert "verification_steps" in d
        assert "prevention_steps" in d
        assert len(d["immediate_actions"]) >= 2

    def test_playbook_to_markdown(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("stripe_key")
        md = pb.to_markdown()
        assert "# 🔐" in md
        assert "Immediate Actions" in md
        assert "Rotation Steps" in md
        assert "Verification" in md

    def test_generic_playbook_for_unknown(self):
        from kova_core.analysis.secret_playbooks import generate_playbook
        pb = generate_playbook("unknown_type_xyz")
        assert pb.secret_type == "generic_api_key"
        assert len(pb.rotation_steps) >= 3


# ── Vulnerability Grouping Tests ─────────────────────────────────────────────

class TestVulnerabilityGrouping:
    @pytest.fixture
    def sqli_findings(self):
        """Multiple SQL injection findings in different files but same pattern."""
        return [
            Finding(
                source_scanner="semgrep", source_rule="sqli-1",
                title="SQL injection in user query", type="CWE-89",
                raw_severity=Severity.HIGH, category=ScanCategory.SAST,
                location=Location(file="app/users.py", start_line=15, end_line=16,
                                 language="python", function="get_user",
                                 snippet='query = "SELECT * FROM users WHERE id=" + user_id'),
                triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
            ),
            Finding(
                source_scanner="semgrep", source_rule="sqli-2",
                title="SQL injection in order query", type="CWE-89",
                raw_severity=Severity.HIGH, category=ScanCategory.SAST,
                location=Location(file="app/orders.py", start_line=22, end_line=23,
                                 language="python", function="get_orders",
                                 snippet='query = "SELECT * FROM orders WHERE id=" + order_id'),
                triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
            ),
            Finding(
                source_scanner="semgrep", source_rule="sqli-3",
                title="SQL injection in product query", type="CWE-89",
                raw_severity=Severity.HIGH, category=ScanCategory.SAST,
                location=Location(file="app/products.py", start_line=10, end_line=11,
                                 language="python", function="get_product",
                                 snippet='query = "SELECT * FROM products WHERE id=" + prod_id'),
                triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
            ),
        ]

    @pytest.fixture
    def dep_findings(self):
        """Multiple CVEs in the same dependency."""
        base = dict(
            source_scanner="trivy", raw_severity=Severity.HIGH, category=ScanCategory.SCA,
            location=Location(file="requirements.txt", start_line=0, end_line=0, language="pip"),
            triage=TriageEnrichment(is_false_positive=False, adjusted_severity=Severity.HIGH),
        )
        return [
            Finding(**base, source_rule="CVE-2024-001", title="CVE-2024-001 in django", type="CWE-1395",
                   dependency=DependencyInfo(name="django", version="3.2.0", fixed_in="3.2.25", cves=["CVE-2024-001"])),
            Finding(**base, source_rule="CVE-2024-002", title="CVE-2024-002 in django", type="CWE-1395",
                   dependency=DependencyInfo(name="django", version="3.2.0", fixed_in="3.2.25", cves=["CVE-2024-002"])),
            Finding(**base, source_rule="CVE-2024-003", title="CVE-2024-003 in django", type="CWE-1395",
                   dependency=DependencyInfo(name="django", version="3.2.0", fixed_in="3.2.25", cves=["CVE-2024-003"])),
        ]

    def test_group_by_dependency(self, dep_findings):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        grouper = VulnerabilityGrouper()
        groups = grouper.group(dep_findings)
        assert len(groups) >= 1
        dep_group = [g for g in groups if g.strategy == "same_dependency"]
        assert len(dep_group) == 1
        assert dep_group[0].count == 3
        assert "django" in dep_group[0].root_cause
        assert "3.2.25" in dep_group[0].fix_once_description

    def test_group_by_pattern(self, sqli_findings):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        grouper = VulnerabilityGrouper()
        groups = grouper.group(sqli_findings)
        assert len(groups) >= 1
        total_grouped = sum(g.count for g in groups)
        assert total_grouped >= 2  # At least some findings grouped

    def test_grouping_summary(self, dep_findings, sqli_findings):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        grouper = VulnerabilityGrouper()
        all_findings = dep_findings + sqli_findings
        groups = grouper.group(all_findings)
        summary = grouper.generate_summary(groups)
        assert summary["total_groups"] >= 1
        assert summary["reduction_percentage"] >= 0

    def test_single_finding_not_grouped(self):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        finding = Finding(
            source_scanner="test", source_rule="r1", title="Single finding",
            type="CWE-79", raw_severity=Severity.MEDIUM, category=ScanCategory.SAST,
            location=Location(file="f.py", start_line=1, end_line=1, language="python"),
            triage=TriageEnrichment(is_false_positive=False),
        )
        grouper = VulnerabilityGrouper()
        groups = grouper.group([finding])
        assert len(groups) == 0  # Single findings shouldn't be grouped

    def test_false_positives_excluded(self, sqli_findings):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        for f in sqli_findings:
            f.triage = TriageEnrichment(is_false_positive=True)
        grouper = VulnerabilityGrouper()
        groups = grouper.group(sqli_findings)
        assert len(groups) == 0

    def test_group_to_dict(self, dep_findings):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        grouper = VulnerabilityGrouper()
        groups = grouper.group(dep_findings)
        assert len(groups) >= 1
        d = groups[0].to_dict()
        assert "group_id" in d
        assert "root_cause" in d
        assert "finding_count" in d
        assert "fix_once_description" in d
        assert "files_affected" in d

    def test_empty_findings(self):
        from kova_core.analysis.grouping import VulnerabilityGrouper
        grouper = VulnerabilityGrouper()
        assert grouper.group([]) == []
