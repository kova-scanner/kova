"""Shared test fixtures for the Kova test suite."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from kova_core.config.loader import KovaConfig, LLMConfig, PolicyConfig, load_config
from kova_core.models.finding import (
    ContextEnrichment,
    DependencyInfo,
    Finding,
    FixEnrichment,
    FixStrategy,
    Location,
    PolicyEnrichment,
    ScanCategory,
    ScanConfig,
    ScanMetadata,
    ScanResult,
    ScanTarget,
    Severity,
    TriageEnrichment,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_CODE_DIR = FIXTURES_DIR / "vulnerable_code"
SCANNER_OUTPUTS_DIR = FIXTURES_DIR / "scanner_outputs"

# Environment variables that tests must not inherit from the developer's local .env
_PROVIDER_ENV_VARS = [
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AZURE_API_KEY",
    "AZURE_API_BASE",
    "AZURE_API_VERSION",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_DEFAULT_REGION",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "KOVA_LLM_PROVIDER",
    "KOVA_LLM_MODEL",
    "KOVA_LLM_OFFLINE",
    "KOVA_LLM_FALLBACK_PROVIDER",
    "KOVA_LLM_FALLBACK_MODEL",
    "KOVA_SEVERITY_THRESHOLD",
    "KOVA_FORMATS",
    "KOVA_OUTPUT_DIR",
    "KOVA_MAX_COST_PER_SCAN",
]


@pytest.fixture(autouse=True)
def isolate_env(monkeypatch):
    """Remove local .env values from the process environment for every test.

    This prevents a developer's real API keys / provider selection from
    leaking into tests that expect specific defaults or controlled values.
    """
    for var in _PROVIDER_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def fixtures_dir():
    return FIXTURES_DIR


@pytest.fixture
def vulnerable_code_dir():
    return VULNERABLE_CODE_DIR


@pytest.fixture
def default_config():
    """Minimal config for testing — no LLM, no cloud calls."""
    return KovaConfig(
        target=".",
        severity_threshold=Severity.LOW,
        formats=["json"],
        llm=LLMConfig(offline_mode=True),
        enable_triage_agent=True,
        enable_fix_agent=False,
        enable_context_agent=True,
        enable_policy_agent=True,
    )


@pytest.fixture
def offline_config():
    """Config with all LLM features disabled."""
    return KovaConfig(
        target=".",
        llm=LLMConfig(offline_mode=True),
        enable_triage_agent=False,
        enable_fix_agent=False,
        enable_context_agent=True,
        enable_policy_agent=True,
    )


@pytest.fixture
def sample_finding():
    """A typical SAST finding for testing."""
    return Finding(
        source_scanner="semgrep",
        source_rule="python.lang.security.audit.sqli",
        title="SQL Injection via string concatenation",
        description="User input is concatenated into SQL query without parameterization.",
        type="CWE-89",
        owasp=["A05:2025"],
        raw_severity=Severity.HIGH,
        category=ScanCategory.SAST,
        location=Location(
            file="app/db.py",
            start_line=15,
            end_line=16,
            start_col=4,
            end_col=60,
            function="get_user",
            snippet='query = "SELECT * FROM users WHERE name = \'" + username + "\'"',
            language="python",
        ),
    )


@pytest.fixture
def sample_sca_finding():
    """A typical SCA finding for testing."""
    return Finding(
        source_scanner="trivy",
        source_rule="CVE-2023-12345",
        title="CVE-2023-12345: Remote code execution in requests",
        description="A critical RCE vulnerability exists in requests < 2.31.0.",
        type="CWE-1395",
        raw_severity=Severity.CRITICAL,
        category=ScanCategory.SCA,
        location=Location(
            file="requirements.txt",
            start_line=0,
            end_line=0,
            language="pip",
        ),
        dependency=DependencyInfo(
            name="requests",
            version="2.28.0",
            fixed_in="2.31.0",
            manifest="requirements.txt",
            direct=True,
            cves=["CVE-2023-12345"],
            ecosystem="pip",
        ),
    )


@pytest.fixture
def sample_secret_finding():
    """A typical secret detection finding."""
    return Finding(
        source_scanner="gitleaks",
        source_rule="generic-api-key",
        title="Secret detected: Hardcoded API key",
        type="CWE-798",
        raw_severity=Severity.HIGH,
        category=ScanCategory.SECRETS,
        location=Location(
            file="config.py",
            start_line=10,
            end_line=10,
            snippet='API_KEY = "sk-1234567890abcdef"',
            language="python",
        ),
    )


@pytest.fixture
def sample_test_finding():
    """A finding in test code (should be marked as false positive)."""
    return Finding(
        source_scanner="semgrep",
        source_rule="python.lang.security.audit.sqli",
        title="SQL Injection in test file",
        type="CWE-89",
        raw_severity=Severity.HIGH,
        category=ScanCategory.SAST,
        location=Location(
            file="tests/test_db.py",
            start_line=20,
            end_line=21,
            snippet='query = "SELECT * FROM users WHERE id = " + test_id',
            language="python",
        ),
    )


@pytest.fixture
def enriched_finding(sample_finding):
    """A fully enriched finding with all agent annotations."""
    sample_finding.context = ContextEnrichment(
        reachable=True,
        is_test_code=False,
        is_generated=False,
        data_classes=["pii"],
    )
    sample_finding.triage = TriageEnrichment(
        is_false_positive=False,
        adjusted_severity=Severity.HIGH,
        confidence=0.85,
        reasoning="SQL injection with user-controlled input reaching database query.",
    )
    sample_finding.fix = FixEnrichment(
        available=True,
        strategy=FixStrategy.TEMPLATE,
        explanation="Use parameterized queries instead of string concatenation.",
        auto_applicable=False,
    )
    sample_finding.policy = PolicyEnrichment(
        action="warn",
        rule_matched="above_threshold",
    )
    return sample_finding


@pytest.fixture
def scan_target(tmp_path):
    """Create a temporary directory with test files."""
    # Python file
    py_file = tmp_path / "app.py"
    py_file.write_text('import os\nprint("hello")\n')

    # Package file
    pkg_file = tmp_path / "requirements.txt"
    pkg_file.write_text("flask==2.0.0\nrequests==2.28.0\n")

    return ScanTarget(path=str(tmp_path))


@pytest.fixture
def scan_config():
    return ScanConfig(
        severity_threshold=Severity.LOW,
        timeout_seconds=60,
    )
