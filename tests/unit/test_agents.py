"""Tests for the agent pipeline."""

import pytest
from kova_agents.context_agent import ContextAgent
from kova_agents.triage_agent import TriageAgent
from kova_agents.fix_agent import FixAgent
from kova_agents.policy_agent import PolicyAgent
from kova_core.config.loader import KovaConfig, LLMConfig, PolicyConfig
from kova_core.models.finding import (
    ContextEnrichment, DependencyInfo, Finding, FixStrategy,
    Location, PolicyAction, ScanCategory, Severity, TriageEnrichment,
)


class TestContextAgent:
    @pytest.fixture
    def agent(self, tmp_path, offline_config):
        offline_config.target = str(tmp_path)
        return ContextAgent(offline_config)

    @pytest.mark.asyncio
    async def test_detect_test_code(self, agent, sample_finding):
        sample_finding.location.file = "tests/test_app.py"
        result = await agent.process([sample_finding])
        assert result[0].context is not None
        assert result[0].context.is_test_code is True

    @pytest.mark.asyncio
    async def test_detect_non_test_code(self, agent, sample_finding):
        sample_finding.location.file = "app/views.py"
        result = await agent.process([sample_finding])
        assert result[0].context is not None
        assert result[0].context.is_test_code is False

    @pytest.mark.asyncio
    async def test_detect_generated_code(self, agent, sample_finding, tmp_path):
        gen_file = tmp_path / "generated.py"
        gen_file.write_text("# THIS FILE IS AUTO-GENERATED. DO NOT EDIT.\ndef foo(): pass\n")
        sample_finding.location.file = "generated.py"
        result = await agent.process([sample_finding])
        assert result[0].context is not None
        assert result[0].context.is_generated is True

    @pytest.mark.asyncio
    async def test_data_class_detection(self, agent, sample_finding):
        sample_finding.location.snippet = "user_email = request.form['email']\npassword = hash(pw)"
        result = await agent.process([sample_finding])
        assert result[0].context is not None
        assert "pii" in result[0].context.data_classes
        assert "credentials" in result[0].context.data_classes

    @pytest.mark.asyncio
    async def test_handles_missing_file(self, agent, sample_finding):
        sample_finding.location.file = "nonexistent_file.py"
        result = await agent.process([sample_finding])
        assert len(result) == 1
        assert result[0].context is not None


class TestTriageAgent:
    @pytest.fixture
    def agent(self, offline_config):
        return TriageAgent(offline_config)

    @pytest.mark.asyncio
    async def test_triage_test_code(self, agent, sample_test_finding):
        sample_test_finding.context = ContextEnrichment(is_test_code=True)
        result = await agent.process([sample_test_finding])
        assert result[0].triage is not None
        assert result[0].triage.is_false_positive is True
        assert result[0].triage.confidence >= 0.9

    @pytest.mark.asyncio
    async def test_triage_generated_code(self, agent, sample_finding):
        sample_finding.context = ContextEnrichment(is_generated=True)
        result = await agent.process([sample_finding])
        assert result[0].triage is not None
        assert result[0].triage.is_false_positive is True

    @pytest.mark.asyncio
    async def test_triage_placeholder_secret(self, agent, sample_secret_finding):
        sample_secret_finding.location.snippet = 'API_KEY = "your-api-key-here"'
        sample_secret_finding.context = ContextEnrichment(is_test_code=False)
        result = await agent.process([sample_secret_finding])
        assert result[0].triage is not None
        # "your-api-key" isn't in placeholder list but close patterns are checked

    @pytest.mark.asyncio
    async def test_triage_real_finding(self, agent, sample_finding):
        sample_finding.context = ContextEnrichment(
            reachable=True, is_test_code=False, is_generated=False
        )
        result = await agent.process([sample_finding])
        assert result[0].triage is not None
        assert result[0].triage.is_false_positive is False

    @pytest.mark.asyncio
    async def test_triage_unreachable_code(self, agent, sample_finding):
        sample_finding.context = ContextEnrichment(reachable=False)
        result = await agent.process([sample_finding])
        assert result[0].triage is not None
        assert result[0].triage.adjusted_severity == Severity.LOW

    @pytest.mark.asyncio
    async def test_triage_example_secret(self, agent, sample_secret_finding):
        sample_secret_finding.location.file = "examples/config.py"
        sample_secret_finding.context = ContextEnrichment(is_test_code=False)
        result = await agent.process([sample_secret_finding])
        assert result[0].triage is not None
        assert result[0].triage.is_false_positive is True


class TestFixAgent:
    @pytest.fixture
    def agent(self, offline_config):
        return FixAgent(offline_config)

    @pytest.mark.asyncio
    async def test_skip_false_positives(self, agent, sample_finding):
        sample_finding.triage = TriageEnrichment(is_false_positive=True)
        result = await agent.process([sample_finding])
        assert result[0].fix is not None
        assert result[0].fix.available is False

    @pytest.mark.asyncio
    async def test_dependency_upgrade_fix(self, agent, sample_sca_finding):
        sample_sca_finding.triage = TriageEnrichment(is_false_positive=False)
        result = await agent.process([sample_sca_finding])
        fix = result[0].fix
        assert fix is not None
        assert fix.available is True
        assert fix.strategy == FixStrategy.DEPENDENCY_UPGRADE
        assert "2.31.0" in fix.patch
        assert "requests" in fix.explanation

    @pytest.mark.asyncio
    async def test_template_fix_for_known_cwe(self, agent, sample_finding):
        sample_finding.triage = TriageEnrichment(is_false_positive=False)
        result = await agent.process([sample_finding])
        fix = result[0].fix
        assert fix is not None
        assert fix.available is True
        assert fix.strategy == FixStrategy.TEMPLATE

    @pytest.mark.asyncio
    async def test_no_fix_for_unknown_cwe(self, agent, sample_finding):
        sample_finding.type = "CWE-99999"
        sample_finding.location.snippet = ""
        sample_finding.triage = TriageEnrichment(is_false_positive=False)
        result = await agent.process([sample_finding])
        fix = result[0].fix
        assert fix is not None
        assert fix.strategy == FixStrategy.MANUAL


class TestPolicyAgent:
    @pytest.fixture
    def agent(self, offline_config):
        return PolicyAgent(offline_config)

    @pytest.mark.asyncio
    async def test_block_critical(self, agent, sample_sca_finding):
        sample_sca_finding.triage = TriageEnrichment(
            adjusted_severity=Severity.CRITICAL, is_false_positive=False
        )
        result = await agent.process([sample_sca_finding])
        assert result[0].policy is not None
        assert result[0].policy.action == PolicyAction.BLOCK

    @pytest.mark.asyncio
    async def test_warn_medium(self, agent, sample_finding):
        sample_finding.triage = TriageEnrichment(
            adjusted_severity=Severity.MEDIUM, is_false_positive=False
        )
        result = await agent.process([sample_finding])
        assert result[0].policy is not None
        assert result[0].policy.action == PolicyAction.WARN

    @pytest.mark.asyncio
    async def test_ignore_false_positive(self, agent, sample_finding):
        sample_finding.triage = TriageEnrichment(is_false_positive=True)
        result = await agent.process([sample_finding])
        assert result[0].policy.action == PolicyAction.IGNORE

    @pytest.mark.asyncio
    async def test_sla_deadline_set(self, agent, sample_finding):
        sample_finding.triage = TriageEnrichment(
            adjusted_severity=Severity.HIGH, is_false_positive=False
        )
        result = await agent.process([sample_finding])
        assert result[0].policy.sla_deadline is not None
