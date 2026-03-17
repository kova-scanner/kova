"""Tests for configuration loading and LLM router."""

import os
import pytest
from kova_core.config.loader import KovaConfig, LLMConfig, load_config, _deep_merge
from kova_agents.llm.router import LLMRouter, ResponseCache, CostTracker, LLMError


class TestConfigLoading:
    def test_default_config(self):
        config = KovaConfig()
        assert config.severity_threshold.value == "low"
        assert config.llm.provider == "anthropic"
        assert config.enable_triage_agent is True
        assert "node_modules" in config.exclude_paths

    def test_cli_overrides(self):
        config = load_config(cli_overrides={
            "severity_threshold": "high",
            "formats": ["sarif", "json"],
            "llm": {"provider": "openai", "model": "gpt-4o"},
        })
        assert config.severity_threshold.value == "high"
        assert config.formats == ["sarif", "json"]
        assert config.llm.provider == "openai"
        assert config.llm.model == "gpt-4o"

    def test_deep_merge(self):
        base = {"a": 1, "b": {"c": 2, "d": 3}}
        override = {"b": {"c": 99}, "e": 5}
        result = _deep_merge(base, override)
        assert result == {"a": 1, "b": {"c": 99, "d": 3}, "e": 5}

    def test_env_var_override(self, monkeypatch):
        monkeypatch.setenv("APPSEC_LLM_PROVIDER", "gemini")
        monkeypatch.setenv("APPSEC_SEVERITY_THRESHOLD", "critical")
        config = load_config()
        assert config.llm.provider == "gemini"

    def test_offline_mode(self):
        config = KovaConfig(llm=LLMConfig(offline_mode=True))
        assert config.llm.offline_mode is True


class TestLLMConfig:
    def test_litellm_model_anthropic(self):
        cfg = LLMConfig(provider="anthropic", model="claude-sonnet-4-20250514")
        assert cfg.get_litellm_model() == "claude-sonnet-4-20250514"

    def test_litellm_model_openai(self):
        cfg = LLMConfig(provider="openai", model="gpt-4o")
        assert cfg.get_litellm_model() == "gpt-4o"

    def test_litellm_model_gemini(self):
        cfg = LLMConfig(provider="gemini", model="gemini-2.5-pro")
        assert cfg.get_litellm_model() == "gemini/gemini-2.5-pro"

    def test_litellm_model_bedrock(self):
        cfg = LLMConfig(provider="bedrock", model="anthropic.claude-3-sonnet-20240229-v1:0")
        assert cfg.get_litellm_model() == "bedrock/anthropic.claude-3-sonnet-20240229-v1:0"

    def test_litellm_model_vertex(self):
        cfg = LLMConfig(provider="vertex_ai", model="gemini-2.5-pro")
        assert cfg.get_litellm_model() == "vertex_ai/gemini-2.5-pro"

    def test_litellm_model_ollama(self):
        cfg = LLMConfig(provider="ollama", model="deepseek-coder-v2")
        assert cfg.get_litellm_model() == "ollama/deepseek-coder-v2"

    def test_litellm_model_azure(self):
        cfg = LLMConfig(provider="azure", model="gpt-4o")
        assert cfg.get_litellm_model() == "azure/gpt-4o"

    def test_fallback_model(self):
        cfg = LLMConfig(
            provider="anthropic", model="claude-sonnet-4-20250514",
            fallback_provider="openai", fallback_model="gpt-4o",
        )
        assert cfg.get_fallback_litellm_model() == "gpt-4o"

    def test_fallback_model_gemini(self):
        cfg = LLMConfig(
            provider="anthropic", model="claude-sonnet-4-20250514",
            fallback_provider="gemini", fallback_model="gemini-2.5-flash",
        )
        assert cfg.get_fallback_litellm_model() == "gemini/gemini-2.5-flash"

    def test_no_fallback(self):
        cfg = LLMConfig(provider="anthropic", model="claude-sonnet-4-20250514")
        assert cfg.get_fallback_litellm_model() is None


class TestResponseCache:
    def test_cache_set_get(self):
        from kova_agents.llm.router import LLMResponse
        cache = ResponseCache(ttl_hours=1)
        resp = LLMResponse(content="test", model="m", provider="p")
        cache.set("key1", resp)
        assert cache.get("key1") is not None
        assert cache.get("key1").content == "test"

    def test_cache_miss(self):
        cache = ResponseCache()
        assert cache.get("nonexistent") is None

    def test_cache_key_generation(self):
        cache = ResponseCache()
        msgs = [{"role": "user", "content": "hello"}]
        key1 = cache.make_key(msgs, "model-a")
        key2 = cache.make_key(msgs, "model-b")
        assert key1 != key2

    def test_cache_clear(self):
        from kova_agents.llm.router import LLMResponse
        cache = ResponseCache()
        cache.set("k", LLMResponse(content="x", model="m", provider="p"))
        assert cache.size == 1
        cache.clear()
        assert cache.size == 0


class TestCostTracker:
    def test_budget_tracking(self):
        tracker = CostTracker(budget=0.50)
        assert tracker.is_over_budget() is False
        tracker.add(0.30)
        assert tracker.remaining() == pytest.approx(0.20)
        tracker.add(0.25)
        assert tracker.is_over_budget() is True
        assert tracker.calls == 2
