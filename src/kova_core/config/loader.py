"""Configuration management with layered loading.

Priority (highest to lowest):
1. CLI arguments
2. Environment variables (APPSEC_* and provider keys)
3. .env file (project-level, then user-level)
4. Project-level .kova.toml
5. User-level ~/.config/kova/config.toml
6. Built-in defaults
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv

import toml
from pydantic import BaseModel, Field

from kova_core.models.finding import ScanCategory, Severity


class LLMConfig(BaseModel):
    """LLM provider configuration with multi-provider support."""

    provider: str = Field(
        default="anthropic",
        description="LLM provider: anthropic, openai, gemini, bedrock, vertex_ai, ollama",
    )
    model: str = Field(
        default="claude-sonnet-4-20250514",
        description="Model identifier",
    )
    api_key: Optional[str] = Field(default=None, description="API key (prefer env vars)")
    api_base: Optional[str] = Field(default=None, description="Custom API base URL")
    fallback_provider: Optional[str] = Field(
        default=None, description="Fallback provider on failure"
    )
    fallback_model: Optional[str] = Field(default=None, description="Fallback model")
    local_model: Optional[str] = Field(
        default=None, description="Local Ollama model for offline mode"
    )
    offline_mode: bool = Field(default=False, description="Never call cloud APIs")
    cache_enabled: bool = Field(default=True, description="Cache LLM responses")
    cache_ttl_hours: int = Field(default=168, description="Cache TTL in hours (default 7 days)")
    max_cost_per_scan: float = Field(
        default=1.0, description="Abort LLM calls if cost exceeds this ($)"
    )
    timeout_seconds: int = Field(default=60, description="Per-request timeout")
    max_retries: int = Field(default=3, description="Max retries on failure")
    temperature: float = Field(default=0.0, description="LLM temperature (0 = deterministic)")

    # Provider-specific settings
    aws_region: Optional[str] = Field(default=None, description="AWS region for Bedrock")
    aws_profile: Optional[str] = Field(default=None, description="AWS profile for Bedrock")
    gcp_project: Optional[str] = Field(default=None, description="GCP project for Vertex AI")
    gcp_location: Optional[str] = Field(
        default="us-central1", description="GCP location for Vertex AI"
    )
    azure_deployment: Optional[str] = Field(
        default=None, description="Azure deployment name"
    )
    azure_api_version: Optional[str] = Field(
        default=None, description="Azure API version"
    )

    def get_litellm_model(self) -> str:
        """Convert provider/model config to LiteLLM model string."""
        provider_prefixes = {
            "anthropic": "",
            "openai": "",
            "gemini": "gemini/",
            "bedrock": "bedrock/",
            "vertex_ai": "vertex_ai/",
            "ollama": "ollama/",
            "azure": "azure/",
        }
        prefix = provider_prefixes.get(self.provider, "")
        if self.provider in ("anthropic", "openai"):
            return self.model
        return f"{prefix}{self.model}"

    def get_fallback_litellm_model(self) -> Optional[str]:
        if not self.fallback_provider or not self.fallback_model:
            return None
        provider_prefixes = {
            "anthropic": "",
            "openai": "",
            "gemini": "gemini/",
            "bedrock": "bedrock/",
            "vertex_ai": "vertex_ai/",
            "ollama": "ollama/",
        }
        prefix = provider_prefixes.get(self.fallback_provider, "")
        if self.fallback_provider in ("anthropic", "openai"):
            return self.fallback_model
        return f"{prefix}{self.fallback_model}"


class ScannerConfig(BaseModel):
    """Scanner-specific configuration."""

    enabled: bool = True
    timeout_seconds: int = 120
    extra_args: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    exclude_rules: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Policy engine configuration."""

    severity_threshold: Severity = Severity.MEDIUM
    block_on_critical: bool = True
    block_on_high: bool = False
    auto_fix_enabled: bool = True
    auto_fix_max_severity: Severity = Severity.MEDIUM
    max_findings_before_block: int = 0
    sla_days: dict[str, int] = Field(
        default_factory=lambda: {
            "critical": 1,
            "high": 7,
            "medium": 30,
            "low": 90,
        }
    )


class KovaConfig(BaseModel):
    """Root configuration model."""

    # Scan settings
    target: str = "."
    severity_threshold: Severity = Severity.LOW
    categories: list[ScanCategory] = Field(
        default_factory=lambda: list(ScanCategory)
    )
    exclude_paths: list[str] = Field(
        default_factory=lambda: [
            "node_modules",
            ".git",
            "__pycache__",
            "venv",
            ".venv",
            "vendor",
            "dist",
            "build",
            ".tox",
            ".mypy_cache",
            ".pytest_cache",
        ]
    )
    include_paths: list[str] = Field(default_factory=list)
    max_findings: int = 1000
    timeout_seconds: int = 300
    changed_only: bool = False

    # Output settings
    formats: list[str] = Field(default_factory=lambda: ["table"])
    output_dir: Optional[str] = None
    verbose: bool = False
    quiet: bool = False
    no_color: bool = False

    # Component configs
    llm: LLMConfig = Field(default_factory=LLMConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    scanners: dict[str, ScannerConfig] = Field(default_factory=dict)

    # Compliance frameworks to map findings against (empty list = all frameworks)
    compliance_frameworks: list[str] = Field(
        default_factory=lambda: [
            "PCI-DSS-4.0",
            "SOC-2",
            "NIST-800-53",
            "CIS-v8",
            "HIPAA",
            "ISO-27001:2022",
        ]
    )

    # Agent toggles
    enable_context_agent: bool = True
    enable_triage_agent: bool = True
    enable_fix_agent: bool = True
    enable_policy_agent: bool = True


def load_config(
    config_path: Optional[str] = None,
    cli_overrides: Optional[dict[str, Any]] = None,
    env_file: Optional[str] = None,
) -> KovaConfig:
    """Load configuration with layered priority.

    Args:
        config_path: Explicit path to config file
        cli_overrides: CLI argument overrides (highest priority)
        env_file: Explicit path to .env file

    Returns:
        Merged KovaConfig
    """
    config_data: dict[str, Any] = {}

    # Layer 0: Load .env file into environment
    # This must happen before reading env vars so .env values are available
    _load_dotenv(env_file)

    # Layer 1: Built-in defaults (handled by Pydantic defaults)

    # Layer 2: User-level config
    user_config = Path.home() / ".config" / "kova" / "config.toml"
    if user_config.exists():
        try:
            config_data = _deep_merge(config_data, toml.load(user_config))
        except Exception:
            pass

    # Layer 3: Project-level config
    project_config_paths = [
        Path(config_path) if config_path else None,
        Path(".kova.toml"),
        Path("kova.toml"),
        Path(".kova.yaml"),
    ]
    for p in project_config_paths:
        if p and p.exists():
            try:
                config_data = _deep_merge(config_data, toml.load(p))
            except Exception:
                pass
            break

    # Layer 4: Environment variables (includes .env values loaded above)
    env_overrides = _load_env_overrides()
    config_data = _deep_merge(config_data, env_overrides)

    # Layer 5: CLI overrides
    if cli_overrides:
        config_data = _deep_merge(config_data, cli_overrides)

    return KovaConfig(**config_data)


def _load_env_overrides() -> dict[str, Any]:
    """Load configuration from APPSEC_* environment variables."""
    overrides: dict[str, Any] = {}
    env_mapping = {
        # KOVA_* prefix (primary)
        "KOVA_LLM_PROVIDER": ("llm", "provider"),
        "KOVA_LLM_MODEL": ("llm", "model"),
        "KOVA_LLM_FALLBACK_PROVIDER": ("llm", "fallback_provider"),
        "KOVA_LLM_FALLBACK_MODEL": ("llm", "fallback_model"),
        "KOVA_LLM_OFFLINE": ("llm", "offline_mode"),
        "KOVA_SEVERITY_THRESHOLD": ("severity_threshold",),
        "KOVA_FORMATS": ("formats",),
        "KOVA_OUTPUT_DIR": ("output_dir",),
        "KOVA_MAX_COST_PER_SCAN": ("llm", "max_cost_per_scan"),
        "KOVA_COMPLIANCE_FRAMEWORKS": ("compliance_frameworks",),
        # APPSEC_* prefix (backwards compatible)
        "APPSEC_LLM_PROVIDER": ("llm", "provider"),
        "APPSEC_LLM_MODEL": ("llm", "model"),
        "APPSEC_LLM_FALLBACK_PROVIDER": ("llm", "fallback_provider"),
        "APPSEC_LLM_FALLBACK_MODEL": ("llm", "fallback_model"),
        "APPSEC_LLM_OFFLINE": ("llm", "offline_mode"),
        "APPSEC_SEVERITY_THRESHOLD": ("severity_threshold",),
        "APPSEC_FORMATS": ("formats",),
        "APPSEC_OUTPUT_DIR": ("output_dir",),
        # Provider-specific API keys
        "ANTHROPIC_API_KEY": ("llm", "api_key"),
        "OPENAI_API_KEY": ("llm", "api_key"),
        "GEMINI_API_KEY": ("llm", "api_key"),
        "GOOGLE_API_KEY": ("llm", "api_key"),
        # AWS Bedrock
        "AWS_DEFAULT_REGION": ("llm", "aws_region"),
        "AWS_PROFILE": ("llm", "aws_profile"),
        # GCP Vertex AI
        "GOOGLE_CLOUD_PROJECT": ("llm", "gcp_project"),
        "GOOGLE_CLOUD_LOCATION": ("llm", "gcp_location"),
        # Azure OpenAI
        "AZURE_API_KEY": ("llm", "api_key"),
        "AZURE_API_BASE": ("llm", "api_base"),
    }

    bool_vars = {"APPSEC_LLM_OFFLINE", "KOVA_LLM_OFFLINE"}
    list_vars = {"APPSEC_FORMATS", "KOVA_FORMATS", "KOVA_COMPLIANCE_FRAMEWORKS"}
    float_vars = {"KOVA_MAX_COST_PER_SCAN"}

    for env_var, path in env_mapping.items():
        value = os.environ.get(env_var)
        if value is not None:
            if env_var in bool_vars:
                value = value.lower() in ("true", "1", "yes")  # type: ignore
            elif env_var in list_vars:
                value = [v.strip() for v in value.split(",")]  # type: ignore
            elif env_var in float_vars:
                try:
                    value = float(value)  # type: ignore
                except ValueError:
                    continue

            current = overrides
            for key in path[:-1]:
                current = current.setdefault(key, {})
            current[path[-1]] = value

    return overrides


def _load_dotenv(explicit_path: Optional[str] = None) -> None:
    """Load .env file into environment variables.

    Search order:
    1. Explicit path (--env-file CLI flag)
    2. .env in current directory
    3. .env.kova in current directory
    4. ~/.config/kova/.env

    Values from .env do NOT override existing environment variables,
    so real env vars always take precedence.
    """
    search_paths = [
        Path(explicit_path) if explicit_path else None,
        Path(".env"),
        Path(".env.kova"),
        Path.home() / ".config" / "kova" / ".env",
    ]

    for p in search_paths:
        if p and p.exists() and p.is_file():
            load_dotenv(dotenv_path=str(p), override=False)
            return


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deep merge two dictionaries, with override taking priority."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
