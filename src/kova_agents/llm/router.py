"""Multi-provider LLM router with fallback chain and cost tracking.

Supports: Anthropic Claude, OpenAI ChatGPT, Google Gemini,
          AWS Bedrock, GCP Vertex AI, Azure OpenAI, Ollama (local).

Uses LiteLLM as the unified interface. Handles:
- Provider failover with configurable fallback chain
- Response caching to reduce costs
- Cost tracking with per-scan budget limits
- Offline mode (local models only)
- Structured JSON output with Pydantic validation
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Optional

from pydantic import BaseModel
from tenacity import retry, stop_after_attempt, wait_exponential

from kova_core.config.loader import LLMConfig

logger = logging.getLogger(__name__)


class LLMResponse(BaseModel):
    """Standardized response from any LLM provider."""

    content: str
    model: str
    provider: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: int = 0
    cached: bool = False
    raw_response: Optional[dict[str, Any]] = None


class LLMError(Exception):
    """Raised when all LLM providers fail."""

    def __init__(self, message: str, provider: str = "", errors: Optional[list[str]] = None):
        self.provider = provider
        self.errors = errors or []
        super().__init__(message)


class ResponseCache:
    """Simple in-memory LLM response cache with TTL."""

    def __init__(self, ttl_hours: int = 168):
        self._cache: dict[str, tuple[float, LLMResponse]] = {}
        self._ttl_seconds = ttl_hours * 3600

    def get(self, key: str) -> Optional[LLMResponse]:
        if key in self._cache:
            timestamp, response = self._cache[key]
            if time.time() - timestamp < self._ttl_seconds:
                return response
            del self._cache[key]
        return None

    def set(self, key: str, response: LLMResponse) -> None:
        self._cache[key] = (time.time(), response)

    def make_key(self, messages: list[dict[str, str]], model: str) -> str:
        content = json.dumps(messages, sort_keys=True) + model
        return hashlib.sha256(content.encode()).hexdigest()

    def clear(self) -> None:
        self._cache.clear()

    @property
    def size(self) -> int:
        return len(self._cache)


class CostTracker:
    """Track cumulative LLM costs per scan."""

    def __init__(self, budget: float = 1.0):
        self.budget = budget
        self.total_cost = 0.0
        self.calls = 0

    def add(self, cost: float) -> None:
        self.total_cost += cost
        self.calls += 1

    def is_over_budget(self) -> bool:
        return self.total_cost >= self.budget

    def remaining(self) -> float:
        return max(0.0, self.budget - self.total_cost)


class LLMRouter:
    """Routes LLM requests to configured providers with fallback.

    Supports all major providers through LiteLLM:

    Provider          | Config Example
    ------------------|------------------------------------------
    Anthropic Claude  | provider="anthropic", model="claude-sonnet-4-20250514"
    OpenAI ChatGPT    | provider="openai", model="gpt-4o"
    Google Gemini     | provider="gemini", model="gemini-2.5-pro"
    AWS Bedrock       | provider="bedrock", model="anthropic.claude-3-sonnet-20240229-v1:0"
    GCP Vertex AI     | provider="vertex_ai", model="gemini-2.5-pro"
    Azure OpenAI      | provider="azure", model="gpt-4o", azure_deployment="my-deployment"
    Ollama (local)    | provider="ollama", model="deepseek-coder-v2"
    """

    # Supported providers with their environment variable names
    PROVIDER_ENV_KEYS: dict[str, list[str]] = {
        "anthropic": ["ANTHROPIC_API_KEY"],
        "openai": ["OPENAI_API_KEY"],
        "gemini": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "bedrock": ["AWS_ACCESS_KEY_ID"],  # Uses AWS credentials
        "vertex_ai": ["GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT"],
        "azure": ["AZURE_API_KEY"],
        "ollama": [],  # No API key needed
    }

    # Default models per provider
    DEFAULT_MODELS: dict[str, str] = {
        "anthropic": "claude-sonnet-4-20250514",
        "openai": "gpt-4o",
        "gemini": "gemini-2.5-pro",
        "bedrock": "anthropic.claude-3-sonnet-20240229-v1:0",
        "vertex_ai": "gemini-2.5-pro",
        "azure": "gpt-4o",
        "ollama": "deepseek-coder-v2",
    }

    def __init__(self, config: LLMConfig):
        self.config = config
        self.cache = ResponseCache(ttl_hours=config.cache_ttl_hours) if config.cache_enabled else None
        self.cost_tracker = CostTracker(budget=config.max_cost_per_scan)
        self._setup_provider_env()

    def _setup_provider_env(self) -> None:
        """Configure environment for the selected provider."""
        # Set API key if provided in config
        if self.config.api_key:
            provider = self.config.provider
            env_keys = self.PROVIDER_ENV_KEYS.get(provider, [])
            if env_keys:
                os.environ.setdefault(env_keys[0], self.config.api_key)

        # AWS Bedrock specific
        if self.config.provider == "bedrock":
            if self.config.aws_region:
                os.environ.setdefault("AWS_REGION_NAME", self.config.aws_region)

        # Vertex AI specific
        if self.config.provider == "vertex_ai":
            if self.config.gcp_project:
                os.environ.setdefault("VERTEXAI_PROJECT", self.config.gcp_project)
            if self.config.gcp_location:
                os.environ.setdefault("VERTEXAI_LOCATION", self.config.gcp_location)

        # Azure specific
        if self.config.provider == "azure":
            if self.config.api_base:
                os.environ.setdefault("AZURE_API_BASE", self.config.api_base)
            if self.config.azure_api_version:
                os.environ.setdefault("AZURE_API_VERSION", self.config.azure_api_version)

    async def complete(
        self,
        messages: list[dict[str, str]],
        system: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Send a completion request to the configured LLM provider.

        Handles fallback chain: primary → fallback → local → error.

        Args:
            messages: Chat messages [{"role": "user", "content": "..."}]
            system: System prompt
            temperature: Override config temperature
            max_tokens: Max response tokens
            json_mode: Request JSON output format

        Returns:
            LLMResponse with content and metadata

        Raises:
            LLMError: If all providers fail
        """
        if self.config.offline_mode:
            return await self._call_local(messages, system, temperature, max_tokens, json_mode)

        # Check budget
        if self.cost_tracker.is_over_budget():
            logger.warning(
                f"LLM budget exceeded (${self.cost_tracker.total_cost:.2f}/${self.config.max_cost_per_scan:.2f}). "
                "Falling back to heuristic mode."
            )
            raise LLMError(
                f"Budget exceeded: ${self.cost_tracker.total_cost:.2f}",
                provider=self.config.provider,
            )

        # Check cache
        if self.cache:
            cache_key = self.cache.make_key(messages, self.config.get_litellm_model())
            cached = self.cache.get(cache_key)
            if cached:
                logger.debug("LLM cache hit")
                cached.cached = True
                return cached

        errors: list[str] = []

        # Try primary provider
        try:
            response = await self._call_provider(
                model=self.config.get_litellm_model(),
                provider=self.config.provider,
                messages=messages,
                system=system,
                temperature=temperature,
                max_tokens=max_tokens,
                json_mode=json_mode,
            )
            if self.cache:
                self.cache.set(cache_key, response)  # type: ignore
            return response
        except Exception as e:
            errors.append(f"{self.config.provider}: {e}")
            logger.warning(f"Primary LLM provider failed: {e}")

        # Try fallback provider
        fallback_model = self.config.get_fallback_litellm_model()
        if fallback_model and self.config.fallback_provider:
            try:
                response = await self._call_provider(
                    model=fallback_model,
                    provider=self.config.fallback_provider,
                    messages=messages,
                    system=system,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    json_mode=json_mode,
                )
                if self.cache:
                    self.cache.set(cache_key, response)  # type: ignore
                return response
            except Exception as e:
                errors.append(f"{self.config.fallback_provider}: {e}")
                logger.warning(f"Fallback LLM provider failed: {e}")

        # Try local model
        if self.config.local_model:
            try:
                return await self._call_local(messages, system, temperature, max_tokens, json_mode)
            except Exception as e:
                errors.append(f"ollama: {e}")
                logger.warning(f"Local LLM failed: {e}")

        raise LLMError(
            f"All LLM providers failed after {len(errors)} attempts",
            provider=self.config.provider,
            errors=errors,
        )

    @staticmethod
    def _parse_rate_limit_wait(error_message: str) -> float:
        """Extract retry-after seconds from a provider rate limit error message."""
        match = re.search(r"retry in (\d+(?:\.\d+)?)s", error_message, re.IGNORECASE)
        if match:
            return float(match.group(1))
        return 0.0

    @retry(
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=60),
        reraise=True,
    )
    async def _call_provider(
        self,
        model: str,
        provider: str,
        messages: list[dict[str, str]],
        system: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Call a specific LLM provider via LiteLLM."""
        import litellm

        # Suppress LiteLLM verbose logging
        litellm.suppress_debug_info = True

        temp = temperature if temperature is not None else self.config.temperature
        # Gemini 3 models require temperature >= 1.0 to avoid degraded reasoning
        if re.search(r"gemini-3", model, re.IGNORECASE) and temp < 1.0:
            temp = 1.0

        # Build kwargs
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temp,
            "timeout": self.config.timeout_seconds,
        }

        # Add system message if provided
        if system:
            kwargs["messages"] = [{"role": "system", "content": system}] + messages

        # JSON mode (provider-specific handling)
        if json_mode:
            if provider in ("openai", "azure", "gemini"):
                kwargs["response_format"] = {"type": "json_object"}
            # For Anthropic/Bedrock, we instruct in the system prompt instead

        # Provider-specific kwargs
        if provider == "bedrock":
            if self.config.aws_region:
                kwargs["aws_region_name"] = self.config.aws_region
        elif provider == "vertex_ai":
            if self.config.gcp_project:
                kwargs["vertex_project"] = self.config.gcp_project
            if self.config.gcp_location:
                kwargs["vertex_location"] = self.config.gcp_location
        elif provider == "azure":
            if self.config.api_base:
                kwargs["api_base"] = self.config.api_base
            if self.config.azure_api_version:
                kwargs["api_version"] = self.config.azure_api_version

        start_time = time.time()
        try:
            response = await litellm.acompletion(**kwargs)
        except litellm.RateLimitError as e:
            wait_sec = self._parse_rate_limit_wait(str(e))
            if wait_sec > 0:
                logger.info(f"Rate limited — waiting {wait_sec:.0f}s as suggested by provider...")
                await asyncio.sleep(wait_sec)
            raise
        latency_ms = int((time.time() - start_time) * 1000)

        # Extract response data
        content = response.choices[0].message.content or ""
        usage = response.usage or type("Usage", (), {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0})()

        # Calculate cost
        try:
            cost = litellm.completion_cost(completion_response=response)
        except Exception:
            cost = 0.0

        self.cost_tracker.add(cost)

        return LLMResponse(
            content=content,
            model=model,
            provider=provider,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
            total_tokens=getattr(usage, "total_tokens", 0) or 0,
            cost_usd=cost,
            latency_ms=latency_ms,
        )

    async def _call_local(
        self,
        messages: list[dict[str, str]],
        system: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Call local Ollama model."""
        local_model = self.config.local_model or "deepseek-coder-v2"
        return await self._call_provider(
            model=f"ollama/{local_model}",
            provider="ollama",
            messages=messages,
            system=system,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=json_mode,
        )

    async def complete_json(
        self,
        messages: list[dict[str, str]],
        system: Optional[str] = None,
        response_model: Optional[type[BaseModel]] = None,
    ) -> dict[str, Any]:
        """Complete with structured JSON output and optional Pydantic validation.

        Args:
            messages: Chat messages
            system: System prompt (JSON instruction will be appended)
            response_model: Optional Pydantic model for validation

        Returns:
            Parsed JSON dict

        Raises:
            LLMError: If response is not valid JSON after retries
        """
        json_instruction = "\n\nRespond ONLY with valid JSON. No markdown fences, no preamble."
        full_system = (system or "") + json_instruction

        response = await self.complete(
            messages=messages,
            system=full_system,
            json_mode=True,
        )

        # Parse JSON from response
        content = response.content.strip()
        # Strip markdown fences if present
        if content.startswith("```"):
            lines = content.split("\n")
            content = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
            content = content.strip()

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            # Try to extract JSON object or array from the response
            obj_start = content.find("{")
            arr_start = content.find("[")
            # Pick whichever appears first (and exists)
            if obj_start >= 0 and (arr_start < 0 or obj_start < arr_start):
                start, end = obj_start, content.rfind("}") + 1
            elif arr_start >= 0:
                start, end = arr_start, content.rfind("]") + 1
            else:
                start, end = -1, 0
            if start >= 0 and end > start:
                try:
                    data = json.loads(content[start:end])
                except json.JSONDecodeError:
                    raise LLMError(
                        f"Failed to parse JSON from LLM response: {e}",
                        provider=response.provider,
                    )
            else:
                raise LLMError(
                    f"No JSON found in LLM response: {e}",
                    provider=response.provider,
                )

        # Validate with Pydantic model if provided
        if response_model:
            try:
                validated = response_model(**data)
                return validated.model_dump()
            except Exception as e:
                raise LLMError(
                    f"LLM response failed validation: {e}",
                    provider=response.provider,
                )

        return data

    def get_provider_info(self) -> dict[str, Any]:
        """Return current provider configuration info."""
        return {
            "primary": {
                "provider": self.config.provider,
                "model": self.config.get_litellm_model(),
            },
            "fallback": {
                "provider": self.config.fallback_provider,
                "model": self.config.get_fallback_litellm_model(),
            } if self.config.fallback_provider else None,
            "local": {
                "provider": "ollama",
                "model": self.config.local_model,
            } if self.config.local_model else None,
            "offline_mode": self.config.offline_mode,
            "cost_budget": self.config.max_cost_per_scan,
            "cost_spent": self.cost_tracker.total_cost,
            "cache_enabled": self.config.cache_enabled,
            "cache_entries": self.cache.size if self.cache else 0,
        }

    def reset_cost_tracker(self) -> None:
        """Reset cost tracker for a new scan."""
        self.cost_tracker = CostTracker(budget=self.config.max_cost_per_scan)
