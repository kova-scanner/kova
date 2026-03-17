"""Base agent interface for the Kova pipeline.

All agents follow the same pattern:
1. Receive findings from the previous stage
2. Enrich findings with their specific analysis
3. Pass enriched findings to the next stage
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Optional

from kova_core.config.loader import KovaConfig
from kova_core.models.finding import Finding
from kova_agents.llm.router import LLMRouter

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """Abstract base class for all pipeline agents."""

    def __init__(self, config: KovaConfig, llm: Optional[LLMRouter] = None):
        self.config = config
        self.llm = llm
        self._stats = {"processed": 0, "enriched": 0, "errors": 0, "duration_ms": 0}

    @abstractmethod
    def name(self) -> str:
        """Agent identifier."""
        ...

    @abstractmethod
    async def process(self, findings: list[Finding]) -> list[Finding]:
        """Process and enrich findings.

        Args:
            findings: Findings from previous pipeline stage

        Returns:
            Enriched findings
        """
        ...

    async def run(self, findings: list[Finding]) -> list[Finding]:
        """Execute the agent with error handling and metrics."""
        start = time.time()
        logger.info(f"[{self.name()}] Processing {len(findings)} findings")

        try:
            result = await self.process(findings)
            self._stats["processed"] = len(findings)
            self._stats["enriched"] = len(result)
        except Exception as e:
            logger.error(f"[{self.name()}] Failed: {e}")
            self._stats["errors"] += 1
            result = findings  # Pass through on failure

        self._stats["duration_ms"] = int((time.time() - start) * 1000)
        logger.info(
            f"[{self.name()}] Done: {self._stats['enriched']} findings in {self._stats['duration_ms']}ms"
        )
        return result

    @property
    def stats(self) -> dict[str, int]:
        return self._stats.copy()
