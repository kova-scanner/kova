"""Triage Agent — false positive detection and severity adjustment.

Uses LLM for nuanced judgment calls, with heuristic fallback
when LLM is unavailable or budget is exhausted.
"""

from __future__ import annotations

import logging
from typing import Optional

from kova_agents.base_agent import BaseAgent
from kova_agents.llm.prompts.templates import (
    TRIAGE_BATCH_FINDING_TEMPLATE,
    TRIAGE_BATCH_SYSTEM_PROMPT,
    TRIAGE_SYSTEM_PROMPT,
    TRIAGE_USER_TEMPLATE,
)
from kova_agents.llm.router import LLMError, LLMRouter
from kova_core.config.loader import KovaConfig
from kova_core.models.finding import (
    Exploitability,
    Finding,
    Severity,
    TriageEnrichment,
)

logger = logging.getLogger(__name__)


class TriageAgent(BaseAgent):
    def name(self) -> str:
        return "triage"

    async def process(self, findings: list[Finding]) -> list[Finding]:
        # Fast-path: apply heuristics first, collect those needing LLM
        llm_needed: list[Finding] = []
        for finding in findings:
            heuristic = self._heuristic_triage(finding)
            if heuristic.confidence >= 0.9 or not self.llm:
                finding.triage = heuristic
            else:
                llm_needed.append(finding)

        # Batch LLM calls — send up to 10 findings per call to reduce API requests
        batch_size = 10
        for i in range(0, len(llm_needed), batch_size):
            batch = llm_needed[i : i + batch_size]
            try:
                results = await self._triage_batch(batch)
                for finding, triage in zip(batch, results):
                    finding.triage = triage
            except Exception as e:
                logger.warning(f"Batch triage failed ({len(batch)} findings): {e}. Falling back to heuristics.")
                for finding in batch:
                    finding.triage = self._heuristic_triage(finding)

        return findings

    async def _triage_finding(self, finding: Finding) -> TriageEnrichment:
        """Triage using LLM with heuristic fallback."""
        # Fast-path heuristics for obvious cases
        heuristic = self._heuristic_triage(finding)
        if heuristic.confidence >= 0.9:
            return heuristic

        # Use LLM for nuanced analysis
        if not self.llm:
            return heuristic

        try:
            dep_info = ""
            if finding.dependency:
                dep_info = (
                    f"**Dependency:** {finding.dependency.name}@{finding.dependency.version}\n"
                    f"  Fixed in: {finding.dependency.fixed_in or 'Unknown'}\n"
                    f"  Direct dependency: {finding.dependency.direct}\n"
                    f"  CVEs: {', '.join(finding.dependency.cves)}"
                )

            ctx = finding.context
            prompt = TRIAGE_USER_TEMPLATE.format(
                scanner=finding.source_scanner,
                rule=finding.source_rule,
                title=finding.title,
                severity=finding.raw_severity.value,
                category=finding.category.value,
                cwe=finding.type,
                file=finding.location.file,
                start_line=finding.location.start_line,
                end_line=finding.location.end_line,
                language=finding.location.language,
                snippet=finding.location.snippet[:500],
                is_test=ctx.is_test_code if ctx else "unknown",
                is_generated=ctx.is_generated if ctx else "unknown",
                reachable=ctx.reachable if ctx else "unknown",
                call_chain=", ".join(ctx.call_chain) if ctx and ctx.call_chain else "unknown",
                data_flow=ctx.data_flow if ctx and ctx.data_flow else "unknown",
                dependency_info=dep_info,
            )

            result = await self.llm.complete_json(
                messages=[{"role": "user", "content": prompt}],
                system=TRIAGE_SYSTEM_PROMPT,
            )

            return TriageEnrichment(
                is_false_positive=result.get("is_false_positive", False),
                fp_reason=result.get("fp_reason"),
                adjusted_severity=Severity.from_string(
                    result.get("adjusted_severity", finding.raw_severity.value)
                ),
                confidence=min(1.0, max(0.0, result.get("confidence", 0.5))),
                exploitability=Exploitability(
                    result.get("exploitability", "unknown")
                ),
                reasoning=result.get("reasoning", ""),
            )
        except LLMError as e:
            logger.warning(f"LLM triage failed, using heuristic: {e}")
            return heuristic

    async def _triage_batch(self, findings: list[Finding]) -> list[TriageEnrichment]:
        """Triage multiple findings in a single LLM call to reduce API requests."""
        sections = []
        for idx, finding in enumerate(findings, 1):
            dep_info = ""
            if finding.dependency:
                dep_info = (
                    f"**Dependency:** {finding.dependency.name}@{finding.dependency.version}\n"
                    f"  Fixed in: {finding.dependency.fixed_in or 'Unknown'}\n"
                    f"  Direct dependency: {finding.dependency.direct}\n"
                    f"  CVEs: {', '.join(finding.dependency.cves)}"
                )

            ctx = finding.context
            sections.append(
                TRIAGE_BATCH_FINDING_TEMPLATE.format(
                    idx=idx,
                    scanner=finding.source_scanner,
                    rule=finding.source_rule,
                    title=finding.title,
                    severity=finding.raw_severity.value,
                    category=finding.category.value,
                    cwe=finding.type,
                    file=finding.location.file,
                    start_line=finding.location.start_line,
                    end_line=finding.location.end_line,
                    language=finding.location.language,
                    snippet=finding.location.snippet[:300] if finding.location.snippet else "",
                    is_test=ctx.is_test_code if ctx else "unknown",
                    is_generated=ctx.is_generated if ctx else "unknown",
                    reachable=ctx.reachable if ctx else "unknown",
                    call_chain=", ".join(ctx.call_chain) if ctx and ctx.call_chain else "unknown",
                    data_flow=ctx.data_flow if ctx and ctx.data_flow else "unknown",
                    dependency_info=dep_info,
                )
            )

        prompt = (
            f"Analyze these {len(findings)} security findings. "
            f"Return a JSON object with a 'findings' array containing exactly {len(findings)} triage results in order.\n\n"
            + "\n\n---\n\n".join(sections)
        )

        result = await self.llm.complete_json(  # type: ignore[union-attr]
            messages=[{"role": "user", "content": prompt}],
            system=TRIAGE_BATCH_SYSTEM_PROMPT,
        )

        items = result.get("findings", [])
        if len(items) != len(findings):
            raise LLMError(
                f"Batch triage returned {len(items)} results for {len(findings)} findings",
                provider="",
            )

        return [
            TriageEnrichment(
                is_false_positive=item.get("is_false_positive", False),
                fp_reason=item.get("fp_reason"),
                adjusted_severity=Severity.from_string(
                    item.get("adjusted_severity", finding.raw_severity.value)
                ),
                confidence=min(1.0, max(0.0, item.get("confidence", 0.5))),
                exploitability=Exploitability(item.get("exploitability", "unknown")),
                reasoning=item.get("reasoning", ""),
            )
            for finding, item in zip(findings, items)
        ]

    def _heuristic_triage(self, finding: Finding) -> TriageEnrichment:
        """Rule-based triage for common patterns."""
        is_fp = False
        fp_reason = None
        adjusted = finding.raw_severity
        confidence = 0.6
        exploitability = Exploitability.UNKNOWN

        ctx = finding.context

        # Test code findings are usually false positives
        if ctx and ctx.is_test_code:
            is_fp = True
            fp_reason = "Finding is in test code"
            confidence = 0.95
            exploitability = Exploitability.NONE

        # Generated code
        elif ctx and ctx.is_generated:
            is_fp = True
            fp_reason = "Finding is in auto-generated code"
            confidence = 0.85
            exploitability = Exploitability.NONE

        # Unreachable code
        elif ctx and ctx.reachable is False:
            adjusted = Severity.LOW
            confidence = 0.7
            exploitability = Exploitability.UNLIKELY

        # Secret detection in example/test files
        elif finding.category.value == "secrets":
            file_lower = finding.location.file.lower()
            if any(p in file_lower for p in ["example", "sample", "template", "placeholder", "test", "mock", "fixture"]):
                is_fp = True
                fp_reason = "Secret in example/template file"
                confidence = 0.85

        # Dev-only dependency vulnerability
        elif finding.dependency and not finding.dependency.direct:
            if adjusted.numeric() > Severity.LOW.numeric():
                adjusted = Severity(max(adjusted.numeric() - 1, 1))

        # Snippet contains obvious placeholder values
        if not is_fp and finding.location.snippet:
            snippet_lower = finding.location.snippet.lower()
            placeholder_indicators = [
                "xxx", "todo", "fixme", "placeholder", "example.com",
                "your-api-key", "change-me", "dummy", "test123",
            ]
            if any(p in snippet_lower for p in placeholder_indicators):
                is_fp = True
                fp_reason = "Contains placeholder/example values"
                confidence = 0.8

        return TriageEnrichment(
            is_false_positive=is_fp,
            fp_reason=fp_reason,
            adjusted_severity=adjusted,
            confidence=confidence,
            exploitability=exploitability,
            reasoning="Heuristic-based triage" + (f": {fp_reason}" if fp_reason else ""),
        )
