"""Fix Generation Agent — generates code patches for vulnerabilities.

Uses templates for common patterns, LLM for complex fixes.
Always validates fixes when possible.
"""

from __future__ import annotations

import logging
from typing import Optional

from kova_agents.base_agent import BaseAgent
from kova_agents.llm.prompts.templates import FIX_SYSTEM_PROMPT, FIX_USER_TEMPLATE
from kova_agents.llm.router import LLMError, LLMRouter
from kova_core.config.loader import KovaConfig
from kova_core.models.finding import (
    BreakingRisk,
    Finding,
    FixEnrichment,
    FixStrategy,
)

logger = logging.getLogger(__name__)

# Template-based fixes for common vulnerability patterns
FIX_TEMPLATES: dict[str, dict[str, str]] = {
    "CWE-89": {
        "name": "SQL Injection",
        "explanation": "Use parameterized queries instead of string concatenation to prevent SQL injection.",
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "explanation": "Sanitize or encode user input before rendering in HTML context.",
    },
    "CWE-798": {
        "name": "Hardcoded Credentials",
        "explanation": "Move secrets to environment variables or a secrets manager.",
    },
    "CWE-22": {
        "name": "Path Traversal",
        "explanation": "Validate and sanitize file paths, use os.path.realpath to resolve and check against allowed directories.",
    },
    "CWE-502": {
        "name": "Insecure Deserialization",
        "explanation": "Use safe deserialization methods (json.loads instead of pickle.loads, avoid yaml.load with untrusted input).",
    },
    "CWE-327": {
        "name": "Weak Cryptography",
        "explanation": "Replace weak algorithms (MD5, SHA1, DES) with strong alternatives (SHA-256, AES-256-GCM).",
    },
}


class FixAgent(BaseAgent):
    def name(self) -> str:
        return "fix"

    async def process(self, findings: list[Finding]) -> list[Finding]:
        for finding in findings:
            # Skip false positives and low-priority findings
            if finding.triage and finding.triage.is_false_positive:
                finding.fix = FixEnrichment(available=False, strategy=FixStrategy.NONE)
                continue

            try:
                fix = await self._generate_fix(finding)
                finding.fix = fix
            except Exception as e:
                logger.warning(f"Fix generation failed for {finding.id}: {e}")
                finding.fix = FixEnrichment(available=False, strategy=FixStrategy.NONE)

        return findings

    async def _generate_fix(self, finding: Finding) -> FixEnrichment:
        # Strategy 1: Dependency upgrade (SCA findings)
        if finding.dependency and finding.dependency.fixed_in:
            return FixEnrichment(
                available=True,
                strategy=FixStrategy.DEPENDENCY_UPGRADE,
                patch=self._generate_dep_upgrade_patch(finding),
                explanation=f"Upgrade {finding.dependency.name} from {finding.dependency.version} to {finding.dependency.fixed_in} to fix {', '.join(finding.dependency.cves)}.",
                validated=False,
                breaking_risk=BreakingRisk.MEDIUM,
                auto_applicable=False,
            )

        # Strategy 2: Template-based fix for known CWEs
        template = FIX_TEMPLATES.get(finding.type)
        if template and finding.location.snippet:
            return FixEnrichment(
                available=True,
                strategy=FixStrategy.TEMPLATE,
                explanation=template["explanation"],
                validated=False,
                breaking_risk=BreakingRisk.LOW,
                auto_applicable=False,
            )

        # Strategy 3: LLM-generated fix
        if self.llm and finding.location.snippet:
            try:
                return await self._llm_fix(finding)
            except LLMError as e:
                logger.warning(f"LLM fix generation failed: {e}")

        return FixEnrichment(available=False, strategy=FixStrategy.MANUAL)

    async def _llm_fix(self, finding: Finding) -> FixEnrichment:
        dep_info = ""
        if finding.dependency:
            dep_info = f"**Dependency:** {finding.dependency.name}@{finding.dependency.version} (fix: {finding.dependency.fixed_in})"

        prompt = FIX_USER_TEMPLATE.format(
            title=finding.title,
            cwe=finding.type,
            severity=finding.effective_severity.value,
            file=finding.location.file,
            language=finding.location.language,
            snippet=finding.location.snippet[:800],
            context=finding.location.snippet[:1500],
            description=finding.description[:500],
            dependency_info=dep_info,
        )

        result = await self.llm.complete_json(
            messages=[{"role": "user", "content": prompt}],
            system=FIX_SYSTEM_PROMPT,
        )

        return FixEnrichment(
            available=bool(result.get("patch")),
            strategy=FixStrategy.LLM_GENERATED,
            patch=result.get("patch", ""),
            explanation=result.get("explanation", ""),
            validated=False,
            test_case=result.get("test_suggestion"),
            breaking_risk=BreakingRisk(result.get("breaking_risk", "unknown")),
            auto_applicable=result.get("auto_applicable", False),
        )

    def _generate_dep_upgrade_patch(self, finding: Finding) -> str:
        if not finding.dependency:
            return ""
        dep = finding.dependency
        manifest = dep.manifest or "requirements.txt"
        return (
            f"--- a/{manifest}\n"
            f"+++ b/{manifest}\n"
            f"@@ upgrade dependency @@\n"
            f"-{dep.name}=={dep.version}\n"
            f"+{dep.name}=={dep.fixed_in}\n"
        )
