"""Gitleaks secret detection scanner plugin."""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class GitleaksScanner(ScannerPlugin):
    def name(self) -> str:
        return "gitleaks"

    def supported_languages(self) -> list[str]:
        return ["*"]  # Language-agnostic

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SECRETS]

    def install_check(self) -> InstallStatus:
        return self.check_binary("gitleaks")

    def priority(self) -> int:
        return 5  # Run first — fast and critical

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["gitleaks", "detect", "--source", target.path, "--report-format", "json", "--report-path", "/dev/stdout", "--exit-code", "0"]
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip() or output.stdout.strip() == "null":
            return []
        try:
            results = json.loads(output.stdout)
        except json.JSONDecodeError:
            return []
        if not isinstance(results, list):
            return []

        findings = []
        for result in results:
            findings.append(Finding(
                source_scanner="gitleaks",
                source_rule=result.get("RuleID", ""),
                title=f"Secret detected: {result.get('Description', 'Hardcoded secret')}",
                description=result.get("Description", ""),
                type="CWE-798",
                raw_severity=Severity.HIGH,
                category=ScanCategory.SECRETS,
                location=Location(
                    file=result.get("File", ""),
                    start_line=result.get("StartLine", 0),
                    end_line=result.get("EndLine", 0),
                    start_col=result.get("StartColumn", 0),
                    end_col=result.get("EndColumn", 0),
                    snippet=result.get("Match", "")[:100] + "..." if len(result.get("Match", "")) > 100 else result.get("Match", ""),
                    language="unknown",
                ),
                metadata={"entropy": result.get("Entropy", 0), "author": result.get("Author", ""), "commit": result.get("Commit", "")},
            ))
        return findings
