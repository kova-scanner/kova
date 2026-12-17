"""Bandit scanner plugin for Python security analysis."""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class BanditScanner(ScannerPlugin):
    def name(self) -> str:
        return "bandit"

    def supported_languages(self) -> list[str]:
        return ["python"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self) -> InstallStatus:
        return self.check_binary("bandit")

    def priority(self) -> int:
        return 20

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        if "python" not in languages:
            return ScanOutput()

        cmd = ["bandit", "-r", "-f", "json", "--exit-zero"]
        for path in config.exclude_paths:
            cmd.extend(["-x", path])
        cmd.append(target.path)
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []
        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []
        for result in data.get("results", []):
            severity = Severity.from_string(result.get("issue_severity", "MEDIUM"))
            cwe_data = result.get("issue_cwe", {})
            cwe_id = ""
            if isinstance(cwe_data, dict):
                raw_id = cwe_data.get("id", "")
                cwe_id = f"CWE-{raw_id}" if raw_id else ""
            elif isinstance(cwe_data, (int, str)):
                cwe_id = f"CWE-{cwe_data}" if cwe_data else ""
            findings.append(Finding(
                source_scanner="bandit",
                source_rule=result.get("test_id", ""),
                title=result.get("issue_text", "Security issue"),
                description=result.get("issue_text", ""),
                type=str(cwe_id),
                raw_severity=severity,
                category=ScanCategory.SAST,
                location=Location(
                    file=result.get("filename", ""),
                    start_line=result.get("line_number", 0),
                    end_line=result.get("line_range", [result.get("line_number", 0)])[-1],
                    snippet=result.get("code", "").strip(),
                    language="python",
                ),
                metadata={"confidence": result.get("issue_confidence", "MEDIUM"), "test_name": result.get("test_name", "")},
            ))
        return findings
