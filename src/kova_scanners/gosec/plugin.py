"""Gosec Go SAST scanner plugin."""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


class GosecScanner(ScannerPlugin):
    def name(self) -> str:
        return "gosec"

    def supported_languages(self) -> list[str]:
        return ["go"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self) -> InstallStatus:
        return self.check_binary("gosec")

    def priority(self) -> int:
        return 20

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        if "go" not in languages:
            return ScanOutput()

        cmd = ["gosec", "-fmt", "json", "-stdout", "-quiet", "./..."]
        for path in config.exclude_paths:
            cmd.extend(["-exclude-dir", path])

        return await self.run_command(cmd, cwd=target.path, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        raw = output.stdout.strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []
        for issue in data.get("Issues", []):
            sev_str = issue.get("severity", "MEDIUM").upper()
            severity = _SEVERITY_MAP.get(sev_str, Severity.MEDIUM)

            cwe_info = issue.get("cwe", {})
            cwe_id = cwe_info.get("id", "") if isinstance(cwe_info, dict) else str(cwe_info)
            cwe = f"CWE-{cwe_id}" if cwe_id and not str(cwe_id).startswith("CWE") else cwe_id

            line = int(issue.get("line", 0) or 0)
            col = int(issue.get("column", 0) or 0)

            findings.append(Finding(
                source_scanner="gosec",
                source_rule=issue.get("rule_id", ""),
                title=issue.get("details", "Go security issue"),
                description=issue.get("details", ""),
                type=cwe,
                raw_severity=severity,
                category=ScanCategory.SAST,
                location=Location(
                    file=issue.get("file", ""),
                    start_line=line,
                    end_line=line,
                    start_col=col,
                    end_col=col,
                    snippet=issue.get("code", ""),
                    language="go",
                ),
                metadata={
                    "confidence": issue.get("confidence", ""),
                    "nosec": issue.get("nosec", False),
                    "suppressions": issue.get("suppressions", []),
                },
            ))
        return findings
