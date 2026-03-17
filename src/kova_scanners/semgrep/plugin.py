"""Semgrep scanner plugin.

Semgrep is the primary SAST scanner — it supports 30+ languages
with a single binary and outputs SARIF or JSON.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from kova_core.models.finding import (
    Finding,
    Location,
    ScanCategory,
    ScanConfig,
    ScanTarget,
    Severity,
)
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class SemgrepScanner(ScannerPlugin):
    def name(self) -> str:
        return "semgrep"

    def supported_languages(self) -> list[str]:
        return [
            "python", "javascript", "typescript", "java", "go", "ruby", "php",
            "csharp", "kotlin", "scala", "rust", "swift", "lua", "bash",
            "c", "cpp", "objective-c", "elixir", "solidity", "terraform",
            "json", "yaml", "html", "xml",
        ]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self) -> InstallStatus:
        return self.check_binary("semgrep")

    def priority(self) -> int:
        return 10  # Run first — broadest coverage

    def supports_incremental(self) -> bool:
        return True

    async def scan(
        self,
        target: ScanTarget,
        config: ScanConfig,
        languages: list[str],
    ) -> ScanOutput:
        cmd = [
            "semgrep", "scan",
            "--json",
            "--no-git-ignore",
            "--timeout", str(config.timeout_seconds),
            "--max-target-bytes", "1000000",
        ]

        # Use auto config (recommended rules)
        cmd.extend(["--config", "auto"])

        # Add custom rules if configured
        scanner_config = config.scanner_overrides.get("semgrep", {})
        for rule in scanner_config.get("rules", []):
            cmd.extend(["--config", rule])

        # Exclude paths
        for path in config.exclude_paths:
            cmd.extend(["--exclude", path])

        # Incremental mode: scan only changed files
        if target.incremental and target.changed_files:
            for f in target.changed_files:
                cmd.append(f)
        else:
            cmd.append(target.path)

        # Extra args from config
        cmd.extend(scanner_config.get("extra_args", []))

        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if output.return_code < 0:
            logger.error(f"Semgrep failed: {output.stderr}")
            return []

        if not output.stdout.strip():
            return []

        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Semgrep output: {e}")
            return []

        findings: list[Finding] = []
        results = data.get("results", [])

        for result in results:
            try:
                finding = self._parse_result(result)
                findings.append(finding)
            except Exception as e:
                logger.warning(f"Failed to parse Semgrep result: {e}")

        logger.info(f"Semgrep found {len(findings)} findings")
        return findings

    def _parse_result(self, result: dict[str, Any]) -> Finding:
        """Parse a single Semgrep result into a Finding."""
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})

        # Map severity
        semgrep_severity = extra.get("severity", "WARNING")
        severity = self._map_severity(semgrep_severity)

        # Extract CWE
        cwe_list = metadata.get("cwe", [])
        cwe = cwe_list[0] if cwe_list else ""
        if isinstance(cwe, str) and ":" in cwe:
            cwe = cwe.split(":")[0].strip()

        # Extract OWASP
        owasp = metadata.get("owasp", [])
        if isinstance(owasp, str):
            owasp = [owasp]

        return Finding(
            source_scanner="semgrep",
            source_rule=result.get("check_id", ""),
            title=extra.get("message", "Security finding"),
            description=extra.get("message", ""),
            type=cwe,
            owasp=owasp,
            raw_severity=severity,
            category=ScanCategory.SAST,
            location=Location(
                file=result.get("path", ""),
                start_line=result.get("start", {}).get("line", 0),
                end_line=result.get("end", {}).get("line", 0),
                start_col=result.get("start", {}).get("col", 0),
                end_col=result.get("end", {}).get("col", 0),
                snippet=extra.get("lines", "").strip(),
                language=metadata.get("language", "unknown"),
            ),
            metadata={
                "semgrep_rule": result.get("check_id", ""),
                "confidence": metadata.get("confidence", "MEDIUM"),
                "category": metadata.get("category", ""),
                "technology": metadata.get("technology", []),
                "references": metadata.get("references", []),
                "fix_regex": extra.get("fix_regex", None),
                "fix": extra.get("fix", None),
            },
        )

    def _map_severity(self, semgrep_severity: str) -> Severity:
        mapping = {
            "ERROR": Severity.HIGH,
            "WARNING": Severity.MEDIUM,
            "INFO": Severity.LOW,
            "INVENTORY": Severity.INFO,
            "EXPERIMENT": Severity.INFO,
        }
        return mapping.get(semgrep_severity.upper(), Severity.UNKNOWN)
