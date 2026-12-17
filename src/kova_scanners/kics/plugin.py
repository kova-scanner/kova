"""KICS (Keeping Infrastructure as Code Secure) scanner plugin."""

from __future__ import annotations

import json
import logging
import os
import tempfile

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
    "TRACE": Severity.INFO,
}


class KICSScanner(ScannerPlugin):
    def name(self) -> str:
        return "kics"

    def supported_languages(self) -> list[str]:
        return ["terraform", "kubernetes", "cloudformation", "docker", "ansible", "helm"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.IAC]

    def install_check(self) -> InstallStatus:
        return self.check_binary("kics")

    def priority(self) -> int:
        return 25

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = [
                "kics", "scan",
                "-p", target.path,
                "-o", tmpdir,
                "--report-formats", "json",
                "--no-progress",
                "--exit-code", "0",
            ]
            for path in config.exclude_paths:
                cmd.extend(["--exclude-path", path])

            out = await self.run_command(cmd, timeout=config.timeout_seconds)

            result_file = os.path.join(tmpdir, "results.json")
            if os.path.exists(result_file):
                with open(result_file) as f:
                    out.stdout = f.read()
            return out

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []
        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []
        for query in data.get("queries", []):
            sev = _SEVERITY_MAP.get(query.get("severity", "MEDIUM").upper(), Severity.MEDIUM)
            cwe_raw = str(query.get("cwe", ""))
            cwe = f"CWE-{cwe_raw}" if cwe_raw and not cwe_raw.startswith("CWE") else cwe_raw

            for file_data in query.get("files", []):
                findings.append(Finding(
                    source_scanner="kics",
                    source_rule=query.get("query_id", ""),
                    title=query.get("query_name", "IaC misconfiguration"),
                    description=query.get("description", ""),
                    type=cwe,
                    raw_severity=sev,
                    category=ScanCategory.IAC,
                    location=Location(
                        file=file_data.get("file_name", ""),
                        start_line=file_data.get("line", 0),
                        end_line=file_data.get("line", 0),
                        snippet=file_data.get("search_value", ""),
                        language="iac",
                    ),
                    metadata={
                        "platform": query.get("platform", ""),
                        "cloud_providers": query.get("cloud_providers", []),
                        "expected_value": file_data.get("expected_value", ""),
                        "actual_value": file_data.get("actual_value", ""),
                        "search_key": file_data.get("search_key", ""),
                        "issue_type": file_data.get("issue_type", ""),
                    },
                ))
        return findings
