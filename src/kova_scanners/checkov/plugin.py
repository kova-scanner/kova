"""Checkov IaC scanner plugin for Terraform, Kubernetes, Docker, CloudFormation."""
from __future__ import annotations
import json, logging
from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput
logger = logging.getLogger(__name__)

class CheckovScanner(ScannerPlugin):
    def name(self) -> str: return "checkov"
    def supported_languages(self) -> list[str]: return ["terraform", "kubernetes", "cloudformation", "docker"]
    def supported_categories(self) -> list[ScanCategory]: return [ScanCategory.IAC]
    def install_check(self) -> InstallStatus: return self.check_binary("checkov")
    def priority(self) -> int: return 25
    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["checkov", "-d", target.path, "-o", "json", "--quiet", "--compact"]
        return await self.run_command(cmd, timeout=config.timeout_seconds)
    def parse_output(self, output: ScanOutput) -> list[Finding]:
        data = json.loads(output.stdout)
        reports = data if isinstance(data, list) else [data]
        findings = []
        for report in reports:
            results = report["results"]
            if results.get("parsing_errors"):
                raise ValueError("Checkov reported parsing errors")
            checks = results["failed_checks"]
            if not isinstance(checks, list):
                raise ValueError("Invalid Checkov failed_checks")
            findings.extend(self._failed_checks(checks))
        return findings

    def _failed_checks(self, checks: list[dict]) -> list[Finding]:
        findings = []
        for check_type in checks:
            severity = Severity.from_string(check_type.get("severity", "MEDIUM") or "MEDIUM")
            findings.append(Finding(
                source_scanner="checkov", source_rule=check_type.get("check_id", ""),
                title=check_type.get("check_name", "IaC misconfiguration"),
                description=check_type.get("guideline", ""), raw_severity=severity,
                category=ScanCategory.IAC,
                location=Location(
                    file=check_type.get("file_path", ""),
                    start_line=check_type.get("file_line_range", [0, 0])[0],
                    end_line=check_type.get("file_line_range", [0, 0])[-1],
                    snippet=check_type.get("code_block", "")[:200] if isinstance(check_type.get("code_block"), str) else "",
                    language=check_type.get("check_type", "terraform"),
                ),
                metadata={"resource": check_type.get("resource", ""), "guideline": check_type.get("guideline", "")},
            ))
        return findings
