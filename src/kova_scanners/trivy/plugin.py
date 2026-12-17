"""Trivy scanner plugin for SCA, container, and IaC scanning."""

from __future__ import annotations
import json, logging
from kova_core.models.finding import Finding, Location, DependencyInfo, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)

class TrivyScanner(ScannerPlugin):
    def name(self) -> str:
        return "trivy"
    def supported_languages(self) -> list[str]:
        return ["*"]
    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SCA, ScanCategory.IAC]
    def install_check(self) -> InstallStatus:
        return self.check_binary("trivy")
    def priority(self) -> int:
        return 15
    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["trivy", "fs", "--format", "json", "--exit-code", "0", "--scanners", "vuln,misconfig", target.path]
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []
        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc
        findings = []
        for result in data.get("Results", []):
            target_name = result.get("Target", "")
            result_type = result.get("Type", "")
            for vuln in result.get("Vulnerabilities", []):
                severity = Severity.from_string(vuln.get("Severity", "UNKNOWN"))
                findings.append(Finding(
                    source_scanner="trivy",
                    source_rule=vuln.get("VulnerabilityID", ""),
                    title=f"{vuln.get('VulnerabilityID', '')}: {vuln.get('Title', vuln.get('PkgName', 'Vulnerability'))}",
                    description=vuln.get("Description", ""),
                    type="CWE-1395",
                    raw_severity=severity,
                    category=ScanCategory.SCA,
                    location=Location(file=target_name, start_line=0, end_line=0, language=result_type),
                    dependency=DependencyInfo(
                        name=vuln.get("PkgName", ""), version=vuln.get("InstalledVersion", ""),
                        fixed_in=vuln.get("FixedVersion", None), ecosystem=result_type,
                        cves=[vuln.get("VulnerabilityID", "")],
                    ),
                    metadata={"references": vuln.get("References", []), "cvss_score": vuln.get("CVSS", {})},
                ))
            for misconfig in result.get("Misconfigurations", []):
                severity = Severity.from_string(misconfig.get("Severity", "MEDIUM"))
                findings.append(Finding(
                    source_scanner="trivy",
                    source_rule=misconfig.get("ID", ""),
                    title=misconfig.get("Title", "Misconfiguration"),
                    description=misconfig.get("Description", ""),
                    raw_severity=severity,
                    category=ScanCategory.IAC,
                    location=Location(file=target_name, start_line=0, end_line=0, language="config"),
                    metadata={"resolution": misconfig.get("Resolution", ""), "references": misconfig.get("References", [])},
                ))
        return findings
