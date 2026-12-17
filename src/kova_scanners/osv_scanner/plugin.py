"""OSV-Scanner plugin for open source vulnerability detection."""
from __future__ import annotations
import json, logging
from kova_core.models.finding import Finding, Location, DependencyInfo, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput
logger = logging.getLogger(__name__)

class OSVScanner(ScannerPlugin):
    def name(self) -> str: return "osv-scanner"
    def supported_languages(self) -> list[str]: return ["*"]
    def supported_categories(self) -> list[ScanCategory]: return [ScanCategory.SCA]
    def install_check(self) -> InstallStatus: return self.check_binary("osv-scanner")
    def priority(self) -> int: return 15
    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["osv-scanner", "--format", "json", "-r", target.path]
        return await self.run_command(cmd, timeout=config.timeout_seconds)
    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip(): return []
        try: data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc
        findings = []
        for result in data.get("results", []):
            source_path = result.get("source", {}).get("path", "")
            for pkg in result.get("packages", []):
                pkg_info = pkg.get("package", {})
                for vuln in pkg.get("vulnerabilities", []):
                    severity = self._extract_severity(vuln)
                    findings.append(Finding(
                        source_scanner="osv-scanner", source_rule=vuln.get("id", ""),
                        title=f"{vuln.get('id', '')}: {vuln.get('summary', 'Vulnerability')}",
                        description=vuln.get("details", "")[:500], raw_severity=severity,
                        category=ScanCategory.SCA,
                        location=Location(file=source_path, start_line=0, end_line=0, language="manifest"),
                        dependency=DependencyInfo(
                            name=pkg_info.get("name", ""), version=pkg_info.get("version", ""),
                            ecosystem=pkg_info.get("ecosystem", ""),
                            cves=[a.get("id", "") for a in vuln.get("aliases", []) if a.get("id", "").startswith("CVE")],
                        ),
                    ))
        return findings
    def _extract_severity(self, vuln: dict) -> Severity:
        for sev in vuln.get("severity", []):
            score_str = sev.get("score", "")
            if "CVSS" in sev.get("type", ""):
                try:
                    parts = score_str.split("/")
                    for p in parts:
                        if p.replace(".", "").isdigit():
                            score = float(p)
                            if score >= 9.0: return Severity.CRITICAL
                            elif score >= 7.0: return Severity.HIGH
                            elif score >= 4.0: return Severity.MEDIUM
                            else: return Severity.LOW
                except (ValueError, IndexError): pass
        return Severity.MEDIUM
