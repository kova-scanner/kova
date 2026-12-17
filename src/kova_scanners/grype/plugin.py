"""Grype SCA vulnerability scanner plugin."""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, DependencyInfo, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class GrypeScanner(ScannerPlugin):
    def name(self) -> str:
        return "grype"

    def supported_languages(self) -> list[str]:
        return ["*"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SCA]

    def install_check(self) -> InstallStatus:
        return self.check_binary("grype")

    def priority(self) -> int:
        return 15

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["grype", f"dir:{target.path}", "-o", "json"]
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []
        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []
        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})

            vuln_id = vuln.get("id", "")
            severity = Severity.from_string(vuln.get("severity", "UNKNOWN"))

            cves = [vuln_id] if vuln_id.startswith("CVE-") else []
            for rel in vuln.get("relatedVulnerabilities", []):
                rel_id = rel.get("id", "")
                if rel_id.startswith("CVE-"):
                    cves.append(rel_id)

            fix_versions = vuln.get("fix", {}).get("versions", [])
            fixed_in = fix_versions[0] if fix_versions else None

            locations = artifact.get("locations", [{}])
            file_path = locations[0].get("path", "") if locations else ""

            findings.append(Finding(
                source_scanner="grype",
                source_rule=vuln_id,
                title=f"{vuln_id}: {artifact.get('name', '')} {artifact.get('version', '')}",
                description=vuln.get("description", ""),
                type="CWE-1395",
                raw_severity=severity,
                category=ScanCategory.SCA,
                location=Location(
                    file=file_path or artifact.get("name", ""),
                    start_line=0,
                    end_line=0,
                    language=artifact.get("language", "unknown"),
                ),
                dependency=DependencyInfo(
                    name=artifact.get("name", ""),
                    version=artifact.get("version", ""),
                    fixed_in=fixed_in,
                    ecosystem=artifact.get("type", ""),
                    cves=cves,
                    manifest=file_path,
                ),
                metadata={
                    "cvss": vuln.get("cvss", []),
                    "urls": vuln.get("urls", []),
                    "fix_state": vuln.get("fix", {}).get("state", ""),
                    "data_source": vuln.get("dataSource", ""),
                    "match_type": match.get("matchDetails", [{}])[0].get("type", ""),
                },
            ))
        return findings
