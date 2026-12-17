"""Syft SBOM generator scanner plugin.

Generates a Software Bill of Materials and surfaces each package
as an INFO-level finding for dependency inventory visibility.
"""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, DependencyInfo, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class SyftScanner(ScannerPlugin):
    def name(self) -> str:
        return "syft"

    def supported_languages(self) -> list[str]:
        return ["*"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SCA]

    def install_check(self) -> InstallStatus:
        return self.check_binary("syft")

    def priority(self) -> int:
        return 14  # Run just before Grype so SBOM is available

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = ["syft", target.path, "-o", "syft-json"]
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []
        try:
            data = json.loads(output.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []
        for artifact in data.get("artifacts", []):
            name = artifact.get("name", "")
            version = artifact.get("version", "")
            pkg_type = artifact.get("type", "")
            language = artifact.get("language", "unknown")

            locations = artifact.get("locations", [{}])
            file_path = locations[0].get("path", "") if locations else ""

            metadata = artifact.get("metadata", {}) or {}
            licenses = artifact.get("licenses", [])
            license_str = ", ".join(
                lic.get("value", lic) if isinstance(lic, dict) else str(lic)
                for lic in licenses
            )

            findings.append(Finding(
                source_scanner="syft",
                source_rule="sbom-package-inventory",
                title=f"Package: {name} {version}",
                description=(
                    f"Dependency '{name}' version '{version}' ({pkg_type}) detected in SBOM. "
                    f"License: {license_str or 'unknown'}."
                ),
                type="",
                raw_severity=Severity.INFO,
                category=ScanCategory.SCA,
                location=Location(
                    file=file_path,
                    start_line=0,
                    end_line=0,
                    language=language,
                ),
                dependency=DependencyInfo(
                    name=name,
                    version=version,
                    ecosystem=pkg_type,
                    manifest=file_path,
                ),
                metadata={
                    "licenses": license_str,
                    "pkg_type": pkg_type,
                    "cpes": artifact.get("cpes", []),
                    "purl": artifact.get("purl", ""),
                    "metadata": metadata,
                },
            ))
        return findings
