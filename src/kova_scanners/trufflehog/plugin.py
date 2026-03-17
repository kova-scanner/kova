"""TruffleHog secret detection scanner plugin."""

from __future__ import annotations

import json
import logging

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)


class TruffleHogScanner(ScannerPlugin):
    def name(self) -> str:
        return "trufflehog"

    def supported_languages(self) -> list[str]:
        return ["*"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SECRETS]

    def install_check(self) -> InstallStatus:
        return self.check_binary("trufflehog")

    def priority(self) -> int:
        return 5  # Run alongside gitleaks — both are fast and critical

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        cmd = [
            "trufflehog", "filesystem", target.path,
            "--json", "--no-update",
        ]
        return await self.run_command(cmd, timeout=config.timeout_seconds)

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        if not output.stdout.strip():
            return []

        findings = []
        for line in output.stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                result = json.loads(line)
            except json.JSONDecodeError:
                continue

            source_data = result.get("SourceMetadata", {}).get("Data", {})
            fs_data = source_data.get("Filesystem", {})
            git_data = source_data.get("Git", {})

            file_path = fs_data.get("file") or git_data.get("file") or ""
            line_num = int(fs_data.get("line") or git_data.get("line") or 0)

            detector_name = result.get("DetectorName", "unknown")
            raw = result.get("Raw", "")
            verified = result.get("Verified", False)

            severity = Severity.CRITICAL if verified else Severity.HIGH

            findings.append(Finding(
                source_scanner="trufflehog",
                source_rule=detector_name,
                title=f"Secret detected: {detector_name}",
                description=(
                    f"TruffleHog detected a {detector_name} credential. "
                    f"{'Verified active.' if verified else 'Unverified — may be a false positive.'}"
                ),
                type="CWE-798",
                raw_severity=severity,
                category=ScanCategory.SECRETS,
                location=Location(
                    file=file_path,
                    start_line=line_num,
                    end_line=line_num,
                    snippet=raw[:120] + "..." if len(raw) > 120 else raw,
                    language="unknown",
                ),
                metadata={
                    "detector_name": detector_name,
                    "verified": verified,
                    "decoder_name": result.get("DecoderName", ""),
                    "extra_data": result.get("ExtraData", {}),
                },
            ))
        return findings
