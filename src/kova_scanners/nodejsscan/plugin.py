"""NodeJsScan JavaScript/Node.js SAST scanner plugin."""

from __future__ import annotations

import json
import logging
import os
import tempfile

from kova_core.models.finding import Finding, Location, ScanCategory, ScanConfig, ScanTarget, Severity
from kova_scanners.base_scanner import InstallStatus, ScannerPlugin, ScanOutput

logger = logging.getLogger(__name__)

# nodejsscan issue titles/tags → CWE
_TITLE_CWE: dict[str, str] = {
    "xss": "CWE-79",
    "sqli": "CWE-89",
    "sql": "CWE-89",
    "injection": "CWE-89",
    "command": "CWE-78",
    "path traversal": "CWE-22",
    "directory traversal": "CWE-22",
    "hardcoded": "CWE-798",
    "secret": "CWE-798",
    "password": "CWE-259",
    "crypto": "CWE-327",
    "weak": "CWE-327",
    "ssrf": "CWE-918",
    "prototype": "CWE-1321",
    "open redirect": "CWE-601",
    "xxe": "CWE-611",
    "csrf": "CWE-352",
    "insecure": "CWE-326",
    "deserialization": "CWE-502",
    "eval": "CWE-94",
}


def _guess_cwe(title: str) -> str:
    lower = title.lower()
    for keyword, cwe in _TITLE_CWE.items():
        if keyword in lower:
            return cwe
    return ""


class NodeJsScanScanner(ScannerPlugin):
    def name(self) -> str:
        return "nodejsscan"

    def supported_languages(self) -> list[str]:
        return ["javascript", "typescript"]

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self) -> InstallStatus:
        return self.check_binary("nodejsscan")

    def priority(self) -> int:
        return 20

    async def scan(self, target: ScanTarget, config: ScanConfig, languages: list[str]) -> ScanOutput:
        if not any(lang in languages for lang in ("javascript", "typescript")):
            return ScanOutput()

        with tempfile.TemporaryDirectory() as tmpdir:
            output_file = os.path.join(tmpdir, "njsscan.json")
            cmd = ["nodejsscan", "-d", target.path, "-o", output_file]
            out = await self.run_command(cmd, timeout=config.timeout_seconds)

            if os.path.exists(output_file):
                with open(output_file) as f:
                    out.stdout = f.read()
            elif not out.stdout.strip():
                # Some versions write JSON to stdout with --json flag
                cmd_json = ["nodejsscan", "--json", output_file, "-d", target.path]
                out = await self.run_command(cmd_json, timeout=config.timeout_seconds)
                if os.path.exists(output_file):
                    with open(output_file) as f:
                        out.stdout = f.read()
            return out

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        raw = output.stdout.strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("Malformed scanner JSON") from exc

        findings = []

        # nodejsscan output schema: {"nodejs": {...vuln_type: [issues]}, "templates": {...}}
        for section in ("nodejs", "templates", "errors"):
            section_data = data.get(section, {})
            if not isinstance(section_data, dict):
                continue
            for vuln_type, issues in section_data.items():
                if not isinstance(issues, list):
                    continue
                for issue in issues:
                    title = issue.get("title", vuln_type)
                    description = issue.get("description", "")
                    file_path = issue.get("filename", "")
                    line_num = int(issue.get("line", 0) or 0)
                    snippet = issue.get("lines", "") or issue.get("code", "")

                    ext = os.path.splitext(file_path)[1].lower()
                    language = "typescript" if ext == ".ts" else "javascript"

                    # Severity: nodejsscan doesn't always provide it; default to MEDIUM
                    sev_raw = issue.get("severity", issue.get("level", "MEDIUM"))
                    severity = Severity.from_string(str(sev_raw))
                    if severity == Severity.UNKNOWN:
                        severity = Severity.MEDIUM

                    cwe = _guess_cwe(title)

                    findings.append(Finding(
                        source_scanner="nodejsscan",
                        source_rule=vuln_type,
                        title=title,
                        description=description,
                        type=cwe,
                        raw_severity=severity,
                        category=ScanCategory.SAST,
                        location=Location(
                            file=file_path,
                            start_line=line_num,
                            end_line=line_num,
                            snippet=str(snippet)[:200],
                            language=language,
                        ),
                        metadata={
                            "vuln_type": vuln_type,
                            "section": section,
                            "tag": issue.get("tag", ""),
                        },
                    ))
        return findings
