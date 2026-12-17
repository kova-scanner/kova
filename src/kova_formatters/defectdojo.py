"""DefectDojo formatter — exports findings in DefectDojo Generic Findings Import format.

Generates a JSON payload compatible with DefectDojo's Generic Findings Import endpoint.
If DEFECTDOJO_URL and DEFECTDOJO_API_KEY are set, also pushes findings to the API.

Environment variables:
    DEFECTDOJO_URL          Base URL of your DefectDojo instance (e.g. https://dojo.example.com)
    DEFECTDOJO_API_KEY      API v2 token
    DEFECTDOJO_PRODUCT_ID   Product ID to import into
    DEFECTDOJO_ENGAGEMENT_ID  Engagement ID (optional; creates a new one if omitted)
"""

from __future__ import annotations

import json
import logging
import os
from datetime import date

from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputOptions, OutputPlugin

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "unknown": "Info",
}


class DefectDojoFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "defectdojo"

    def file_extension(self) -> str | None:
        return ".defectdojo.json"

    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        today = date.today().isoformat()
        dojo_findings = []

        for f in findings:
            if not options.include_false_positives and f.triage and f.triage.is_false_positive:
                continue

            sev = _SEVERITY_MAP.get(f.effective_severity.value, "Info")
            cwe_num: int | None = None
            if f.type and f.type.startswith("CWE-"):
                try:
                    cwe_num = int(f.type.split("-", 1)[1])
                except ValueError:
                    pass

            cveid = ""
            if f.dependency and f.dependency.cves:
                cveid = f.dependency.cves[0]

            mitigation = ""
            if f.fix and f.fix.recommendation:
                mitigation = f.fix.recommendation

            references = ""
            if f.triage and f.triage.reasoning:
                references = f"Triage: {f.triage.reasoning}"

            entry: dict = {
                "title": f.title,
                "description": f.description or f.title,
                "severity": sev,
                "date": today,
                "file_path": f.location.file,
                "line": f.location.start_line,
                "scanner_confidence": "Confirmed",
                "active": True,
                "verified": False,
                "false_p": bool(f.triage and f.triage.is_false_positive),
                "duplicate": False,
                "out_of_scope": False,
                "static_finding": True,
                "dynamic_finding": False,
                "impact": sev,
                "mitigation": mitigation,
                "references": references,
                "tags": [f.category.value, f.source_scanner],
            }
            if cwe_num:
                entry["cwe"] = cwe_num
            if cveid:
                entry["cveid"] = cveid
            if f.dependency:
                entry["component_name"] = f.dependency.name
                entry["component_version"] = f.dependency.version

            dojo_findings.append(entry)

        payload = {"findings": dojo_findings}
        content = json.dumps(payload, indent=2, default=str)

        if getattr(options, "push_defectdojo", False):
            self._push_to_api(content, metadata)
        return content

    def _push_to_api(self, payload_json: str, metadata: ScanMetadata) -> None:
        url = os.getenv("DEFECTDOJO_URL", "").rstrip("/")
        api_key = os.getenv("DEFECTDOJO_API_KEY", "")
        product_id = os.getenv("DEFECTDOJO_PRODUCT_ID", "")

        if not (url and api_key and product_id):
            return

        try:
            import httpx
        except ImportError:
            logger.warning("httpx not available — skipping DefectDojo API push")
            return

        engagement_id = os.getenv("DEFECTDOJO_ENGAGEMENT_ID", "")
        scan_date = date.today().isoformat()

        headers = {
            "Authorization": f"Token {api_key}",
            "Accept": "application/json",
        }

        if not engagement_id:
            # Create a new engagement
            eng_payload = {
                "name": f"Kova Scan {scan_date}",
                "product": int(product_id),
                "target_start": scan_date,
                "target_end": scan_date,
                "engagement_type": "CI/CD",
                "status": "In Progress",
            }
            try:
                resp = httpx.post(
                    f"{url}/api/v2/engagements/",
                    headers=headers,
                    json=eng_payload,
                    timeout=30,
                )
                resp.raise_for_status()
                engagement_id = str(resp.json()["id"])
            except Exception as e:
                logger.error(f"DefectDojo: failed to create engagement: {e}")
                return

        # Import findings
        import_url = f"{url}/api/v2/import-scan/"
        form_data = {
            "engagement": engagement_id,
            "scan_type": "Generic Findings Import",
            "scan_date": scan_date,
            "active": "true",
            "verified": "false",
            "close_old_findings": "false",
        }
        files = {"file": ("kova-results.json", payload_json.encode(), "application/json")}
        try:
            resp = httpx.post(
                import_url,
                headers=headers,
                data=form_data,
                files=files,
                timeout=60,
            )
            resp.raise_for_status()
            logger.info(f"DefectDojo: imported findings — engagement {engagement_id}")
        except Exception as e:
            logger.error(f"DefectDojo: import failed: {e}")
