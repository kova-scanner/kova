"""SARIF v2.1.0 output formatter."""

import json
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions


class SarifFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "sarif"

    def file_extension(self) -> str:
        return ".sarif.json"

    def render(
        self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions
    ) -> str:
        sarif = {
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": metadata.tool_name,
                            "version": metadata.tool_version,
                            "informationUri": "https://github.com/kova-scanner/kova",
                            "rules": self._build_rules(findings),
                        }
                    },
                    "results": [self._to_result(f) for f in findings if f.is_actionable()],
                    "invocations": [
                        {
                            "executionSuccessful": not metadata.execution_errors,
                            "startTimeUtc": metadata.timestamp.isoformat().replace("+00:00", "Z"),
                        }
                    ],
                }
            ],
        }
        return json.dumps(sarif, indent=2, default=str)

    def _build_rules(self, findings):
        rules, seen = [], set()
        for f in findings:
            rule_id = f.source_rule or f.id
            if rule_id not in seen:
                seen.add(rule_id)
                rules.append(
                    {
                        "id": rule_id,
                        "name": f.title[:100],
                        "shortDescription": {"text": f.title},
                        "fullDescription": {"text": f.description[:500] or f.title},
                        "defaultConfiguration": {
                            "level": self._sev_to_level(f.effective_severity.value)
                        },
                        "properties": {"tags": [f.type] + f.owasp if f.type else f.owasp},
                    }
                )
        return rules

    def _to_result(self, f):
        result = {
            "ruleId": f.source_rule or f.id,
            "message": {"text": f.title},
            "level": self._sev_to_level(f.effective_severity.value),
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.location.file},
                        "region": {
                            "startLine": max(1, f.location.start_line),
                            "endLine": max(1, f.location.end_line),
                            "snippet": {"text": f.location.snippet[:200]},
                        },
                    }
                }
            ],
            "fingerprints": {"primaryLocationLineHash": f.id},
            "properties": {
                "confidence": f.triage.confidence if f.triage else f.metadata.get("confidence", 0.5)
            },
        }

        for key in ("priority_score", "atlas", "control", "remediation"):
            if key in f.metadata:
                result["properties"][key] = f.metadata[key]
        if f.metadata.get("baseline_state") in {"new", "unchanged"}:
            result["baselineState"] = f.metadata["baseline_state"]
        if f.source_scanner == "native" and f.metadata.get("related"):
            result["relatedLocations"] = [
                {
                    "id": index,
                    "message": {"text": item["name"]},
                    "physicalLocation": {
                        "artifactLocation": {"uri": item["file"]},
                        "region": {"startLine": item["line"]},
                    },
                }
                for index, item in enumerate(f.metadata["related"], 1)
            ]
        return result

    def _sev_to_level(self, sev):
        return {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }.get(sev, "warning")
