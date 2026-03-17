"""SARIF v2.1.0 output formatter."""
import json
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

class SarifFormatter(OutputPlugin):
    def format_name(self) -> str: return "sarif"
    def file_extension(self) -> str: return ".sarif.json"
    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": metadata.tool_name, "version": metadata.tool_version,
                    "informationUri": "https://github.com/kova/kova",
                    "rules": self._build_rules(findings),
                }},
                "results": [self._to_result(f) for f in findings if f.is_actionable()],
                "invocations": [{"executionSuccessful": True, "startTimeUtc": metadata.timestamp.isoformat() + "Z"}],
            }],
        }
        return json.dumps(sarif, indent=2, default=str)

    def _build_rules(self, findings):
        rules, seen = [], set()
        for f in findings:
            rule_id = f.source_rule or f.id
            if rule_id not in seen:
                seen.add(rule_id)
                rules.append({"id": rule_id, "name": f.title[:100],
                    "shortDescription": {"text": f.title}, "fullDescription": {"text": f.description[:500] or f.title},
                    "defaultConfiguration": {"level": self._sev_to_level(f.effective_severity.value)},
                    "properties": {"tags": [f.type] + f.owasp if f.type else f.owasp},
                })
        return rules

    def _to_result(self, f):
        return {
            "ruleId": f.source_rule or f.id, "message": {"text": f.title},
            "level": self._sev_to_level(f.effective_severity.value),
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.location.file},
                "region": {"startLine": max(1, f.location.start_line), "endLine": max(1, f.location.end_line),
                           "snippet": {"text": f.location.snippet[:200]}},
            }}],
            "fingerprints": {"primaryLocationLineHash": f.id},
            "properties": {"confidence": f.triage.confidence if f.triage else 0.5},
        }

    def _sev_to_level(self, sev):
        return {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}.get(sev, "warning")
