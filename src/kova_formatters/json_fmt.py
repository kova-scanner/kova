"""JSON output formatter — full enriched findings with all agent annotations."""

import json
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions


class JsonFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "json"

    def file_extension(self) -> str:
        return ".json"

    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        output = {
            "metadata": metadata.model_dump(mode="json"),
            "summary": {
                "total": len(findings),
                "actionable": sum(1 for f in findings if f.is_actionable()),
                "by_severity": {},
                "by_category": {},
                "false_positives": sum(1 for f in findings if f.triage and f.triage.is_false_positive),
                "fixes_available": sum(1 for f in findings if f.fix and f.fix.available),
            },
            "compliance": options.compliance_summary if options.compliance_summary else {},
            "attack_surface": options.attack_surface if options.attack_surface else {},
            "depth_analysis": options.depth_analysis if options.depth_analysis else {},
            "findings": [],
        }

        for f in findings:
            if not options.include_false_positives and f.triage and f.triage.is_false_positive:
                continue
            sev = f.effective_severity.value
            output["summary"]["by_severity"][sev] = output["summary"]["by_severity"].get(sev, 0) + 1
            cat = f.category.value
            output["summary"]["by_category"][cat] = output["summary"]["by_category"].get(cat, 0) + 1
            output["findings"].append(f.to_dict())

        return json.dumps(output, indent=2, default=str)
