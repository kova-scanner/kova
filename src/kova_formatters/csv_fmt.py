"""CSV output formatter."""
import csv, io
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

class CsvFormatter(OutputPlugin):
    def format_name(self) -> str: return "csv"
    def file_extension(self) -> str: return ".csv"
    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Severity", "Category", "Title", "File", "Line", "Scanner", "Rule", "CWE",
                         "False Positive", "Fix Available", "Action", "Compliance", "Description"])
        for f in findings:
            if not options.include_false_positives and f.triage and f.triage.is_false_positive:
                continue
            compliance_str = "; ".join(f.policy.compliance) if f.policy and f.policy.compliance else ""
            writer.writerow([
                f.id, f.effective_severity.value, f.category.value, f.title,
                f.location.file, f.location.start_line, f.source_scanner, f.source_rule, f.type,
                f.triage.is_false_positive if f.triage else "", f.fix.available if f.fix else "",
                f.policy.action.value if f.policy else "", compliance_str, f.description[:200],
            ])
        return buf.getvalue()
