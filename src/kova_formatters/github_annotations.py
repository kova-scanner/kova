"""GitHub Actions annotation formatter for inline PR feedback."""
from kova_core.models.finding import Finding, ScanMetadata, Severity
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

class GitHubAnnotationFormatter(OutputPlugin):
    def format_name(self) -> str: return "github"
    def file_extension(self) -> str | None: return None

    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        lines = []
        for f in findings:
            if not f.is_actionable():
                continue
            sev = f.effective_severity
            level = "error" if sev in (Severity.CRITICAL, Severity.HIGH) else "warning" if sev == Severity.MEDIUM else "notice"
            title = f.title[:100].replace("\n", " ")
            msg = f"[{f.source_scanner}] {f.description[:200]}".replace("\n", " ").replace("%", "%25")
            if f.fix and f.fix.explanation:
                msg += f" | Fix: {f.fix.explanation[:100]}".replace("\n", " ")
            lines.append(f"::{level} file={f.location.file},line={f.location.start_line},endLine={f.location.end_line},title={title}::{msg}")
        return "\n".join(lines)
