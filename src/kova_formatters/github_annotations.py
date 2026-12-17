"""GitHub Actions annotation formatter for inline PR feedback."""

from kova_core.models.finding import Finding, ScanMetadata, Severity
from kova_formatters.base_formatter import OutputPlugin, OutputOptions


def escape(value: str, *, prop: bool = False) -> str:
    escaped = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return escaped.replace(":", "%3A").replace(",", "%2C") if prop else escaped


class GitHubAnnotationFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "github"

    def file_extension(self) -> str | None:
        return None

    def render(
        self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions
    ) -> str:
        lines = []
        for f in findings:
            if not f.is_actionable() or f.metadata.get("baseline_state") == "unchanged":
                continue
            sev = f.effective_severity
            level = (
                "error"
                if sev in (Severity.CRITICAL, Severity.HIGH)
                else "warning"
                if sev == Severity.MEDIUM
                else "notice"
            )
            title = escape(f.title[:100], prop=True)
            msg = f"[{f.source_scanner}] {f.description[:200]}"
            if f.fix and f.fix.explanation:
                msg += f" | Fix: {f.fix.explanation[:100]}".replace("\n", " ")
            lines.append(
                f"::{level} file={escape(f.location.file, prop=True)},line={f.location.start_line},endLine={f.location.end_line},title={title}::{escape(msg)}"
            )
        return "\n".join(lines)
