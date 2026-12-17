"""JUnit XML formatter for CI/CD test result integration."""

import xml.etree.ElementTree as ET
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions


class JunitFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "junit"

    def file_extension(self) -> str:
        return ".junit.xml"

    def render(
        self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions
    ) -> str:
        actionable = [f for f in findings if f.is_actionable()]
        skipped = sum(f.metadata.get("baseline_state") == "unchanged" for f in actionable)
        suite = ET.Element(
            "testsuite",
            name="kova",
            tests=str(len(actionable) + len(metadata.execution_errors)),
            failures=str(len(actionable) - skipped),
            skipped=str(skipped),
            errors=str(len(metadata.execution_errors)),
            timestamp=metadata.timestamp.isoformat(),
        )
        for error in metadata.execution_errors:
            case = ET.SubElement(suite, "testcase", name="Incomplete scan", classname="kova")
            ET.SubElement(case, "error", message=error)
        for f in actionable:
            tc = ET.SubElement(
                suite, "testcase", name=f.title[:100], classname=f.location.file, time="0"
            )
            if f.metadata.get("baseline_state") == "unchanged":
                ET.SubElement(tc, "skipped", message="Present in baseline")
                continue
            failure = ET.SubElement(
                tc,
                "failure",
                message=f"{f.effective_severity.value.upper()}: {f.title}",
                type=f.type or f.category.value,
            )
            detail = f"File: {f.location.file}:{f.location.start_line}\nScanner: {f.source_scanner}\nRule: {f.source_rule}"
            if f.location.snippet:
                detail += f"\n\nCode:\n{f.location.snippet[:300]}"
            if f.fix and f.fix.explanation:
                detail += f"\n\nFix: {f.fix.explanation}"
            failure.text = detail
        return ET.tostring(suite, encoding="unicode", xml_declaration=True)
