"""Tests for output format plugins."""

import json
import pytest
from kova_core.models.finding import Finding, ScanMetadata, ScanResult
from kova_formatters.base_formatter import OutputOptions
from kova_formatters.json_fmt import JsonFormatter
from kova_formatters.sarif import SarifFormatter
from kova_formatters.csv_fmt import CsvFormatter
from kova_formatters.yaml_fmt import YamlFormatter
from kova_formatters.markdown import MarkdownFormatter
from kova_formatters.junit_xml import JunitFormatter
from kova_formatters.github_annotations import GitHubAnnotationFormatter
from kova_formatters.table import TableFormatter


@pytest.fixture
def metadata():
    return ScanMetadata(
        target_path="/test/project",
        languages_detected=["python", "javascript"],
        scanners_used=["semgrep", "trivy"],
        total_files_scanned=42,
        duration_ms=1500,
    )


@pytest.fixture
def options():
    return OutputOptions(no_color=True)


class TestJsonFormatter:
    def test_renders_valid_json(self, enriched_finding, metadata, options):
        fmt = JsonFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = json.loads(output)
        assert "metadata" in data
        assert "summary" in data
        assert "findings" in data
        assert len(data["findings"]) == 1

    def test_summary_counts(self, enriched_finding, metadata, options):
        fmt = JsonFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = json.loads(output)
        assert data["summary"]["total"] == 1
        assert data["summary"]["actionable"] == 1
        assert data["summary"]["fixes_available"] == 1

    def test_empty_findings(self, metadata, options):
        fmt = JsonFormatter()
        output = fmt.render([], metadata, options)
        data = json.loads(output)
        assert data["summary"]["total"] == 0
        assert len(data["findings"]) == 0

    def test_format_name(self):
        assert JsonFormatter().format_name() == "json"
        assert JsonFormatter().file_extension() == ".json"


class TestSarifFormatter:
    def test_renders_valid_sarif(self, enriched_finding, metadata, options):
        fmt = SarifFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = json.loads(output)
        assert data["version"] == "2.1.0"
        assert len(data["runs"]) == 1
        assert len(data["runs"][0]["results"]) == 1

    def test_sarif_rule_mapping(self, enriched_finding, metadata, options):
        fmt = SarifFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = json.loads(output)
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) >= 1

    def test_sarif_location(self, enriched_finding, metadata, options):
        fmt = SarifFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = json.loads(output)
        loc = data["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "app/db.py"
        assert loc["region"]["startLine"] == 15

    def test_format_name(self):
        assert SarifFormatter().format_name() == "sarif"
        assert SarifFormatter().file_extension() == ".sarif.json"


class TestCsvFormatter:
    def test_renders_csv(self, enriched_finding, metadata, options):
        fmt = CsvFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        lines = output.strip().split("\n")
        assert len(lines) == 2  # header + 1 finding
        assert "ID" in lines[0]
        assert "Severity" in lines[0]

    def test_csv_fields(self, enriched_finding, metadata, options):
        fmt = CsvFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert "semgrep" in output
        assert "CWE-89" in output


class TestYamlFormatter:
    def test_renders_yaml(self, enriched_finding, metadata, options):
        import yaml
        fmt = YamlFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        data = yaml.safe_load(output)
        assert "metadata" in data
        assert "findings" in data
        assert len(data["findings"]) == 1


class TestMarkdownFormatter:
    def test_renders_markdown(self, enriched_finding, metadata, options):
        fmt = MarkdownFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert "# 🔒 Kova Scan Results" in output
        assert "SQL Injection" in output
        assert "| #" in output

    def test_no_findings(self, metadata, options):
        fmt = MarkdownFormatter()
        output = fmt.render([], metadata, options)
        assert "No actionable" in output


class TestJunitFormatter:
    def test_renders_valid_xml(self, enriched_finding, metadata, options):
        fmt = JunitFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert "<?xml" in output
        assert "testsuite" in output
        assert "testcase" in output

    def test_failure_details(self, enriched_finding, metadata, options):
        fmt = JunitFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert "failure" in output
        assert "app/db.py" in output


class TestGitHubAnnotationFormatter:
    def test_renders_annotations(self, enriched_finding, metadata, options):
        fmt = GitHubAnnotationFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert "::error" in output or "::warning" in output
        assert "file=app/db.py" in output
        assert "line=15" in output


class TestTableFormatter:
    def test_renders_output(self, enriched_finding, metadata, options):
        fmt = TableFormatter()
        output = fmt.render([enriched_finding], metadata, options)
        assert len(output) > 0
        assert "SQL Injection" in output or "HIGH" in output

    def test_no_findings_message(self, metadata, options):
        fmt = TableFormatter()
        output = fmt.render([], metadata, options)
        assert "No actionable" in output or "0" in output
