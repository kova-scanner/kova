import json

import pytest
from typer.testing import CliRunner

from kova_core.cli import app

IMPORT = "import OpenAI from 'openai';\n"
BROWSER = "new OpenAI({dangerouslyAllowBrowser:true});\n"


def invoke(root, *args):
    return CliRunner().invoke(
        app,
        [
            "scan",
            str(root / "src"),
            "-o",
            str(root / "reports"),
            "-f",
            "json,sarif",
            *map(str, args),
        ],
    )


@pytest.fixture
def project(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    file = src / "app.ts"
    file.write_text(IMPORT + BROWSER)
    base = tmp_path / "reference.json"
    result = invoke(tmp_path, "--write-baseline", base)
    assert result.exit_code == 1, result.output
    return tmp_path, file, base


@pytest.mark.parametrize(
    ("new_body", "code", "new", "unchanged", "absent"),
    [
        (BROWSER, 0, 0, 1, 0),
        ("\n\n" + BROWSER, 0, 0, 1, 0),
        (BROWSER * 2, 1, 1, 1, 0),
        ("new OpenAI({});", 0, 0, 0, 1),
        ("new OpenAI({apiKey:'synthetic-token'});", 1, 1, 0, 1),
    ],
)
def test_compare(project, new_body, code, new, unchanged, absent):
    root, file, base = project
    file.write_text(IMPORT + new_body)
    res = invoke(root, "--baseline", base)
    assert res.exit_code == code, res.output
    report = json.loads(
        sorted((root / "reports").glob("kova-results_????????_??????.json"))[-1].read_text()
    )
    assert report["metadata"]["baseline"] == dict(new=new, unchanged=unchanged, absent=absent)
    assert report["summary"]["actionable"] == new + unchanged
    run = json.loads(sorted((root / "reports").glob("*.sarif.json"))[-1].read_text())["runs"][0]
    assert (
        sorted(r["baselineState"] for r in run["results"])
        == ["new"] * new + ["unchanged"] * unchanged
    )


@pytest.mark.parametrize(
    "content", ["{", "null", "{}", '{"schema":"kova-native-v1","fingerprints":["*"]}']
)
def test_invalid(project, content):
    root, _, base = project
    base.write_text(content)
    assert invoke(root, "--baseline", base).exit_code == 2


def test_no_overwrite(project):
    root, file, base = project
    orig = base.read_bytes()
    file.write_text(IMPORT)
    assert invoke(root, "--write-baseline", base).exit_code == 2
    assert base.read_bytes() == orig


def test_missing(project):
    root, _, _ = project
    assert invoke(root, "--baseline", root / "missing").exit_code == 2


def test_incomplete(project):
    root, file, base = project
    (file.parent / "agent.json").write_text("{")
    new = root / "broken.json"
    assert invoke(root, "--write-baseline", new).exit_code == 2
    assert not new.exists()
    assert invoke(root, "--baseline", base).exit_code == 2


def test_credential_never_suppressed(project):
    root, file, _ = project
    file.write_text(IMPORT + "new OpenAI({apiKey:'synthetic-token'});")
    base = root / "new.json"
    assert invoke(root, "--write-baseline", base).exit_code == 1
    assert json.loads(base.read_text())["fingerprints"] == []
    assert invoke(root, "--baseline", base).exit_code == 1


def test_options(project):
    root, _, base = project
    assert invoke(root, "--baseline", base, "--write-baseline", root / "another").exit_code == 2
    assert invoke(root, "--baseline", base, "--external-scanners").exit_code == 2


def test_threshold(project):
    root, file, base = project
    file.write_text(IMPORT + BROWSER * 2)
    assert invoke(root, "--baseline", base, "--fail-on", "critical").exit_code == 0
    assert invoke(root, "--baseline", base, "--fail-on", "high").exit_code == 1


def test_renamed_file(project):
    root, file, base = project
    file.rename(file.parent / "other.ts")
    assert invoke(root, "--baseline", base).exit_code == 1


def test_ci_formats(project):
    import xml.etree.ElementTree as ET

    root, file, base = project
    file.write_text(IMPORT + BROWSER * 2)
    res = invoke(root, "--baseline", base, "--format", "table,github,junit")
    assert res.exit_code == 1
    assert res.output.count("::error file=") == 1
    assert "Baseline" in res.output
    report = ET.parse(next((root / "reports").glob("*.junit.xml"))).getroot()
    assert report.get("skipped") == "1"
    assert report.get("failures") == "1"


def test_incomplete_junit(project):
    import xml.etree.ElementTree as ET

    root, file, base = project
    file.write_text(IMPORT + "const broken = [")
    res = invoke(root, "--baseline", base, "--format", "table,junit")
    assert res.exit_code == 2
    assert "No actionable security findings" not in res.output
    report = ET.parse(next((root / "reports").glob("*.junit.xml"))).getroot()
    assert report.get("errors") == "1"
