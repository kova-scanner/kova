"""Validate actual packaged CLI output against JSON and a pinned OASIS SARIF schema."""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import jsonschema

root = Path(__file__).resolve().parents[1]
schema = Path(sys.argv[1]).read_bytes()
if (
    hashlib.sha256(schema).hexdigest()
    != "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
):
    raise ValueError("Unexpected OASIS schema hash")
with tempfile.TemporaryDirectory() as temp:
    out = Path(temp)
    cmd = [
        sys.executable,
        "-m",
        "kova_core.cli",
        "scan",
        str(root / "examples/ai-stack"),
        "--offline",
        "--policy",
        str(root / "examples/organization.yml"),
        "--format",
        "json,sarif,html,graph,review",
        "--output",
        temp,
    ]
    res = subprocess.run(cmd, check=False)
    if res.returncode != 1:
        raise RuntimeError("Expected the demonstration to return findings")
    report = json.loads(next(out.glob("kova-results_????????_??????.json")).read_text())
    jsonschema.validate(report, json.loads((root / "schemas/report.schema.json").read_text()))
    sarif = json.loads(next(out.glob("*.sarif.json")).read_text())
    jsonschema.Draft4Validator(
        json.loads(schema), format_checker=jsonschema.Draft4Validator.FORMAT_CHECKER
    ).validate(sarif)
    ids = {f["source_rule"] for f in report["findings"]}
    if not {"KOVA-COR-004", "KOVA-ORG-IMAGE", "KOVA-AGT-004"} <= ids:
        raise AssertionError(ids)
    if "KOVA-COR-004" not in next(out.glob("*.dot")).read_text():
        raise AssertionError("Missing graph edge")
    if "Incomplete scan" in next(out.glob("*.html")).read_text():
        raise AssertionError("Unexpected report error")
    print("Validated JSON, SARIF, HTML and graph output", len(ids), "rules")
