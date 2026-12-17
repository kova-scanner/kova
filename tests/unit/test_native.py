import json
import socket
import subprocess
from unittest.mock import AsyncMock

import pytest
from typer.testing import CliRunner

from kova_core.cli import app
from kova_core.config.loader import KovaConfig
from kova_core.native import CONFIG_RULES, scan_native
from kova_core.orchestrator import Orchestrator
from kova_scanners.base_scanner import ScanOutput
from kova_scanners.checkov.plugin import CheckovScanner
from kova_scanners.gitleaks.plugin import GitleaksScanner
from kova_scanners.trufflehog.plugin import TruffleHogScanner

MARKER = "synthetic-value-no-export"


def sample(rule, unsafe):
    if rule.startswith("MCP"):
        server = {
            "MCP-001": {
                "headers": {"Authorization": "Bearer " + (MARKER if unsafe else "${TOKEN}")}
            },
            "MCP-002": {
                "command": "npx",
                "args": ["-y", "@org/pkg@" + ("latest" if unsafe else "1.0.0")],
            },
            "MCP-003": {"url": "http://" + ("remote.invalid" if unsafe else "127.0.0.1")},
            "MCP-004": {"url": "https://remote.invalid", "auth": not unsafe},
            "MCP-005": {"command": "mcp-server-filesystem", "args": ["/" if unsafe else "/data"]},
            "MCP-006": {"allowedTools": ["*" if unsafe else "read"]},
        }[rule]
        return ".mcp.json", json.dumps({"mcpServers": {"local": server}})
    if rule.startswith("AGT"):
        return "agent.json", json.dumps(
            {
                "tools": ["*" if unsafe and rule == "AGT-001" else "read"],
                "sandbox": not (unsafe and rule == "AGT-003"),
            }
        )
    if rule.startswith("SKL"):
        data = {
            "allowed-tools": "*" if unsafe and rule == "SKL-002" else "read",
            "env": {"API_KEY": MARKER if unsafe and rule == "SKL-001" else "${KEY}"},
        }
        return "SKILL.md", "---\n" + json.dumps(data) + "\n---\nBody"
    flag = str(unsafe).lower()
    access = "Enabled" if unsafe else "Disabled"
    kind, body = {
        "AWS-001": ("aws_sagemaker_notebook_instance", f'direct_internet_access = "{access}"'),
        "AWS-002": ("aws_sagemaker_notebook_instance", f'root_access = "{access}"'),
        "GCP-001": ("google_vertex_ai_index_endpoint", f"public_endpoint_enabled = {flag}"),
        "GCP-002": (
            "google_workbench_instance",
            "gce_setup { disable_public_ip = " + str(not unsafe).lower() + " }",
        ),
        "AZURE-001": (
            "azurerm_cognitive_account",
            'kind = "OpenAI"\npublic_network_access_enabled = ' + flag,
        ),
        "AZURE-002": (
            "azurerm_cognitive_account",
            'kind = "AIServices"\nlocal_auth_enabled = ' + flag,
        ),
    }[rule]
    return "main.tf", f'resource "{kind}" "demo" {{\n{body}\n}}'


@pytest.mark.parametrize("rule", CONFIG_RULES)
@pytest.mark.parametrize("case", ["unsafe", "safe", "malformed"])
def test_native(tmp_path, rule, case):
    name, data = sample(rule, case == "unsafe")
    (tmp_path / name).write_text("{" + MARKER if case == "malformed" else data)
    result = scan_native(tmp_path, [])
    assert MARKER not in result.model_dump_json()
    assert bool(result.errors) == (case == "malformed"), result.errors
    assert [f.source_rule for f in result.findings] == (
        ["KOVA-" + rule] if case == "unsafe" else []
    )


@pytest.mark.parametrize(
    ("status", "data"), [(0, "sandbox: true"), (1, "sandbox: false"), (2, "{")]
)
def test_offline_cli(tmp_path, monkeypatch, status, data):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected network or subprocess call")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setenv("DEFECTDOJO_URL", "https://example.invalid")
    monkeypatch.setenv("DEFECTDOJO_API_KEY", MARKER)
    monkeypatch.setenv("DEFECTDOJO_PRODUCT_ID", "1")
    (tmp_path / "agent.yaml").write_text(data)
    cli = CliRunner().invoke(
        app,
        [
            "scan",
            str(tmp_path),
            "--offline",
            "--format",
            "sarif,json,defectdojo",
            "-o",
            str(tmp_path),
        ],
    )
    assert cli.exit_code == status, (cli.output, cli.exception)
    run = json.loads(next(tmp_path.glob("*.sarif.json")).read_text())["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] == (status != 2)
    assert len(run["results"]) == int(status == 1)
    assert all(MARKER not in p.read_text() for p in tmp_path.glob("*.json"))


@pytest.mark.parametrize(
    ("status", "body", "count"),
    [
        (-1, "", 0),
        (0, "{", 0),
        (1, "{}", 0),
        (
            1,
            json.dumps(
                [
                    {"results": {"failed_checks": [{"check_id": i, "check_name": "test"}]}}
                    for i in ["A", "B"]
                ]
            ),
            2,
        ),
    ],
)
async def test_checkov(status, body, count):
    scanner = CheckovScanner()
    scanner.scan = AsyncMock(return_value=ScanOutput(stdout=body, return_code=status))
    errors = []
    results = await Orchestrator(KovaConfig())._run_scanners_parallel(
        {"checkov": scanner}, None, None, [], errors
    )
    assert len(results) == count
    assert bool(errors) == (count == 0)


def test_secret_ingestion():
    for scanner, report in [
        (GitleaksScanner(), [{"Match": MARKER, "Secret": MARKER}]),
        (TruffleHogScanner(), {"Raw": MARKER, "ExtraData": {"token": MARKER}}),
    ]:
        (finding,) = scanner.parse_output(ScanOutput(stdout=json.dumps(report)))
        assert MARKER not in finding.model_dump_json()
        assert finding.location.snippet == "[REDACTED]"


def test_no_coverage(tmp_path):
    assert scan_native(tmp_path, []).errors


@pytest.mark.parametrize(
    "option", ["--external-scanners", "--enrich", "--ai-triage", "--push-defectdojo"]
)
def test_offline_rejects_integrations(tmp_path, option):
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--offline", option])
    assert result.exit_code == 2
    assert not list(tmp_path.iterdir())


def test_default_scan_keeps_distinct_servers_and_hides_tokens(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("Unexpected network access or external process")

    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(subprocess, "Popen", fail)
    document = {"mcpServers": {name: {"env": {"API_TOKEN": MARKER}} for name in ("a", "b")}}
    config = tmp_path / ".mcp.json"
    config.write_text(json.dumps(document))
    output = tmp_path / "reports"
    result = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--format", "table,json,sarif", "-o", str(output)]
    )
    assert result.exit_code == 1
    assert MARKER not in result.output
    assert all(MARKER not in f.read_text() for f in output.iterdir())
    report = json.loads(next(output.glob("*.sarif.json")).read_text())
    entries = report["runs"][0]["results"]
    assert len({entry["fingerprints"]["primaryLocationLineHash"] for entry in entries}) == 2


async def test_secret_in_test_directory_remains_actionable():
    report = [{"File": "tests/example.py", "Match": MARKER, "StartLine": 1, "EndLine": 1}]
    findings = GitleaksScanner().parse_output(ScanOutput(stdout=json.dumps(report)))
    [finding] = await Orchestrator(KovaConfig())._run_agent_pipeline(findings)
    assert finding.is_actionable()
    assert finding.triage is None
    assert MARKER not in finding.model_dump_json()
