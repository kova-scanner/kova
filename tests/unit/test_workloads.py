import json
import socket
import subprocess

import pytest
from typer.testing import CliRunner

from kova_core.cli import app
from kova_core.native import scan_native
from kova_core.workloads import EXTRA_RULES, OWNER

ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
SCOPE = "/subscriptions/12345678-1234-1234-1234-123456789012"
PYTHON = """from agents import Agent as Bot
def handle(event, context):
    return Bot(name='helper')
"""
LAMBDA = """resource "aws_lambda_function" "bot" {
  handler = "main.handle"
  runtime = "python3.12"
  role = aws_iam_role.runner.arn
}
resource "aws_iam_role" "runner" { name = "Runner" }
"""
ATTACH = (
    '''resource "aws_iam_role_policy_attachment" "admin" {
 role = aws_iam_role.runner.name
 policy_arn = "'''
    + ARN
    + """"
}"""
)
GOOGLE = """resource "google_cloudfunctions_function" "bot" {
 runtime = "python311"
 entry_point = "handle"
 service_account_email = google_service_account.runner.email
}"""
MEMBER = """resource "google_project_iam_member" "admin" {
 role = "roles/owner"
 member = "serviceAccount:${google_service_account.runner.email}"
}"""
AZURE = """resource "azurerm_cognitive_account" "runner" {
 kind = "OpenAI"
 identity { type = "SystemAssigned" }
}"""
ASSIGN = (
    '''resource "azurerm_role_assignment" "admin" {
 role_definition_name = "Owner"
 scope = "'''
    + SCOPE
    + """"
 principal_id = azurerm_cognitive_account.runner.identity[0].principal_id
}"""
)
WILD = """resource "aws_iam_role_policy" "access" {
 policy = jsonencode({ Statement = [{Effect="Allow", Action=["*"], Resource="*"}] })
}"""
CFN = """AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Sub 'kova-${AWS::Region}'
      Policies:
        - PolicyName: Service
          PolicyDocument:
            Statement:
              - Effect: Allow
                Action: '*'
                Resource: '*'
"""
BICEP = (
    """targetScope = 'subscription'
resource grant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: 'example'
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '"""
    + OWNER
    + """')
    principalId: principal
  }
}
"""
)
CASES = [
    (
        "PY-001",
        "bot.py",
        'import crewai as c\nc.Agent(allow_code_execution=True, code_execution_mode="unsafe")',
        "unsafe",
        "safe",
    ),
    (
        "PY-002",
        "bot.py",
        "from langchain_experimental.agents import create_csv_agent as make\nmake(llm, path, allow_dangerous_code=True)",
        "True",
        "False",
    ),
    (
        "PY-003",
        "bot.py",
        "from agents import RunConfig\nRunConfig(trace_include_sensitive_data=True)",
        "True",
        "False",
    ),
    ("AWS-003", "iam.tf", ATTACH, "AdministratorAccess", "ReadOnlyAccess"),
    ("AWS-004", "iam.tf", WILD, "Allow", "Deny"),
    ("AWS-004", "stack.yml", CFN, "Allow", "Deny"),
    ("GCP-003", "iam.tf", MEMBER, "roles/owner", "roles/viewer"),
    ("AZURE-003", "iam.tf", ASSIGN, "Owner", "Reader"),
    ("AZURE-003", "main.bicep", BICEP, OWNER, "00000000-0000-0000-0000-000000000000"),
]
LINKS = [("COR-001", LAMBDA, ATTACH), ("COR-002", GOOGLE, MEMBER), ("COR-003", AZURE, ASSIGN)]


def test_catalog():
    assert set(EXTRA_RULES) == {r[0] for r in CASES + LINKS}


@pytest.mark.parametrize(("rule", "file", "source", "old", "new"), CASES)
@pytest.mark.parametrize("mode", ["positive", "negative", "broken"])
def test_workload(tmp_path, rule, file, source, old, new, mode):
    if mode == "negative":
        source = source.replace(old, new)
    if mode == "broken":
        source += "\n["
    (tmp_path / file).write_text(source)
    result = scan_native(tmp_path, [])
    assert bool(result.errors) == (mode == "broken"), result.errors
    assert [f.source_rule for f in result.findings] == (
        ["KOVA-" + rule] if mode == "positive" else []
    )


@pytest.mark.parametrize(("rule", "deployment", "binding"), LINKS)
@pytest.mark.parametrize("mode", ["match", "unrelated", "separate", "malformed"])
def test_correlate(tmp_path, rule, deployment, binding, mode, monkeypatch):
    def denied(*args, **kwargs):
        pytest.fail("External call")

    monkeypatch.setattr(socket.socket, "connect", denied)
    monkeypatch.setattr(socket, "getaddrinfo", denied)
    monkeypatch.setattr(subprocess, "Popen", denied)
    (tmp_path / "main.py").write_text("raise RuntimeError('never import this')\n" + PYTHON)
    (tmp_path / "deployment.tf").write_text(deployment)
    if mode == "unrelated":
        binding = binding.replace("runner", "someone_else")
    if mode == "malformed":
        binding += "\n["
    folder = tmp_path
    if mode == "separate":
        folder = tmp_path / "other"
        folder.mkdir()
    (folder / "grant.tf").write_text(binding)
    out = tmp_path / "reports"
    cli = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--offline", "--format", "sarif,json", "-o", str(out)]
    )
    assert cli.exit_code == (2 if mode == "malformed" else 1), (cli.output, cli.exception)
    run = json.loads(next(out.glob("*.sarif.json")).read_text())["runs"][0]
    matches = [r for r in run["results"] if r["ruleId"] == "KOVA-" + rule]
    assert len(matches) == int(mode == "match")
    if matches:
        locations = [
            x["physicalLocation"]["artifactLocation"]["uri"] for x in matches[0]["relatedLocations"]
        ]
        assert "grant.tf" in locations
        if rule != "COR-003":
            assert "main.py" in locations
        data = json.loads(next(out.glob("kova-results_????????_??????.json")).read_text())
        finding = next(f for f in data["findings"] if f["source_rule"] == "KOVA-" + rule)
        assert locations == [x["file"] for x in finding["metadata"]["related"]]


def test_json_cfn(tmp_path):
    (tmp_path / "role.json").write_text(
        json.dumps(
            {
                "Resources": {
                    "Worker": {"Type": "AWS::IAM::Role", "Properties": {"ManagedPolicyArns": [ARN]}}
                }
            }
        )
    )
    [finding] = scan_native(tmp_path, []).findings
    assert finding.source_rule == "KOVA-AWS-003"


def test_azure_ai_settings(tmp_path):
    (
        tmp_path / "model.bicep"
    ).write_text("""resource ai 'Microsoft.CognitiveServices/accounts@2023-05-01' = {
 name: 'demo'
 kind: 'OpenAI'
 properties: {
   publicNetworkAccess: 'Enabled'
   disableLocalAuth: false
 }
}
""")
    assert [f.source_rule for f in scan_native(tmp_path, []).findings] == [
        "KOVA-AZURE-001",
        "KOVA-AZURE-002",
    ]


def test_unrelated_handler(tmp_path):
    (tmp_path / "main.py").write_text(PYTHON.replace("handle", "other"))
    (tmp_path / "main.tf").write_text(LAMBDA + ATTACH)
    assert [f.source_rule for f in scan_native(tmp_path, []).findings] == ["KOVA-AWS-003"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("def unrelated(): return Agent()\ndef handle(): return 1", False),
        ("bot=Agent()\ndef handle(): return bot", True),
        ("bot=Agent()\ndef handle(): return 1", False),
        ("def handle():\n    def unused(): return Agent()\n    return 1", False),
    ],
)
def test_handler_scope(tmp_path, body, expected):
    (tmp_path / "main.py").write_text("from agents import Agent\n" + body)
    (tmp_path / "infra.tf").write_text(LAMBDA + ATTACH)
    result = scan_native(tmp_path, [])
    assert not result.errors
    assert any(f.source_rule == "KOVA-COR-001" for f in result.findings) == expected


def test_owasp(tmp_path):
    (tmp_path / "mcp.json").write_text('{"servers":{"demo":{"allowedTools":["*"]}}}')
    [finding] = scan_native(tmp_path, []).findings
    assert finding.owasp == ["MCP07:2025", "ASI03:2026"]
    assert "MCP07:2025" in CliRunner().invoke(app, ["explain", "MCP-006"]).output
