import json
from datetime import date, timedelta

import pytest
import yaml
from typer.testing import CliRunner

from kova_core import agent_checks, controls, infrastructure, org_policy
from kova_core.cli import app
from kova_core.native import RULES, scan_native


def run(root, name, text):
    (root / name).write_text(text)
    result = scan_native(root, [])
    assert not result.errors, result.errors
    assert "synthetic-key" not in result.model_dump_json()
    return {f.source_rule.removeprefix("KOVA-") for f in result.findings}


@pytest.mark.parametrize("rule", controls.TF)
@pytest.mark.parametrize("bad", [True, False])
def test_terraform(rule, bad, tmp_path):
    kind, path, value, *_ = controls.TF[rule]
    if not bad:
        value = not value if isinstance(value, bool) else "restricted"
    keys = path.split(".")
    attr = keys.pop() + " = " + json.dumps(value)
    for key in reversed(keys):
        attr = key + " { " + attr + " }"
    found = run(tmp_path, "main.tf", 'resource "' + kind + '" "demo" {\n' + attr + "\n}")
    assert (rule in found) == bad


@pytest.mark.parametrize("rule", [*controls.KUBE, "K8S-021"])
@pytest.mark.parametrize("bad", [True, False])
def test_kubernetes(rule, bad, tmp_path):
    scope, path, value, *_ = controls.KUBE.get(rule, ("container", "image", "demo:latest"))
    if not bad:
        value = not value if isinstance(value, bool) else 1000 if value == 0 else "restricted"
    container = {"name": "inference"}
    volume = {"name": "data"}
    pod = {"containers": [container], "volumes": [volume]}
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "demo"},
        "spec": {"template": {"spec": pod}},
    }
    node = {"pod": pod, "container": container, "volume": volume}[scope]
    *keys, last = path.split(".")
    for k in keys:
        node = node.setdefault(k, {})
    node[last] = [value] if last == "add" else value
    assert (rule in run(tmp_path, "app.yaml", yaml.safe_dump(doc))) == bad


GO = 'package demo\nimport cfg "github.com/openai/openai-go/v2/option"\nfunc configure(){ _=cfg.'
JAVA = "import com.openai.client.okhttp.OpenAIOkHttpClient; class Example { void f(){var c=OpenAIOkHttpClient.builder()."
TOOL = 'from mcp.server.fastmcp import FastMCP\nimport os,subprocess\nserver=FastMCP("demo")\n@server.tool()\ndef tool(x):\n    '
CODE = {
    "GO-001": (GO + 'WithAPIKey("synthetic-key") }', '"synthetic-key"', "key"),
    "GO-002": (GO + 'WithBaseURL("http://model.invalid") }', "http:", "https:"),
    "JAVA-001": (JAVA + 'apiKey("synthetic-key").build(); }}', '"synthetic-key"', "key"),
    "JAVA-002": (JAVA + 'baseUrl("http://model.invalid").build(); }}', "http:", "https:"),
    "PY-004": (
        'from openai import OpenAI\nOpenAI(api_key="synthetic-key")',
        '"synthetic-key"',
        "key",
    ),
    "PY-005": ('import openai\nopenai.OpenAI(base_url="http://model.invalid")', "http:", "https:"),
    "PY-006": (
        'import autogen\nautogen.UserProxyAgent(code_execution_config={"use_docker":False})',
        "False",
        "True",
    ),
    "PY-007": (
        "from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer\nJsonPlusSerializer(pickle_fallback=True)",
        "True",
        "False",
    ),
    "PY-008": (
        "from langchain_community.vectorstores import FAISS\nFAISS.load_local(path,model,allow_dangerous_deserialization=True)",
        "True",
        "False",
    ),
    "PY-009": (
        "from transformers import AutoModel\nAutoModel.from_pretrained(repo,trust_remote_code=True)",
        "True",
        "False",
    ),
    "PY-010": (
        'from transformers import AutoModel\nAutoModel.from_pretrained(repo,trust_remote_code=True,revision="main")',
        "main",
        "a" * 40,
    ),
    "PY-011": (
        'from qdrant_client import QdrantClient\nQdrantClient(host="vectors.invalid",https=False)',
        "False",
        "True",
    ),
    "PY-012": (
        'import chromadb\nchromadb.HttpClient(host="vectors.invalid",ssl=False)',
        "False",
        "True",
    ),
    "PY-013": ("import pinecone\npinecone.Pinecone(ssl_verify=False)", "False", "True"),
    "PY-014": (TOOL + "return eval(x)", "eval(x)", "len(x)"),
    "PY-015": (TOOL + "return subprocess.run(x,shell=True)", "True", "False"),
    "PY-016": (TOOL + "return os.environ", "os.environ", "x"),
    "PY-017": (
        'import os,agents\nagents.Runner.run(agent,input=os.getenv("API_KEY"))',
        "API_KEY",
        "TOPIC",
    ),
    "PY-018": (
        'from fastmcp import FastMCP\nFastMCP("demo",host="0.0.0.0")',
        "0.0.0.0",
        "127.0.0.1",
    ),
}


@pytest.mark.parametrize("rule", CODE)
@pytest.mark.parametrize("mode", ["positive", "negative", "malformed"])
def test_source(rule, mode, tmp_path):
    text, bad, good = CODE[rule]
    file = "app." + {"GO": "go", "JAVA": "java", "PY": "py"}[rule.split("-")[0]]
    if mode == "malformed":
        (tmp_path / file).write_text(text + "\n[")
        assert scan_native(tmp_path, []).errors
        return
    if mode == "negative":
        text = text.replace(bad, good)
    assert (rule in run(tmp_path, file, text)) == (mode == "positive")


AGENTS = {
    "AGT-004": ({"tools": ["read"]}, {"tools": ["write"]}),
    "AGT-005": ({}, {"delegates": ["lead"]}),
    "AGT-006": ({"trust_domain": "a"}, {"inherit_credentials": True, "trust_domain": "b"}),
    "AGT-007": ({"memory": {"shared_across_tenants": True}}, {}),
    "AGT-008": ({"memory": {"persistent": True, "encrypted": False}}, {}),
    "AGT-009": ({"tools": ["delete"], "require_approval": False}, {}),
    "AGT-010": ({"allowed_hosts": ["*"]}, {}),
    "AGT-011": ({"trust_domain": "a", "require_approval": False}, {"trust_domain": "b"}),
    "AGT-012": ({"trusted_peers": ["*"]}, {}),
    "AGT-013": ({"retrieval": {"tenant_filter": False}}, {}),
    "AGT-014": ({"memory": {"store_credentials": True}}, {}),
}


@pytest.mark.parametrize("rule", AGENTS)
def test_agent_graph(tmp_path, rule):
    parent, child = AGENTS[rule]
    for flag in (True, False):
        doc = {
            "agents": {
                "lead": {"delegates": ["helper"], **(parent if flag else {})},
                "helper": child if flag else {},
            }
        }
        assert (rule in run(tmp_path, "agent.yaml", yaml.safe_dump(doc))) == flag


ADMIN = """resource "aws_iam_role" "runner" { name = "runner" }
resource "aws_iam_role_policy_attachment" "attach" {
  role = aws_iam_role.runner.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
"""
LINKS = {
    "COR-004": (
        ADMIN
        + """resource "aws_bedrockagent_agent" "app" {
 agent_resource_role_arn = aws_iam_role.runner.arn
}""",
        "runner.arn",
    ),
    "COR-005": (
        """resource "google_vertex_ai_reasoning_engine" "app" {
 spec { service_account="agent@example.invalid" }
}
resource "google_project_iam_member" "grant" {
 role="roles/owner"
 member="serviceAccount:agent@example.invalid"
}""",
        "serviceAccount:agent",
    ),
    "COR-006": (
        """resource "azurerm_ai_foundry" "hub" {
 identity { type="SystemAssigned" }
}
resource "azurerm_role_assignment" "grant" {
 scope="/subscriptions/11111111-2222-3333-4444-555555555555"
 role_definition_name="Owner"
 principal_id=azurerm_ai_foundry.hub.identity[0].principal_id
}""",
        "hub.identity",
    ),
    "COR-007": (
        ADMIN
        + """resource "google_iam_workload_identity_pool_provider" "federation" {
 workload_identity_pool_id="agents"
 aws { account_id="123456789012" }
}
resource "google_project_iam_member" "grant" {
 role="roles/owner"
 member="principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/agents/attribute.aws_role/arn:aws:iam::123456789012:role/runner"
}""",
        ":role/runner",
    ),
}


@pytest.mark.parametrize("rule", LINKS)
def test_links(tmp_path, rule):
    source, reference = LINKS[rule]
    assert rule in run(tmp_path, "app.tf", source)
    assert rule not in run(tmp_path, "app.tf", source.replace(reference, "other"))


def test_catalog():
    assert set(AGENTS) | set(CODE) == set(agent_checks.RULES)
    assert set(LINKS) == set(infrastructure.RULES)
    assert len(RULES) >= 100


def test_local_modules(tmp_path):
    child = tmp_path / "sub"
    child.mkdir()
    (child / "role.tf").write_text("""variable "open" { default=true }
locals { flag=var.open }
resource "aws_cloudtrail" "logs" { enable_logging=local.flag }""")
    assert "AWS-019" not in run(tmp_path, "main.tf", 'module "child" { source="./sub" }')
    assert "AWS-019" in run(
        tmp_path, "main.tf", 'module "child" {\n source="./sub"\n open=false\n}'
    )
    assert "AWS-019" not in run(
        tmp_path, "main.tf", 'module "child" {\n source="./sub"\n open=true\n}'
    )


def test_custom_and_expiry(tmp_path):
    (tmp_path / "agent.json").write_text('{"model":"legacy"}')
    data = {
        "rules": [
            {
                "id": "ORG-OLD",
                "title": "Legacy model",
                "field": "model",
                "target": "agent",
                "equals": "legacy",
                "severity": "high",
                "remediation": "Upgrade.",
            }
        ]
    }
    policy = tmp_path / "trusted.yml"
    policy.write_text(yaml.safe_dump(data))
    [finding] = scan_native(tmp_path, [], policy=org_policy.load(policy)).findings
    assert finding.source_rule == "KOVA-ORG-OLD"
    for days, code in ((10, 0), (-5, 1)):
        data["exceptions"] = [
            {
                "finding_id": finding.id,
                "owner": "platform",
                "ticket": "SEC-42",
                "expires": date.today() + timedelta(days=days),
                "reason": "temporary",
            }
        ]
        policy.write_text(yaml.safe_dump(data))
        res = CliRunner().invoke(
            app, ["scan", str(tmp_path), "--policy", str(policy), "-o", str(tmp_path / "out")]
        )
        assert res.exit_code == code, res.output
    data["rules"][0]["command"] = "invalid"
    policy.write_text(yaml.safe_dump(data))
    with pytest.raises(ValueError):
        org_policy.load(policy)


@pytest.mark.parametrize("overwrite", [True, False])
def test_model_flow(tmp_path, overwrite):
    code = """import os
from openai import OpenAI
client=OpenAI()
secret=os.getenv("SERVICE_TOKEN")
prompt=f"Diagnose {secret}"
"""
    if overwrite:
        code += 'prompt="safe"\n'
    code += "client.responses.create(input=prompt)"
    assert ("PY-017" in run(tmp_path, "model.py", code)) != overwrite


def test_zero_count_and_cycles(tmp_path):
    (tmp_path / "child").mkdir()
    (tmp_path / "child" / "resource.tf").write_text(
        'resource "aws_cloudtrail" "main" { enable_logging=false }'
    )
    assert not run(tmp_path, "app.tf", 'module "off" {\n source="./child"\n count=0\n}')
    (tmp_path / "app.tf").write_text('module "loop" { source="./" }')
    assert scan_native(tmp_path, []).errors


def test_kube_multi_doc(tmp_path):
    (tmp_path / "app.yaml").write_text(
        "apiVersion: v1\nkind: Service\n---\napiVersion: v1\nkind: Pod\nspec:\n  containers: [{image: 'model:latest'}]"
    )
    [finding] = scan_native(tmp_path, []).findings
    assert finding.location.start_line == 4


def test_malformed_policy_does_not_disable_scan(tmp_path):
    (tmp_path / "agent.yaml").write_text("sandbox: false")
    path = tmp_path / "policy.yaml"
    path.write_text("rules: [{id: missing-fields}]")
    result = CliRunner().invoke(app, ["scan", str(tmp_path), "--policy", str(path)])
    assert result.exit_code == 2


def test_graph_even_without_blocking_rule(tmp_path):
    (tmp_path / "agent.json").write_text('{"agents":{"a":{"delegates":["b"]},"b":{}}}')
    result = scan_native(tmp_path, [])
    assert not result.findings
    assert result.depth_analysis["evidence_edges"] == [
        {"from": "agent.json#a", "to": "agent.json#b", "rule": "delegates"}
    ]
