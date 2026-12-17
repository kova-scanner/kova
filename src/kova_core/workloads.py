"""Static evidence from Python, Terraform, CloudFormation and Bicep."""

import ast
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

import hcl2
import tree_sitter_bicep
import yaml
from tree_sitter import Language, Parser

EXTRA_RULES = {
    "PY-001": (
        "CrewAI unsafe code execution enabled",
        "high",
        "Disable code execution or select the isolated safe mode.",
        "SC-39",
    ),
    "PY-002": (
        "LangChain agent allows dangerous code",
        "high",
        "Remove the opt-in and use a restricted data tool.",
        "AC-6",
    ),
    "PY-003": (
        "OpenAI agent tracing explicitly includes sensitive data",
        "medium",
        "Set trace_include_sensitive_data=False or disable tracing.",
        "AU-3",
    ),
    "AWS-003": (
        "AdministratorAccess attached to IAM role",
        "high",
        "Replace AdministratorAccess with a scoped policy.",
        "AC-6",
    ),
    "AWS-004": (
        "IAM allow statement grants all actions on all resources",
        "high",
        "Restrict actions and resources to required operations.",
        "AC-6",
    ),
    "GCP-003": (
        "Project Owner granted to service account",
        "high",
        "Use a task-specific role on the narrowest resource.",
        "AC-6",
    ),
    "AZURE-003": (
        "Subscription Owner role assignment",
        "high",
        "Use a narrower role and resource scope.",
        "AC-6",
    ),
    "COR-001": (
        "AI handler module linked to AWS administrator role",
        "high",
        "Scope the Lambda execution role to the agent's required operations.",
        "AC-6",
    ),
    "COR-002": (
        "AI function module linked to GCP project Owner",
        "high",
        "Restrict the function service account's project permissions.",
        "AC-6",
    ),
    "COR-003": (
        "Azure AI account identity linked to subscription Owner",
        "high",
        "Remove subscription Owner from the AI account's managed identity.",
        "AC-6",
    ),
}

OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
ADMIN = re.compile(r"arn:aws(?:-us-gov|-cn)?:iam::aws:policy/AdministratorAccess")
SUBSCRIPTION = re.compile(r"/subscriptions/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/?", re.I)


@dataclass(frozen=True)
class Evidence:
    file: str
    line: int
    name: str


@dataclass
class Resource:
    kind: str
    name: str
    body: dict
    at: Evidence


def python_facts(text, file):
    tree = ast.parse(text)
    imports = {}
    handlers = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                imports[alias.asname or root] = alias.name if alias.asname else root
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for alias in node.names:
                imports[alias.asname or alias.name] = node.module + "." + alias.name
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            handlers[node.name] = node
    agents = {}
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        parts = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name) or func.id not in imports:
            continue
        name = ".".join([imports[func.id], *reversed(parts)])
        root, leaf = name.split(".")[0], name.split(".")[-1]
        args = {
            kw.arg: kw.value.value for kw in node.keywords if isinstance(kw.value, ast.Constant)
        }
        at = Evidence(file, node.lineno, name)
        if root == "crewai" and leaf == "Agent":
            agents[node] = at
            if (
                args.get("allow_code_execution") is True
                and args.get("code_execution_mode") == "unsafe"
            ):
                hits.append(("PY-001", at))
        elif root in {"langchain", "langchain_experimental", "langchain_classic"} and leaf in {
            "create_csv_agent",
            "create_pandas_dataframe_agent",
            "create_python_agent",
            "create_agent",
            "initialize_agent",
            "AgentExecutor",
        }:
            agents[node] = at
            if (
                leaf in {"create_csv_agent", "create_pandas_dataframe_agent"}
                and args.get("allow_dangerous_code") is True
            ):
                hits.append(("PY-002", at))
        elif root in {"autogen","ag2","autogen_agentchat","langgraph"} and leaf in {"AssistantAgent","ConversableAgent","StateGraph","create_react_agent"}:
            agents[node]=at
        elif name in {"agents.Agent", "agents.agent.Agent"}:
            agents[node] = at
        elif (
            name in {"agents.RunConfig", "agents.run.RunConfig"}
            and args.get("trace_include_sensitive_data") is True
            and args.get("tracing_disabled") is not True
        ):
            hits.append(("PY-003", at))
    # Match a constructor inside the handler or a module-level agent it explicitly uses.
    globals_by_name = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value in agents:
            for target in stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]:
                if isinstance(target, ast.Name):
                    globals_by_name[target.id] = agents[stmt.value]
    linked = {}
    for key, fn in handlers.items():
        pending = list(fn.body)
        while pending:
            item = pending.pop()
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if item in agents:
                linked[key] = agents[item]
                break
            if (
                isinstance(item, ast.Name)
                and isinstance(item.ctx, ast.Load)
                and item.id in globals_by_name
            ):
                linked[key] = globals_by_name[item.id]
                break
            pending.extend(ast.iter_child_nodes(item))
    return linked, hits


def terraform(text, file):
    opts = hcl2.SerializationOptions(strip_string_quotes=True, with_meta=True)
    for item in hcl2.loads(text, serialization_options=opts).get("resource", []):
        for kind, instances in item.items():
            for name, body in instances.items():
                yield Resource(
                    kind, name, body, Evidence(file, body["__start_line__"], kind + "." + name)
                )


def full_access(document):
    if not isinstance(document, dict):
        return False
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    def star(value):
        return value == "*" or isinstance(value, list) and "*" in value

    return any(
        isinstance(s, dict)
        and s.get("Effect") == "Allow"
        and not s.get("Condition")
        and star(s.get("Action"))
        and star(s.get("Resource"))
        for s in statements
    )


def iam_rules(res):
    b = res.body
    if res.kind == "aws_iam_role_policy_attachment" and ADMIN.fullmatch(str(b.get("policy_arn"))):
        yield "AWS-003"
    if res.kind in {"aws_iam_role_policy", "aws_iam_policy"}:
        policy = b.get("policy", "")
        if isinstance(policy, str) and policy.startswith("${jsonencode(") and policy.endswith(")}"):
            opts = hcl2.SerializationOptions(strip_string_quotes=True)
            policy = hcl2.loads("policy = " + policy[13:-2], serialization_options=opts)["policy"]
        elif isinstance(policy, str) and policy.lstrip().startswith("{"):
            policy = json.loads(policy)
        if full_access(policy):
            yield "AWS-004"
    if (
        res.kind in {"google_project_iam_member", "google_project_iam_binding"}
        and b.get("role") == "roles/owner"
    ):
        if any(str(m).startswith("serviceAccount:") for m in b.get("members", [b.get("member")])):
            yield "GCP-003"
    if res.kind == "azurerm_role_assignment" and SUBSCRIPTION.fullmatch(str(b.get("scope"))):
        if str(b.get("role_definition_name")).lower() == "owner" or str(
            b.get("role_definition_id")
        ).lower().endswith("/roledefinitions/" + OWNER):
            yield "AZURE-003"


class TemplateLoader(yaml.SafeLoader):
    """Keep CloudFormation intrinsics opaque without constructing Python objects."""


TemplateLoader.add_multi_constructor("!", lambda loader, tag, node: {"intrinsic": tag})


def cloudformation(text, file):
    if file.endswith(".json"):
        doc = json.loads(text)
    else:
        loader = TemplateLoader(text)
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()
    if not isinstance(doc, dict) or not isinstance(doc.get("Resources"), dict):
        raise ValueError("Expected CloudFormation Resources")
    for name, resource in doc["Resources"].items():
        kind = resource.get("Type")
        if kind not in {"AWS::IAM::Role", "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"}:
            continue
        props = resource.get("Properties", {})
        line = next(
            (
                i
                for i, s in enumerate(text.splitlines(), 1)
                if re.search(r'["\s{,]' + re.escape(str(name)) + r'"?\s*:', s)
            ),
            1,
        )
        at = Evidence(file, line, str(name))
        if any(ADMIN.fullmatch(str(arn)) for arn in props.get("ManagedPolicyArns", [])):
            yield "AWS-003", at
        if any(
            full_access(p.get("PolicyDocument"))
            for p in [props, *props.get("Policies", [])]
            if isinstance(p, dict)
        ):
            yield "AWS-004", at


def bicep(text, file):
    root = Parser(Language(tree_sitter_bicep.language())).parse(text.encode()).root_node
    if root.has_error:
        raise ValueError("Invalid Bicep")
    subscription = any(
        n.type == "target_scope_assignment" and n.named_children[-1].text == b"'subscription'"
        for n in root.named_children
    )

    def properties(node):
        return {
            p.named_children[0].text.decode().strip("'"): p.named_children[-1]
            for p in node.named_children
            if p.type == "object_property"
        }

    for node in root.named_children:
        if node.type != "resource_declaration":
            continue
        children = [c for c in node.named_children if c.type != "comment"]
        obj = children[-1]
        if obj.type != "object":
            continue
        kind = next(
            (
                c.text.decode().strip("'").split("@")[0].lower()
                for c in children
                if c.type == "string"
            ),
            "",
        )
        name = next(c.text.decode() for c in children if c.type == "identifier")
        at = Evidence(file, node.start_point.row + 1, name)
        fields = properties(obj)
        if "properties" not in fields:
            continue
        props = {k: v.text.decode().lower() for k, v in properties(fields["properties"]).items()}
        if (
            kind == "microsoft.cognitiveservices/accounts"
            and "kind" in fields
            and fields["kind"].text.lower() in {b"'openai'", b"'aiservices'"}
        ):
            if props.get("publicNetworkAccess") == "'enabled'":
                yield "AZURE-001", at
            if props.get("disableLocalAuth") == "false":
                yield "AZURE-002", at
        if kind == "microsoft.authorization/roleassignments":
            scope = fields.get("scope")
            if not (subscription if scope is None else scope.text == b"subscription()"):
                continue
            role = props.get("roleDefinitionId", "")
            if re.fullmatch(
                r"subscriptionresourceid\(\s*'microsoft.authorization/roledefinitions'\s*,\s*'"
                + OWNER
                + r"'\s*\)",
                role,
            ) or re.fullmatch(
                r"'/subscriptions/[^/]+/providers/microsoft.authorization/roledefinitions/"
                + OWNER
                + "'",
                role,
            ):
                yield "AZURE-003", at


def correlate(resources, modules):
    """Join explicit references within one Terraform directory only."""
    groups = {}
    for res in resources:
        directory = PurePosixPath(res.at.file).parent
        groups.setdefault(directory, {}).setdefault(res.kind, []).append(res)
    for directory, group in groups.items():
        grants = {}
        for kind in (
            "aws_iam_role_policy_attachment",
            "google_project_iam_member",
            "google_project_iam_binding",
            "azurerm_role_assignment",
        ):
            for grant in group.get(kind, []):
                for rule in iam_rules(grant):
                    b = grant.body
                    links = {
                        "AWS-003": [b.get("role")],
                        "GCP-003": b.get("members", [b.get("member")]),
                        "AZURE-003": [b.get("principal_id")],
                    }
                    for key in links[rule]:
                        if isinstance(key, str):
                            grants.setdefault((rule, key), []).append(grant.at)
        for kind in ("aws_lambda_function", "google_cloudfunctions_function"):
            for fn in group.get(kind, []):
                b = fn.body
                if not str(b.get("runtime", "")).startswith("python"):
                    continue
                if kind == "aws_lambda_function":
                    match = re.fullmatch(r"([\w.]+)\.(\w+)", str(b.get("handler")))
                    role = re.fullmatch(r"\$\{aws_iam_role\.([\w-]+)\.arn\}", str(b.get("role")))
                    if not match or not role:
                        continue
                    filename = match[1].replace(".", "/") + ".py"
                    entry = match[2]
                    roles = [r for r in group.get("aws_iam_role", []) if r.name == role[1]]
                    if len(roles) != 1:
                        continue
                    links = [
                        ("AWS-003", "${aws_iam_role." + role[1] + "." + attr + "}")
                        for attr in ("name", "id")
                    ]
                    intermediate = [roles[0].at]
                    rule = "COR-001"
                else:
                    filename = "main.py"
                    entry = b.get("entry_point")
                    email = b.get("service_account_email")
                    if not isinstance(email, str) or not email:
                        continue
                    links = [("GCP-003", "serviceAccount:" + email)]
                    intermediate = []
                    rule = "COR-002"
                handlers = modules.get(str(directory / filename), {})
                if not isinstance(entry, str) or entry not in handlers:
                    continue
                for link in links:
                    for grant in grants.get(link, []):
                        yield rule, fn.at, [handlers[entry], *intermediate, grant]
        for account in group.get("azurerm_cognitive_account", []):
            if account.body.get("kind") not in {"OpenAI", "AIServices"}:
                continue
            if not any(
                "SystemAssigned" in str(i.get("type")) for i in account.body.get("identity", [])
            ):
                continue
            principal = "${azurerm_cognitive_account." + account.name + ".identity[0].principal_id}"
            for grant in grants.get(("AZURE-003", principal), []):
                yield "COR-003", account.at, [grant]


def owasp_tags(rule):
    if rule in {"AGT-004","AGT-006","AGT-011","AGT-012","COR-004","COR-005","COR-006","COR-007"}:
        return ["ASI03:2026","LLM06:2025"]
    if rule in {"PY-014","PY-015","AGT-009"}:
        return ["ASI02:2026","LLM06:2025"]
    if rule in {"PY-016","PY-017","AGT-007","AGT-014"}:
        return ["LLM02:2025"]
    if rule in {"PY-009","PY-010","K8S-021","MCP-002"}:
        return ["LLM03:2025"]
    if rule == "MCP-001":
        return ["MCP01:2025"]
    if rule in {"MCP-004", "MCP-006"}:
        return ["MCP07:2025", "ASI03:2026"]
    if rule in {"MCP-005", "AGT-001", "SKL-002"}:
        return ["LLM06:2025", "ASI02:2026"]
    if rule in {"AGT-003", "PY-001", "PY-002"}:
        return ["ASI02:2026"]
    if rule in {"PY-003", "JS-003", "JS-004"}:
        return ["LLM02:2025"]
    if rule in {"COR-001", "COR-002"}:
        return ["ASI03:2026", "LLM06:2025"]
    return []
