"""Resolve only repository-local Terraform inputs. No state, modules or credentials fetched."""

import posixpath
import re
from collections import defaultdict
from pathlib import PurePosixPath

import hcl2

from kova_core.workloads import Evidence, Resource, correlate, iam_rules

RULES = {
    "COR-004": (
        "Bedrock agent uses an administrator role",
        "critical",
        "Replace AdministratorAccess with the required model, tool and knowledge base permissions.",
        "AC-6",
    ),
    "COR-005": (
        "Vertex AI reasoning engine identity has project Owner",
        "critical",
        "Use a restricted service account for the reasoning engine.",
        "AC-6",
    ),
    "COR-006": (
        "Foundry hub managed identity has subscription Owner",
        "critical",
        "Scope the hub identity to its own project and resources.",
        "AC-6",
    ),
    "COR-007": (
        "Federated GCP Owner grant matches an AWS administrator role name",
        "critical",
        "Remove the cross-cloud Owner grant and scope federation to a dedicated role.",
        "AC-6",
    ),
}


def parse(text):
    return hcl2.loads(
        text,
        serialization_options=hcl2.SerializationOptions(strip_string_quotes=True, with_meta=True),
    )


def resolve(value, env, seen=(), allowance=None):
    if allowance is None:
        allowance = [50000]
    allowance[0] -= 1
    if allowance[0] < 0:
        raise ValueError("Expression too large")
    if len(seen) > 24:
        raise ValueError("Resolution limit reached")
    if isinstance(value, str):
        if value in env:
            if value in seen:
                raise ValueError("Cyclic local")
            return resolve(env[value], env, seen + (value,), allowance)
        return value
    if isinstance(value, list):
        return [resolve(v, env, seen, allowance) for v in value]
    if isinstance(value, dict):
        return {k: resolve(v, env, seen, allowance) for k, v in value.items()}
    return value


def instances(documents, warnings):
    docs = defaultdict(list)
    for file, doc in documents.items():
        docs[str(PurePosixPath(file).parent)].append((file, doc))
    calls = defaultdict(list)
    children = set()
    for folder, entries in docs.items():
        for file, doc in entries:
            for block in doc.get("module", []):
                for name, body in block.items():
                    source = body.get("source", "")
                    if not isinstance(source, str) or not source.startswith(("./", "../")):
                        warnings.append(f"Skipped nonlocal Terraform module in {file}")
                        continue
                    target = posixpath.normpath(posixpath.join(folder, source))
                    if target not in docs:
                        warnings.append(f"Unavailable local Terraform module in {file}")
                        continue
                    children.add(target)
                    calls[folder].append((name, body, target))
    # Structural reachability includes count-zero modules so they cannot reappear as roots.
    reachable = set()
    pending = list(set(docs) - children)
    while pending:
        current = pending.pop()
        if current not in reachable:
            reachable.add(current)
            pending.extend(t for _, _, t in calls[current])
    visited = set()
    budget = 2048

    def expand(folder, inputs, stack, prefix):
        nonlocal budget
        budget -= 1
        if budget < 0 or len(stack) > 32 or folder in stack:
            raise ValueError("Module expansion limit or cycle")
        visited.add(folder)
        env = {}
        for _, doc in docs[folder]:
            for block in doc.get("variable", []):
                for name, body in block.items():
                    if name in inputs or "default" in body:
                        env["${var." + name + "}"] = inputs.get(name, body.get("default"))
            for block in doc.get("locals", []):
                for name, value in block.items():
                    if not name.startswith("__"):
                        env["${local." + name + "}"] = value
        resources = []
        for file, doc in docs[folder]:
            for item in doc.get("resource", []):
                for kind, group in item.items():
                    for name, body in group.items():
                        attrs = resolve(body, env)
                        if attrs.get("count") == 0:
                            continue
                        at = Evidence(file, body["__start_line__"], prefix + kind + "." + name)
                        resources.append(Resource(kind, name, attrs, at))
        yield resources
        for name, body, target in calls[folder]:
            args = resolve(body, env)
            if args.get("count") != 0:
                yield from expand(target, args, stack + (folder,), prefix + "module." + name + ".")

    for folder in sorted(set(docs) - children):
        yield from expand(folder, {}, (), "")
    if set(docs) - reachable:
        warnings.append("Unreachable or cyclic Terraform module graph")
        for folder in sorted(set(docs) - reachable):
            if folder not in visited:
                yield from expand(folder, {}, (), "")


def links(resources, modules):
    yield from correlate(resources, modules)
    aws = {}
    gcp = {}
    azure = {}
    roles = {}
    for r in resources:
        b = r.body
        if r.kind == "aws_iam_role":
            roles[r.name] = r
        if (
            r.kind == "google_project_iam_member"
            and b.get("role") == "roles/owner"
            and isinstance(b.get("member"), str)
        ):
            gcp[b["member"]] = r.at
        for rule in iam_rules(r):
            if rule == "AWS-003":
                aws[str(b.get("role"))] = r.at
            if rule == "AZURE-003":
                azure[str(b.get("principal_id"))] = r.at
            if rule == "GCP-003":
                for member in b.get("members", [b.get("member")]):
                    gcp[str(member)] = r.at
    for r in resources:
        b = r.body
        if r.kind == "aws_bedrockagent_agent":
            for name, role in roles.items():
                if b.get("agent_resource_role_arn") == "${aws_iam_role." + name + ".arn}":
                    for field in ("id", "name"):
                        key = "${aws_iam_role." + name + "." + field + "}"
                        if key in aws:
                            yield "COR-004", r.at, [role.at, aws[key]]
        if r.kind == "google_vertex_ai_reasoning_engine":
            for spec in b.get("spec", []):
                email = spec.get("service_account")
                if email and "serviceAccount:" + email in gcp:
                    yield "COR-005", r.at, [gcp["serviceAccount:" + email]]
        if r.kind == "azurerm_ai_foundry" and any(
            "SystemAssigned" in str(i.get("type")) for i in b.get("identity", [])
        ):
            key = "${azurerm_ai_foundry." + r.name + ".identity[0].principal_id}"
            if key in azure:
                yield "COR-006", r.at, [azure[key]]
        if r.kind == "google_iam_workload_identity_pool_provider":
            for provider in b.get("aws", []):
                account = provider.get("account_id")
                if not re.fullmatch(r"\d{12}", str(account)):
                    continue
                pool = b.get("workload_identity_pool_id")
                if not isinstance(pool, str) or not re.fullmatch(r"[a-z0-9-]+", pool):
                    continue
                for name, role in roles.items():
                    arn = f"arn:aws:iam::{account}:role/" + str(role.body.get("name", ""))
                    for member, grant in gcp.items():
                        if not member.startswith(
                            "principalSet://iam.googleapis.com/"
                        ) or not member.endswith(
                            "/workloadIdentityPools/" + pool + "/attribute.aws_role/" + arn
                        ):
                            continue
                        for attr in ("name", "id"):
                            key = "${aws_iam_role." + name + "." + attr + "}"
                            if key in aws:
                                yield "COR-007", r.at, [role.at, aws[key], grant]


def reference_edges(resources):
    """Capture local, declared permission and identity references without recording values."""
    by_name = {r.kind + "." + r.name: r.at for r in resources}
    for r in resources:
        for attr in (
            "role",
            "role_arn",
            "agent_resource_role_arn",
            "service_account_email",
            "member",
            "principal_id",
            "policy_arn",
            "execution_role_arn",
        ):
            value = r.body.get(attr)
            if not isinstance(value, str):
                continue
            match = re.fullmatch(
                r"(?:serviceAccount:)?\$\{([a-z0-9_]+\.[\w-]+)\.[\w.\[\]]+\}", value
            )
            if match and match[1] in by_name:
                target = by_name[match[1]]
                yield {
                    "from": r.at.file + "#" + r.at.name,
                    "to": target.file + "#" + target.name,
                    "rule": attr,
                }
