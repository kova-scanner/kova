"""Local configuration checks. Never execute repository code or resolve references."""

import ipaddress
import json
import os
import re
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from kova_core import javascript
from kova_core import workloads as w
from kova_core.models.finding import (
    Finding,
    Location,
    ScanCategory,
    ScanMetadata,
    ScanResult,
    Severity,
)

# ID -> title, severity, remediation, NIST SP 800-53 Rev. 5 reference
CONFIG_RULES = {
    "MCP-001": (
        "Literal MCP credential",
        "critical",
        "Rotate the credential and use a runtime secret reference.",
        "IA-5",
    ),
    "MCP-002": (
        "Unpinned npx MCP package",
        "medium",
        "Pin an approved exact package version.",
        "CM-8",
    ),
    "MCP-003": (
        "Remote MCP endpoint uses HTTP",
        "high",
        "Use HTTPS with certificate validation.",
        "SC-8",
    ),
    "MCP-004": (
        "Remote MCP authentication explicitly disabled",
        "high",
        "Enable authenticated access to this server.",
        "IA-3",
    ),
    "MCP-005": (
        "Filesystem server grants root access",
        "high",
        "Limit the filesystem server to a dedicated directory.",
        "AC-6",
    ),
    "MCP-006": (
        "MCP wildcard tool permission",
        "high",
        "Allow only the required tool names.",
        "AC-6",
    ),
    "AGT-001": (
        "Agent wildcard tool permission",
        "high",
        "List individual tools for this agent.",
        "AC-6",
    ),
    "AGT-003": ("Agent sandbox explicitly disabled", "high", "Enable sandbox isolation.", "SC-39"),
    "SKL-001": (
        "Literal skill credential",
        "critical",
        "Rotate the credential and use a runtime secret reference.",
        "IA-5",
    ),
    "SKL-002": (
        "Skill wildcard tool permission",
        "high",
        "Narrow the skill's allowed-tools list.",
        "AC-6",
    ),
    "AWS-001": (
        "SageMaker notebook direct internet enabled",
        "medium",
        "Use controlled VPC egress.",
        "SC-7",
    ),
    "AWS-002": (
        "SageMaker notebook root access enabled",
        "high",
        "Disable notebook root access.",
        "AC-6",
    ),
    "GCP-001": (
        "Vertex AI index public endpoint enabled",
        "medium",
        "Use private connectivity where required.",
        "SC-7",
    ),
    "GCP-002": (
        "Workbench public IPs explicitly allowed",
        "medium",
        "Set disable_public_ip to true.",
        "SC-7",
    ),
    "AZURE-001": (
        "Azure AI public network access enabled",
        "medium",
        "Use private endpoints and restrict public access.",
        "SC-7",
    ),
    "AZURE-002": (
        "Azure AI local key authentication enabled",
        "medium",
        "Use managed identity and disable local authentication.",
        "IA-5",
    ),
}


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a mapping")
    return value


def wildcard(value):
    if isinstance(value, str):
        return "*" in re.split(r"[,\s]+", value)
    return isinstance(value, list) and "*" in value


def literal_secret(config):
    for section in ("env", "headers"):
        for key, value in mapping(config.get(section, {})).items():
            if not re.search(
                r"(?:token|secret|api[_-]?key|password|authorization)$", str(key), re.I
            ):
                continue
            if isinstance(value, str):
                value = re.sub(r"^Bearer\s+", "", value.strip(), flags=re.I)
                if value and not value.startswith(("$", "{{", "env:", "<", "[REDACTED]")):
                    return True
    return False


def mcp_checks(server):
    if literal_secret(server):
        yield "MCP-001"
    args = server.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError("Invalid arguments")
    if server.get("command") in ("npx", "npx.cmd"):
        package = next((a for a in args if not a.startswith("-")), "")
        if re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+(?:@[^/]+)?", package) and not re.search(
            r"@\d+\.\d+\.\d+(?:-[\w.-]+)?$", package
        ):
            yield "MCP-002"
    url = urlsplit(server.get("url", ""))
    if url.hostname:
        try:
            local = ipaddress.ip_address(url.hostname).is_loopback
        except ValueError:
            local = url.hostname.lower() == "localhost"
        if not local:
            if url.scheme == "http":
                yield "MCP-003"
            if server.get("auth") is False:
                yield "MCP-004"
    if any("server-filesystem" in a for a in [server.get("command", ""), *args]) and "/" in args:
        yield "MCP-005"
    if wildcard(server.get("allowedTools")):
        yield "MCP-006"


def cloud_checks(kind, body):
    if kind == "aws_sagemaker_notebook_instance":
        if body.get("direct_internet_access") == "Enabled":
            yield "AWS-001"
        if body.get("root_access") == "Enabled":
            yield "AWS-002"
    elif kind == "google_vertex_ai_index_endpoint" and body.get("public_endpoint_enabled") is True:
        yield "GCP-001"
    elif kind == "google_workbench_instance":
        if any(b.get("disable_public_ip") is False for b in body.get("gce_setup", [])):
            yield "GCP-002"
    elif kind == "azurerm_cognitive_account" and body.get("kind") in ("OpenAI", "AIServices"):
        if body.get("public_network_access_enabled") is True:
            yield "AZURE-001"
        if body.get("local_auth_enabled") is True:
            yield "AZURE-002"


def key_line(text, key):
    for index, line in enumerate(text.splitlines(), 1):
        if re.search(r"""(?:^|[{,])\s*["']?""" + re.escape(key) + r"""["']?\s*:""", line):
            return index
    return 1


def inspect_artifact(path, text):
    if path.name == "SKILL.md":
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            raise ValueError("Missing front matter")
        config = mapping(yaml.safe_load("\n".join(lines[1 : lines.index("---", 1)])))
        if literal_secret(config):
            yield "SKL-001", "front matter", 2
        if wildcard(config.get("allowed-tools")):
            yield "SKL-002", "front matter", key_line(text, "allowed-tools")
        return
    if path.stem == "agent":
        config = mapping(json.loads(text) if path.suffix == ".json" else yaml.safe_load(text))
        if wildcard(config.get("tools")):
            yield "AGT-001", "agent", key_line(text, "tools")
        if config.get("sandbox") is False:
            yield "AGT-003", "agent", key_line(text, "sandbox")
        return
    config = mapping(json.loads(text))
    servers = mapping(config.get("mcpServers", config.get("servers")))
    for name, server in servers.items():
        match = re.search(re.escape(json.dumps(name)) + r"\s*:", text)
        line = text.count("\n", 0, match.start()) + 1 if match else 1
        for rule in mcp_checks(mapping(server)):
            yield rule, name, line


RULES = {**CONFIG_RULES, **w.EXTRA_RULES, **javascript.RULES}

ARTIFACTS = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "agent.yaml",
    "agent.yml",
    "agent.json",
    "SKILL.md",
}


def scan_native(target, exclude, *, require_artifacts=True):
    start = time.monotonic()
    root = Path(target)
    errors = []
    findings = []
    count = 0

    def walk_error(exc):
        errors.append("Unable to enumerate a directory")

    def files():
        if root.is_file():
            yield root
            return
        for current, dirs, names in os.walk(root, onerror=walk_error):
            dirs[:] = sorted(d for d in dirs if d not in exclude and d != ".terraform")
            for name in sorted(names):
                yield Path(current) / name

    resources = []
    modules = {}

    def emit(rule, at, related=()):
        title, level, fix, control = RULES[rule]
        category = (
            ScanCategory.IAC
            if rule.startswith(("AWS-", "GCP-", "AZURE-", "COR-"))
            else ScanCategory.CUSTOM
        )
        if rule in ("MCP-001", "SKL-001", "JS-001"):
            category = ScanCategory.SECRETS
        evidence = [asdict(e) for e in related]
        findings.append(
            Finding(
                source_scanner="native",
                source_rule="KOVA-" + rule,
                title=title,
                description=fix,
                category=category,
                raw_severity=Severity(level),
                owasp=w.owasp_tags(rule),
                location=Location(file=at.file, start_line=at.line, end_line=at.line),
                metadata={
                    "resource": at.name,
                    "confidence": 0.8 if related else 0.95,
                    "remediation": fix,
                    "framework": "NIST SP 800-53 Rev. 5",
                    "control": control,
                    "related": evidence,
                },
            )
        )

    for path in files():
        if path.name in exclude or (
            path.name not in ARTIFACTS
            and path.suffix not in javascript.SUFFIXES
            and path.suffix not in {".tf", ".py", ".bicep", ".yaml", ".yml", ".json"}
        ):
            continue
        relative = path.relative_to(root).as_posix() if path != root else path.name
        try:
            if (
                path.name in {"package-lock.json", "composer.lock", "tsconfig.json"}
                or path.name.startswith(("kova-results_", "kova-all-findings_"))
                and path.suffix == ".json"
            ):
                continue
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 2_000_000:
                raise ValueError("Unsupported artifact")
            text = path.read_text(encoding="utf-8-sig")
            if path.name in ARTIFACTS:
                for rule, resource, line in inspect_artifact(path, text):
                    emit(rule, w.Evidence(relative, line, resource))
            elif path.suffix in javascript.SUFFIXES:
                hits = javascript.analyze(text, path, relative, mcp_checks, literal_secret)
                if hits is None:
                    continue
                for rule, at in hits:
                    emit(rule, at)
            elif path.suffix == ".py":
                if not re.search(
                    r"\b(?:agents|crewai|langchain(?:_experimental|_classic)?)\b", text
                ):
                    continue
                handlers, hits = w.python_facts(text, relative)
                if (
                    not handlers
                    and not hits
                    and not re.search(
                        r"(?m)^\s*(?:import|from)\s+(?:agents|crewai|langchain(?:_experimental|_classic)?)\b",
                        text,
                    )
                ):
                    continue
                modules[relative] = handlers
                for rule, at in hits:
                    emit(rule, at)
            elif path.suffix == ".tf":
                for res in w.terraform(text, relative):
                    for rule in w.iam_rules(res):
                        emit(rule, res.at)
                    for rule in cloud_checks(res.kind, res.body):
                        emit(rule, res.at)
                    resources.append(res)
            elif path.suffix == ".bicep":
                for rule, at in w.bicep(text, relative):
                    emit(rule, at)
            else:
                if "AWSTemplateFormatVersion" not in text and not (
                    "Resources" in text and "AWS::" in text
                ):
                    continue
                for rule, at in w.cloudformation(text, relative):
                    emit(rule, at)
            count += 1
        except Exception as exc:
            errors.append(f"Cannot scan {relative} ({type(exc).__name__})")
    try:
        for rule, at, related in w.correlate(resources, modules):
            emit(rule, at, related)
    except Exception as exc:
        errors.append(f"Cannot correlate workload identities ({type(exc).__name__})")
    if require_artifacts and not count and not errors:
        errors.append("No supported native artifacts found")
    findings.sort(key=lambda f: (f.location.file, f.location.start_line, f.source_rule, f.id))
    metadata = ScanMetadata(
        target_path=str(root),
        scanners_used=["native"],
        execution_errors=errors,
        total_files_scanned=count,
        total_findings=len(findings),
        findings_by_severity=Counter(f.raw_severity.value for f in findings),
        duration_ms=int((time.monotonic() - start) * 1000),
    )
    return ScanResult(metadata=metadata, findings=findings, errors=errors)
