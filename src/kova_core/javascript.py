"""Import-aware JavaScript and TypeScript checks. Never load project dependencies."""

from functools import lru_cache

import tree_sitter_javascript as js
import tree_sitter_typescript as ts
from tree_sitter import Language, Parser

from kova_core.workloads import Evidence

RULES = {
    "JS-001": (
        "Literal AI provider API key",
        "critical",
        "Rotate the key and load it from a server-side secret store.",
        "IA-5",
    ),
    "JS-002": (
        "AI provider browser access explicitly enabled",
        "high",
        "Keep provider credentials on a server and remove dangerouslyAllowBrowser.",
        "AC-6",
    ),
    "JS-003": (
        "OpenAI Agents runner explicitly traces sensitive data",
        "medium",
        "Set traceIncludeSensitiveData to false or disable tracing.",
        "AU-3",
    ),
    "JS-004": (
        "AI SDK telemetry explicitly records prompts or outputs",
        "medium",
        "Disable both recordInputs and recordOutputs or turn off telemetry.",
        "AU-3",
    ),
}
SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
CLIENTS = {"openai": "OpenAI", "@anthropic-ai/sdk": "Anthropic"}
AGENTS = {"@openai/agents", "@openai/agents-core"}
MCP = ("@modelcontextprotocol/sdk/client/", "@modelcontextprotocol/client")
PACKAGES = (*CLIENTS, *AGENTS, "ai", *MCP)


@lru_cache(maxsize=3)
def language(kind):
    return Language(
        {"ts": ts.language_typescript, "tsx": ts.language_tsx, "js": js.language}[kind]()
    )


def plain(node):
    return node.text.decode() if node else ""


def field(node, key):
    return node.child_by_field_name(key) if node else None


def children(node):
    return [c for c in node.named_children if c.type != "comment"] if node else []


def string(node):
    if (
        node
        and node.type in {"string", "template_string"}
        and all(c.type == "string_fragment" for c in node.named_children)
    ):
        return plain(node)[1:-1]
    return None


def literal(node, constants, depth=0):
    if node is None or depth > 12:
        return None
    if node.type == "identifier":
        return constants.get(plain(node))
    if node.type in {
        "as_expression",
        "satisfies_expression",
        "parenthesized_expression",
        "non_null_expression",
    }:
        return literal(children(node)[0], constants, depth + 1)
    if node.type == "object":
        result = {}
        for item in children(node):
            if item.type == "pair":
                key = field(item, "key")
                if key.type == "computed_property_name":
                    result.clear()
                    continue
                result[string(key) or plain(key)] = literal(
                    field(item, "value"), constants, depth + 1
                )
            elif item.type == "spread_element":
                value = literal(children(item)[0], constants, depth + 1)
                if isinstance(value, dict):
                    result.update(value)
                else:
                    result.clear()
            elif item.type == "shorthand_property_identifier":
                result[plain(item)] = constants.get(plain(item))
        return result
    if node.type in {"true", "false"}:
        return node.type == "true"
    if node.type == "new_expression" and plain(field(node, "constructor")) == "URL":
        args = children(field(node, "arguments"))
        return literal(args[0], constants, depth + 1) if args else None
    return string(node)


def supported(pkg):
    return pkg in CLIENTS or pkg in AGENTS or pkg in {"ai", MCP[1]} or (
        pkg and pkg.startswith((MCP[0], MCP[1] + "/"))
    )


def bindings(root):
    imports = {}
    constants = {}
    for stmt in children(root):
        if stmt.type == "import_statement":
            pkg = string(field(stmt, "source"))
            if not supported(pkg) or plain(stmt).startswith("import type "):
                continue
            clause = next((c for c in children(stmt) if c.type == "import_clause"), None)
            for part in children(clause):
                if part.type == "identifier":
                    imports[plain(part)] = (pkg, CLIENTS.get(pkg, "default"))
                elif part.type == "namespace_import":
                    imports[plain(children(part)[-1])] = (pkg, "*")
                elif part.type == "named_imports":
                    for spec in children(part):
                        name = plain(field(spec, "name"))
                        imports[plain(field(spec, "alias")) or name] = (pkg, name)
        if stmt.type not in {"lexical_declaration", "variable_declaration"}:
            continue
        for decl in children(stmt):
            name, value = field(decl, "name"), field(decl, "value")
            if not name or not value:
                continue
            if value.type == "call_expression" and plain(field(value, "function")) == "require":
                args = children(field(value, "arguments"))
                pkg = string(args[0]) if args else None
                if not supported(pkg):
                    continue
                if name.type == "identifier":
                    imports[plain(name)] = (pkg, CLIENTS.get(pkg, "*"))
                elif name.type == "object_pattern":
                    for item in children(name):
                        key = plain(field(item, "key")) or plain(item)
                        imports[plain(field(item, "value")) or key] = (pkg, key)
            elif name.type == "identifier" and stmt.children[0].type == "const":
                constants[plain(name)] = literal(value, constants)
    return imports, constants


def checks(pkg, name, args, mcp_checks, literal_secret):
    opts = args[0] if args and isinstance(args[0], dict) else {}
    if pkg in CLIENTS and name in {CLIENTS[pkg], "default", "AzureOpenAI"}:
        if literal_secret({"env": {"API_KEY": opts.get("apiKey")}}):
            yield "JS-001"
        if opts.get("dangerouslyAllowBrowser") is True:
            yield "JS-002"
    elif pkg in AGENTS and name == "Runner":
        if (
            opts.get("traceIncludeSensitiveData") is True
            and opts.get("tracingDisabled") is not True
        ):
            yield "JS-003"
    elif pkg == "ai" and name in {"generateText", "streamText", "generateObject", "streamObject"}:
        cfg = opts.get("experimental_telemetry")
        if (
            isinstance(cfg, dict)
            and cfg.get("isEnabled") is True
            and (cfg.get("recordInputs") is True or cfg.get("recordOutputs") is True)
        ):
            yield "JS-004"
    elif pkg.startswith(MCP) and name in {"StreamableHTTPClientTransport", "SSEClientTransport"}:
        options = args[1] if len(args) > 1 and isinstance(args[1], dict) else {}
        request = options.get("requestInit")
        headers = request.get("headers") if isinstance(request, dict) else {}
        yield from mcp_checks(
            {
                "url": args[0] if args and isinstance(args[0], str) else "",
                "headers": headers if isinstance(headers, dict) else {},
            }
        )
    elif (
        pkg.startswith(MCP) and name == "StdioClientTransport" and isinstance(opts.get("env"), dict)
    ):
        if literal_secret(opts):
            yield "MCP-001"


def local_names(node):
    """Direct declarations in a nested block, including parameter shadowing."""
    names = set()
    params = field(node, "parameters")
    if params:
        for param in children(params):
            key = field(param, "pattern") or param
            if key.type == "identifier":
                names.add(plain(key))
    if field(node, "parameter"):
        names.add(plain(field(node, "parameter")))
    if node.type == "statement_block":
        for item in children(node):
            if item.type in {"lexical_declaration", "variable_declaration"}:
                names.update(plain(field(c, "name")) for c in children(item))
            elif item.type in {"function_declaration", "class_declaration"}:
                names.add(plain(field(item, "name")))
    return names


def analyze(text, path, file, mcp_checks, literal_secret):
    if not any(
        quote + pkg + ("" if pkg in MCP else quote) in text
        for pkg in PACKAGES
        for quote in ("'", '"')
    ):
        return None
    kind = (
        "tsx" if path.suffix == ".tsx" else "ts" if path.suffix in {".ts", ".mts", ".cts"} else "js"
    )
    root = Parser(language(kind)).parse(text.encode()).root_node
    if root.has_error:
        raise ValueError("Invalid JavaScript or TypeScript")
    imports, constants = bindings(root)
    if not imports:
        return None
    hits = []
    pending = [(root, imports, constants)]
    while pending:
        node, imports, constants = pending.pop()
        if node.type in {
            "statement_block",
            "function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
            "catch_clause",
        }:
            hidden = local_names(node)
            if hidden:
                imports = {k: v for k, v in imports.items() if k not in hidden}
                constants = {k: v for k, v in constants.items() if k not in hidden}
        pending.extend((c, imports, constants) for c in node.named_children)
        if node.type not in {"call_expression", "new_expression"}:
            continue
        callee = field(node, "constructor") or field(node, "function")
        if not callee:
            continue
        if callee.type == "member_expression":
            pkg, export = imports.get(plain(field(callee, "object")), ("", ""))
            if export != "*":
                continue
            name = plain(field(callee, "property"))
        else:
            pkg, name = imports.get(plain(callee), ("", ""))
        if not pkg:
            continue
        args = [literal(a, constants) for a in children(field(node, "arguments"))[:2]]
        for rule in checks(pkg, name, args, mcp_checks, literal_secret):
            at = Evidence(file, node.start_point.row + 1, pkg + "." + name)
            hits.append((rule, at))
    return hits
