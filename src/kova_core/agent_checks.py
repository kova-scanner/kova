"""AI application rules with explicit evidence. No execution or model calls."""

import ast
import ipaddress
import re
from urllib.parse import urlsplit

import tree_sitter_go
import tree_sitter_java
from tree_sitter import Language, Parser

from kova_core.workloads import Evidence

RULES = {
    "GO-001": (
        "Go client contains literal model API key",
        "critical",
        "Rotate the key and use an environment-based credential provider.",
        "IA-5",
    ),
    "GO-002": ("Go model client uses remote HTTP", "high", "Use a TLS endpoint.", "SC-8"),
    "JAVA-001": (
        "Java model client contains literal API key",
        "critical",
        "Rotate the key and use a secret provider.",
        "IA-5",
    ),
    "JAVA-002": ("Java model client uses remote HTTP", "high", "Use an HTTPS base URL.", "SC-8"),
    "PY-004": (
        "Python AI client contains literal credential",
        "critical",
        "Rotate the credential and reference a secret store.",
        "IA-5",
    ),
    "PY-005": ("Python AI client uses remote HTTP", "high", "Use a TLS endpoint.", "SC-8"),
    "PY-006": (
        "AutoGen explicitly disables Docker isolation",
        "high",
        "Isolate code execution or turn it off.",
        "SC-39",
    ),
    "PY-007": (
        "LangGraph checkpoint deserialization permits pickle fallback",
        "high",
        "Disable pickle fallback and allow only trusted checkpoint formats.",
        "SI-10",
    ),
    "PY-008": (
        "FAISS dangerous deserialization explicitly enabled",
        "high",
        "Verify artifact integrity and use a safe index format.",
        "SI-10",
    ),
    "PY-009": (
        "Hugging Face remote model code trusted",
        "high",
        "Review and vendor model code before loading.",
        "CM-7",
    ),
    "PY-010": (
        "Remote model code lacks an immutable revision",
        "medium",
        "Pin the reviewed model and code revision to a commit.",
        "CM-8",
    ),
    "PY-011": (
        "Qdrant transport explicitly disables HTTPS for remote host",
        "high",
        "Require HTTPS on the vector store connection.",
        "SC-8",
    ),
    "PY-012": (
        "Chroma HTTP client lacks TLS on remote host",
        "high",
        "Enable SSL for remote embeddings and metadata.",
        "SC-8",
    ),
    "PY-013": (
        "Embedding client TLS verification disabled",
        "high",
        "Verify the vector service certificate with a trusted CA.",
        "SC-8",
    ),
    "PY-014": (
        "MCP tool directly evaluates a parameter",
        "critical",
        "Replace dynamic evaluation with a fixed operation registry.",
        "SI-10",
    ),
    "PY-015": (
        "MCP tool explicitly enables shell mode",
        "high",
        "Use fixed executable and validated argument lists.",
        "CM-7",
    ),
    "PY-016": (
        "MCP tool returns process environment data",
        "high",
        "Return only the required non-sensitive fields.",
        "AC-6",
    ),
    "PY-017": (
        "AI model prompt directly includes a credential environment variable",
        "high",
        "Remove credentials before constructing the request.",
        "AC-4",
    ),
    "PY-018": (
        "MCP server binds all network interfaces",
        "medium",
        "Bind to loopback unless an authenticated gateway is required.",
        "SC-7",
    ),
    "AGT-004": (
        "Delegate has tools outside parent allowance",
        "high",
        "Limit child tools to the delegating agent's permissions.",
        "AC-6",
    ),
    "AGT-005": (
        "Delegation cycle in the agent graph",
        "medium",
        "Remove cyclic delegation or enforce a bounded handoff.",
        "SC-5",
    ),
    "AGT-006": (
        "Delegate inherits credentials from an untrusted boundary",
        "high",
        "Use a dedicated, scoped identity for the delegate.",
        "AC-6",
    ),
    "AGT-007": (
        "Agent memory explicitly shared across tenants",
        "high",
        "Partition memory by tenant and identity.",
        "AC-4",
    ),
    "AGT-008": (
        "Persistent agent memory encryption disabled",
        "high",
        "Protect stored agent memory at rest.",
        "SC-28",
    ),
    "AGT-009": (
        "Agent approval explicitly disabled for sensitive tools",
        "high",
        "Require review for sensitive tool operations.",
        "AC-5",
    ),
    "AGT-010": (
        "Agent outbound allowlist permits all destinations",
        "medium",
        "List only required service endpoints.",
        "SC-7",
    ),
    "AGT-011": (
        "Agent handoff crosses trust boundary without approval",
        "high",
        "Require approval before crossing trust boundaries.",
        "AC-4",
    ),
    "AGT-012": (
        "Agent trusts all incoming peers",
        "high",
        "Enumerate authenticated peer identities.",
        "IA-3",
    ),
    "AGT-013": (
        "RAG retrieval explicitly bypasses tenant filtering",
        "high",
        "Enforce per-tenant retrieval filters.",
        "AC-4",
    ),
    "AGT-014": (
        "Agent memory retains raw credentials",
        "critical",
        "Exclude secrets from memory writes and rotate retained credentials.",
        "IA-5",
    ),
}


def remote(url):
    if not isinstance(url, str):
        return False
    h = urlsplit(url).hostname
    if not h or h == "localhost":
        return False
    try:
        return not ipaddress.ip_address(h).is_loopback
    except ValueError:
        return True


def graph(config, file):
    agents = config.get("agents", {"agent": config})
    if not isinstance(agents, dict):
        raise ValueError("Agents must be a mapping")
    edges = {}
    for name, body in agents.items():
        at = Evidence(file, 1, str(name))
        memory = body.get("memory", {})
        if isinstance(memory, dict):
            if memory.get("shared_across_tenants") is True:
                yield "AGT-007", at, []
            if memory.get("persistent") is True and memory.get("encrypted") is False:
                yield "AGT-008", at, []
            if memory.get("store_credentials") is True:
                yield "AGT-014", at, []
        tools = body.get("tools")
        if not isinstance(tools, list):
            tools = []
        if name != "agent" or "agents" in config:
            if "*" in tools:
                yield "AGT-001", at, []
            if body.get("sandbox") is False:
                yield "AGT-003", at, []
        if body.get("require_approval") is False and any(
            t in ("shell", "write_file", "delete", "execute_code") for t in tools
        ):
            yield "AGT-009", at, []
        if "*" in (body.get("allowed_hosts") or []):
            yield "AGT-010", at, []
        if "*" in (body.get("trusted_peers") or []):
            yield "AGT-012", at, []
        if (
            isinstance(body.get("retrieval"), dict)
            and body["retrieval"].get("tenant_filter") is False
        ):
            yield "AGT-013", at, []
        edges[name] = body.get("delegates", [])
        if not isinstance(edges[name], list):
            raise ValueError("Invalid delegates")
        for child in edges[name]:
            if child not in agents:
                raise ValueError("Unknown delegate")
            peer = agents[child]
            related = [Evidence(file, 1, str(child))]
            if (
                isinstance(body.get("tools"), list)
                and isinstance(peer.get("tools"), list)
                and "*" not in tools
                and set(peer["tools"]) - set(tools)
            ):
                yield "AGT-004", at, related
            if (
                body.get("trust_domain")
                and peer.get("trust_domain")
                and body["trust_domain"] != peer["trust_domain"]
            ):
                if peer.get("inherit_credentials") is True:
                    yield "AGT-006", at, related
                if body.get("require_approval") is False:
                    yield "AGT-011", at, related
    seen = set()
    active = set()

    def visit(n):
        active.add(n)
        seen.add(n)
        for child in edges[n]:
            if child in active:
                yield "AGT-005", Evidence(file, 1, str(n)), [Evidence(file, 1, str(child))]
            elif child not in seen:
                yield from visit(child)
        active.remove(n)

    for name in edges:
        if name not in seen:
            yield from visit(name)


def nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(node.named_children)


def text(node):
    return node.text.decode() if node else ""


def compiled(source, file):
    go = file.endswith(".go")
    if not any(
        token in source
        for token in (
            ("github.com/openai/openai-go", "github.com/anthropics/anthropic-sdk-go")
            if go
            else ("com.openai.", "com.anthropic.", "dev.langchain4j.")
        )
    ):
        return None
    root = (
        Parser(Language((tree_sitter_go if go else tree_sitter_java).language()))
        .parse(source.encode())
        .root_node
    )
    if root.has_error:
        raise ValueError("Invalid syntax")
    aliases = set()
    clients = set()
    for node in nodes(root):
        field = node.child_by_field_name
        if go and node.type == "import_spec":
            path = text(field("path")).strip('"\x60')
            if re.fullmatch(
                r"github\.com/(openai/openai-go|anthropics/anthropic-sdk-go)(/v\d+)?/option", path
            ):
                aliases.add(text(field("name")) or "option")
        if not go and node.type == "import_declaration":
            pkg = text(node).removesuffix(";").split()[-1]
            if pkg.startswith(("com.openai.", "com.anthropic.", "dev.langchain4j.")):
                clients.add(pkg.split(".")[-1])
    hits = []
    for node in nodes(root):
        field = node.child_by_field_name
        if go and node.type == "call_expression":
            fn = field("function")
            if text(fn.child_by_field_name("operand")) not in aliases:
                continue
            method = text(fn.child_by_field_name("field"))
            mapping = {"WithAPIKey": "GO-001", "WithBaseURL": "GO-002"}
        elif not go and node.type == "method_invocation":
            method = text(field("name"))
            if method not in {"apiKey", "baseUrl"}:
                continue
            owner = text(field("object")).split(".")[0]
            if owner not in clients or ".builder(" not in text(field("object")):
                continue
            mapping = {"apiKey": "JAVA-001", "baseUrl": "JAVA-002"}
        else:
            continue
        args = field("arguments").named_children
        if (
            method not in mapping
            or not args
            or args[0].type
            not in {"string_literal", "raw_string_literal", "interpreted_string_literal"}
        ):
            continue
        value = text(args[0])[1:-1]
        rule = mapping[method]
        if rule.endswith("002"):
            if not value.startswith("http://") or not remote(value):
                continue
        elif not value or value.startswith(("$", "<", "{{")):
            continue
        hits.append((rule, Evidence(file, node.start_point.row + 1, method)))
    return hits


def python(source, file):
    tree = ast.parse(source)
    imports = {}
    servers = set()

    def resolve(node):
        if isinstance(node, ast.Name):
            return imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return resolve(node.value) + "." + node.attr
        if isinstance(node, ast.Call):
            return resolve(node.func)
        return ""

    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                imports[a.asname or a.name.split(".")[0]] = (
                    a.name if a.asname else a.name.split(".")[0]
                )
        if isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                imports[a.asname or a.name] = node.module + "." + a.name
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and resolve(node.value).endswith(".FastMCP")
        ):
            servers.update(t.id for t in node.targets if isinstance(t, ast.Name))

    def const(n):
        return n.value if isinstance(n, ast.Constant) else None

    def credential(n):
        if isinstance(n, ast.Subscript) and resolve(n.value) == "os.environ":
            key = const(n.slice)
        elif (
            isinstance(n, ast.Call)
            and resolve(n.func) in ("os.getenv", "os.environ.get")
            and n.args
        ):
            key = const(n.args[0])
        else:
            return False
        return isinstance(key, str) and re.search(r"(SECRET|PASSWORD|TOKEN|API_KEY)", key, re.I)

    # Bound flow to straight-line assignments within one lexical body.
    tainted = set()
    clients = {}
    for scope in ast.walk(tree):
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        names = set()
        owners = {}
        for statement in scope.body:
            if not isinstance(statement, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)):
                names.clear()
                owners.clear()
                continue
            value = statement.value
            if value is None:
                continue
            marked = False
            for n in ast.walk(value):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in names:
                    tainted.add(n)
                    marked = True
                if credential(n):
                    marked = True
                if isinstance(n, ast.Call):
                    call = resolve(n.func)
                    first, sep, rest = call.partition(".")
                    if first in owners and sep:
                        clients[n] = owners[first] + "." + rest
            targets = (
                statement.targets
                if isinstance(statement, ast.Assign)
                else [statement.target]
                if isinstance(statement, ast.AnnAssign)
                else []
            )
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                names.discard(target.id)
                owners.pop(target.id, None)
                if marked:
                    names.add(target.id)
                if isinstance(value, ast.Call) and resolve(value.func).split(".")[0] in {
                    "openai",
                    "anthropic",
                    "langchain_openai",
                }:
                    owners[target.id] = resolve(value.func)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            resolve(d) in {s + ".tool" for s in servers} for d in node.decorator_list
        ):
            params = {p.arg for p in node.args.args + node.args.kwonlyargs}
            for n in ast.walk(node):
                if isinstance(n, ast.Call):
                    fn = resolve(n.func)
                    if (
                        fn in {"eval", "exec"}
                        and n.args
                        and isinstance(n.args[0], ast.Name)
                        and n.args[0].id in params
                    ):
                        yield "PY-014", Evidence(file, n.lineno, node.name)
                    if fn.startswith("subprocess.") and any(
                        k.arg == "shell" and const(k.value) is True for k in n.keywords
                    ):
                        yield "PY-015", Evidence(file, n.lineno, node.name)
                if isinstance(n, ast.Return) and (
                    resolve(n.value) == "os.environ" or credential(n.value)
                ):
                    yield "PY-016", Evidence(file, n.lineno, node.name)
        if not isinstance(node, ast.Call):
            continue
        name = clients.get(node, resolve(node.func))
        root = name.split(".")[0]
        leaf = name.split(".")[-1]
        kw = {k.arg: const(k.value) for k in node.keywords}
        at = Evidence(file, node.lineno, name)
        if root in {
            "openai",
            "anthropic",
            "langchain_openai",
            "langchain_anthropic",
            "google",
            "qdrant_client",
        } and leaf in {
            "OpenAI",
            "AsyncOpenAI",
            "AzureOpenAI",
            "Anthropic",
            "ChatOpenAI",
            "ChatAnthropic",
            "QdrantClient",
            "Client",
        }:
            if any(
                isinstance(kw.get(key), str)
                and kw[key]
                and not kw[key].startswith(("$", "<", "{{"))
                for key in ("api_key", "openai_api_key", "anthropic_api_key")
            ):
                yield "PY-004", at
            if any(
                isinstance(v, str) and v.startswith("http://") and remote(v)
                for v in [kw.get("base_url"), kw.get("url")]
            ):
                yield "PY-005", at
        if root in {"autogen", "ag2"}:
            if any(
                k.arg == "code_execution_config"
                and isinstance(k.value, ast.Dict)
                and any(
                    const(a) == "use_docker" and const(b) is False
                    for a, b in zip(k.value.keys, k.value.values, strict=True)
                )
                for k in node.keywords
            ):
                yield "PY-006", at
        if (
            root == "langgraph"
            and leaf == "JsonPlusSerializer"
            and kw.get("pickle_fallback") is True
        ):
            yield "PY-007", at
        if (
            root == "langchain_community"
            and ".FAISS." in name
            and kw.get("allow_dangerous_deserialization") is True
        ):
            yield "PY-008", at
        if root == "transformers" and kw.get("trust_remote_code") is True:
            yield "PY-009", at
            if not re.fullmatch(
                "[a-fA-F0-9]{40}", str(kw.get("code_revision", kw.get("revision")))
            ):
                yield "PY-010", at
        if (
            root == "qdrant_client"
            and kw.get("https") is False
            and remote("//" + str(kw.get("host") or ""))
        ):
            yield "PY-011", at
        if (
            root == "chromadb"
            and leaf == "HttpClient"
            and kw.get("ssl") is False
            and remote("//" + str(kw.get("host") or ""))
        ):
            yield "PY-012", at
        if root in {"qdrant_client", "weaviate", "pinecone"} and (
            kw.get("verify") is False or kw.get("ssl_verify") is False
        ):
            yield "PY-013", at
        if root in {"openai", "anthropic", "agents", "langchain_openai"} and leaf in {
            "create",
            "invoke",
            "run",
            "run_sync",
        }:
            if any(
                credential(x) or x in tainted
                for arg in [
                    *node.args,
                    *(
                        k.value
                        for k in node.keywords
                        if k.arg in {"prompt", "messages", "input", "instructions"}
                    ),
                ]
                for x in ast.walk(arg)
            ):
                yield "PY-017", at
        if root in {"fastmcp", "mcp"} and leaf == "FastMCP" and kw.get("host") in ("0.0.0.0", "::"):  # noqa: S104
            yield "PY-018", at
