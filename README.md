# Kova 1.0.0rc1

Kova checks AI and cloud configuration files locally. The default scan runs 124 built-in rules without launching external scanners, calling cloud APIs, or requesting model inference.

Start with the [release candidate guide](docs/release-candidate.md), [rule catalog](docs/rule-catalog.md) and [benchmark scope](benchmarks/README.md). This branch is a release candidate.

## Quick start

Install Python 3.11+ and run the following from the repository.

```bash
python -m pip install -e '.[dev]'
kova rules list
kova explain KOVA-MCP-001
kova scan examples/ai-stack --offline --format table,json,sarif,html,graph,review --fail-on high
python -m pytest -q
```

The demo intentionally returns exit 1. Exit 0 means no actionable findings at the threshold in supported inputs. Exit 1 indicates blocking findings. Exit 2 indicates an execution or configuration problem, including malformed artifacts or no supported files in native mode. Check the report's execution errors before using partial results.

| Input | Supported fields and checks |
| --- | --- |
| .mcp.json, mcp.json, claude_desktop_config.json | mcpServers or servers entries, literal env and header credentials, npx version pins, remote HTTP, explicit auth false, root filesystem access, wildcard allowedTools |
| agent.json, agent.yaml, agent.yml | Top-level tools wildcard and sandbox false in a simple declarative schema |
| SKILL.md | YAML front matter with literal credentials in env or headers and wildcard allowed-tools |
| Terraform .tf | SageMaker notebook direct internet and root settings, Vertex AI index public endpoint, Workbench public IP setting, Azure OpenAI or AIServices public networking and local authentication |
| JavaScript and TypeScript | OpenAI and Anthropic credentials and browser settings, OpenAI Agents tracing, AI SDK telemetry, and MCP transport configuration |
| Python .py | Literal unsafe execution opt-ins for CrewAI Agent and LangChain CSV or pandas agents, sensitive tracing in OpenAI Agents SDK RunConfig |
| Go and Java | SDK literal keys and remote HTTP base URLs |
| Kubernetes YAML and JSON | Pod security, host access, capability grants and mutable image references |
| Agent declarations | Delegation, trust domains, approvals, memory isolation and retrieval boundaries |
| Python AI integrations | MCP tools, credential flows, LangGraph, AutoGen, model supply chain and vector stores |
| Terraform IAM | AdministratorAccess role attachments, simple unconditional wildcard IAM policies, GCP project Owner service account grants, Azure subscription Owner assignments |
| CloudFormation JSON or YAML | IAM roles and policies with literal AdministratorAccess or unrestricted Allow statements |
| Bicep | Azure AI accounts with public networking or enabled local keys, subscription Owner assignments with literal role IDs |

## JavaScript and TypeScript

The scanner parses .js, .jsx, .mjs, .cjs, .ts, .tsx, .mts and .cts with Tree-sitter. It follows top-level ES imports, named aliases, namespaces, simple CommonJS require declarations and selected module-level constants. No JavaScript runtime or dependency install is required in the scanned repository.

| Rule | Evidence |
| --- | --- |
| KOVA-JS-001 | Literal apiKey passed to an OpenAI or Anthropic client |
| KOVA-JS-002 | Explicit dangerouslyAllowBrowser opt-in on a provider client |
| KOVA-JS-003 | OpenAI Agents Runner with traceIncludeSensitiveData enabled and tracing not explicitly disabled |
| KOVA-JS-004 | AI SDK experimental_telemetry enabled with explicit input or output recording |
| KOVA-MCP-001 | Literal credentials in MCP stdio env or HTTP requestInit headers |
| KOVA-MCP-003 | Non-loopback HTTP URL in an MCP streamable HTTP or SSE transport |

These checks cover explicit configuration only. Runtime settings, mutations, nested imports, re-exports, arbitrary wrappers, dynamic values and cross-module data flow may be missed. Scope resolution is partial. JavaScript detection does not extend Python handler-to-cloud correlation.

## Adopt a CI baseline

Run a full native scan on a trusted revision. Review the findings and keep the baseline file under trusted change control. Give the CI job a copy from the protected base revision. A baseline supplied by the change being evaluated could suppress new findings.

```bash
kova scan . --offline --write-baseline kova-baseline.json
kova scan . --offline --baseline kova-baseline.json --fail-on high --format table,json,sarif
```

Creation writes a new file and retains the normal severity exit code, including 1 for blocking findings. An incomplete scan cannot create a baseline. Existing files are never overwritten. A missing or invalid baseline returns 2. Baseline options are mutually exclusive and require native scanning.

The file contains a version and a sorted list of SHA-256 fingerprints. Identity uses rule, scanner, severity, relative file, resource and linked evidence names and paths. It excludes line numbers, source code and literal values. Adding a second matching occurrence counts as new. Replacing one non-secret occurrence with another of identical identity and count may look unchanged. Credentials are excluded from matching and always treated as new. Compare the same scan scope each time. An absent match can reflect a scope change.

JSON and SARIF keep all findings and mark new and unchanged entries. The CLI applies its severity threshold to new findings. The table shows both groups. JUnit skips unchanged findings and includes execution errors. GitHub annotations cover new findings. JUnit and annotation severity reporting is independent of the CLI threshold. The composite action accepts a baseline path via the `baseline` input and reports `new-findings-count` alongside total actionable findings.

## Cross-file evidence

Kova groups Terraform files by module instance. Each linked finding includes related declarations in JSON metadata and SARIF relatedLocations. A broad grant also appears as its own finding. Do not count a linked finding as an additional grant.

- COR-001 matches a Python Lambda handler, a declared IAM role and an AdministratorAccess attachment referring to that role's name or ID.
- COR-002 matches a first-generation Google Cloud Function entry point in main.py and a project Owner grant to the same service account.
- COR-003 matches an Azure OpenAI or AIServices account with system-assigned identity and a subscription Owner assignment referencing its principal ID.

For COR-001 and COR-002 the Python module must be under the Terraform directory. Kova looks for a recognized agent constructor in the handler or a module-level agent referenced by it. The package actually deployed may differ. This is an AST heuristic that supports top-level imports and aliases. It does not follow helper calls, resolve rebindings, evaluate dynamic arguments or prove runtime reachability. Azure matching uses the AI account itself and does not infer application code.

CloudFormation intrinsic tags are opaque. Terraform checks cover literal values and selected direct references. Bicep checks cover direct resource declarations. Loops, unresolved module outputs, conditions, policy boundaries and organization controls require manual review. A clean result only covers supported patterns.

For COR-004 through COR-007 and the limits of cross-cloud matching, see [identity correlation](docs/release-candidate.md#what-each-analysis-can-establish).

## Framework references

Use `kova explain COR-001` for remediation and mapping details. Selected findings carry OWASP risk tags in JSON and SARIF. References include [MCP Top 10](https://owasp.org/projects/mcp-top-10), [agentic tool misuse](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), [identity and privilege abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [sensitive information disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) and [excessive agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/).

Reports include the artifact path, approximate declaration line, resource identifier, severity and remediation. JSON metadata includes suggested NIST SP 800-53 Rev. 5 references. Confidence is a rule heuristic. A finding indicates an explicit setting and does not establish effective access or compliance.

Unsupported fields and dynamically computed values are not evaluated. Kova does not execute skill bodies, download remote modules, inspect deployed resources, or calculate effective IAM permissions. Files above 2 MB and symlinked artifacts produce errors. The native scanner skips symlinked directories and excluded directory names. Use full scans. Changed-only scanning is unavailable.

## Migrating from 0.1

- Add `--external-scanners` for the previous scanner pipeline on trusted repositories. External tools may run builds or contact services. Missing optional binaries generate warnings. A request with no available external scanners fails.
- Add `--ai-triage` to enable model assistance for external findings. Provider and model flags require this option. Review data handling before enabling it. Other scanners can still include source text. Secret-category findings bypass model processing.
- Add `--enrich` to request EPSS lookups for external findings.
- DefectDojo JSON is local unless `--push-defectdojo` is explicitly selected. Offline mode rejects all of these integrations.
- Native findings bypass legacy enrichment and policy heuristics. The CLI severity threshold still applies. For external findings model suggestions are metadata and explicit policies still apply.
- The composite action uses its selected source revision and propagates exit codes. Offline mode suppresses SARIF upload. Installing dependencies is a separate step that may need network access.

See the [historical 0.1 guide](docs/legacy-0.1.md) for background on external integrations. Its defaults and examples predate 0.3.
