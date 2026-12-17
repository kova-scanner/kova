# Kova 0.3.0

Kova checks AI and cloud configuration files locally. The default scan runs 26 built-in rules without launching external scanners, calling cloud APIs, or requesting model inference.

## Quick start

Install Python 3.11+ and run the following from the repository.

```bash
python -m pip install -e '.[dev]'
kova rules list
kova explain KOVA-MCP-001
kova scan ./project --offline --format table,json,sarif --fail-on high
python -m pytest -q
```

Exit 0 means no actionable findings at the threshold in supported inputs. Exit 1 indicates blocking findings. Exit 2 indicates an execution or configuration problem, including malformed artifacts or no supported files in native mode. Check the report's execution errors before using partial results.

| Input | Supported fields and checks |
| --- | --- |
| .mcp.json, mcp.json, claude_desktop_config.json | mcpServers or servers entries, literal env and header credentials, npx version pins, remote HTTP, explicit auth false, root filesystem access, wildcard allowedTools |
| agent.json, agent.yaml, agent.yml | Top-level tools wildcard and sandbox false in a simple declarative schema |
| SKILL.md | YAML front matter with literal credentials in env or headers and wildcard allowed-tools |
| Terraform .tf | SageMaker notebook direct internet and root settings, Vertex AI index public endpoint, Workbench public IP setting, Azure OpenAI or AIServices public networking and local authentication |
| Python .py | Literal unsafe execution opt-ins for CrewAI Agent and LangChain CSV or pandas agents, sensitive tracing in OpenAI Agents SDK RunConfig |
| Terraform IAM | AdministratorAccess role attachments, simple unconditional wildcard IAM policies, GCP project Owner service account grants, Azure subscription Owner assignments |
| CloudFormation JSON or YAML | IAM roles and policies with literal AdministratorAccess or unrestricted Allow statements |
| Bicep | Azure AI accounts with public networking or enabled local keys, subscription Owner assignments with literal role IDs |

## Cross-file evidence

Kova groups Terraform files by directory. Each linked finding includes related declarations in JSON metadata and SARIF relatedLocations. A broad grant also appears as its own finding. Do not count a linked finding as an additional grant.

- COR-001 matches a Python Lambda handler, a declared IAM role and an AdministratorAccess attachment referring to that role's name or ID.
- COR-002 matches a first-generation Google Cloud Function entry point in main.py and a project Owner grant to the same service account.
- COR-003 matches an Azure OpenAI or AIServices account with system-assigned identity and a subscription Owner assignment referencing its principal ID.

For AWS and GCP the Python module must be under the Terraform directory. Kova looks for a recognized agent constructor in the handler or a module-level agent referenced by it. The package actually deployed may differ. This is an AST heuristic that supports top-level imports and aliases. It does not follow helper calls, resolve rebindings, evaluate dynamic arguments or prove runtime reachability. Azure matching uses the AI account itself and does not infer application code.

CloudFormation intrinsic tags are opaque. Terraform checks cover literal values and selected direct references. Bicep checks cover direct resource declarations. Loops, nested modules, conditions, policy boundaries and organization controls require manual review. A clean result only covers supported patterns.

## Framework references

Use `kova explain COR-001` for remediation and mapping details. Selected findings carry OWASP risk tags in JSON and SARIF. References include [MCP Top 10](https://owasp.org/projects/mcp-top-10), [agentic tool misuse](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), [identity and privilege abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [sensitive information disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) and [excessive agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/).

Reports include the artifact path, approximate declaration line, resource identifier, severity and remediation. JSON metadata includes suggested NIST SP 800-53 Rev. 5 references. Confidence is a rule heuristic. A finding indicates an explicit setting and does not establish effective access or compliance.

Unsupported fields and dynamically computed values are not evaluated. Kova does not execute skill bodies, resolve Terraform modules, inspect deployed resources, or calculate effective IAM permissions. Files above 2 MB and symlinked artifacts produce errors. The native scanner skips symlinked directories and excluded directory names. Use full scans. Changed-only scanning is unavailable.

## Migrating from 0.1

- Add `--external-scanners` for the previous scanner pipeline on trusted repositories. External tools may run builds or contact services. Missing optional binaries generate warnings. A request with no available external scanners fails.
- Add `--ai-triage` to enable model assistance for external findings. Provider and model flags require this option. Review data handling before enabling it. Other scanners can still include source text. Secret-category findings bypass model processing.
- Add `--enrich` to request EPSS lookups for external findings.
- DefectDojo JSON is local unless `--push-defectdojo` is explicitly selected. Offline mode rejects all of these integrations.
- Native findings bypass legacy enrichment and policy heuristics. The CLI severity threshold still applies. For external findings model suggestions are metadata and explicit policies still apply.
- The composite action uses its selected source revision and propagates exit codes. Offline mode suppresses SARIF upload. Installing dependencies is a separate step that may need network access.

See the [historical 0.1 guide](docs/legacy-0.1.md) for background on external integrations. Its defaults and examples predate 0.3.
