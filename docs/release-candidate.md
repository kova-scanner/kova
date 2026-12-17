# Kova 1.0 release candidate

## Try the scanner

Run these commands from a checkout with Kova installed. The demo is intentionally incomplete and contains unsafe settings. Scan it without deploying it.

```bash
kova scan examples/ai-stack --offline --policy examples/organization.yml \
  --format table,json,sarif,html,graph,review --output scanning_reports
```

Expect exit 1 and ten findings. Open the HTML file for remediation details, the JSON file for control counts and the review Markdown for the first 15 pending findings. Graphviz can render the graph with `dot -Tsvg scanning_reports/*.dot -o evidence.svg`. Arrows show declared references, handoffs and supporting evidence. They do not prove effective permissions or runtime access.

## Organization policies

Use a trusted file outside the untrusted change. The scanner reads it only with `--policy`. The [example](../examples/organization.yml) is a complete policy. The YAML accepts two lists, rules and exceptions. At least one entry is required.

A rule needs an ORG-prefixed uppercase identifier, target, field, equals, title, remediation and severity. The optional control is a NIST control identifier. Targets are agent, mcp, skill, kubernetes or terraform followed by a colon and resource type. A dotted field traverses mappings and lists. Any leaf matching the exact boolean, string or integer triggers the rule. There is no expression evaluator. Do not put sensitive data in a policy.

Copy a finding ID from the JSON output into a reviewed exception. Replace the sample fields with the actual ticket, owner, reason and UTC expiration date.

```yaml
exceptions:
  - finding_id: "0123456789abcdef"
    ticket: SEC-123
    owner: platform-security
    reason: Temporary migration window
    expires: 2027-01-15
```

An exception expires at the start of that date in UTC. Moved code can invalidate the ID. Active exceptions are visible in full JSON and excluded from blocking. Secret-category findings cannot be exempted. Exceptions affect only the native scanner. Invalid policy files stop the scan. The action accepts policy and baseline paths and writes a summary to the job without posting a PR comment.

## What each analysis can establish

- **AI agents.** Kova's own agent.yaml, agent.yml or agent.json can declare an agents map with named entries. The [demo](../examples/ai-stack/agent.yaml) covers tools, delegates, trust_domain, require_approval and memory. Optional keys include sandbox, allowed_hosts, trusted_peers, inherit_credentials, retrieval.tenant_filter, memory.shared_across_tenants and memory.store_credentials. A child with broader tools or inherited credentials across domains is flagged. This schema is an optional declaration, not an automatic translation of every framework.
- **Python.** Selected literal settings in AutoGen, LangGraph, model loaders, vector stores and FastMCP are checked. PY-017 recognizes selected environment variables flowing through straight-line local assignments into model inputs. It does not track arbitrary function calls, aliases, branches, credential stores or dynamically dispatched tools. Review each match. No application is imported.
- **Go and Java.** Tree-sitter reads supported OpenAI and Anthropic Go option imports and Java builder chains from selected OpenAI, Anthropic and LangChain4j imports. It checks literal keys and HTTP endpoints. Wrappers, reflection and programmatic construction are outside scope.
- **Terraform.** Whole-value variable defaults, locals and explicit inputs passed into repository-local modules are followed with bounded expansion. Count zero skips a resource or module. Remote sources are never fetched. Module outputs, provider aliases, state, tfvars, complex expressions, loops, IAM boundaries and effective access remain unresolved. Never rely on this scan as a Terraform plan.
- **Identity correlation.** COR-004 follows Bedrock role references to AdministratorAccess. COR-005 looks for a Vertex reasoning engine service account email with a project Owner grant. COR-006 matches a Foundry hub managed identity with subscription Owner. COR-007 flags an AWS administrator role name matching a federated GCP Owner principal using the same pool name and configured AWS account. It does not verify the AWS provider account, the attribute mapping, trust policy or federation conditions. Identity joins stay within the same Terraform module instance.
- **Kubernetes.** Pod, Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob and List documents support explicit pod, container, init container and volume checks. All supported manifests are checked, including non-AI services. Render Helm first. Admission policies, defaults and live cluster permissions may change effective risk.
- **Risk.** Priority is 18 times the numeric severity plus 8 for linked evidence and 6 for credential findings, capped at 100. Scores order native results and do not change the severity gate. NIST, OWASP and selected [MITRE ATLAS](https://atlas.mitre.org/) references describe risk context. They neither prove a technique occurred nor certify compliance.

## Packaging and verification

Install the development extras, run pytest and compare JSON with [the report schema](../schemas/report.schema.json). The tests workflow pins the OASIS SARIF schema by commit and verifies its SHA-256. Use the same file with `python scripts/check_reports.py /path/to/sarif.schema.json`. The demo and local benchmarks require no cloud credentials.

```bash
docker build -t kova:local .
docker run --rm --network none -v "$PWD/examples/ai-stack:/code:ro" kova:local
```

The native image runs as UID 10001 in /reports. Mount a writable /reports to persist output. The image does not install external scanner binaries. Docker builds and dependency installation need a package source.

The checked-in [CycloneDX SBOM](../release/kova.cdx.json) describes one resolved Python 3.12 Linux dependency environment. The manual release workflow builds a wheel and source distribution, runs checks, produces an environment SBOM and attaches GitHub attestations. It has no push trigger. Before publishing, review the version tag, configure the protected release environment, set up the PyPI trusted publisher and verify GHCR permissions. Enable publishing only for a reviewed version tag matching pyproject.toml. Publication is separate from pushing a feature branch. No stable release is implied by this candidate.
