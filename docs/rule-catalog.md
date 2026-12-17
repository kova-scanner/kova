# Native checks

These 120 checks ship with the scanner. Use kova explain followed by a rule ID for local help. The references are suggested mappings.

| Rule | Level | Condition | Remediation | References |
|---|---|---|---|---|
| KOVA-AGT-001 | high | Agent wildcard tool permission | List individual tools for this agent. | AC-6, LLM06:2025, ASI02:2026 |
| KOVA-AGT-003 | high | Agent sandbox explicitly disabled | Enable sandbox isolation. | SC-39, ASI02:2026 |
| KOVA-AGT-004 | high | Delegate has tools outside parent allowance | Limit child tools to the delegating agent's permissions. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-AGT-005 | medium | Delegation cycle in the agent graph | Remove cyclic delegation or enforce a bounded handoff. | SC-5 |
| KOVA-AGT-006 | high | Delegate inherits credentials from an untrusted boundary | Use a dedicated, scoped identity for the delegate. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-AGT-007 | high | Agent memory explicitly shared across tenants | Partition memory by tenant and identity. | AC-4, LLM02:2025 |
| KOVA-AGT-008 | high | Persistent agent memory encryption disabled | Protect stored agent memory at rest. | SC-28 |
| KOVA-AGT-009 | high | Agent approval explicitly disabled for sensitive tools | Require review for sensitive tool operations. | AC-5, ASI02:2026, LLM06:2025 |
| KOVA-AGT-010 | medium | Agent outbound allowlist permits all destinations | List only required service endpoints. | SC-7 |
| KOVA-AGT-011 | high | Agent handoff crosses trust boundary without approval | Require approval before crossing trust boundaries. | AC-4, ASI03:2026, LLM06:2025 |
| KOVA-AGT-012 | high | Agent trusts all incoming peers | Enumerate authenticated peer identities. | IA-3, ASI03:2026, LLM06:2025 |
| KOVA-AGT-013 | high | RAG retrieval explicitly bypasses tenant filtering | Enforce per-tenant retrieval filters. | AC-4 |
| KOVA-AGT-014 | critical | Agent memory retains raw credentials | Exclude secrets from memory writes and rotate retained credentials. | IA-5, LLM02:2025 |
| KOVA-AWS-001 | medium | SageMaker notebook direct internet enabled | Use controlled VPC egress. | SC-7 |
| KOVA-AWS-002 | high | SageMaker notebook root access enabled | Disable notebook root access. | AC-6 |
| KOVA-AWS-003 | high | AdministratorAccess attached to IAM role | Replace AdministratorAccess with a scoped policy. | AC-6 |
| KOVA-AWS-004 | high | IAM allow statement grants all actions on all resources | Restrict actions and resources to required operations. | AC-6 |
| KOVA-AWS-005 | medium | S3 public ACL blocking disabled | Enable block_public_acls. | AC-3 |
| KOVA-AWS-006 | medium | S3 public policy blocking disabled | Enable block_public_policy. | AC-3 |
| KOVA-AWS-007 | medium | S3 honors public ACLs | Enable ignore_public_acls. | AC-3 |
| KOVA-AWS-008 | medium | S3 public bucket restriction disabled | Enable restrict_public_buckets. | AC-3 |
| KOVA-AWS-009 | high | OpenSearch encryption at rest disabled | Enable encryption at rest. | SC-28 |
| KOVA-AWS-010 | high | OpenSearch inter-node encryption disabled | Enable node-to-node encryption. | SC-8 |
| KOVA-AWS-011 | high | OpenSearch permits plaintext HTTP | Enforce HTTPS for vector queries. | SC-8 |
| KOVA-AWS-012 | high | OpenSearch anonymous access enabled | Require authenticated identities. | IA-2 |
| KOVA-AWS-013 | medium | Mutable ECR model artifact tags | Set immutable tags and deploy by digest. | CM-5 |
| KOVA-AWS-014 | low | ECR scan on push disabled | Enable scanning or verify registry-level coverage. | RA-5 |
| KOVA-AWS-015 | high | Lambda URL lacks IAM authentication | Require AWS_IAM or verify a compensating control. | IA-2 |
| KOVA-AWS-016 | medium | SageMaker domain uses direct internet | Use VpcOnly and controlled egress. | SC-7 |
| KOVA-AWS-017 | medium | Model container network isolation disabled | Enable network isolation when supported. | SC-7 |
| KOVA-AWS-018 | medium | KMS key explicitly disabled | Verify dependencies and enable a valid encryption key. | SC-12 |
| KOVA-AWS-019 | high | CloudTrail logging disabled | Enable audit logging. | AU-12 |
| KOVA-AZURE-001 | medium | Azure AI public network access enabled | Use private endpoints and restrict public access. | SC-7 |
| KOVA-AZURE-002 | medium | Azure AI local key authentication enabled | Use managed identity and disable local authentication. | IA-5 |
| KOVA-AZURE-003 | high | Subscription Owner role assignment | Use a narrower role and resource scope. | AC-6 |
| KOVA-AZURE-004 | medium | AI Foundry public access enabled | Restrict the hub to private access. | SC-7 |
| KOVA-AZURE-005 | medium | ML workspace public access enabled | Restrict workspace ingress. | SC-7 |
| KOVA-AZURE-006 | medium | Azure AI Search public access enabled | Use private search endpoints. | SC-7 |
| KOVA-AZURE-007 | medium | Azure AI Search key authentication enabled | Use Entra identities and disable local authentication. | IA-5 |
| KOVA-AZURE-008 | medium | Storage account allows anonymous blob configuration | Disable anonymous access capability. | AC-3 |
| KOVA-AZURE-009 | high | Azure Storage accepts plaintext traffic | Require HTTPS. | SC-8 |
| KOVA-AZURE-010 | high | Registry administrator account enabled | Use workload identities. | AC-6 |
| KOVA-AZURE-011 | high | Anonymous container pulls enabled | Authenticate image pulls. | AC-3 |
| KOVA-AZURE-012 | medium | Key Vault purge protection disabled | Enable purge protection. | CP-9 |
| KOVA-AZURE-013 | high | Function App accepts HTTP | Require HTTPS for tool requests. | SC-8 |
| KOVA-COR-001 | high | AI handler module linked to AWS administrator role | Scope the Lambda execution role to the agent's required operations. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-COR-002 | high | AI function module linked to GCP project Owner | Restrict the function service account's project permissions. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-COR-003 | high | Azure AI account identity linked to subscription Owner | Remove subscription Owner from the AI account's managed identity. | AC-6 |
| KOVA-COR-004 | critical | Bedrock agent uses an administrator role | Replace AdministratorAccess with the required model, tool and knowledge base permissions. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-COR-005 | critical | Vertex AI reasoning engine identity has project Owner | Use a restricted service account for the reasoning engine. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-COR-006 | critical | Foundry hub managed identity has subscription Owner | Scope the hub identity to its own project and resources. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-COR-007 | critical | Federated GCP Owner grant matches an AWS administrator role name | Remove the cross-cloud Owner grant and scope federation to a dedicated role. | AC-6, ASI03:2026, LLM06:2025 |
| KOVA-GCP-001 | medium | Vertex AI index public endpoint enabled | Use private connectivity where required. | SC-7 |
| KOVA-GCP-002 | medium | Workbench public IPs explicitly allowed | Set disable_public_ip to true. | SC-7 |
| KOVA-GCP-003 | high | Project Owner granted to service account | Use a task-specific role on the narrowest resource. | AC-6 |
| KOVA-GCP-004 | low | Bucket public access prevention inherited | Verify inherited enforcement or set enforced. | AC-3 |
| KOVA-GCP-005 | medium | Object ACLs enabled alongside bucket IAM | Enable uniform bucket-level access. | AC-3 |
| KOVA-GCP-006 | high | Storage access for every authenticated user | Require a specific named principal. | AC-3 |
| KOVA-GCP-007 | medium | Cloud Run ingress allows external paths | Restrict ingress to intended clients. | SC-7 |
| KOVA-GCP-008 | high | Cloud Run grant to anonymous users | Replace allUsers with a named principal. | AC-3 |
| KOVA-GCP-009 | high | Cloud Function grant to anonymous users | Require a named invoker. | AC-3 |
| KOVA-GCP-010 | high | Storage bucket grant to anonymous users | Remove the public IAM grant. | AC-3 |
| KOVA-GCP-011 | high | Artifact repository public grant | Restrict access to build and deployment identities. | AC-3 |
| KOVA-GCP-012 | high | Project-wide Editor grant | Grant narrower predefined roles. | AC-6 |
| KOVA-GCP-013 | high | Service account grant to every authenticated user | Use a specific trusted principal. | AC-6 |
| KOVA-GO-001 | critical | Go client contains literal model API key | Rotate the key and use an environment-based credential provider. | IA-5 |
| KOVA-GO-002 | high | Go model client uses remote HTTP | Use a TLS endpoint. | SC-8 |
| KOVA-JAVA-001 | critical | Java model client contains literal API key | Rotate the key and use a secret provider. | IA-5 |
| KOVA-JAVA-002 | high | Java model client uses remote HTTP | Use an HTTPS base URL. | SC-8 |
| KOVA-JS-001 | critical | Literal AI provider API key | Rotate the key and load it from a server-side secret store. | IA-5 |
| KOVA-JS-002 | high | AI provider browser access explicitly enabled | Keep provider credentials on a server and remove dangerouslyAllowBrowser. | AC-6 |
| KOVA-JS-003 | medium | OpenAI Agents runner explicitly traces sensitive data | Set traceIncludeSensitiveData to false or disable tracing. | AU-3, LLM02:2025 |
| KOVA-JS-004 | medium | AI SDK telemetry explicitly records prompts or outputs | Disable both recordInputs and recordOutputs or turn off telemetry. | AU-3, LLM02:2025 |
| KOVA-K8S-001 | high | Pod uses host network | Isolate pod networking. | AC-6 |
| KOVA-K8S-002 | high | Pod shares host process namespace | Disable hostPID. | AC-6 |
| KOVA-K8S-003 | high | Pod shares host IPC namespace | Disable hostIPC. | AC-6 |
| KOVA-K8S-004 | medium | Automatic service account token mount enabled | Mount tokens only where required. | CM-6 |
| KOVA-K8S-005 | medium | Containers share process namespace | Isolate sidecars from the agent process. | CM-6 |
| KOVA-K8S-006 | high | Pod defaults to UID zero | Select a non-root UID. | AC-6 |
| KOVA-K8S-007 | high | Pod seccomp explicitly unconfined | Use RuntimeDefault or a restricted local profile. | AC-6 |
| KOVA-K8S-008 | critical | Privileged container | Disable privileged execution. | AC-6 |
| KOVA-K8S-009 | high | Container permits privilege escalation | Set allowPrivilegeEscalation to false. | AC-6 |
| KOVA-K8S-010 | high | Container explicitly runs as root | Set a non-root UID. | AC-6 |
| KOVA-K8S-011 | medium | Writable container root filesystem | Use read-only root and scoped writable volumes. | CM-6 |
| KOVA-K8S-012 | high | Container uses unmasked proc mount | Use the default masked proc mount. | AC-6 |
| KOVA-K8S-013 | high | Container seccomp disabled | Set seccomp to RuntimeDefault. | AC-6 |
| KOVA-K8S-014 | high | Container requests SYS_ADMIN | Remove the broad system administration capability. | AC-6 |
| KOVA-K8S-015 | high | Container requests SYS_PTRACE | Remove process tracing capability. | AC-6 |
| KOVA-K8S-016 | critical | Container requests all Linux capabilities | Drop all and add only required capabilities. | AC-6 |
| KOVA-K8S-017 | low | Container standard input kept open | Disable interactive input on production services. | CM-6 |
| KOVA-K8S-018 | critical | Host root volume exposed | Use a dedicated persistent volume. | AC-6 |
| KOVA-K8S-019 | critical | Docker control socket mounted | Remove the runtime control socket. | AC-6 |
| KOVA-K8S-020 | critical | Containerd control socket mounted | Remove the runtime control socket. | AC-6 |
| KOVA-K8S-021 | medium | Container image explicitly uses latest | Pin an approved immutable digest. | CM-8, LLM03:2025 |
| KOVA-MCP-001 | critical | Literal MCP credential | Rotate the credential and use a runtime secret reference. | IA-5, MCP01:2025 |
| KOVA-MCP-002 | medium | Unpinned npx MCP package | Pin an approved exact package version. | CM-8, LLM03:2025 |
| KOVA-MCP-003 | high | Remote MCP endpoint uses HTTP | Use HTTPS with certificate validation. | SC-8 |
| KOVA-MCP-004 | high | Remote MCP authentication explicitly disabled | Enable authenticated access to this server. | IA-3, MCP07:2025, ASI03:2026 |
| KOVA-MCP-005 | high | Filesystem server grants root access | Limit the filesystem server to a dedicated directory. | AC-6, LLM06:2025, ASI02:2026 |
| KOVA-MCP-006 | high | MCP wildcard tool permission | Allow only the required tool names. | AC-6, MCP07:2025, ASI03:2026 |
| KOVA-PY-001 | high | CrewAI unsafe code execution enabled | Disable code execution or select the isolated safe mode. | SC-39, ASI02:2026 |
| KOVA-PY-002 | high | LangChain agent allows dangerous code | Remove the opt-in and use a restricted data tool. | AC-6, ASI02:2026 |
| KOVA-PY-003 | medium | OpenAI agent tracing explicitly includes sensitive data | Set trace_include_sensitive_data=False or disable tracing. | AU-3, LLM02:2025 |
| KOVA-PY-004 | critical | Python AI client contains literal credential | Rotate the credential and reference a secret store. | IA-5 |
| KOVA-PY-005 | high | Python AI client uses remote HTTP | Use a TLS endpoint. | SC-8 |
| KOVA-PY-006 | high | AutoGen explicitly disables Docker isolation | Isolate code execution or turn it off. | SC-39 |
| KOVA-PY-007 | high | LangGraph checkpoint deserialization permits pickle fallback | Disable pickle fallback and allow only trusted checkpoint formats. | SI-10 |
| KOVA-PY-008 | high | FAISS dangerous deserialization explicitly enabled | Verify artifact integrity and use a safe index format. | SI-10 |
| KOVA-PY-009 | high | Hugging Face remote model code trusted | Review and vendor model code before loading. | CM-7, LLM03:2025 |
| KOVA-PY-010 | medium | Remote model code lacks an immutable revision | Pin the reviewed model and code revision to a commit. | CM-8, LLM03:2025 |
| KOVA-PY-011 | high | Qdrant transport explicitly disables HTTPS for remote host | Require HTTPS on the vector store connection. | SC-8 |
| KOVA-PY-012 | high | Chroma HTTP client lacks TLS on remote host | Enable SSL for remote embeddings and metadata. | SC-8 |
| KOVA-PY-013 | high | Embedding client TLS verification disabled | Verify the vector service certificate with a trusted CA. | SC-8 |
| KOVA-PY-014 | critical | MCP tool directly evaluates a parameter | Replace dynamic evaluation with a fixed operation registry. | SI-10, ASI02:2026, LLM06:2025 |
| KOVA-PY-015 | high | MCP tool explicitly enables shell mode | Use fixed executable and validated argument lists. | CM-7, ASI02:2026, LLM06:2025 |
| KOVA-PY-016 | high | MCP tool returns process environment data | Return only the required non-sensitive fields. | AC-6, LLM02:2025 |
| KOVA-PY-017 | high | AI model prompt directly includes a credential environment variable | Remove credentials before constructing the request. | AC-4, LLM02:2025 |
| KOVA-PY-018 | medium | MCP server binds all network interfaces | Bind to loopback unless an authenticated gateway is required. | SC-7 |
| KOVA-SKL-001 | critical | Literal skill credential | Rotate the credential and use a runtime secret reference. | IA-5 |
| KOVA-SKL-002 | high | Skill wildcard tool permission | Narrow the skill's allowed-tools list. | AC-6, LLM06:2025, ASI02:2026 |
