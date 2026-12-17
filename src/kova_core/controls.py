"""Static cloud and workload policy checks on explicit configuration values."""

from kova_core.workloads import Evidence

# Resource, attribute, flagged value, label, remediation, control, severity
TF = {
    "AWS-005": (
        "aws_s3_bucket_public_access_block",
        "block_public_acls",
        False,
        "S3 public ACL blocking disabled",
        "Enable block_public_acls.",
        "AC-3",
        "medium",
    ),
    "AWS-006": (
        "aws_s3_bucket_public_access_block",
        "block_public_policy",
        False,
        "S3 public policy blocking disabled",
        "Enable block_public_policy.",
        "AC-3",
        "medium",
    ),
    "AWS-007": (
        "aws_s3_bucket_public_access_block",
        "ignore_public_acls",
        False,
        "S3 honors public ACLs",
        "Enable ignore_public_acls.",
        "AC-3",
        "medium",
    ),
    "AWS-008": (
        "aws_s3_bucket_public_access_block",
        "restrict_public_buckets",
        False,
        "S3 public bucket restriction disabled",
        "Enable restrict_public_buckets.",
        "AC-3",
        "medium",
    ),
    "AWS-009": (
        "aws_opensearch_domain",
        "encrypt_at_rest.enabled",
        False,
        "OpenSearch encryption at rest disabled",
        "Enable encryption at rest.",
        "SC-28",
        "high",
    ),
    "AWS-010": (
        "aws_opensearch_domain",
        "node_to_node_encryption.enabled",
        False,
        "OpenSearch inter-node encryption disabled",
        "Enable node-to-node encryption.",
        "SC-8",
        "high",
    ),
    "AWS-011": (
        "aws_opensearch_domain",
        "domain_endpoint_options.enforce_https",
        False,
        "OpenSearch permits plaintext HTTP",
        "Enforce HTTPS for vector queries.",
        "SC-8",
        "high",
    ),
    "AWS-012": (
        "aws_opensearch_domain",
        "advanced_security_options.anonymous_auth_enabled",
        True,
        "OpenSearch anonymous access enabled",
        "Require authenticated identities.",
        "IA-2",
        "high",
    ),
    "AWS-013": (
        "aws_ecr_repository",
        "image_tag_mutability",
        "MUTABLE",
        "Mutable ECR model artifact tags",
        "Set immutable tags and deploy by digest.",
        "CM-5",
        "medium",
    ),
    "AWS-014": (
        "aws_ecr_repository",
        "image_scanning_configuration.scan_on_push",
        False,
        "ECR scan on push disabled",
        "Enable scanning or verify registry-level coverage.",
        "RA-5",
        "low",
    ),
    "AWS-015": (
        "aws_lambda_function_url",
        "authorization_type",
        "NONE",
        "Lambda URL lacks IAM authentication",
        "Require AWS_IAM or verify a compensating control.",
        "IA-2",
        "high",
    ),
    "AWS-016": (
        "aws_sagemaker_domain",
        "app_network_access_type",
        "PublicInternetOnly",
        "SageMaker domain uses direct internet",
        "Use VpcOnly and controlled egress.",
        "SC-7",
        "medium",
    ),
    "AWS-017": (
        "aws_sagemaker_model",
        "enable_network_isolation",
        False,
        "Model container network isolation disabled",
        "Enable network isolation when supported.",
        "SC-7",
        "medium",
    ),
    "AWS-018": (
        "aws_kms_key",
        "is_enabled",
        False,
        "KMS key explicitly disabled",
        "Verify dependencies and enable a valid encryption key.",
        "SC-12",
        "medium",
    ),
    "AWS-019": (
        "aws_cloudtrail",
        "enable_logging",
        False,
        "CloudTrail logging disabled",
        "Enable audit logging.",
        "AU-12",
        "high",
    ),
    "GCP-004": (
        "google_storage_bucket",
        "public_access_prevention",
        "inherited",
        "Bucket public access prevention inherited",
        "Verify inherited enforcement or set enforced.",
        "AC-3",
        "low",
    ),
    "GCP-005": (
        "google_storage_bucket",
        "uniform_bucket_level_access",
        False,
        "Object ACLs enabled alongside bucket IAM",
        "Enable uniform bucket-level access.",
        "AC-3",
        "medium",
    ),
    "GCP-006": (
        "google_storage_bucket_iam_member",
        "member",
        "allAuthenticatedUsers",
        "Storage access for every authenticated user",
        "Require a specific named principal.",
        "AC-3",
        "high",
    ),
    "GCP-007": (
        "google_cloud_run_v2_service",
        "ingress",
        "INGRESS_TRAFFIC_ALL",
        "Cloud Run ingress allows external paths",
        "Restrict ingress to intended clients.",
        "SC-7",
        "medium",
    ),
    "GCP-008": (
        "google_cloud_run_service_iam_member",
        "member",
        "allUsers",
        "Cloud Run grant to anonymous users",
        "Replace allUsers with a named principal.",
        "AC-3",
        "high",
    ),
    "GCP-009": (
        "google_cloudfunctions_function_iam_member",
        "member",
        "allUsers",
        "Cloud Function grant to anonymous users",
        "Require a named invoker.",
        "AC-3",
        "high",
    ),
    "GCP-010": (
        "google_storage_bucket_iam_member",
        "member",
        "allUsers",
        "Storage bucket grant to anonymous users",
        "Remove the public IAM grant.",
        "AC-3",
        "high",
    ),
    "GCP-011": (
        "google_artifact_registry_repository_iam_member",
        "member",
        "allUsers",
        "Artifact repository public grant",
        "Restrict access to build and deployment identities.",
        "AC-3",
        "high",
    ),
    "GCP-012": (
        "google_project_iam_member",
        "role",
        "roles/editor",
        "Project-wide Editor grant",
        "Grant narrower predefined roles.",
        "AC-6",
        "high",
    ),
    "GCP-013": (
        "google_service_account_iam_member",
        "member",
        "allAuthenticatedUsers",
        "Service account grant to every authenticated user",
        "Use a specific trusted principal.",
        "AC-6",
        "high",
    ),
    "AZURE-004": (
        "azurerm_ai_foundry",
        "public_network_access",
        "Enabled",
        "AI Foundry public access enabled",
        "Restrict the hub to private access.",
        "SC-7",
        "medium",
    ),
    "AZURE-005": (
        "azurerm_machine_learning_workspace",
        "public_network_access_enabled",
        True,
        "ML workspace public access enabled",
        "Restrict workspace ingress.",
        "SC-7",
        "medium",
    ),
    "AZURE-006": (
        "azurerm_search_service",
        "public_network_access_enabled",
        True,
        "Azure AI Search public access enabled",
        "Use private search endpoints.",
        "SC-7",
        "medium",
    ),
    "AZURE-007": (
        "azurerm_search_service",
        "local_authentication_enabled",
        True,
        "Azure AI Search key authentication enabled",
        "Use Entra identities and disable local authentication.",
        "IA-5",
        "medium",
    ),
    "AZURE-008": (
        "azurerm_storage_account",
        "allow_nested_items_to_be_public",
        True,
        "Storage account allows anonymous blob configuration",
        "Disable anonymous access capability.",
        "AC-3",
        "medium",
    ),
    "AZURE-009": (
        "azurerm_storage_account",
        "https_traffic_only_enabled",
        False,
        "Azure Storage accepts plaintext traffic",
        "Require HTTPS.",
        "SC-8",
        "high",
    ),
    "AZURE-010": (
        "azurerm_container_registry",
        "admin_enabled",
        True,
        "Registry administrator account enabled",
        "Use workload identities.",
        "AC-6",
        "high",
    ),
    "AZURE-011": (
        "azurerm_container_registry",
        "anonymous_pull_enabled",
        True,
        "Anonymous container pulls enabled",
        "Authenticate image pulls.",
        "AC-3",
        "high",
    ),
    "AZURE-012": (
        "azurerm_key_vault",
        "purge_protection_enabled",
        False,
        "Key Vault purge protection disabled",
        "Enable purge protection.",
        "CP-9",
        "medium",
    ),
    "AZURE-013": (
        "azurerm_linux_function_app",
        "https_only",
        False,
        "Function App accepts HTTP",
        "Require HTTPS for tool requests.",
        "SC-8",
        "high",
    ),
}
KUBE = {
    "K8S-001": (
        "pod",
        "hostNetwork",
        True,
        "Pod uses host network",
        "Isolate pod networking.",
        "high",
    ),
    "K8S-002": (
        "pod",
        "hostPID",
        True,
        "Pod shares host process namespace",
        "Disable hostPID.",
        "high",
    ),
    "K8S-003": (
        "pod",
        "hostIPC",
        True,
        "Pod shares host IPC namespace",
        "Disable hostIPC.",
        "high",
    ),
    "K8S-004": (
        "pod",
        "automountServiceAccountToken",
        True,
        "Automatic service account token mount enabled",
        "Mount tokens only where required.",
        "medium",
    ),
    "K8S-005": (
        "pod",
        "shareProcessNamespace",
        True,
        "Containers share process namespace",
        "Isolate sidecars from the agent process.",
        "medium",
    ),
    "K8S-006": (
        "pod",
        "securityContext.runAsUser",
        0,
        "Pod defaults to UID zero",
        "Select a non-root UID.",
        "high",
    ),
    "K8S-007": (
        "pod",
        "securityContext.seccompProfile.type",
        "Unconfined",
        "Pod seccomp explicitly unconfined",
        "Use RuntimeDefault or a restricted local profile.",
        "high",
    ),
    "K8S-008": (
        "container",
        "securityContext.privileged",
        True,
        "Privileged container",
        "Disable privileged execution.",
        "critical",
    ),
    "K8S-009": (
        "container",
        "securityContext.allowPrivilegeEscalation",
        True,
        "Container permits privilege escalation",
        "Set allowPrivilegeEscalation to false.",
        "high",
    ),
    "K8S-010": (
        "container",
        "securityContext.runAsUser",
        0,
        "Container explicitly runs as root",
        "Set a non-root UID.",
        "high",
    ),
    "K8S-011": (
        "container",
        "securityContext.readOnlyRootFilesystem",
        False,
        "Writable container root filesystem",
        "Use read-only root and scoped writable volumes.",
        "medium",
    ),
    "K8S-012": (
        "container",
        "securityContext.procMount",
        "Unmasked",
        "Container uses unmasked proc mount",
        "Use the default masked proc mount.",
        "high",
    ),
    "K8S-013": (
        "container",
        "securityContext.seccompProfile.type",
        "Unconfined",
        "Container seccomp disabled",
        "Set seccomp to RuntimeDefault.",
        "high",
    ),
    "K8S-014": (
        "container",
        "securityContext.capabilities.add",
        "SYS_ADMIN",
        "Container requests SYS_ADMIN",
        "Remove the broad system administration capability.",
        "high",
    ),
    "K8S-015": (
        "container",
        "securityContext.capabilities.add",
        "SYS_PTRACE",
        "Container requests SYS_PTRACE",
        "Remove process tracing capability.",
        "high",
    ),
    "K8S-016": (
        "container",
        "securityContext.capabilities.add",
        "ALL",
        "Container requests all Linux capabilities",
        "Drop all and add only required capabilities.",
        "critical",
    ),
    "K8S-017": (
        "container",
        "stdin",
        True,
        "Container standard input kept open",
        "Disable interactive input on production services.",
        "low",
    ),
    "K8S-018": (
        "volume",
        "hostPath.path",
        "/",
        "Host root volume exposed",
        "Use a dedicated persistent volume.",
        "critical",
    ),
    "K8S-019": (
        "volume",
        "hostPath.path",
        "/var/run/docker.sock",
        "Docker control socket mounted",
        "Remove the runtime control socket.",
        "critical",
    ),
    "K8S-020": (
        "volume",
        "hostPath.path",
        "/run/containerd/containerd.sock",
        "Containerd control socket mounted",
        "Remove the runtime control socket.",
        "critical",
    ),
}
RULES = {k: (title, level, fix, control) for k, (_, _, _, title, fix, control, level) in TF.items()}
RULES.update(
    {
        k: (title, level, fix, "AC-6" if level in {"critical", "high"} else "CM-6")
        for k, (_, _, _, title, fix, level) in KUBE.items()
    }
)
RULES["K8S-021"] = (
    "Container image explicitly uses latest",
    "medium",
    "Pin an approved immutable digest.",
    "CM-8",
)


def values(obj, path):
    nodes = [obj]
    for key in path.split("."):
        nodes = [
            item
            for node in nodes
            if isinstance(node, dict) and key in node
            for item in (node[key] if isinstance(node[key], list) else [node[key]])
        ]
    return nodes


def matches(obj, path, bad):
    return any(type(v) is type(bad) and v == bad for v in values(obj, path))


def tf_checks(res):
    for rule, (kind, path, bad, *_) in TF.items():
        if kind == res.kind and matches(res.body, path, bad):
            yield rule, res.at


def kubernetes(doc, file, line):
    kind = doc.get("kind")
    if kind == "List":
        for entry in doc["items"]:
            yield from kubernetes(entry, file, line)
        return
    if kind not in {
        "Pod",
        "StatefulSet",
        "Deployment",
        "ReplicaSet",
        "DaemonSet",
        "Job",
        "CronJob",
    }:
        return
    meta = doc.get("metadata", {})
    resource = f"{kind}/{meta.get('namespace', 'default')}/{meta.get('name', 'unnamed')}"
    spec = doc["spec"]
    if kind == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    if kind != "Pod":
        spec = spec["template"]["spec"]
    if not isinstance(spec["containers"], list) or not spec["containers"]:
        raise ValueError("Missing containers")
    targets = [("pod", spec, resource)]
    for key in ("containers", "initContainers", "ephemeralContainers", "volumes"):
        for index, item in enumerate(spec.get(key, [])):
            targets.append(
                (
                    "volume" if key == "volumes" else "container",
                    item,
                    f"{resource}/{key}/{item.get('name', index)}",
                )
            )
    for scope, item, name in targets:
        at = Evidence(file, line, name)
        for rule, (target, path, bad, *_) in KUBE.items():
            if scope == target and matches(item, path, bad):
                yield rule, at
        if scope == "container" and str(item.get("image", "")).endswith(":latest"):
            yield "K8S-021", at
