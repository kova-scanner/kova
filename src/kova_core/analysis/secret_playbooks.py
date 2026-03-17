"""Secret rotation playbooks.

Generates step-by-step remediation runbooks for detected secrets.
Each playbook covers: immediate containment, rotation procedure,
verification steps, and preventive measures.

Playbooks are tailored to the specific secret type (AWS keys,
database passwords, API tokens, etc.).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PlaybookStep:
    """A single step in a rotation playbook."""

    step_number: int
    action: str
    command: str = ""       # CLI command if applicable
    note: str = ""          # Warning or additional context
    automated: bool = False # Whether this step can be automated


@dataclass
class RotationPlaybook:
    """Complete rotation playbook for a detected secret."""

    secret_type: str
    severity: str           # immediate, urgent, standard
    title: str
    description: str
    immediate_actions: list[PlaybookStep] = field(default_factory=list)
    rotation_steps: list[PlaybookStep] = field(default_factory=list)
    verification_steps: list[PlaybookStep] = field(default_factory=list)
    prevention_steps: list[PlaybookStep] = field(default_factory=list)
    estimated_time: str = ""
    requires_downtime: bool = False
    automation_possible: bool = True

    def to_dict(self) -> dict[str, Any]:
        def steps_to_list(steps: list[PlaybookStep]) -> list[dict]:
            return [
                {
                    "step": s.step_number,
                    "action": s.action,
                    "command": s.command,
                    "note": s.note,
                    "automated": s.automated,
                }
                for s in steps
            ]

        return {
            "secret_type": self.secret_type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "estimated_time": self.estimated_time,
            "requires_downtime": self.requires_downtime,
            "automation_possible": self.automation_possible,
            "immediate_actions": steps_to_list(self.immediate_actions),
            "rotation_steps": steps_to_list(self.rotation_steps),
            "verification_steps": steps_to_list(self.verification_steps),
            "prevention_steps": steps_to_list(self.prevention_steps),
        }

    def to_markdown(self) -> str:
        """Render playbook as a Markdown document."""
        lines = [
            f"# 🔐 Secret Rotation Playbook: {self.title}",
            f"\n**Type:** {self.secret_type} | **Severity:** {self.severity.upper()} | **Est. Time:** {self.estimated_time}",
            f"{'⚠️ **Requires downtime**' if self.requires_downtime else '✅ Zero-downtime rotation possible'}",
            f"\n{self.description}\n",
        ]

        sections = [
            ("🚨 Immediate Actions", self.immediate_actions),
            ("🔄 Rotation Steps", self.rotation_steps),
            ("✅ Verification", self.verification_steps),
            ("🛡️ Prevention", self.prevention_steps),
        ]

        for title, steps in sections:
            if steps:
                lines.append(f"## {title}\n")
                for s in steps:
                    cmd = f"\n   ```\n   {s.command}\n   ```" if s.command else ""
                    note = f"\n   > {s.note}" if s.note else ""
                    auto = " 🤖" if s.automated else ""
                    lines.append(f"{s.step_number}. {s.action}{auto}{cmd}{note}\n")

        return "\n".join(lines)


# ── Secret Type Detection ────────────────────────────────────────────────────

SECRET_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "aws_access_key": [
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    ],
    "aws_secret_key": [
        (r"(?i)aws.{0,20}(?:secret|key).{0,10}['\"][0-9a-zA-Z/+=]{40}['\"]", "AWS Secret Access Key"),
    ],
    "github_token": [
        (r"ghp_[0-9a-zA-Z]{36}", "GitHub Personal Access Token"),
        (r"gho_[0-9a-zA-Z]{36}", "GitHub OAuth Token"),
        (r"ghs_[0-9a-zA-Z]{36}", "GitHub Server Token"),
    ],
    "gitlab_token": [
        (r"glpat-[0-9a-zA-Z_-]{20}", "GitLab Personal Access Token"),
    ],
    "slack_token": [
        (r"xox[baprs]-[0-9a-zA-Z-]+", "Slack Token"),
    ],
    "stripe_key": [
        (r"sk_(?:live|test)_[0-9a-zA-Z]{24,}", "Stripe Secret Key"),
        (r"pk_(?:live|test)_[0-9a-zA-Z]{24,}", "Stripe Publishable Key"),
    ],
    "database_password": [
        (r"(?i)(?:db|database|mysql|postgres|mongo)(?:_|-)?(?:pass|password|pwd)\s*[=:]\s*['\"][^'\"]+['\"]", "Database Password"),
        (r"(?i)(?:mysql|postgres|mongodb)://\w+:[^@]+@", "Database Connection String"),
    ],
    "jwt_secret": [
        (r"(?i)jwt.{0,10}(?:secret|key)\s*[=:]\s*['\"][^'\"]+['\"]", "JWT Secret"),
    ],
    "generic_api_key": [
        (r"(?i)api[_-]?key\s*[=:]\s*['\"][0-9a-zA-Z]{16,}['\"]", "API Key"),
    ],
    "private_key": [
        (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private Key"),
    ],
    "gcp_service_account": [
        (r'"type"\s*:\s*"service_account"', "GCP Service Account Key"),
    ],
    "azure_connection_string": [
        (r"(?i)DefaultEndpointsProtocol=https;AccountName=", "Azure Storage Connection String"),
    ],
    "sendgrid_key": [
        (r"SG\.[0-9a-zA-Z_-]{22}\.[0-9a-zA-Z_-]{43}", "SendGrid API Key"),
    ],
    "twilio_key": [
        (r"SK[0-9a-f]{32}", "Twilio API Key"),
    ],
}


def detect_secret_type(snippet: str, rule_id: str = "", title: str = "") -> str:
    """Detect the specific type of secret from code snippet and metadata.

    Returns the secret type key or 'generic_secret' if unidentified.
    """
    context = f"{snippet} {rule_id} {title}".lower()

    # Check pattern-based detection
    for secret_type, patterns in SECRET_PATTERNS.items():
        for pattern, _ in patterns:
            if re.search(pattern, snippet, re.IGNORECASE):
                return secret_type

    # Keyword-based fallback
    keyword_map = {
        "aws": "aws_access_key",
        "github": "github_token",
        "gitlab": "gitlab_token",
        "slack": "slack_token",
        "stripe": "stripe_key",
        "database": "database_password",
        "postgres": "database_password",
        "mysql": "database_password",
        "mongo": "database_password",
        "redis": "database_password",
        "jwt": "jwt_secret",
        "private key": "private_key",
        "service_account": "gcp_service_account",
        "sendgrid": "sendgrid_key",
        "twilio": "twilio_key",
        "azure": "azure_connection_string",
    }
    for keyword, stype in keyword_map.items():
        if keyword in context:
            return stype

    return "generic_api_key"


# ── Playbook Templates ──────────────────────────────────────────────────────

def generate_playbook(secret_type: str, file_path: str = "", line: int = 0) -> RotationPlaybook:
    """Generate a rotation playbook for the detected secret type.

    Args:
        secret_type: Type key from detect_secret_type()
        file_path: Where the secret was found
        line: Line number

    Returns:
        Complete RotationPlaybook with steps
    """
    generator = PLAYBOOK_GENERATORS.get(secret_type, _generic_playbook)
    playbook = generator(file_path, line)
    return playbook


def _aws_key_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="aws_access_key",
        severity="immediate",
        title="AWS Access Key Rotation",
        description="An AWS access key was found hardcoded in source code. AWS keys provide direct access to cloud resources and can be exploited within minutes of exposure.",
        estimated_time="15-30 minutes",
        requires_downtime=False,
        immediate_actions=[
            PlaybookStep(1, "Determine the scope: identify which IAM user/role owns this key",
                        "aws iam list-access-keys --user-name <USER>", "Check CloudTrail for recent usage of this key"),
            PlaybookStep(2, "Check for unauthorized usage in CloudTrail",
                        "aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<KEY_ID> --max-results 50"),
            PlaybookStep(3, "If compromised: deactivate the key immediately (do NOT delete yet)",
                        "aws iam update-access-key --access-key-id <KEY_ID> --status Inactive --user-name <USER>",
                        "Deactivating before deleting lets you reactivate if it breaks something"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Create a new access key for the IAM user",
                        "aws iam create-access-key --user-name <USER>"),
            PlaybookStep(2, "Store the new key in your secrets manager",
                        "aws secretsmanager put-secret-value --secret-id <SECRET_NAME> --secret-string '{\"access_key\":\"<NEW_KEY>\",\"secret_key\":\"<NEW_SECRET>\"}'",
                        automated=True),
            PlaybookStep(3, "Update all services using the old key to use the new key or secrets manager reference"),
            PlaybookStep(4, "Wait for all deployments to complete and verify services are healthy"),
            PlaybookStep(5, "Delete the old access key",
                        "aws iam delete-access-key --access-key-id <OLD_KEY_ID> --user-name <USER>"),
        ],
        verification_steps=[
            PlaybookStep(1, "Verify no services are using the old key",
                        "aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<OLD_KEY_ID> --start-time $(date -d '-1 hour' -u +%Y-%m-%dT%H:%M:%SZ)"),
            PlaybookStep(2, "Verify all services work with the new key"),
            PlaybookStep(3, "Run a scan to confirm the old key is removed from all code",
                        "kova scan . --format table", automated=True),
        ],
        prevention_steps=[
            PlaybookStep(1, "Use IAM roles instead of access keys wherever possible (EC2 instance roles, ECS task roles, Lambda execution roles)"),
            PlaybookStep(2, "Add a pre-commit hook to detect secrets before they're committed",
                        "kova scan . --changed-only --format table --offline", automated=True),
            PlaybookStep(3, "Enable AWS GuardDuty for anomalous credential usage detection"),
            PlaybookStep(4, "Set up automatic key rotation in AWS Secrets Manager"),
        ],
    )


def _github_token_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="github_token",
        severity="immediate",
        title="GitHub Token Rotation",
        description="A GitHub token was found in source code. This token can access repositories, create releases, and modify code depending on its scopes.",
        estimated_time="5-15 minutes",
        requires_downtime=False,
        immediate_actions=[
            PlaybookStep(1, "Check the token's scopes and what it has access to via GitHub API or Settings > Developer settings > Personal access tokens"),
            PlaybookStep(2, "Review recent activity: GitHub Settings > Security log"),
            PlaybookStep(3, "Revoke the token immediately via GitHub Settings > Developer settings > Personal access tokens > Delete"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Generate a new token with minimum required scopes via GitHub Settings > Developer settings > Fine-grained tokens"),
            PlaybookStep(2, "Store the new token in your CI/CD secrets (GitHub Actions: Settings > Secrets)",
                        note="Use fine-grained tokens scoped to specific repositories"),
            PlaybookStep(3, "Update all CI/CD pipelines and scripts referencing the old token"),
        ],
        verification_steps=[
            PlaybookStep(1, "Verify CI/CD pipelines work with the new token"),
            PlaybookStep(2, "Confirm old token returns 401 Unauthorized",
                        "curl -H 'Authorization: token <OLD_TOKEN>' https://api.github.com/user"),
        ],
        prevention_steps=[
            PlaybookStep(1, "Use GitHub Apps instead of personal tokens for CI/CD (more granular permissions, auto-expiring)"),
            PlaybookStep(2, "Enable GitHub secret scanning on the repository"),
            PlaybookStep(3, "Set token expiration (90 days recommended)"),
        ],
    )


def _database_password_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="database_password",
        severity="urgent",
        title="Database Password Rotation",
        description="A database password was found hardcoded in source code. Database credentials provide direct access to application data.",
        estimated_time="30-60 minutes",
        requires_downtime=True,
        immediate_actions=[
            PlaybookStep(1, "Determine which database and user this password belongs to"),
            PlaybookStep(2, "Check database audit logs for unauthorized access"),
            PlaybookStep(3, "If compromised: restrict the database user's permissions to read-only while rotating"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Generate a new strong password (32+ chars, alphanumeric + symbols)",
                        "openssl rand -base64 32"),
            PlaybookStep(2, "Update the password in your secrets manager (AWS Secrets Manager, HashiCorp Vault, etc.)"),
            PlaybookStep(3, "Update the database user's password",
                        "ALTER USER app_user WITH PASSWORD '<NEW_PASSWORD>';",
                        "Schedule during low-traffic window"),
            PlaybookStep(4, "Deploy application with new credentials from secrets manager"),
            PlaybookStep(5, "Verify all application instances connected successfully"),
        ],
        verification_steps=[
            PlaybookStep(1, "Verify application database connectivity after rotation"),
            PlaybookStep(2, "Verify old password no longer works"),
            PlaybookStep(3, "Check application error rates for connection failures"),
        ],
        prevention_steps=[
            PlaybookStep(1, "Use secrets manager (AWS Secrets Manager, HashiCorp Vault) with automatic rotation"),
            PlaybookStep(2, "Use IAM database authentication where supported (AWS RDS, GCP Cloud SQL)"),
            PlaybookStep(3, "Implement connection pooling that pulls credentials from secrets manager at runtime"),
        ],
    )


def _private_key_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="private_key",
        severity="immediate",
        title="Private Key Rotation",
        description="A private key (RSA/EC) was found in source code. Private keys enable decryption, authentication, and code signing — exposure compromises all systems trusting this key.",
        estimated_time="30-120 minutes",
        requires_downtime=False,
        immediate_actions=[
            PlaybookStep(1, "Identify what the key is used for (TLS, SSH, code signing, JWT)"),
            PlaybookStep(2, "If TLS: check if the certificate is still valid and revoke if compromised",
                        note="Certificate revocation may require coordination with your CA"),
            PlaybookStep(3, "If SSH: remove the public key from all authorized_keys files immediately"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Generate a new key pair",
                        "openssl genpkey -algorithm RSA -out new_key.pem -pkeyopt rsa_keygen_bits:4096"),
            PlaybookStep(2, "If TLS: request a new certificate with the new key from your CA"),
            PlaybookStep(3, "Deploy the new key to all systems that require it"),
            PlaybookStep(4, "Revoke the old certificate/key in your CA and rotate downstream"),
        ],
        verification_steps=[
            PlaybookStep(1, "Verify TLS/SSH connections work with the new key"),
            PlaybookStep(2, "Verify old key is rejected"),
        ],
        prevention_steps=[
            PlaybookStep(1, "Store private keys in hardware security modules (HSM) or cloud KMS"),
            PlaybookStep(2, "Use short-lived certificates (e.g., cert-manager with Let's Encrypt auto-renewal)"),
            PlaybookStep(3, "Never store private keys in source control — use sealed secrets or external vaults"),
        ],
    )


def _stripe_key_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="stripe_key",
        severity="immediate",
        title="Stripe API Key Rotation",
        description="A Stripe API key was found in source code. Stripe secret keys can process charges, refunds, and access customer payment data.",
        estimated_time="10-20 minutes",
        requires_downtime=False,
        immediate_actions=[
            PlaybookStep(1, "Check Stripe Dashboard > Developers > Logs for unauthorized API calls"),
            PlaybookStep(2, "Roll the key immediately in Stripe Dashboard > Developers > API keys > Roll key"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Stripe provides the new key immediately after rolling — copy it"),
            PlaybookStep(2, "Update the key in your secrets manager / environment variables"),
            PlaybookStep(3, "Deploy with the new key"),
        ],
        verification_steps=[
            PlaybookStep(1, "Process a test transaction with the new key"),
            PlaybookStep(2, "Verify webhooks still validate (webhook signing secret may also need rotation)"),
        ],
        prevention_steps=[
            PlaybookStep(1, "Use restricted API keys with only the permissions your app needs"),
            PlaybookStep(2, "Use Stripe CLI for local development instead of production keys"),
            PlaybookStep(3, "Enable Stripe Radar for fraud detection"),
        ],
    )


def _generic_playbook(file_path: str, line: int) -> RotationPlaybook:
    return RotationPlaybook(
        secret_type="generic_api_key",
        severity="urgent",
        title="API Key / Secret Rotation",
        description=f"A secret or API key was found hardcoded at {file_path}:{line}. This credential should be rotated and moved to a secrets manager.",
        estimated_time="15-30 minutes",
        requires_downtime=False,
        immediate_actions=[
            PlaybookStep(1, "Identify the service this credential belongs to"),
            PlaybookStep(2, "Check the service's audit logs for unauthorized usage"),
            PlaybookStep(3, "If compromised: revoke or deactivate the credential in the service's console"),
        ],
        rotation_steps=[
            PlaybookStep(1, "Generate a new credential in the service's admin console"),
            PlaybookStep(2, "Store the new credential in a secrets manager (AWS Secrets Manager, HashiCorp Vault, 1Password, etc.)"),
            PlaybookStep(3, "Update your application to read from the secrets manager instead of hardcoding"),
            PlaybookStep(4, "Delete the old credential from the service's console"),
        ],
        verification_steps=[
            PlaybookStep(1, "Verify the application works with the new credential"),
            PlaybookStep(2, "Verify the old credential is rejected"),
            PlaybookStep(3, "Run Kova to confirm the secret is no longer in source code",
                        "kova scan . --format table --offline", automated=True),
        ],
        prevention_steps=[
            PlaybookStep(1, "Use environment variables or a secrets manager for all credentials"),
            PlaybookStep(2, "Add .env files to .gitignore"),
            PlaybookStep(3, "Install a pre-commit hook for secret detection",
                        "kova scan . --changed-only --offline", automated=True),
            PlaybookStep(4, "Enable secret scanning in your Git hosting platform (GitHub, GitLab)"),
        ],
    )


PLAYBOOK_GENERATORS: dict[str, Any] = {
    "aws_access_key": _aws_key_playbook,
    "aws_secret_key": _aws_key_playbook,
    "github_token": _github_token_playbook,
    "gitlab_token": _github_token_playbook,  # Similar process
    "database_password": _database_password_playbook,
    "private_key": _private_key_playbook,
    "stripe_key": _stripe_key_playbook,
    "jwt_secret": _generic_playbook,
    "generic_api_key": _generic_playbook,
    "slack_token": _generic_playbook,
    "gcp_service_account": _generic_playbook,
    "azure_connection_string": _generic_playbook,
    "sendgrid_key": _generic_playbook,
    "twilio_key": _generic_playbook,
}
