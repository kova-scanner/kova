# 🔒 Kova

**AI-powered multi-agent application security pipeline.**

Kova runs 13 security scanners in parallel, deduplicates findings, triages false positives with AI, maps violations to compliance frameworks (PCI-DSS, SOC 2, NIST, HIPAA, ISO 27001) and threat models (MITRE ATT&CK, OWASP Top 10 2025), generates fix suggestions with rotation playbooks for secrets, performs call-graph reachability analysis to eliminate dead-code false positives, and groups findings by root cause to reduce remediation work — all in one command.

```bash
kova scan . --format sarif,table --provider anthropic
```

---

## Table of Contents

- [Features](#features)
- [Scanner Ecosystem](#scanner-ecosystem)
- [Quick Start — Run Locally on Your Laptop](#quick-start--run-locally-on-your-laptop)
  - [macOS (Native Python)](#option-a-macos-native-python)
  - [macOS (Docker)](#option-b-macos-docker)
  - [Linux (Native)](#option-c-linux-native)
- [Verify It Works — Test Walkthrough](#verify-it-works--test-walkthrough)
- [Configuration](#configuration)
  - [.env File](#env-file)
  - [.kova.toml File](#kovatoml-file)
  - [Environment Variables](#environment-variables)
- [LLM Provider Setup](#llm-provider-setup)
- [Output Formats](#output-formats)
- [How the Pipeline Works](#how-the-pipeline-works)
- [Compliance Mapping](#compliance-mapping)
- [Threat Intelligence](#threat-intelligence)
- [Depth Analysis Features](#depth-analysis-features)
- [DefectDojo Integration](#defectdojo-integration)
- [CI/CD Integration](#cicd-integration)
- [CLI Reference](#cli-reference)
- [Plugin Development](#plugin-development)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

---

## Features

| Category | What Kova Does |
|----------|----------------|
| **13 Scanners** | Semgrep, Trivy, Bandit, Gitleaks, TruffleHog, OSV-Scanner, Checkov, KICS, Grype, Syft, Gosec, SpotBugs, NodeJsScan — run in parallel |
| **30+ Languages** | Auto-detects Python, JS/TS, Java, Go, Rust, Ruby, PHP, C#, C/C++, Swift, Kotlin, Scala, Elixir, and more |
| **AI Triage** | LLM-powered false positive detection with heuristic fallback (test code, generated code, placeholder secrets) |
| **7 LLM Providers** | Claude, ChatGPT, Gemini, AWS Bedrock, GCP Vertex AI, Azure OpenAI, Ollama (local) — with fallback chains |
| **Fix Generation** | Template fixes for known CWEs, dependency upgrade patches, LLM-generated code patches |
| **6 Compliance Frameworks** | PCI-DSS 4.0, SOC 2, NIST 800-53, CIS Controls v8, HIPAA, ISO 27001:2022 |
| **MITRE ATT&CK** | Maps findings to 17 ATT&CK techniques across 11 tactics with attack scenarios |
| **OWASP Top 10 (2025)** | Maps to all 10 OWASP 2025 categories |
| **EPSS Scores** | Real-time exploit probability from FIRST.org for CVEs |
| **Call Graph Analysis** | Proves whether vulnerable code is reachable from HTTP handlers, main(), CLI commands |
| **Secret Playbooks** | Step-by-step rotation runbooks for AWS keys, GitHub tokens, Stripe keys, database passwords, and more |
| **Root Cause Grouping** | Clusters findings by shared root cause — "fix 1 thing, resolve 5 findings" |
| **10 Output Formats** | Table, JSON, SARIF, CSV, YAML, Markdown, JUnit XML, HTML, GitHub Annotations, DefectDojo |
| **DefectDojo Integration** | Push findings directly to DefectDojo via REST API |
| **SBOM Generation** | Software Bill of Materials via Syft — full package inventory with license data |
| **Plugin System** | Add scanners and output formats via pip packages — auto-discovered at runtime |

---

## Scanner Ecosystem

Kova orchestrates 13 scanners across 4 security categories:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         KOVA SCANNER ECOSYSTEM                              │
├──────────────────┬───────────────────┬──────────────────┬───────────────────┤
│      SAST        │       SCA         │     SECRETS      │       IaC         │
│  Source Code     │   Dependencies    │  Credentials     │ Infrastructure    │
├──────────────────┼───────────────────┼──────────────────┼───────────────────┤
│ Semgrep          │ Trivy             │ Gitleaks         │ Checkov           │
│ (30+ languages)  │ (CVE database)    │ (git history)    │ (Terraform/K8s)   │
│                  │                  │                  │                   │
│ Bandit           │ Grype            │ TruffleHog        │ KICS              │
│ (Python)         │ (Anchore DB)      │ (verified scan)  │ (multi-platform)  │
│                  │                  │                  │                   │
│ Gosec            │ OSV-Scanner      │                  │ Trivy             │
│ (Go)             │ (Google OSV)      │                  │ (misconfig)       │
│                  │                  │                  │                   │
│ SpotBugs         │ Syft             │                  │                   │
│ (Java)           │ (SBOM/inventory)  │                  │                   │
│                  │                  │                  │                   │
│ NodeJsScan       │                  │                  │                   │
│ (JavaScript/TS)  │                  │                  │                   │
└──────────────────┴───────────────────┴──────────────────┴───────────────────┘
```

| Scanner | Category | Languages | Priority | Install |
|---------|----------|-----------|----------|---------|
| **Semgrep** | SAST | 30+ languages | 10 | `brew install semgrep` |
| **Bandit** | SAST | Python | 20 | `pip install bandit` |
| **Gosec** | SAST | Go | 20 | `go install github.com/securego/gosec/v2/cmd/gosec@latest` |
| **NodeJsScan** | SAST | JavaScript, TypeScript | 20 | `pip install nodejsscan` |
| **SpotBugs** | SAST | Java | 30 | Via Maven/Gradle plugin |
| **Trivy** | SCA + IaC | Any | 15 | `brew install trivy` |
| **Grype** | SCA | Any | 15 | `brew install grype` |
| **OSV-Scanner** | SCA | Any | 15 | `brew install osv-scanner` |
| **Syft** | SCA (SBOM) | Any | 14 | `brew install syft` |
| **Gitleaks** | Secrets | Any | 5 | `brew install gitleaks` |
| **TruffleHog** | Secrets | Any | 5 | `brew install trufflehog` |
| **Checkov** | IaC | Terraform, K8s, Docker | 25 | `pip install checkov` |
| **KICS** | IaC | Terraform, K8s, Ansible, Helm | 25 | [See KICS docs](https://docs.kics.io) |

---

## Quick Start — Run Locally on Your Laptop

### Prerequisites

- **Python 3.11+** (3.12 recommended)
- **Git**
- **At least one security scanner** (Bandit is easiest to install)

### Option A: macOS (Native Python)

**Step 1: Install Python (if needed)**

```bash
python3 --version    # Check version
brew install python@3.12    # If below 3.11
```

**Step 2: Clone and install Kova**

```bash
git clone https://github.com/kova-security/kova.git
cd kova

python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -e ".[dev]"
```

> **Note:** Run `source .venv/bin/activate` at the start of every new terminal session. To deactivate, run `deactivate`.

**Step 3: Install scanners**

Install as many as apply to your stack:

```bash
# ── SAST ──────────────────────────────────────────────────────────────
brew install semgrep              # 30+ languages (recommended)
pip install bandit                # Python SAST
pip install nodejsscan            # JavaScript/Node.js SAST
go install github.com/securego/gosec/v2/cmd/gosec@latest   # Go SAST
# SpotBugs: add spotbugs plugin to your pom.xml or build.gradle

# ── SCA / Dependencies ─────────────────────────────────────────────────
brew install trivy                # CVE + misconfig scanning
brew install grype                # Anchore vulnerability database
brew install osv-scanner          # Google OSV database
brew install syft                 # SBOM generation

# ── Secrets ────────────────────────────────────────────────────────────
brew install gitleaks             # Git history secret scanning
brew install trufflehog           # Verified secret detection

# ── IaC ────────────────────────────────────────────────────────────────
pip install checkov               # Terraform, K8s, Docker
# KICS: see https://docs.kics.io/latest/getting-started/
```

**Step 4: Configure your LLM**

```bash
cp .env.example .env
```

Edit `.env` and set your API key:

```bash
ANTHROPIC_API_KEY=sk-ant-api03-YOUR-REAL-KEY-HERE

# Or use a different provider:
# OPENAI_API_KEY=sk-YOUR-KEY
# KOVA_LLM_PROVIDER=openai
# KOVA_LLM_MODEL=gpt-4o
```

Or skip the LLM entirely — Kova works offline with heuristic triage:

```bash
echo "KOVA_LLM_OFFLINE=true" > .env
```

**Step 5: Verify installation**

```bash
kova version        # kova v0.1.0
kova scanners       # Shows all 13 scanners with ✓/✗ per binary
kova providers      # Shows all 7 LLM providers
kova formats        # Shows all 10 output formats
```

**Step 6: Run the tests**

```bash
pytest tests/ -v
# Expected: 191 passed
```

**Step 7: Scan your first project**

```bash
kova scan /path/to/your/project --format table
kova scan tests/fixtures/vulnerable_code --offline --format table
```

### Option B: macOS (Docker)

Docker bundles Kova with all scanners pre-installed.

**Step 1: Install Docker Desktop**

```bash
brew install --cask docker
```

Open Docker Desktop. Wait for the whale icon to stop animating.

**Step 2: Clone and build**

```bash
git clone https://github.com/kova-security/kova.git
cd kova
docker build -t kova:latest .
```

Apple Silicon: `docker build --platform linux/amd64 -t kova:latest .`

**Step 3: Verify the image**

```bash
docker run --rm kova:latest version       # kova v0.1.0
docker run --rm kova:latest scanners      # All scanners with ✓/✗
```

**Step 4: Scan a project**

```bash
cd /path/to/your/project

# Offline scan (no API key needed)
docker run --rm -v $(pwd):/code kova:latest scan /code --offline --format table

# With AI triage
docker run --rm \
  -v $(pwd):/code \
  -e ANTHROPIC_API_KEY="sk-ant-api03-..." \
  kova:latest scan /code --format table

# Save all reports
mkdir -p ./reports
docker run --rm \
  -v $(pwd):/code \
  -v $(pwd)/reports:/reports \
  -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY \
  kova:latest scan /code --format sarif,json,markdown,html,table --output /reports/

open ./reports/kova-results.html
```

**Optional shell alias** (add to `~/.zshrc`):

```bash
kova() {
  docker run --rm -v "$(pwd):/code" -e ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY}" kova:latest "$@"
}
```

### Option C: Linux (Native)

```bash
sudo apt update && sudo apt install -y python3.12 python3-pip python3.12-venv git

git clone https://github.com/kova-security/kova.git
cd kova

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

# Install scanners
pip install bandit checkov nodejsscan
sudo snap install semgrep             # or: brew install semgrep

# Run tests
pytest tests/ -v

# Scan
kova scan /path/to/project --offline --format table
```

---

## Verify It Works — Test Walkthrough

### 1. Run the test suite

```bash
cd kova
pytest tests/ -v
# Expected: 191 passed
```

### 2. Scan the bundled vulnerable code

```bash
kova scan tests/fixtures/vulnerable_code --offline --format table
```

This scans sample Python files with intentional vulnerabilities (SQL injection, weak crypto, hardcoded secrets, insecure deserialization, path traversal).

### 3. Test with all output formats

```bash
mkdir -p /tmp/kova-test
kova scan tests/fixtures/vulnerable_code --offline \
  --format table,json,sarif,markdown,csv,html,yaml,junit \
  --output /tmp/kova-test/

ls -la /tmp/kova-test/
open /tmp/kova-test/kova-results.html    # macOS
```

### 4. Test .env file loading

```bash
echo 'KOVA_LLM_PROVIDER=ollama' > /tmp/test-env
echo 'KOVA_SEVERITY_THRESHOLD=high' >> /tmp/test-env

kova scan tests/fixtures/vulnerable_code --env-file /tmp/test-env --offline --format table
```

### 5. Test with a real project

```bash
mkdir -p /tmp/test-project

cat > /tmp/test-project/app.py << 'EOF'
from flask import Flask, request
import sqlite3, hashlib, pickle

app = Flask(__name__)
API_KEY = "sk-prod-1234567890abcdef"

@app.route("/user")
def get_user():
    name = request.args.get("name")
    conn = sqlite3.connect("app.db")
    return conn.execute("SELECT * FROM users WHERE name='" + name + "'").fetchall()

def hash_pw(pw):
    return hashlib.md5(pw.encode()).hexdigest()
EOF

kova scan /tmp/test-project --offline --no-triage --format table,json --output /tmp/test-output/

python3 -c "
import json
with open('/tmp/test-output/kova-results.json') as f:
    data = json.load(f)
print('Findings:', data['summary']['total'])
print('Compliance frameworks:', list(data.get('compliance',{}).get('frameworks',{}).keys()))
print('ATT&CK techniques:', data.get('attack_surface',{}).get('mitre_attack',{}).get('techniques_covered',0))
"
```

---

## Configuration

Configuration priority (highest wins):

1. **CLI arguments** — `--provider anthropic --severity high`
2. **Environment variables** — `KOVA_LLM_PROVIDER=anthropic`
3. **.env file** — auto-loaded from project root
4. **.kova.toml** — project-level config file
5. **~/.config/kova/config.toml** — user-level defaults
6. **Built-in defaults**

### .env File

```bash
cp .env.example .env
```

Key settings:

```bash
# ── LLM Provider ──────────────────────────────────────
ANTHROPIC_API_KEY=sk-ant-api03-...
KOVA_LLM_PROVIDER=anthropic
KOVA_LLM_MODEL=claude-sonnet-4-20250514

# ── Scan settings ─────────────────────────────────────
KOVA_SEVERITY_THRESHOLD=low
KOVA_FORMATS=table,sarif,json

# ── Cost controls ─────────────────────────────────────
KOVA_MAX_COST_PER_SCAN=1.00

# ── Offline mode ──────────────────────────────────────
# KOVA_LLM_OFFLINE=true

# ── DefectDojo (optional) ─────────────────────────────
# DEFECTDOJO_URL=https://dojo.example.com
# DEFECTDOJO_API_KEY=Token abc123...
# DEFECTDOJO_PRODUCT_ID=1
# DEFECTDOJO_ENGAGEMENT_ID=5
```

### .kova.toml File

```toml
severity_threshold = "medium"
formats = ["sarif", "table"]
exclude_paths = ["node_modules", ".git", "vendor", "dist", "build"]

[llm]
provider = "anthropic"
model = "claude-sonnet-4-20250514"
max_cost_per_scan = 1.00
cache_enabled = true

[policy]
block_on_critical = true
block_on_high = false
auto_fix_enabled = true

[policy.sla_days]
critical = 1
high = 7
medium = 30
low = 90
```

### Environment Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `ANTHROPIC_API_KEY` | Anthropic Claude API key | `sk-ant-api03-...` |
| `OPENAI_API_KEY` | OpenAI API key | `sk-...` |
| `GEMINI_API_KEY` | Google Gemini API key | `AIza...` |
| `AWS_ACCESS_KEY_ID` | AWS credentials (Bedrock) | `AKIA...` |
| `AWS_SECRET_ACCESS_KEY` | AWS secret (Bedrock) | |
| `AWS_DEFAULT_REGION` | AWS region (Bedrock) | `us-east-1` |
| `GOOGLE_APPLICATION_CREDENTIALS` | GCP service account (Vertex AI) | `/path/to/sa.json` |
| `AZURE_API_KEY` | Azure OpenAI API key | |
| `KOVA_LLM_PROVIDER` | LLM provider override | `openai` |
| `KOVA_LLM_MODEL` | LLM model override | `gpt-4o` |
| `KOVA_LLM_OFFLINE` | Disable cloud APIs | `true` |
| `KOVA_SEVERITY_THRESHOLD` | Minimum severity to report | `medium` |
| `KOVA_FORMATS` | Output formats | `sarif,json` |
| `KOVA_MAX_COST_PER_SCAN` | LLM cost budget (USD) | `0.50` |
| `KOVA_OUTPUT_DIR` | Output directory | `./reports` |
| `DEFECTDOJO_URL` | DefectDojo base URL | `https://dojo.example.com` |
| `DEFECTDOJO_API_KEY` | DefectDojo API v2 token | `Token abc...` |
| `DEFECTDOJO_PRODUCT_ID` | DefectDojo product ID | `1` |
| `DEFECTDOJO_ENGAGEMENT_ID` | DefectDojo engagement ID | `5` |

See `docs/configuration.md` for the complete reference.

---

## LLM Provider Setup

| Provider | Config Value | Default Model | API Key |
|----------|-------------|---------------|---------|
| Anthropic Claude | `anthropic` | `claude-sonnet-4-20250514` | `ANTHROPIC_API_KEY` |
| OpenAI ChatGPT | `openai` | `gpt-4o` | `OPENAI_API_KEY` |
| Google Gemini | `gemini` | `gemini-2.5-pro` | `GEMINI_API_KEY` |
| AWS Bedrock | `bedrock` | `anthropic.claude-3-sonnet-*` | AWS IAM |
| GCP Vertex AI | `vertex_ai` | `gemini-2.5-pro` | GCP Service Account |
| Azure OpenAI | `azure` | `gpt-4o` | `AZURE_API_KEY` |
| Ollama (local) | `ollama` | `deepseek-coder-v2` | None |

**Fallback chain:** primary → fallback → local Ollama → heuristic-only. See `docs/llm-configuration.md` for per-provider setup.

---

## Output Formats

```bash
kova scan . --format sarif,json,defectdojo --output ./reports/
```

| Format | Flag | Extension | Best For |
|--------|------|-----------|----------|
| Table | `table` | stdout | Local development |
| JSON | `json` | `.json` | APIs, dashboards (includes compliance, ATT&CK, EPSS, reachability, grouping) |
| SARIF | `sarif` | `.sarif.json` | GitHub Advanced Security, VS Code |
| CSV | `csv` | `.csv` | Spreadsheets |
| YAML | `yaml` | `.yaml` | GitOps workflows |
| Markdown | `markdown` | `.md` | PR comments (includes compliance, ATT&CK, OWASP tables) |
| JUnit XML | `junit` | `.junit.xml` | Jenkins, CI test reporting |
| HTML | `html` | `.html` | Stakeholder reports (interactive compliance dashboard) |
| GitHub | `github` | stdout | GitHub Actions inline annotations |
| DefectDojo | `defectdojo` | `.defectdojo.json` | Push to DefectDojo vulnerability management platform |

---

## How the Pipeline Works

```
╔═══════════════════════════════════════════════════════════════════════════╗
║                         KOVA PIPELINE                                    ║
╠═══════════════════════════════════════════════════════════════════════════╣
║                                                                           ║
║  ┌─────────────────────────────────────────────────────────────────┐      ║
║  │  PHASE 1: Language Detection                                    │      ║
║  │  Walk file tree → detect 30+ languages, ecosystems, IaC types  │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 2: Scanner Execution (parallel)                          │      ║
║  │                                                                 │      ║
║  │  SAST          SCA             Secrets        IaC              │      ║
║  │  ┌──────────┐  ┌────────────┐  ┌──────────┐  ┌─────────────┐  │      ║
║  │  │ Semgrep  │  │ Trivy      │  │ Gitleaks │  │ Checkov     │  │      ║
║  │  │ Bandit   │  │ Grype      │  │TruffleHog│  │ KICS        │  │      ║
║  │  │ Gosec    │  │ OSV-Scanner│  └──────────┘  └─────────────┘  │      ║
║  │  │ SpotBugs │  │ Syft       │                                 │      ║
║  │  │NodeJsScan│  └────────────┘                                 │      ║
║  │  └──────────┘                                                 │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 3: Deduplication                                         │      ║
║  │  Cross-scanner dedup by file + line + vulnerability type        │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 4: Agent Pipeline (sequential)                           │      ║
║  │                                                                 │      ║
║  │  Context Agent → Triage Agent → Fix Agent → Policy Agent       │      ║
║  │  (reachability)  (FP detection)  (patches)   (SLA, compliance) │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 5: Compliance & Threat Mapping                           │      ║
║  │  PCI-DSS · SOC 2 · NIST · CIS · HIPAA · ISO 27001              │      ║
║  │  MITRE ATT&CK techniques · OWASP Top 10 (2025)                 │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 6: Depth Analysis                                        │      ║
║  │  EPSS Scores · Call Graph Reachability                         │      ║
║  │  Secret Rotation Playbooks · Root Cause Grouping               │      ║
║  └───────────────────────────────┬─────────────────────────────────┘      ║
║                                  │                                        ║
║  ┌───────────────────────────────▼─────────────────────────────────┐      ║
║  │  PHASE 7: Output                                                │      ║
║  │  Table · JSON · SARIF · CSV · YAML · Markdown · JUnit          │      ║
║  │  HTML · GitHub Annotations · DefectDojo                        │      ║
║  └─────────────────────────────────────────────────────────────────┘      ║
╚═══════════════════════════════════════════════════════════════════════════╝
```

See `docs/architecture.md` for full architectural diagrams including the finding lifecycle, agent flow, and plugin system.

---

## Compliance Mapping

Every actionable finding is mapped to compliance control violations across 6 frameworks:

| Framework | Controls | Coverage |
|-----------|----------|----------|
| **PCI-DSS 4.0** | 13 controls | Secure coding (6.x), crypto (3.x, 4.x), credentials (8.x) |
| **SOC 2** | 7 controls | Access controls (CC6.x), operations (CC7.x), change mgmt (CC8.x) |
| **NIST 800-53** | 13 controls | Input validation (SI-10), flaw remediation (SI-2), crypto (SC-x) |
| **CIS Controls v8** | 10 controls | AppSec (16.x), vuln mgmt (7.x), data protection (3.x) |
| **HIPAA** | 6 controls | Access control, encryption, transmission security, password mgmt |
| **ISO 27001:2022** | 6 controls | Secure SDLC (A.8.25), secure coding (A.8.28), crypto (A.8.24) |

---

## Threat Intelligence

Each finding includes a threat profile with:

- **MITRE ATT&CK techniques** — which attack techniques this vulnerability enables (e.g., T1190 Exploit Public-Facing Application)
- **ATT&CK tactics** — which phases of an attack this maps to (Initial Access, Execution, Credential Access, etc.)
- **OWASP Top 10 (2025)** — which OWASP 2025 category applies (Injection, Cryptographic Failures, Software Supply Chain Failures, etc.)
- **Attack scenario** — a realistic paragraph describing how an attacker would exploit this specific vulnerability
- **Risk factors** — what's at stake (Data breach, Remote code execution, Account takeover, etc.)

---

## Depth Analysis Features

### EPSS Scores
Real-time exploit probability from FIRST.org for every CVE in SCA findings. "This CVE has a 47% chance of being exploited in the next 30 days" is more actionable than "CVSS 7.5".

### Call Graph Reachability
Builds function-level call graphs for Python, JS/TS, Go, Java, and Ruby. Detects HTTP handlers, main() functions, CLI commands, Lambda handlers as entry points. Proves whether vulnerable code is actually reachable — eliminating dead-code false positives.

### Secret Rotation Playbooks
When Gitleaks or TruffleHog finds a hardcoded secret, Kova detects the secret type (AWS key, GitHub token, Stripe key, database password, private key, etc.) and generates a step-by-step runbook with immediate containment, rotation commands, verification steps, and preventive measures.

### Root Cause Grouping
Clusters findings that share a common fix. "3 CVEs in django@3.2.0 → upgrade to 3.2.25" or "5 SQL injections using the same query builder → fix the builder". Shows remediation reduction percentage.

### SBOM (Software Bill of Materials)
Syft generates a complete package inventory for your codebase — every dependency, version, license, and ecosystem. Surfaces as INFO-level findings for visibility. Use together with Grype for vulnerability correlation against the full dependency graph.

---

## DefectDojo Integration

Kova can push findings directly to [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) — an open-source vulnerability management platform.

### Setup

```bash
# In your .env or environment:
DEFECTDOJO_URL=https://dojo.example.com
DEFECTDOJO_API_KEY=Token abc123...
DEFECTDOJO_PRODUCT_ID=1
DEFECTDOJO_ENGAGEMENT_ID=5    # Optional — creates a new engagement if omitted
```

### Usage

```bash
# Generate DefectDojo-compatible JSON and push to API:
kova scan . --format defectdojo

# Combine with other formats:
kova scan . --format sarif,json,defectdojo --output ./reports/
```

### What gets pushed

Every finding is mapped to DefectDojo's Generic Findings Import format including title, description, severity, file path, line number, CWE, CVE ID (for SCA), component name/version, and tags. False positives are marked accordingly. If `DEFECTDOJO_ENGAGEMENT_ID` is not set, a new CI/CD engagement is created automatically.

---

## CI/CD Integration

### GitHub Actions

```yaml
name: Security Scan
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  kova-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.12' }

      - name: Install Kova and scanners
        run: |
          pip install kova-security bandit checkov nodejsscan
          brew install semgrep gitleaks trivy grype

      - name: Run scan
        run: kova scan . --format sarif,json,table --severity medium --output ./reports/
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          DEFECTDOJO_URL: ${{ secrets.DEFECTDOJO_URL }}
          DEFECTDOJO_API_KEY: ${{ secrets.DEFECTDOJO_API_KEY }}
          DEFECTDOJO_PRODUCT_ID: ${{ vars.DEFECTDOJO_PRODUCT_ID }}

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: reports/kova-results.sarif.json }
```

### GitLab CI

```yaml
kova-scan:
  image: python:3.12
  script:
    - pip install kova-security bandit checkov
    - kova scan . --format sarif,json --severity medium --output ./reports/
  artifacts:
    reports:
      sast: reports/kova-results.sarif.json
    paths: [reports/]
```

See `examples/github-workflow.yml` and `examples/gitlab-ci.yml` for complete templates.

---

## CLI Reference

```
kova scan [PATH] [OPTIONS]

  -f, --format TEXT       Output formats (comma-separated)           [default: table]
  -o, --output TEXT       Output directory for file formats
  -s, --severity TEXT     Minimum severity: critical/high/medium/low  [default: low]
  -p, --provider TEXT     LLM provider override
  -m, --model TEXT        LLM model name override
  -e, --env-file PATH     Path to .env file
  --offline               Disable cloud LLM calls (heuristic only)
  --changed-only          Only scan git-changed files
  --no-triage             Skip LLM triage agent
  --no-fix                Skip fix generation agent
  -c, --config PATH       Path to .kova.toml
  -v, --verbose           Show detailed logging
  -q, --quiet             Minimal output
  --no-color              Disable terminal colors

kova providers          Show LLM providers and configuration
kova scanners           Show installed scanners and status
kova formats            Show available output formats
kova version            Show version

Exit codes: 0 = clean, 1 = findings above threshold, 2 = scan error, 130 = interrupted
```

---

## Plugin Development

Add new scanners or output formats by implementing a simple interface:

```python
from kova_scanners.base_scanner import ScannerPlugin, ScanOutput
from kova_core.models.finding import Finding, Location, ScanCategory, Severity

class MyScanner(ScannerPlugin):
    def name(self) -> str: return "my-scanner"
    def supported_languages(self) -> list[str]: return ["python"]
    def supported_categories(self) -> list[ScanCategory]: return [ScanCategory.SAST]
    def install_check(self): return self.check_binary("my-scanner-cli")

    async def scan(self, target, config, languages) -> ScanOutput:
        return await self.run_command(
            ["my-scanner-cli", "--json", target.path],
            timeout=config.timeout_seconds,
        )

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        import json
        results = json.loads(output.stdout)
        return [
            Finding(
                source_scanner=self.name(),
                source_rule=r["rule_id"],
                title=r["message"],
                type=r.get("cwe", ""),
                raw_severity=Severity.from_string(r["severity"]),
                category=ScanCategory.SAST,
                location=Location(file=r["file"], start_line=r["line"],
                                   end_line=r["line"], language="python"),
            )
            for r in results
        ]
```

Register in `pyproject.toml`:

```toml
[project.entry-points."kova.scanners"]
my-scanner = "my_package.plugin:MyScanner"
```

Publish to PyPI. Auto-discovered at startup. See `docs/writing-scanner-plugins.md` for the complete guide.

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `No security scanners installed` | `pip install bandit` or `brew install semgrep` |
| `All LLM providers failed` | Check key: `echo $ANTHROPIC_API_KEY` — or add `--offline` |
| Scanner timeout | Set `timeout_seconds = 600` in `.kova.toml` |
| `Budget exceeded` | Set `KOVA_MAX_COST_PER_SCAN=2.00` in `.env` |
| Docker `permission denied` | `docker run --rm --user $(id -u):$(id -g) -v ...` |
| Docker `cannot connect to daemon` | Open Docker Desktop and wait for startup |
| Slow Docker on macOS | Enable VirtioFS in Docker Desktop Settings → General |
| Docker build fails on Apple Silicon | `docker build --platform linux/amd64 -t kova:latest .` |
| `semgrep` conflicts with `click` | `brew install semgrep` (not `pip install semgrep`) |
| Import errors after install | Run `pip install -e .` then `chflags nohidden .venv/lib/python3.12/site-packages/*.pth` |
| Tests fail | Run `pip install -e ".[dev]"` |
| DefectDojo push fails | Check `DEFECTDOJO_URL` (no trailing slash), `DEFECTDOJO_API_KEY` format: `Token <key>` |
| Gosec finds nothing | Ensure `go` files exist and `gosec` is on PATH; check `kova scanners` |
| SpotBugs finds nothing | Ensure `mvn` or `gradle` is on PATH and project has `pom.xml`/`build.gradle` |
| Syft shows too many INFO findings | Filter with `--severity low` to hide SBOM inventory items |

---

## Contributing

```bash
git clone https://github.com/kova-security/kova.git
cd kova
python3 -m venv .venv && source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
pytest tests/ -v          # 191 tests
ruff check src/           # Lint
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide.

---

## License

Apache License 2.0. See [LICENSE](LICENSE).
