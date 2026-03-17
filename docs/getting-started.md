# Getting Started with Kova

This guide walks you through installing Kova, setting up scanners, running your first scan, and understanding the output.

## Prerequisites

| Requirement | Version | Check Command |
|-------------|---------|---------------|
| Python | 3.11+ | `python3 --version` |
| pip | Any | `pip3 --version` |
| Git | Any | `git --version` |

## Step 1: Install Kova

```bash
git clone https://github.com/kova-security/kova.git
cd kova
pip3 install -e ".[dev]"
```

On Linux, add `--break-system-packages` if pip complains about externally managed environments.

Verify:
```bash
kova version       # → kova v0.1.0
kova scanners      # → table of installed scanners
```

> **macOS note (Python 3.12 via Homebrew):** If you see `ModuleNotFoundError: No module named 'kova_core'`, run:
> ```bash
> chflags nohidden .venv/lib/python3.12/site-packages/*.pth
> ```
> This clears a macOS hidden-file flag that causes Python to skip `.pth` files. Re-run after any `pip install`.

## Step 2: Install Scanners

Kova orchestrates external scanners — install only the ones you need.

### Minimum (fastest to get started)

```bash
pip3 install bandit            # Python SAST
```

### By Category

#### SAST — Static Analysis

```bash
pip3 install semgrep           # 30+ languages (recommended)
pip3 install bandit            # Python
pip3 install nodejsscan        # JavaScript / TypeScript
brew install gosec             # Go  (or: go install github.com/securego/gosec/v2/cmd/gosec@latest)
# SpotBugs — Java (via Maven or Gradle, no separate install):
# Add spotbugs-maven-plugin to pom.xml, then kova will invoke mvn spotbugs:check
```

#### SCA — Dependency Vulnerabilities

```bash
brew install grype             # Anchore Grype — language-agnostic CVE scanner
brew install trivy             # Aqua Trivy — dependencies + containers
brew install osv-scanner       # Google OSV — all ecosystems
```

#### Secrets Detection

```bash
brew install gitleaks          # Git history + filesystem secrets
brew install trufflehog        # Deep git history, entropy-based detection
# or: docker run --rm -it trufflesecurity/trufflehog:latest
```

#### IaC — Infrastructure as Code

```bash
pip3 install checkov           # Terraform, K8s, Docker, ARM, Ansible
brew install kics              # Checkmarx KICS — Terraform, K8s, CloudFormation, Helm
# or: docker pull checkmarx/kics:latest
```

#### SBOM — Software Bill of Materials

```bash
brew install syft              # Anchore Syft — generates SBOM inventory
```

### Verify All Scanners

```bash
kova scanners
```

Output shows each scanner, its install status, version (if detectable), and supported categories.

## Step 3: Configure Your LLM (Optional)

The agent pipeline (triage, fix suggestions, context analysis) requires an LLM API key. Kova works without one in offline mode — agents fall back to heuristics.

```bash
cp .env.example .env
```

Edit `.env` and set your provider key. See [LLM Configuration](llm-configuration.md) for all supported providers (OpenAI, Anthropic, Gemini, Azure, Ollama, etc.).

For offline mode (no API key required):

```bash
echo "KOVA_LLM_OFFLINE=true" >> .env
```

## Step 4: Run Your First Scan

```bash
# Scan the bundled vulnerable test fixtures
kova scan tests/fixtures/vulnerable_code --offline --format table
```

This shows:
- Findings table with severity (adjusted by triage), category, CWE, OWASP mapping, and fix availability
- Compliance posture across 6 frameworks (NIST, PCI, SOC 2, ISO, CIS, HIPAA)
- MITRE ATT&CK technique coverage
- OWASP Top 10 (2025) category breakdown
- Root cause analysis with remediation reduction estimate

## Step 5: Scan with Multiple Output Formats

```bash
kova scan tests/fixtures/vulnerable_code --offline \
  --format table,json,sarif,markdown,html

ls scanning_reports/
# kova-results_20240317_143022.json
# kova-results_20240317_143022.sarif
# kova-results_20240317_143022.html
# kova-results_20240317_143022.md

open scanning_reports/kova-results_*.html   # macOS
```

Reports are saved to `scanning_reports/` with a timestamp suffix by default. Set `--output /path/to/dir` to change the location.

## Step 6: Scan a Real Project

```bash
kova scan /path/to/your/project --format table,json,sarif
```

To block CI on high+ severity findings:

```bash
kova scan . --severity high --fail-on block
echo "Exit code: $?"   # non-zero if blocking findings found
```

## Step 7: Explore the JSON Output

The JSON output contains the richest data — every enrichment from all pipeline phases:

```bash
python3 - << 'EOF'
import json, glob
f = sorted(glob.glob("scanning_reports/*.json"))[-1]
d = json.load(open(f))
print("Total findings :", d["summary"]["total"])
print("Critical        :", d["summary"]["by_severity"].get("critical", 0))
print("High            :", d["summary"]["by_severity"].get("high", 0))
print("False positives :", d["summary"].get("false_positives", 0))
print("Fix available   :", d["summary"].get("with_fix", 0))
print("OWASP categories:", list(d.get("compliance", {}).get("owasp_2025", {}).keys()))
print("ATT&CK techniques:", d.get("attack_surface", {}).get("mitre_attack", {}).get("techniques_covered", 0))
print("Root cause groups:", d.get("depth_analysis", {}).get("vulnerability_groups", {}).get("total_groups", 0))
EOF
```

## Step 8: Integrate with DefectDojo (Optional)

Push results directly to a DefectDojo instance:

```bash
export DEFECTDOJO_URL="https://dojo.example.com"
export DEFECTDOJO_API_KEY="your-api-token"
export DEFECTDOJO_PRODUCT_ID="42"

kova scan . --format defectdojo
```

Kova will create a new engagement, then import all findings via the Generic Findings Import API. Provide `DEFECTDOJO_ENGAGEMENT_ID` to import into an existing engagement.

## Understanding the Output

### Findings Table

Each row is one vulnerability:

| Column | Meaning |
|--------|---------|
| Severity | Adjusted by Triage Agent (CRITICAL / HIGH / MEDIUM / LOW / INFO) |
| Category | SAST / SCA / SECRETS / IAC |
| Title | Finding name from scanner |
| File:Line | Source location |
| CWE | Common Weakness Enumeration ID |
| OWASP | 2025 category (A01–A10) |
| Fix | ✓ if Fix Agent generated a patch or upgrade |
| Action | block / warn / ignore (from Policy Agent) |

### Compliance Posture

Per-framework score (% of controls passing). Below 70% is flagged. Controls listed by ID (e.g., NIST SI-10, PCI 6.3.3).

### OWASP Top 10 (2025)

How your findings map to OWASP categories. Kova uses the 2025 edition — category positions shifted from 2021 (e.g., Injection is now A05, Supply Chain is A03).

### MITRE ATT&CK

ATT&CK techniques that could exploit your findings, organized by tactic (Initial Access → Execution → Impact).

### Root Cause Analysis

Groups findings that share the same underlying fix. Example: 8 SQL injection findings across different files → 1 root cause group → fix once (parameterized queries), resolve 8 findings.

### EPSS Scores (SCA)

For CVE-based findings, shows the FIRST.org EPSS exploit probability. A score of 0.85 means 85% of similar CVEs are actively exploited within 30 days.

## Running the Test Suite

```bash
pytest tests/ -v
```

All tests should pass. This validates the full pipeline including agent logic, parser correctness, compliance mapping, and output formatters.

## Next Steps

- [Configuration Reference](configuration.md) — every config option explained
- [LLM Configuration](llm-configuration.md) — setup for OpenAI, Anthropic, Gemini, Ollama, etc.
- [Writing Plugins](writing-scanner-plugins.md) — add custom scanners or output formats
- [Architecture](architecture.md) — how the pipeline works internally
