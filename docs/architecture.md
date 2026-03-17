# Kova Architecture

## Pipeline Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           KOVA SECURITY PIPELINE                            │
└─────────────────────────────────────────────────────────────────────────────┘

  Source Code / Repo / Container Image
            │
            ▼
┌───────────────────────┐
│  Phase 1: Language    │  Detects 30+ languages, frameworks, IaC types,
│  Detection            │  package managers, and container ecosystems
└──────────┬────────────┘
           │
           ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Phase 2: Scanner Execution  (parallel, plugin-based)                     │
│                                                                           │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐           │
│  │  SAST   │ │   SCA   │ │Secrets  │ │   IaC   │ │  SBOM   │           │
│  ├─────────┤ ├─────────┤ ├─────────┤ ├─────────┤ ├─────────┤           │
│  │semgrep  │ │  grype  │ │gitleaks │ │  kics   │ │  syft   │           │
│  │ bandit  │ │  trivy  │ │trufflhog│ │checkov  │ │         │           │
│  │ gosec   │ │   osv   │ │         │ │         │ │         │           │
│  │spotbugs │ │         │ │         │ │         │ │         │           │
│  │njsscan  │ │         │ │         │ │         │ │         │           │
│  └─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘           │
│                                                                           │
│  13 scanners total — each normalizes output into unified Finding model    │
└──────────┬────────────────────────────────────────────────────────────────┘
           │
           ▼
┌───────────────────────┐
│  Phase 3:             │  Cross-scanner deduplication by file + line +
│  Deduplication        │  CWE. Highest severity wins. Provenance preserved.
└──────────┬────────────┘
           │
           ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Phase 4: Agent Pipeline  (LLM-powered enrichment)                        │
│                                                                           │
│   Finding ──► Context Agent ──► Triage Agent ──► Fix Agent ──► Policy     │
│               │                 │               │            Agent        │
│               │ • Is test code? │ • False pos?  │ • Patch?   │           │
│               │ • Reachable?    │ • Adj. sev?   │ • Strategy │ • Block?  │
│               │ • Data classes? │ • Confidence  │ • Explain  │ • SLA?    │
│               │ • Auto-gen?     │ • Reasoning   │ • Risk?    │ • Comply? │
└──────────┬────────────────────────────────────────────────────────────────┘
           │
           ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Phase 5: Compliance & Threat Mapping                                     │
│                                                                           │
│   ┌─────────────────┐    ┌──────────────────────────────────────────┐    │
│   │ OWASP Top 10    │    │ Compliance Frameworks                    │    │
│   │ 2025 Categories │    │ • NIST SP 800-53  • SOC 2 Type II        │    │
│   │ A01–A10         │    │ • CIS Controls    • ISO 27001             │    │
│   └─────────────────┘    │ • PCI DSS 4.0     • HIPAA                │    │
│                          └──────────────────────────────────────────┘    │
│                                                                           │
│   ┌─────────────────────────────────────────┐                            │
│   │ MITRE ATT&CK Enterprise Technique Map  │                            │
│   │ Tactics: Initial Access → Impact       │                            │
│   └─────────────────────────────────────────┘                            │
└──────────┬────────────────────────────────────────────────────────────────┘
           │
           ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Phase 6: Depth Analysis                                                  │
│                                                                           │
│  • EPSS Scoring    — FIRST.org API, CVE exploit probability               │
│  • Reachability    — Call graph BFS, marks unreachable code               │
│  • Secret Triage   — Type detection + rotation runbook generation         │
│  • Root Grouping   — Clusters findings by root cause, reduces noise       │
└──────────┬────────────────────────────────────────────────────────────────┘
           │
           ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Phase 7: Output Layer  (10 formats)                                      │
│                                                                           │
│  table  │ json  │ sarif  │ markdown  │ csv  │ html  │ yaml  │ junit      │
│  github │ defectdojo (+ API push)                                         │
└─────────────────────────────────────────────────────────────────────────-─┘
```

---

## Scanner Ecosystem

```
┌────────────────────────────────────────────────────────────────────────────┐
│                         13 SCANNER PLUGINS                                 │
├──────────┬─────────────────┬──────────────────┬────────────┬──────────────┤
│ Category │ Scanner         │ Languages         │ Priority   │ Output Fmt   │
├──────────┼─────────────────┼──────────────────┼────────────┼──────────────┤
│          │ semgrep         │ 30+ languages     │ 10         │ JSON         │
│          │ bandit          │ Python            │ 10         │ JSON         │
│  SAST    │ gosec           │ Go                │ 20         │ JSON         │
│          │ spotbugs        │ Java              │ 30         │ XML          │
│          │ nodejsscan      │ JS / TypeScript   │ 20         │ JSON         │
├──────────┼─────────────────┼──────────────────┼────────────┼──────────────┤
│          │ grype           │ All (any lang)    │ 15         │ JSON         │
│  SCA     │ trivy           │ All (containers)  │ 10         │ JSON         │
│          │ osv-scanner     │ All               │ 20         │ JSON         │
├──────────┼─────────────────┼──────────────────┼────────────┼──────────────┤
│ Secrets  │ gitleaks        │ Any               │ 5          │ JSON         │
│          │ trufflehog      │ Any (Git history) │ 5          │ NDJSON       │
├──────────┼─────────────────┼──────────────────┼────────────┼──────────────┤
│          │ kics            │ Terraform/K8s/    │ 25         │ JSON         │
│  IaC     │                 │ Docker/CF/Helm    │            │              │
│          │ checkov         │ Terraform/K8s/    │ 20         │ JSON         │
│          │                 │ CF/ARM/Ansible    │            │              │
├──────────┼─────────────────┼──────────────────┼────────────┼──────────────┤
│  SBOM    │ syft            │ All               │ 14         │ JSON         │
└──────────┴─────────────────┴──────────────────┴────────────┴──────────────┘

Priority = execution order. Lower runs first.
```

---

## Finding Schema (Unified Data Model)

Every scanner normalizes its raw output into this single `Finding` structure. Every agent enriches it. Every formatter reads from it.

```
Finding
├── Identity
│   ├── id                UUID, auto-generated
│   ├── source_scanner    "semgrep" | "bandit" | "grype" | ...
│   ├── source_rule       original rule/check ID from scanner
│   ├── title             human-readable finding name
│   ├── description       detailed description
│   └── type              CWE-XXX (maps to compliance/threat)
│
├── Severity
│   ├── raw_severity      scanner-reported: CRITICAL/HIGH/MEDIUM/LOW/INFO
│   ├── category          SAST | SCA | SECRETS | IAC
│   └── effective_severity → adjusted_severity if triage ran, else raw
│
├── Location
│   ├── file              relative or absolute file path
│   ├── start_line        line number (0 if unknown)
│   ├── end_line
│   ├── function          enclosing function/method name
│   ├── class_name        (Java/OOP scanners)
│   ├── language          detected file language
│   └── snippet           ≤200 chars of the vulnerable code
│
├── Dependency  (SCA/SBOM scanners only)
│   ├── name              package name
│   ├── version           installed version
│   ├── fixed_in          remediated version (if known)
│   ├── cves              list of CVE IDs
│   └── ecosystem         pypi | npm | maven | go | cargo | ...
│
├── Context Agent enrichment
│   ├── reachable         bool — is this code reachable from an entrypoint?
│   ├── is_test_code      bool — heuristic: path contains test/spec/mock
│   ├── is_generated      bool — auto-generated code (proto, migrations)
│   └── data_classes      list of sensitive data types nearby
│
├── Triage Agent enrichment
│   ├── is_false_positive bool
│   ├── adjusted_severity overrides raw_severity when set
│   ├── confidence        HIGH | MEDIUM | LOW
│   └── reasoning         LLM explanation
│
├── Fix Agent enrichment
│   ├── available         bool
│   ├── strategy          "patch" | "upgrade" | "config" | "rotate"
│   ├── patch             code diff (SAST) or version bump (SCA)
│   ├── explanation       why this fix works
│   └── breaking_risk     LOW | MEDIUM | HIGH
│
├── Policy Agent enrichment
│   ├── action            "block" | "warn" | "ignore"
│   ├── sla_deadline      ISO date (days from now based on severity)
│   └── compliance_refs   list of violated framework controls
│
├── Threat Profile
│   ├── owasp_categories  list of OwaspCategory objects (2025 edition)
│   ├── mitre_techniques  list of ATT&CK technique IDs
│   └── attack_scenario   narrative description
│
└── Metadata
    ├── epss_score        FIRST.org exploit probability 0.0–1.0
    ├── reachability_result full BFS traversal result
    ├── rotation_playbook  for secrets: step-by-step rotation guide
    └── raw_output        original scanner JSON for debugging
```

---

## Agent Pipeline Detail

```
              ┌─────────────────────────────────────────────────┐
              │              Agent Orchestrator                  │
              │  (src/kova_agents/orchestrator.py)               │
              └──────────────────────┬──────────────────────────┘
                                     │ processes findings in batches
                                     │
          ┌──────────────────────────▼──────────────────────────┐
          │                   Context Agent                      │
          │  Model: minimal (fast)   Fallback: heuristics        │
          ├──────────────────────────────────────────────────────┤
          │  Input:  Finding + surrounding code                  │
          │  Tasks:  • Classify test/generated/prod code         │
          │          • Check reachability from entrypoints       │
          │          • Identify sensitive data classes nearby    │
          │  Output: Finding.context populated                   │
          └──────────────────────────┬──────────────────────────┘
                                     │
          ┌──────────────────────────▼──────────────────────────┐
          │                   Triage Agent                       │
          │  Model: primary          Fallback: rule-based        │
          ├──────────────────────────────────────────────────────┤
          │  Input:  Finding + context                           │
          │  Tasks:  • Detect false positives (test env only,   │
          │            unreachable, sanitized, etc.)             │
          │          • Adjust severity based on context          │
          │          • Produce confidence + reasoning            │
          │  Output: Finding.triage populated                    │
          └──────────────────────────┬──────────────────────────┘
                                     │ (skips false positives)
          ┌──────────────────────────▼──────────────────────────┐
          │                    Fix Agent                         │
          │  Model: secondary (code generation)  Fallback: tmpl │
          ├──────────────────────────────────────────────────────┤
          │  Input:  Finding + triage + snippet                  │
          │  Tasks:  • Generate code patch (SAST)                │
          │          • Suggest version upgrade (SCA)             │
          │          • Produce rotation runbook (Secrets)        │
          │          • Assess breaking change risk               │
          │  Output: Finding.fix populated                       │
          └──────────────────────────┬──────────────────────────┘
                                     │
          ┌──────────────────────────▼──────────────────────────┐
          │                  Policy Agent                        │
          │  Model: none (rules engine)                          │
          ├──────────────────────────────────────────────────────┤
          │  Input:  Finding + config (severity_threshold,       │
          │          fail_on, sla_days)                          │
          │  Tasks:  • Enforce severity gates (block/warn/ignore)│
          │          • Calculate SLA deadline                    │
          │          • Map to compliance framework controls      │
          │  Output: Finding.policy populated; exit code set     │
          └─────────────────────────────────────────────────────┘
```

---

## Plugin System

Kova uses Python `entry_points` for zero-configuration discovery of scanners and formatters. Installing any package that declares the right entry point automatically makes it available.

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Plugin Discovery Flow                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│   pyproject.toml                                                    │
│   ─────────────                                                     │
│   [project.entry-points."kova.scanners"]                           │
│   my-scanner = "my_package.plugin:MyScanner"                       │
│                          │                                          │
│                          ▼                                          │
│   pip install my-kova-scanner                                      │
│                          │                                          │
│                          ▼                                          │
│   kova startup → importlib.metadata.entry_points()                 │
│                          │                                          │
│                          ▼                                          │
│   ScannerRegistry.discover() → loads + validates all plugins        │
│                          │                                          │
│                          ▼                                          │
│   kova scanners  ──── shows your plugin in the table               │
│   kova scan .    ──── your scanner runs automatically              │
│                                                                     │
│   No config files. No code changes. Just install + scan.           │
└─────────────────────────────────────────────────────────────────────┘

Entry point groups:
  kova.scanners    → ScannerPlugin subclasses
  kova.formatters  → OutputPlugin subclasses
```

---

## Output Layer

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        10 OUTPUT FORMATTERS                             │
├───────────────┬─────────────────────────────────────────────────────────┤
│ Formatter     │ Use Case                                                │
├───────────────┼─────────────────────────────────────────────────────────┤
│ table         │ Human-readable terminal output with Rich                │
│ json          │ Full enriched data — all agents, compliance, ATT&CK     │
│ sarif         │ IDE integration (VS Code, GitHub Code Scanning)         │
│ markdown      │ PR comments, Confluence pages, Notion                   │
│ csv           │ Spreadsheet analysis, Excel, Jira bulk import           │
│ html          │ Self-contained report for stakeholder sharing           │
│ yaml          │ Config-friendly, GitOps pipelines                       │
│ junit         │ CI test result integration (Jenkins, CircleCI)          │
│ github        │ GitHub Actions annotation format                        │
│ defectdojo    │ Direct API push to DefectDojo engagement                │
└───────────────┴─────────────────────────────────────────────────────────┘

Output file naming (scanning_reports/ folder):
  kova-results_20240317_143022.json
  kova-results_20240317_143022.sarif
  kova-results_20240317_143022.html
  ...
```

---

## Depth Analysis Modules

```
src/kova_core/analysis/
├── epss.py              FIRST.org EPSS API
│                        • Fetches exploit probability for each CVE
│                        • Score 0.0–1.0 (higher = more likely exploited)
│                        • Cached per session
│
├── reachability.py      Call Graph Analysis
│                        • Builds function call graph from AST
│                        • BFS from defined entrypoints (main, API handlers)
│                        • Marks findings as reachable / not reachable
│                        • Reduces noise from dead code
│
├── secret_playbooks.py  Secret Rotation Runbooks
│                        • Detects secret type (AWS key, GH token, DB pass, ...)
│                        • Generates step-by-step rotation instructions
│                        • Links to provider revocation pages
│
└── grouping.py          Root Cause Clustering
                         • Groups findings sharing a common fix
                         • Example: 12 SQL injection findings →
                           1 root cause: "use parameterized queries"
                         • Reports remediation reduction %
```

---

## Compliance & Threat Mapping

```
CWE ID  ──►  OWASP Top 10 (2025)          ──►  Framework Controls
────────     ──────────────────             ──────────────────────
CWE-89       A05: Injection                 NIST SI-10, PCI 6.3.3
CWE-79       A05: Injection                 NIST SI-10, SOC2 CC6.1
CWE-798      A07: Identification & Auth     NIST IA-5, PCI 8.6.1
CWE-22       A01: Broken Access Control     NIST AC-3, ISO A.9.4.1
CWE-327      A04: Insecure Design           NIST SC-8, NIST SC-28
CWE-502      A08: Software & Data Integrity NIST SI-7, SOC2 CC7.2
CVE-*        A03: Vulnerable Components     NIST SI-2, PCI 6.3.3
...

OWASP Category  ──►  MITRE ATT&CK Technique
────────────────     ───────────────────────
A05 (Injection)      T1190 Exploit Public-Facing App
                     T1059 Command and Scripting Interpreter
A07 (Auth)           T1078 Valid Accounts
                     T1556 Modify Authentication Process
A03 (Deps)           T1195 Supply Chain Compromise
A04 (Crypto)         T1040 Network Sniffing
...
```
