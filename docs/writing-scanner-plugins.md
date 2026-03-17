# Writing Kova Plugins

Kova uses Python `entry_points` for zero-config plugin discovery. Any package that declares the right entry point is automatically loaded at startup — no config files, no code changes to Kova itself.

## Scanner Plugin

### Minimal Example

```python
from kova_scanners.base_scanner import ScannerPlugin, ScanOutput
from kova_core.models.finding import Finding, Location, ScanCategory, Severity

class MyScanner(ScannerPlugin):
    def name(self) -> str:
        return "my-scanner"

    def supported_languages(self) -> list[str]:
        return ["python", "javascript"]  # or ["*"] for language-agnostic

    def supported_categories(self) -> list[ScanCategory]:
        return [ScanCategory.SAST]

    def install_check(self):
        return self.check_binary("my-scanner-cli")

    def priority(self) -> int:
        return 20  # lower = runs earlier

    async def scan(self, target, config, languages) -> ScanOutput:
        return await self.run_command(
            ["my-scanner-cli", "--json", target.path],
            timeout=config.timeout_seconds,
        )

    def parse_output(self, output: ScanOutput) -> list[Finding]:
        import json
        data = json.loads(output.stdout)
        return [
            Finding(
                source_scanner=self.name(),
                source_rule=item["rule"],
                title=item["message"],
                type=item.get("cwe", ""),        # "CWE-89" format
                raw_severity=Severity.from_string(item["severity"]),
                category=ScanCategory.SAST,
                location=Location(
                    file=item["file"],
                    start_line=item["line"],
                    end_line=item["line"],
                    language="python",
                    snippet=item.get("code", "")[:200],
                ),
            )
            for item in data.get("results", [])
        ]
```

### Scanner That Writes to a Temp File

Some scanners (KICS, SpotBugs, NodeJsScan) write results to a file rather than stdout. Use a `TemporaryDirectory`:

```python
import os
import tempfile

async def scan(self, target, config, languages) -> ScanOutput:
    with tempfile.TemporaryDirectory() as tmpdir:
        output_file = os.path.join(tmpdir, "results.json")
        cmd = ["my-scanner", "--output", output_file, target.path]
        out = await self.run_command(cmd, timeout=config.timeout_seconds)

        if os.path.exists(output_file):
            with open(output_file) as f:
                out.stdout = f.read()
        return out
```

### Scanner That Needs cwd Set

Some scanners (gosec, SpotBugs via Gradle) must run from the target directory:

```python
async def scan(self, target, config, languages) -> ScanOutput:
    cmd = ["gosec", "-fmt", "json", "-stdout", "-quiet", "./..."]
    return await self.run_command(cmd, cwd=target.path, timeout=config.timeout_seconds)
```

### Language-Agnostic SCA Scanner (with DependencyInfo)

```python
from kova_core.models.finding import Finding, Location, ScanCategory, Severity, DependencyInfo

def parse_output(self, output: ScanOutput) -> list[Finding]:
    import json
    data = json.loads(output.stdout)
    findings = []
    for match in data.get("matches", []):
        vuln = match["vulnerability"]
        artifact = match["artifact"]
        findings.append(Finding(
            source_scanner=self.name(),
            source_rule=vuln["id"],
            title=vuln.get("description", vuln["id"]),
            type="",   # SCA findings use CVE IDs, not CWE
            raw_severity=Severity.from_string(vuln.get("severity", "UNKNOWN")),
            category=ScanCategory.SCA,
            location=Location(file=artifact.get("locations", [{}])[0].get("path", ""), start_line=0),
            dependency=DependencyInfo(
                name=artifact["name"],
                version=artifact["version"],
                fixed_in=vuln.get("fix", {}).get("versions", [""])[0],
                cves=[vuln["id"]] if vuln["id"].startswith("CVE-") else [],
                ecosystem=artifact.get("type", ""),
            ),
        ))
    return findings
```

### Secrets Scanner (with severity based on verification)

```python
import json

def parse_output(self, output: ScanOutput) -> list[Finding]:
    findings = []
    for line in output.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)   # NDJSON format
        except json.JSONDecodeError:
            continue

        verified = item.get("Verified", False)
        severity = Severity.CRITICAL if verified else Severity.HIGH

        findings.append(Finding(
            source_scanner=self.name(),
            source_rule=item.get("DetectorName", ""),
            title=f"Secret: {item.get('DetectorName', 'unknown')}",
            type="CWE-798",
            raw_severity=severity,
            category=ScanCategory.SECRETS,
            location=Location(
                file=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", ""),
                start_line=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("line", 0),
            ),
        ))
    return findings
```

---

## Output Formatter Plugin

```python
from kova_formatters.base_formatter import OutputPlugin, OutputOptions
from kova_core.models.finding import Finding, ScanMetadata

class MyFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "myformat"

    def file_extension(self) -> str | None:
        return ".myformat.json"

    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        import json
        actionable = [f for f in findings if f.is_actionable()]
        if not options.include_false_positives:
            actionable = [f for f in actionable if not (f.triage and f.triage.is_false_positive)]
        return json.dumps({
            "total": len(actionable),
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.effective_severity.value,
                    "file": f.location.file,
                    "line": f.location.start_line,
                }
                for f in actionable
            ],
        }, indent=2)
```

### Formatter That Pushes to an External API

```python
import os
import logging
import httpx

logger = logging.getLogger(__name__)

class MyApiFormatter(OutputPlugin):
    def format_name(self) -> str:
        return "myapi"

    def file_extension(self) -> str | None:
        return ".myapi.json"

    def render(self, findings, metadata, options) -> str:
        import json
        payload = {"findings": [{"title": f.title} for f in findings]}
        content = json.dumps(payload, indent=2)
        self._push(content)
        return content

    def _push(self, content: str) -> None:
        url = os.getenv("MYAPI_URL", "")
        key = os.getenv("MYAPI_KEY", "")
        if not (url and key):
            return
        try:
            resp = httpx.post(url, headers={"Authorization": f"Bearer {key}"}, content=content, timeout=30)
            resp.raise_for_status()
            logger.info("Pushed findings to API")
        except Exception as e:
            logger.error(f"API push failed: {e}")
```

---

## Registration

Add to your package's `pyproject.toml`:

```toml
[project.entry-points."kova.scanners"]
my-scanner = "my_package.plugin:MyScanner"

[project.entry-points."kova.formatters"]
myformat = "my_package.formatter:MyFormatter"
```

Install in development mode:

```bash
pip install -e .
kova scanners   # → your scanner appears in the table
```

Publish to PyPI, and any Kova user can add your scanner with:

```bash
pip install my-kova-scanner
kova scan .   # → auto-discovered, runs alongside built-in scanners
```

---

## Best Practices

1. **Always implement `install_check()`** — use `self.check_binary("tool-name")` for CLI tools, or `shutil.which()` for build-tool-based scanners. Users see a clear "not installed" message instead of a cryptic error.

2. **Handle empty/error output gracefully** — check `if not output.stdout.strip(): return []`. Never raise in `parse_output()`.

3. **Map to CWE IDs** — set `type="CWE-89"` whenever possible. This enables cross-scanner deduplication, OWASP mapping, and compliance framework lookup. If the scanner doesn't report CWEs, build a lookup dict from rule IDs or titles.

4. **Use `self.run_command()`** — handles asyncio subprocess management, timeout enforcement, stderr capture, and return code logging.

5. **Truncate snippets** — keep `snippet=code[:200]` to avoid bloating the Finding model and downstream JSON.

6. **Set `priority()`** — lower numbers run first. Secrets scanners should be priority 5 (fast, high-value). Heavy build-tool scanners (SpotBugs) should be 30+.

7. **Gate on language** — check `if "python" not in languages: return ScanOutput()` early. Kova passes the detected languages list so scanners can skip irrelevant targets.

8. **Use `ScanCategory` correctly** — `SAST` for code analysis, `SCA` for dependencies, `SECRETS` for credential detection, `IAC` for infrastructure-as-code.

9. **Test with bundled fixtures** — `tests/fixtures/vulnerable_code/` has intentional vulnerabilities across multiple languages. Run `kova scan tests/fixtures/vulnerable_code --format table` after adding your scanner.

10. **DependencyInfo for SCA** — always populate `dependency=DependencyInfo(...)` for SCA findings. This enables EPSS scoring, upgrade suggestion, and the DefectDojo `component_name`/`component_version` fields.

---

## ScanCategory Reference

| Category | Constant | When to Use |
|----------|----------|-------------|
| Static Analysis | `ScanCategory.SAST` | Code pattern vulnerabilities |
| Software Composition | `ScanCategory.SCA` | Vulnerable dependencies/packages |
| Secrets | `ScanCategory.SECRETS` | API keys, tokens, passwords in code |
| Infrastructure | `ScanCategory.IAC` | Terraform, K8s, Docker misconfigs |

---

## Finding Model Quick Reference

```python
Finding(
    # Required
    source_scanner = "my-scanner",       # your scanner name()
    source_rule    = "rule-id",           # scanner's own rule/check ID
    title          = "SQL Injection",     # human-readable name
    raw_severity   = Severity.HIGH,       # CRITICAL/HIGH/MEDIUM/LOW/INFO/UNKNOWN
    category       = ScanCategory.SAST,  # SAST/SCA/SECRETS/IAC

    # Highly recommended
    type           = "CWE-89",            # CWE ID (enables compliance mapping)
    description    = "...",               # detailed description
    location       = Location(
        file       = "src/app.py",
        start_line = 42,
        end_line   = 42,
        language   = "python",
        snippet    = "query = f'SELECT * FROM users WHERE id={uid}'"[:200],
    ),

    # SCA only
    dependency     = DependencyInfo(
        name       = "requests",
        version    = "2.28.0",
        fixed_in   = "2.31.0",
        cves       = ["CVE-2023-32681"],
        ecosystem  = "pypi",
    ),

    # Optional
    metadata       = {"custom_key": "value"},   # pass-through dict
)
```
