"""Kova CLI — AI-powered security scanning pipeline.

Usage:
    kova scan [PATH] [OPTIONS]
    kova providers              # List supported LLM providers
    kova scanners               # List available scanners
    kova formats                # List output formats
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.logging import RichHandler

app = typer.Typer(
    name="kova",
    help="Local AI and cloud configuration security scanner",
    no_args_is_help=True,
)
console = Console()


def setup_logging(verbose: bool = False, quiet: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_path=False, show_time=False)],
    )
    # Suppress noisy libraries
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("litellm").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


@app.command()
def scan(
    path: str = typer.Argument(".", help="Path to scan (directory or file)"),
    format: Optional[str] = typer.Option(None, "--format", "-f", help="Output formats (comma-separated): table,json,sarif,csv,yaml,markdown,junit,html,github,review,graph"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output directory for file formats"),
    severity: Optional[str] = typer.Option(None, "--severity", "--fail-on", "-s", help="Minimum severity threshold: critical,high,medium,low,info"),
    provider: Optional[str] = typer.Option(None, "--provider", "-p", help="LLM provider: anthropic,openai,gemini,bedrock,vertex_ai,ollama"),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="LLM model name"),
    offline: bool = typer.Option(False, "--offline", help="Require native local operation"),
    external: bool = typer.Option(False, "--external-scanners", help="Also run installed scanner plugins"),
    ai: bool = typer.Option(False, "--ai-triage", help="Enable LLM assistance for external results"),
    enrich: bool = typer.Option(False, "--enrich", help="Fetch EPSS for external results"),
    push: bool = typer.Option(False, "--push-defectdojo", help="Publish DefectDojo report"),
    policy_file: Optional[Path] = typer.Option(None,"--policy",help="Trusted organization controls and exceptions YAML"),
    baseline: Optional[Path] = typer.Option(None, "--baseline", help="Only block on new native findings"),
    write_baseline: Optional[Path] = typer.Option(None, "--write-baseline", help="Create a new native baseline without overwriting a file"),
    changed_only: bool = typer.Option(False, "--changed-only", help="Only scan changed files (requires git)"),
    no_triage: bool = typer.Option(False, "--no-triage", help="Skip LLM-based triage"),
    no_fix: bool = typer.Option(False, "--no-fix", help="Skip fix generation"),
    config_file: Optional[str] = typer.Option(None, "--config", "-c", help="Config file path"),
    env_file: Optional[str] = typer.Option(None, "--env-file", "-e", help="Path to .env file"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Minimal output"),
    no_color: bool = typer.Option(False, "--no-color", help="Disable colored output"),
) -> None:
    """Run a security scan on the target path."""
    setup_logging(verbose, quiet)

    from kova_core.config.loader import KovaConfig, load_config, LLMConfig, Severity as SevEnum
    from kova_core.orchestrator import Orchestrator
    from kova_formatters.base_formatter import OutputOptions

    # Build CLI overrides — only include values explicitly passed by the user
    # so that .env / config file values are not silently overridden by defaults
    overrides: dict = {
        "target": path,
        "changed_only": changed_only,
        "verbose": verbose,
        "quiet": quiet,
        "no_color": no_color,
    }
    if format is not None:
        overrides["formats"] = [f.strip() for f in format.split(",")]
    if severity is not None:
        overrides["severity_threshold"] = severity

    if provider:
        overrides.setdefault("llm", {})["provider"] = provider
    if model:
        overrides.setdefault("llm", {})["model"] = model
    if offline:
        overrides.setdefault("llm", {})["offline_mode"] = True
    if no_triage:
        overrides["enable_triage_agent"] = False
    if no_fix:
        overrides["enable_fix_agent"] = False
    if output:
        overrides["output_dir"] = output

    # Load config
    try:
        config = load_config(config_path=config_file, cli_overrides=overrides, env_file=env_file)
    except Exception as e:
        console.print(f"[red]Configuration error:[/red] {e}")
        raise typer.Exit(2)

    if severity is not None and SevEnum.from_string(severity) == SevEnum.UNKNOWN:
        raise typer.BadParameter("Unknown severity")
    if config.llm.offline_mode and any((external, ai, enrich, push)):
        raise typer.BadParameter("Offline mode conflicts with external or network options")
    if ((ai or enrich) and not external) or ((provider or model) and not ai):
        raise typer.BadParameter("Use --external-scanners with --ai-triage or --enrich")
    if push and "defectdojo" not in config.formats:
        raise typer.BadParameter("Select --format defectdojo for publishing")
    if baseline and write_baseline:
        raise typer.BadParameter("Choose either --baseline or --write-baseline")
    if external and (baseline or write_baseline):
        raise typer.BadParameter("Baselines require a native scan")
    if config.changed_only:
        raise typer.BadParameter("Incremental scans are not supported in this version")

    # Resolve target path
    target = Path(path).absolute()
    if target.is_symlink():
        raise typer.BadParameter("Use a non-symlink scan target")
    if not target.exists():
        console.print(f"[red]Target path not found:[/red] {path}")
        raise typer.Exit(2)

    # Show scan info
    if not quiet:
        console.print()
        console.print("[bold]🔒 Kova[/bold]", justify="center")
        console.print(f"Scanning: [cyan]{target}[/cyan]")
        console.print("Native + external scanners" if external else "Native scanner")
        if config.llm.offline_mode:
            console.print("[yellow]⚡ Offline mode[/yellow]")
        console.print()

    # Run scan
    policy = None
    if policy_file:
        from kova_core.org_policy import load
        try:
            policy = load(policy_file)
        except Exception:
            raise typer.BadParameter("Invalid organization policy. Check the YAML schema.") from None
    orchestrator = Orchestrator(config, external=external, ai=ai, enrich=enrich, push=push, policy=policy)

    try:
        result = asyncio.run(orchestrator.run(str(target)))
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted[/yellow]")
        raise typer.Exit(130)
    except Exception as e:
        console.print(f"\n[red]Scan failed:[/red] {e}")
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(2)

    if baseline:
        from kova_core.baseline import compare

        try:
            summary = compare(baseline, result)
        except (OSError, ValueError, RecursionError):
            result.errors.append("Cannot read baseline. Provide a valid Kova native baseline.")
        else:
            if not quiet:
                console.print("Baseline  " + "  ".join(f"{v} {k}" for k, v in summary.items()))

    # Print errors and warnings
    for warning in result.warnings:
        if not quiet:
            console.print(f"[yellow]⚠ {warning}[/yellow]")

    for error in result.errors:
        console.print(f"[red]✗ {error}[/red]")

    result.metadata.execution_errors = result.errors.copy()
    # ── Always persist all findings (with FP status) ──────────────────────
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(config.output_dir) if config.output_dir else Path("scanning_reports")
    out_dir.mkdir(parents=True, exist_ok=True)

    _save_all_findings_json(result, out_dir, timestamp, quiet)

    # ── Format and output results ──────────────────────────────────────────
    formats = config.formats
    options = OutputOptions(
        verbose=verbose,
        no_color=no_color,
    )

    previous_errors = len(result.errors)
    outputs = orchestrator.format_output(result, formats, options)
    for error in result.errors[previous_errors:]:
        console.print(error, markup=False)

    for fmt_name, content in outputs.items():
        formatter = orchestrator.plugin_loader.get_formatter(fmt_name)
        if not formatter:
            continue

        ext = formatter.file_extension()

        if config.output_dir:
            # output_dir is explicitly configured — save every format to a file
            save_ext = ext if ext else (".txt" if fmt_name == "table" else ".out")
            filename = f"kova-results_{timestamp}{save_ext}"
            out_path = out_dir / filename
            out_path.write_text(content)
            if not quiet:
                console.print(f"[green]✓[/green] Written: {out_path}")
            if fmt_name in {"table", "github"}:
                print(content)          # also echo to stdout for visibility
        elif ext is None or fmt_name == "table":
            # No output_dir — stream to stdout
            print(content)
        else:
            filename = f"kova-results_{timestamp}{ext}"
            out_path = out_dir / filename
            out_path.write_text(content)
            if not quiet:
                console.print(f"[green]✓[/green] Written: {out_path}")

    if write_baseline and not result.errors:
        from kova_core.baseline import write_baseline as save_baseline

        try:
            save_baseline(write_baseline, result)
        except (OSError, ValueError):
            console.print("Cannot create baseline. Choose a new file in a writable directory.")
            raise typer.Exit(2) from None
        if not quiet:
            console.print(f"Created baseline {write_baseline}", markup=False)

    # Exit code based on findings
    actionable = result.actionable_findings()
    threshold = SevEnum.from_string(severity) if severity is not None else config.severity_threshold
    blocking = result.findings_above_threshold(threshold)
    blocking_actionable = [
        f for f in blocking if f.is_actionable()
        and not (baseline and f.metadata.get("baseline_state") == "unchanged")
    ]

    if result.errors:
        raise typer.Exit(2)
    elif blocking_actionable:
        if not quiet:
            console.print(
                f"\n[red]✗ {len(blocking_actionable)} findings at or above "
                f"{threshold.value} severity[/red]"
            )
        raise typer.Exit(1)
    else:
        if not quiet:
            console.print(f"\n[green]✓ No blocking findings[/green]")


rules = typer.Typer(help="Inspect native security rules")
app.add_typer(rules, name="rules")


@rules.command("list")
def list_rules() -> None:
    from kova_core.native import RULES

    for rule, (title, level, _, _) in RULES.items():
        console.print(f"KOVA-{rule}  {level:8}  {title}")


@app.command()
def explain(rule: str) -> None:
    from kova_core.native import RULES

    key = rule.upper().removeprefix("KOVA-")
    if key not in RULES:
        raise typer.BadParameter("Unknown native rule")
    from kova_core.workloads import owasp_tags

    title, level, fix, control = RULES[key]
    console.print(f"KOVA-{key}  {level}  {title}\n{fix}\nNIST SP 800-53 Rev. 5 {control}")
    if tags := owasp_tags(key):
        console.print("OWASP " + ", ".join(tags))


@app.command()
def providers() -> None:
    """List supported LLM providers and their configuration."""
    from rich.table import Table

    table = Table(title="Supported LLM Providers", show_lines=True)
    table.add_column("Provider", style="cyan")
    table.add_column("Config Value", style="green")
    table.add_column("Default Model")
    table.add_column("API Key Env Var")
    table.add_column("Notes")

    data = [
        ("Anthropic Claude", "anthropic", "claude-sonnet-4-20250514", "ANTHROPIC_API_KEY", "Best code reasoning, recommended"),
        ("OpenAI ChatGPT", "openai", "gpt-4o", "OPENAI_API_KEY", "Strong general purpose"),
        ("Google Gemini", "gemini", "gemini-2.5-pro", "GEMINI_API_KEY", "Good multimodal support"),
        ("AWS Bedrock", "bedrock", "anthropic.claude-3-sonnet-*", "AWS_ACCESS_KEY_ID", "Uses AWS IAM auth"),
        ("GCP Vertex AI", "vertex_ai", "gemini-2.5-pro", "GOOGLE_APPLICATION_CREDENTIALS", "Uses GCP service account"),
        ("Azure OpenAI", "azure", "gpt-4o", "AZURE_API_KEY", "Requires deployment name"),
        ("Ollama (Local)", "ollama", "deepseek-coder-v2", "(none)", "Free, private, offline"),
    ]
    for row in data:
        table.add_row(*row)

    console.print(table)
    console.print("\n[dim]Configure via .kova.toml, env vars, or CLI flags.[/dim]")
    console.print("[dim]Example: kova scan . --external-scanners --ai-triage --provider gemini --model gemini-2.5-pro[/dim]\n")


@app.command()
def scanners() -> None:
    """List available security scanners."""
    from kova_core.plugin_loader import PluginLoader
    from rich.table import Table

    loader = PluginLoader()
    loader.discover()
    all_scanners = loader.get_scanners()

    table = Table(title="Available Scanners", show_lines=True)
    table.add_column("Name", style="cyan")
    table.add_column("Languages")
    table.add_column("Categories")
    table.add_column("Status")

    table.add_row("native", "Python, JS/TS, Go, Java, JSON, YAML, Markdown, HCL, Bicep", "AI, cloud", "built in")
    for name, scanner in sorted(all_scanners.items()):
        langs = ", ".join(scanner.supported_languages()[:5])
        if len(scanner.supported_languages()) > 5:
            langs += f" (+{len(scanner.supported_languages()) - 5} more)"
        cats = ", ".join(c.value for c in scanner.supported_categories())
        status = scanner.install_check()
        status_str = "[green]✓ installed[/green]" if status.value == "installed" else "[red]✗ not found[/red]"
        table.add_row(name, langs, cats, status_str)

    console.print(table)


@app.command()
def formats() -> None:
    """List available output formats."""
    from kova_core.plugin_loader import PluginLoader
    from rich.table import Table

    loader = PluginLoader()
    loader.discover()
    all_formatters = loader.get_formatters()

    table = Table(title="Available Output Formats", show_lines=True)
    table.add_column("Name", style="cyan")
    table.add_column("Extension")
    table.add_column("Streaming")

    for name, fmt in sorted(all_formatters.items()):
        ext = fmt.file_extension() or "(stdout)"
        streaming = "✓" if fmt.supports_streaming() else ""
        table.add_row(name, ext, streaming)

    console.print(table)
    console.print("\n[dim]Use multiple: kova scan . --format sarif,json,table[/dim]\n")


@app.command()
def version() -> None:
    """Show version information."""
    from kova_core.models.finding import ScanMetadata
    console.print(f"[bold]kova[/bold] v{ScanMetadata().tool_version}")


def _save_all_findings_json(result, out_dir: Path, timestamp: str, quiet: bool) -> None:
    """Always write a full findings JSON that includes every finding and its FP status.

    This file is written regardless of the requested output formats and serves
    as the authoritative record of what was found and how it was triaged.
    """
    import json

    findings_data = []
    for f in result.findings:
        is_fp = f.triage.is_false_positive if f.triage else False
        fp_reason = f.triage.fp_reason if f.triage else None
        findings_data.append({
            "id": f.id,
            "baseline_state": f.metadata.get("baseline_state"),
            "exception": f.metadata.get("exception"),
            "actionable": f.is_actionable(),
            "title": f.title,
            "scanner": f.source_scanner,
            "rule": f.source_rule,
            "severity": f.effective_severity.value,
            "raw_severity": f.raw_severity.value,
            "category": f.category.value,
            "file": f.location.file,
            "start_line": f.location.start_line,
            "end_line": f.location.end_line,
            "is_false_positive": is_fp,
            "fp_reason": fp_reason,
            "triage_confidence": f.triage.confidence if f.triage else None,
            "exploitability": f.triage.exploitability.value if f.triage else None,
            "triage_reasoning": f.triage.reasoning if f.triage else None,
        })

    payload = {
        "scan_timestamp": timestamp,
        "target": result.metadata.target_path,
        "execution_errors": result.errors,
        "baseline": result.metadata.baseline,
        "total_findings": len(findings_data),
        "true_positives": sum(1 for f in findings_data if not f["is_false_positive"]),
        "false_positives": sum(1 for f in findings_data if f["is_false_positive"]),
        "findings": findings_data,
    }

    out_path = out_dir / f"kova-all-findings_{timestamp}.json"
    out_path.write_text(json.dumps(payload, indent=2, default=str))
    if not quiet:
        console.print(f"[green]✓[/green] All findings saved: {out_path}")


if __name__ == "__main__":
    app()
