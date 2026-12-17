"""Rich terminal table output formatter."""

from kova_core.models.finding import Finding, ScanMetadata, Severity
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

SEVERITY_COLORS = {
    "critical": "bold red", "high": "red", "medium": "yellow",
    "low": "cyan", "info": "dim", "unknown": "dim",
}


def _short_rule_id(source_rule: str) -> str:
    """Return a compact rule identifier for display.

    Semgrep rules use long dotted paths like
    ``python.lang.security.audit.sqli``; we keep only the last two
    segments.  CVE/GHSA/short IDs are returned unchanged.
    """
    if not source_rule:
        return ""
    if "." in source_rule and not any(
        source_rule.upper().startswith(p) for p in ("CVE-", "GHSA-", "CKV_")
    ):
        parts = source_rule.split(".")
        return ".".join(parts[-2:]) if len(parts) > 2 else source_rule
    return source_rule


def _format_title(f: Finding):
    """Return a Rich Text object: dim rule-ID on line 1, readable title on line 2.

    Titles from scanners are often raw sentences grabbed from rule
    descriptions.  This helper:
    - Strips leading/trailing whitespace
    - Truncates at the nearest word boundary ≤ 60 chars (adds "…")
    - Prepends a muted rule-ID badge so findings are easy to look up
    """
    from rich.text import Text

    rule_short = _short_rule_id(f.source_rule)

    title = f.title.strip()
    max_len = 60
    if len(title) > max_len:
        truncated = title[:max_len].rsplit(" ", 1)[0].rstrip(".,;:")
        title = truncated + "…"

    text = Text()
    if rule_short:
        text.append(f"{rule_short}\n", style="dim italic")
    text.append(title)
    return text

class TableFormatter(OutputPlugin):
    def format_name(self) -> str: return "table"
    def file_extension(self) -> str | None: return None
    def supports_streaming(self) -> bool: return True

    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        try:
            from rich.console import Console
            from rich.table import Table
            from rich.text import Text
            import io

            buf = io.StringIO()
            console = Console(file=buf, force_terminal=not options.no_color, width=180)

            actionable = [f for f in findings if f.is_actionable()]
            false_pos = [f for f in findings if f.triage and f.triage.is_false_positive]

            # Summary
            console.print()
            console.print(f"[bold]Kova Scan Results[/bold]", justify="center")
            console.print(f"Target: {metadata.target_path} | Languages: {', '.join(metadata.languages_detected)}", justify="center")
            console.print(f"Scanners: {', '.join(metadata.scanners_used)} | Duration: {metadata.duration_ms}ms", justify="center")
            console.print()

            # Severity summary
            sev_counts = {}
            for f in actionable:
                s = f.effective_severity.value
                sev_counts[s] = sev_counts.get(s, 0) + 1

            summary_parts = []
            for sev in ["critical", "high", "medium", "low", "info"]:
                count = sev_counts.get(sev, 0)
                if count > 0:
                    color = SEVERITY_COLORS.get(sev, "white")
                    summary_parts.append(f"[{color}]{sev.upper()}: {count}[/{color}]")
            if summary_parts:
                console.print(" | ".join(summary_parts), justify="center")
            console.print(f"Total: {len(actionable)} actionable | {len(false_pos)} false positives filtered", justify="center")
            console.print()

            if metadata.execution_errors:
                console.print("[red]Incomplete scan. Review execution errors.[/red]", justify="center")
                if not actionable:
                    return buf.getvalue()
            if not actionable:
                console.print("[green]✓ No actionable security findings![/green]", justify="center")
                console.print()
                return buf.getvalue()

            # Findings table
            table = Table(show_header=True, header_style="bold", expand=True, show_lines=True)
            table.add_column("#", style="dim", width=4)
            if metadata.baseline:
                table.add_column("Baseline", width=10)
            table.add_column("Severity", width=10)
            table.add_column("Category", width=8)
            table.add_column("Title", min_width=32)
            table.add_column("File", min_width=18)
            table.add_column("Line", width=6)
            table.add_column("Compliance", min_width=20)
            table.add_column("Fix", width=5)
            table.add_column("Action", width=8)

            for i, f in enumerate(sorted(actionable, key=lambda x: x.effective_severity.numeric(), reverse=True), 1):
                sev = f.effective_severity.value
                color = SEVERITY_COLORS.get(sev, "white")
                fix_status = "✓" if f.fix and f.fix.available else "✗"
                action = f.policy.action.value if f.policy else "warn"

                # Compliance refs
                compliance_refs = ""
                if f.policy and f.policy.compliance:
                    refs = f.policy.compliance[:3]  # Show top 3
                    compliance_refs = ", ".join(refs)
                    if len(f.policy.compliance) > 3:
                        compliance_refs += f" (+{len(f.policy.compliance) - 3})"

                table.add_row(
                    str(i),
                    *([f.metadata.get("baseline_state", "")] if metadata.baseline else []),
                    Text(sev.upper(), style=color),
                    f.category.value.upper(),
                    _format_title(f),
                    Text(f.location.file),
                    str(f.location.start_line),
                    compliance_refs,
                    fix_status,
                    action,
                )

            console.print(table)

            # Compliance posture summary
            comp = options.compliance_summary
            if comp and comp.get("frameworks"):
                console.print()
                console.print("[bold]Compliance Posture[/bold]", justify="center")
                console.print()

                ctable = Table(show_header=True, header_style="bold", expand=False, show_lines=True)
                ctable.add_column("Framework", min_width=16)
                ctable.add_column("Score", width=8, justify="center")
                ctable.add_column("Violations", width=12, justify="center")
                ctable.add_column("Controls Affected", min_width=30)

                for fw_name, fw_data in sorted(comp["frameworks"].items()):
                    if not fw_data.get("controls_violated"):
                        continue
                    score = fw_data.get("compliance_score", 100.0)
                    score_color = "green" if score >= 90 else "yellow" if score >= 70 else "red"
                    score_str = f"[{score_color}]{score:.0f}%[/{score_color}]"
                    violations = fw_data.get("violation_count", 0)
                    controls = [c["id"] for c in fw_data.get("controls_violated", [])]
                    controls_str = ", ".join(controls[:5])
                    if len(controls) > 5:
                        controls_str += f" (+{len(controls) - 5})"
                    ctable.add_row(fw_name, score_str, str(violations), controls_str)

                console.print(ctable)

            # Threat intelligence summary
            atk = options.attack_surface
            if atk and atk.get("mitre_attack", {}).get("techniques"):
                console.print()
                console.print("[bold]MITRE ATT&CK Coverage[/bold]", justify="center")
                console.print()

                ttable = Table(show_header=True, header_style="bold", expand=False, show_lines=True)
                ttable.add_column("Technique", min_width=12)
                ttable.add_column("Name", min_width=25)
                ttable.add_column("Tactics", min_width=20)
                ttable.add_column("Findings", width=10, justify="center")

                for tid, tdata in list(atk["mitre_attack"]["techniques"].items())[:8]:
                    ttable.add_row(
                        tid,
                        tdata["name"][:35],
                        ", ".join(tdata["tactics"][:2]),
                        str(tdata["finding_count"]),
                    )

                console.print(ttable)

            if atk and atk.get("owasp_top_10"):
                console.print()
                console.print("[bold]OWASP Top 10 (2025)[/bold]", justify="center")
                console.print()

                otable = Table(show_header=True, header_style="bold", expand=False, show_lines=True)
                otable.add_column("Category", min_width=35)
                otable.add_column("Findings", width=10, justify="center")

                for cat, count in atk["owasp_top_10"].items():
                    otable.add_row(cat, str(count))

                console.print(otable)

            # Vulnerability grouping
            depth = options.depth_analysis
            if depth and depth.get("vulnerability_groups", {}).get("groups"):
                vg = depth["vulnerability_groups"]
                console.print()
                console.print(
                    f"[bold]Root Cause Analysis[/bold] — {vg['total_groups']} root causes, "
                    f"{vg['reduction_percentage']:.0f}% remediation reduction",
                    justify="center",
                )
                console.print()

                gtable = Table(show_header=True, header_style="bold", expand=True, show_lines=True)
                gtable.add_column("Root Cause", min_width=30)
                gtable.add_column("Findings", width=10, justify="center")
                gtable.add_column("Severity", width=10)
                gtable.add_column("Fix Strategy", min_width=30)

                for g in vg["groups"][:8]:
                    sev_color = SEVERITY_COLORS.get(g["max_severity"], "white")
                    gtable.add_row(
                        g["root_cause"][:50],
                        str(g["finding_count"]),
                        Text(g["max_severity"].upper(), style=sev_color),
                        g["fix_once_description"][:50],
                    )

                console.print(gtable)

            # EPSS highlights
            if depth and depth.get("epss_scores"):
                high_epss = {cve: s for cve, s in depth["epss_scores"].items()
                           if s.get("epss_score", 0) >= 0.1}
                if high_epss:
                    console.print()
                    console.print("[bold]⚡ High Exploitation Probability (EPSS)[/bold]", justify="center")
                    console.print()

                    etable = Table(show_header=True, header_style="bold", expand=False, show_lines=True)
                    etable.add_column("CVE", min_width=18)
                    etable.add_column("EPSS Score", width=12, justify="center")
                    etable.add_column("Percentile", width=12, justify="center")
                    etable.add_column("Risk", min_width=25)

                    for cve, score in sorted(high_epss.items(), key=lambda x: x[1].get("epss_score", 0), reverse=True)[:5]:
                        epss = score.get("epss_score", 0)
                        epss_color = "bold red" if epss >= 0.5 else "red" if epss >= 0.2 else "yellow"
                        etable.add_row(
                            cve,
                            Text(score.get("probability_30d", ""), style=epss_color),
                            f"Top {(1 - score.get('percentile', 0)) * 100:.0f}%",
                            score.get("risk_label", ""),
                        )

                    console.print(etable)

            console.print()
            return buf.getvalue()

        except ImportError:
            return self._plain_render(findings, metadata, options)

    def _plain_render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        lines = [f"\nKova Scan: {metadata.target_path}", f"{'='*60}"]
        actionable = [f for f in findings if f.is_actionable()]
        for i, f in enumerate(actionable, 1):
            rule = _short_rule_id(f.source_rule)
            rule_prefix = f"[{rule}] " if rule else ""
            title = f.title.strip()
            lines.append(f"{i}. [{f.effective_severity.value.upper()}] {rule_prefix}{title}")
            lines.append(f"   File: {f.location.file}:{f.location.start_line}")
            lines.append(f"   Scanner: {f.source_scanner} | Rule: {f.source_rule}")
            if f.policy and f.policy.compliance:
                lines.append(f"   Compliance: {', '.join(f.policy.compliance[:5])}")
            if f.fix and f.fix.available:
                lines.append(f"   Fix: {f.fix.explanation[:80]}")
            lines.append("")
        lines.append(f"Total: {len(actionable)} actionable findings\n")
        return "\n".join(lines)
