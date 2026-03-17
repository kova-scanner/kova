"""Markdown output formatter for PR summaries and reports."""
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪", "unknown": "⚪"}

class MarkdownFormatter(OutputPlugin):
    def format_name(self) -> str: return "markdown"
    def file_extension(self) -> str: return ".md"
    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        actionable = [f for f in findings if f.is_actionable()]
        fp_count = sum(1 for f in findings if f.triage and f.triage.is_false_positive)
        fix_count = sum(1 for f in actionable if f.fix and f.fix.available)

        lines = ["# 🔒 Kova Scan Results\n"]
        lines.append(f"**Target:** `{metadata.target_path}` | **Languages:** {', '.join(metadata.languages_detected)}")
        lines.append(f"**Scanners:** {', '.join(metadata.scanners_used)} | **Duration:** {metadata.duration_ms}ms\n")

        # Summary
        sev_counts = {}
        for f in actionable:
            s = f.effective_severity.value
            sev_counts[s] = sev_counts.get(s, 0) + 1

        lines.append("## Summary\n")
        lines.append(f"| Metric | Count |")
        lines.append(f"|--------|-------|")
        lines.append(f"| Total Findings | {len(findings)} |")
        lines.append(f"| Actionable | {len(actionable)} |")
        lines.append(f"| False Positives | {fp_count} |")
        lines.append(f"| Fixes Available | {fix_count} |")
        for sev in ["critical", "high", "medium", "low"]:
            if sev in sev_counts:
                lines.append(f"| {SEVERITY_EMOJI.get(sev, '')} {sev.capitalize()} | {sev_counts[sev]} |")
        lines.append("")

        if not actionable:
            lines.append("✅ **No actionable security findings!**\n")
            return "\n".join(lines)

        lines.append("## Findings\n")
        lines.append("| # | Severity | Title | File | Line | Compliance | Fix |")
        lines.append("|---|----------|-------|------|------|------------|-----|")
        for i, f in enumerate(sorted(actionable, key=lambda x: x.effective_severity.numeric(), reverse=True), 1):
            emoji = SEVERITY_EMOJI.get(f.effective_severity.value, "⚪")
            fix = "✅" if f.fix and f.fix.available else "❌"
            comp_refs = ""
            if f.policy and f.policy.compliance:
                comp_refs = ", ".join(f.policy.compliance[:2])
                if len(f.policy.compliance) > 2:
                    comp_refs += f" (+{len(f.policy.compliance) - 2})"
            lines.append(f"| {i} | {emoji} {f.effective_severity.value.upper()} | {f.title[:50]} | `{f.location.file}` | {f.location.start_line} | {comp_refs} | {fix} |")
        lines.append("")

        # Compliance posture section
        comp = options.compliance_summary
        if comp and comp.get("frameworks"):
            has_violations = any(
                fw.get("controls_violated") for fw in comp["frameworks"].values()
            )
            if has_violations:
                lines.append("## Compliance Impact\n")
                lines.append("| Framework | Score | Violations | Controls Affected |")
                lines.append("|-----------|-------|------------|-------------------|")
                for fw_name, fw_data in sorted(comp["frameworks"].items()):
                    if not fw_data.get("controls_violated"):
                        continue
                    score = fw_data.get("compliance_score", 100.0)
                    emoji_score = "🟢" if score >= 90 else "🟡" if score >= 70 else "🔴"
                    violations = fw_data.get("violation_count", 0)
                    controls = [c["id"] for c in fw_data.get("controls_violated", [])]
                    ctrl_str = ", ".join(controls[:4])
                    if len(controls) > 4:
                        ctrl_str += f" (+{len(controls) - 4})"
                    lines.append(f"| {fw_name} | {emoji_score} {score:.0f}% | {violations} | {ctrl_str} |")
                lines.append("")

        # Threat intelligence summary
        atk = options.attack_surface
        if atk and atk.get("mitre_attack", {}).get("techniques"):
            lines.append("## MITRE ATT&CK Coverage\n")
            lines.append("| Technique | Name | Tactics | Findings |")
            lines.append("|-----------|------|---------|----------|")
            for tid, tdata in list(atk["mitre_attack"]["techniques"].items())[:10]:
                tactics = ", ".join(tdata["tactics"][:2])
                lines.append(f"| [{tid}]({tdata.get('url','')}) | {tdata['name'][:40]} | {tactics} | {tdata['finding_count']} |")
            lines.append("")

        if atk and atk.get("owasp_top_10"):
            lines.append("## OWASP Top 10 (2025)\n")
            lines.append("| Category | Findings |")
            lines.append("|----------|----------|")
            for cat, count in atk["owasp_top_10"].items():
                lines.append(f"| {cat} | {count} |")
            lines.append("")

        # Details for critical/high
        critical_high = [f for f in actionable if f.effective_severity.value in ("critical", "high")]
        if critical_high:
            lines.append("## Details (Critical & High)\n")
            for f in critical_high:
                lines.append(f"### {SEVERITY_EMOJI.get(f.effective_severity.value, '')} {f.title}\n")
                lines.append(f"**File:** `{f.location.file}:{f.location.start_line}` | **Scanner:** {f.source_scanner} | **CWE:** {f.type}\n")
                if f.policy and f.policy.compliance:
                    lines.append(f"**Compliance:** {', '.join(f.policy.compliance)}\n")
                # Threat intelligence per finding
                tp = f.threat_profile
                if tp:
                    if tp.get("mitre_attack"):
                        techs = [f"[{t['technique_id']}]({t.get('url','')}) {t['name']}" for t in tp["mitre_attack"][:3]]
                        lines.append(f"**MITRE ATT&CK:** {', '.join(techs)}\n")
                    if tp.get("owasp_top_10"):
                        cats = [f"{o['id']} ({o['name']})" for o in tp["owasp_top_10"]]
                        lines.append(f"**OWASP:** {', '.join(cats)}\n")
                    if tp.get("attack_scenario"):
                        lines.append(f"**Attack Scenario:** {tp['attack_scenario']}\n")
                    if tp.get("risk_factors"):
                        lines.append(f"**Risk Factors:** {', '.join(tp['risk_factors'])}\n")
                if f.location.snippet:
                    lines.append(f"```{f.location.language}\n{f.location.snippet[:300]}\n```\n")
                if f.triage and f.triage.reasoning:
                    lines.append(f"**Assessment:** {f.triage.reasoning}\n")
                if f.fix and f.fix.available and f.fix.explanation:
                    lines.append(f"**Suggested Fix:** {f.fix.explanation}\n")
                lines.append("---\n")

        return "\n".join(lines)
