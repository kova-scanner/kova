"""Self-contained HTML report with filtering, search, and compliance dashboard."""
import json, html as html_mod
from kova_core.models.finding import Finding, ScanMetadata
from kova_formatters.base_formatter import OutputPlugin, OutputOptions

class HtmlReportFormatter(OutputPlugin):
    def format_name(self) -> str: return "html"
    def file_extension(self) -> str: return ".html"
    def render(self, findings: list[Finding], metadata: ScanMetadata, options: OutputOptions) -> str:
        actionable = [f for f in findings if f.is_actionable()]
        sev_counts = {}
        for f in actionable:
            s = f.effective_severity.value
            sev_counts[s] = sev_counts.get(s, 0) + 1

        rows = []
        for f in sorted(actionable, key=lambda x: x.effective_severity.numeric(), reverse=True):
            comp = ", ".join([f.metadata.get("control",""),*f.owasp,*f.metadata.get("atlas",[])]).strip(", ")
            rule=html_mod.escape(f.source_rule)
            links="<br>".join(html_mod.escape(f"{e['file']}:{e['line']} · {e['name']}") for e in f.metadata.get("related",[]))
            note=html_mod.escape(f.metadata.get("remediation",f.description)[:350])
            if f.policy and f.policy.compliance:
                comp = ", ".join(f.policy.compliance[:3])
                if len(f.policy.compliance) > 3:
                    comp += f" (+{len(f.policy.compliance) - 3})"
            rows.append(f"""<tr data-severity="{f.effective_severity.value}">
                <td><span class="sev sev-{f.effective_severity.value}">{f.effective_severity.value.upper()}</span></td>
                <td><code>{rule}</code><br>{html_mod.escape(f.title[:120])}<details><summary>Remediation and evidence</summary>{note}<br>{links}</details></td>
                <td><code>{html_mod.escape(f.location.file)}:{f.location.start_line}</code></td>
                <td>{html_mod.escape(f.source_scanner)}</td>
                <td>{f.metadata.get("priority_score","—")}</td>
                <td class="comp">{html_mod.escape(comp)}</td>
                <td>{html_mod.escape(f.metadata.get("baseline_state","—"))}</td>
            </tr>""")

        # Compliance dashboard HTML
        comp_html = ""
        comp = options.compliance_summary
        if comp and comp.get("frameworks"):
            comp_cards = []
            for fw_name, fw_data in sorted(comp["frameworks"].items()):
                if not fw_data.get("controls_violated"):
                    continue
                score = fw_data.get("compliance_score", 100.0)
                score_color = "#3fb950" if score >= 90 else "#e3b341" if score >= 70 else "#da3633"
                violations = fw_data.get("violation_count", 0)
                controls = fw_data.get("controls_violated", [])
                ctrl_rows = "".join(
                    f'<div class="ctrl-row"><span class="ctrl-id">{c["id"]}</span><span class="ctrl-title">{html_mod.escape(c["title"][:50])}</span><span class="ctrl-count">{c["finding_count"]} finding{"s" if c["finding_count"]!=1 else ""}</span></div>'
                    for c in controls[:6]
                )
                if len(controls) > 6:
                    ctrl_rows += f'<div class="ctrl-row"><span class="ctrl-id">...</span><span class="ctrl-title">+{len(controls)-6} more controls</span></div>'
                comp_cards.append(f"""<div class="comp-card">
                    <div class="comp-header"><span class="comp-fw">{html_mod.escape(fw_name)}</span><span class="comp-score" style="color:{score_color}">{score:.0f}%</span></div>
                    <div class="comp-violations">{violations} violation{"s" if violations!=1 else ""}</div>
                    <div class="comp-controls">{ctrl_rows}</div>
                </div>""")
            if comp_cards:
                comp_html = f'<h2>Compliance Posture</h2><div class="comp-grid">{"".join(comp_cards)}</div>'

        return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Kova Scan Report</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:-apple-system,system-ui,sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem}}
h1{{color:#e6edf3;margin-bottom:.5rem}}h2{{color:#e6edf3;margin:2rem 0 1rem;font-size:1.2rem}}
.meta{{color:#8b949e;margin-bottom:2rem;font-size:.9rem}}
.summary{{display:flex;gap:1rem;margin-bottom:2rem;flex-wrap:wrap}}.stat{{background:#161b22;padding:1rem;border-radius:8px;border:1px solid #30363d;min-width:100px;text-align:center}}
.stat-num{{font-size:1.5rem;font-weight:700}}.stat-label{{font-size:.75rem;color:#8b949e;text-transform:uppercase}}
.sev{{padding:2px 8px;border-radius:4px;font-size:.75rem;font-weight:600}}
.sev-critical{{background:#da3633;color:#fff}}.sev-high{{background:#d29922;color:#fff}}.sev-medium{{background:#e3b341;color:#000}}.sev-low{{background:#3fb950;color:#000}}.sev-info{{background:#8b949e;color:#000}}
table{{width:100%;border-collapse:collapse;background:#161b22;border-radius:8px;overflow:hidden}}
th{{background:#21262d;padding:10px 12px;text-align:left;font-size:.8rem;color:#8b949e;text-transform:uppercase}}
td{{padding:10px 12px;border-top:1px solid #21262d;font-size:.85rem}}
td.comp{{font-size:.75rem;color:#8b949e;max-width:200px}}
tr:hover{{background:#1c2128}}
input{{width:100%;padding:8px 12px;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;margin-bottom:1rem;font-size:.9rem}}
.comp-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:1rem;margin-bottom:2rem}}
.comp-card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem}}
.comp-header{{display:flex;justify-content:space-between;align-items:center;margin-bottom:.5rem}}
.comp-fw{{font-weight:600;color:#e6edf3;font-size:.9rem}}.comp-score{{font-size:1.3rem;font-weight:700}}
.comp-violations{{font-size:.8rem;color:#8b949e;margin-bottom:.75rem}}
.comp-controls{{display:flex;flex-direction:column;gap:4px}}
.ctrl-row{{display:flex;gap:8px;font-size:.75rem;align-items:center}}.ctrl-id{{color:#58a6ff;min-width:60px;font-weight:600}}.ctrl-title{{color:#8b949e;flex:1}}.ctrl-count{{color:#8b949e}}
</style></head><body>
<h1>Kova Scan Report</h1>
<p>{"Incomplete scan · review errors" if metadata.execution_errors else "Scan completed"} · {sum(1 for f in findings if f.metadata.get("exception"))} active exceptions</p>
<p class="meta">Target: {html_mod.escape(metadata.target_path)} | Languages: {', '.join(metadata.languages_detected)} | Duration: {metadata.duration_ms}ms</p>
<div class="summary">
<div class="stat"><div class="stat-num">{len(actionable)}</div><div class="stat-label">Findings</div></div>
<div class="stat"><div class="stat-num" style="color:#da3633">{sev_counts.get('critical',0)}</div><div class="stat-label">Critical</div></div>
<div class="stat"><div class="stat-num" style="color:#d29922">{sev_counts.get('high',0)}</div><div class="stat-label">High</div></div>
<div class="stat"><div class="stat-num" style="color:#e3b341">{sev_counts.get('medium',0)}</div><div class="stat-label">Medium</div></div>
<div class="stat"><div class="stat-num" style="color:#3fb950">{sev_counts.get('low',0)}</div><div class="stat-label">Low</div></div>
<div class="stat"><div class="stat-num">{sum(1 for f in actionable if f.fix and f.fix.available)}</div><div class="stat-label">Fixes</div></div>
</div>
{comp_html}
<h2>Evidence links</h2>
<ul>{"".join("<li>"+html_mod.escape(e["from"])+" → "+html_mod.escape(e["to"])+" · "+html_mod.escape(e["rule"])+"</li>" for e in options.depth_analysis.get("evidence_edges",[])) or "<li>No linked findings</li>"}</ul>
<h2>Findings</h2>
<input type="text" id="search" placeholder="Filter findings..." oninput="filter()">
<table><thead><tr><th>Severity</th><th>Title</th><th>Location</th><th>Scanner</th><th>Priority</th><th>Controls and risk tags</th><th>Baseline</th></tr></thead>
<tbody id="tbody">{''.join(rows)}</tbody></table>
<script>function filter(){{const q=document.getElementById('search').value.toLowerCase();document.querySelectorAll('#tbody tr').forEach(r=>r.style.display=r.textContent.toLowerCase().includes(q)?'':'none')}}</script>
</body></html>"""
