"""Short CI summaries and Graphviz output with inert labels."""

import html
import json

from kova_formatters.base_formatter import OutputPlugin


def label(s):
    return (
        html.escape(str(s))
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("|", "&#124;")
        .replace("`", "&#96;")
    )


class ReviewFormatter(OutputPlugin):
    def format_name(self):
        return "review"

    def file_extension(self):
        return ".review.md"

    def render(self, findings, metadata, options):
        actionable = [f for f in findings if f.is_actionable()]
        pending = [f for f in actionable if f.metadata.get("baseline_state") != "unchanged"]
        pending.sort(
            key=lambda f: (f.effective_severity.numeric(), f.metadata.get("priority_score", 0)),
            reverse=True,
        )
        lines = ["## Kova review", ""]
        if metadata.execution_errors:
            lines += ["**Incomplete scan. Check the execution errors before merging.**", ""]
        lines += [
            f"{len(pending)} pending · {len(actionable)} actionable · "
            f"{len(metadata.execution_errors)} execution errors",
            "",
        ]
        if pending:
            lines += ["| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
            for f in pending[:15]:
                lines.append(
                    f"| {f.effective_severity.value} | {label(f.source_rule)} | "
                    f"`{label(f.location.file)}:{f.location.start_line}` | {label(f.title)} |"
                )
        if len(pending) > 15:
            lines += ["", f"See the full report for {len(pending) - 15} additional findings."]
        return "\n".join(lines) + "\n"


class GraphFormatter(OutputPlugin):
    def format_name(self):
        return "graph"

    def file_extension(self):
        return ".dot"

    def render(self, findings, metadata, options):
        lines = ["digraph Kova {", "  rankdir=LR;", "  node [shape=box];"]
        for e in options.depth_analysis.get("evidence_edges", []):
            a, b, rule = [json.dumps(e[k], ensure_ascii=False) for k in ("from", "to", "rule")]
            lines.append(f"  {a} -> {b} [label={rule}];")
        return "\n".join(lines + ["}"]) + "\n"
