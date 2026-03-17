"""AI-powered vulnerability grouping.

Identifies that multiple findings share a common root cause and
groups them so developers can fix one thing instead of N things.

Example: 15 SQL injection findings all using the same unsafe
query builder utility → grouped as 1 root cause with 15 instances.

Grouping strategies (applied in order):
1. Same-function grouping (findings in the same function)
2. Same-pattern grouping (same CWE + similar code pattern)
3. Shared-utility grouping (multiple callers of the same unsafe function)
4. Same-dependency grouping (SCA findings for the same package)
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from kova_core.models.finding import Finding, ScanCategory

logger = logging.getLogger(__name__)


@dataclass
class VulnerabilityGroup:
    """A group of findings sharing a common root cause."""

    group_id: str
    root_cause: str           # Human-readable description
    strategy: str             # How findings were grouped
    findings: list[Finding] = field(default_factory=list)
    fix_once_description: str = ""  # What to fix to resolve all findings
    estimated_reduction: int = 0    # How many findings resolved by fixing root cause

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "unknown"
        return max(self.findings, key=lambda f: f.effective_severity.numeric()).effective_severity.value

    @property
    def files_affected(self) -> list[str]:
        return sorted(set(f.location.file for f in self.findings))

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "root_cause": self.root_cause,
            "strategy": self.strategy,
            "finding_count": self.count,
            "max_severity": self.max_severity,
            "files_affected": self.files_affected,
            "fix_once_description": self.fix_once_description,
            "estimated_reduction": self.estimated_reduction,
            "finding_ids": [f.id for f in self.findings],
        }


class VulnerabilityGrouper:
    """Groups findings by shared root cause to reduce remediation work.

    Usage:
        grouper = VulnerabilityGrouper()
        groups = grouper.group(findings)
        summary = grouper.generate_summary(groups)
    """

    def group(self, findings: list[Finding]) -> list[VulnerabilityGroup]:
        """Group findings by root cause using multiple strategies.

        Returns groups ordered by impact (most findings first).
        """
        actionable = [f for f in findings if f.is_actionable()]
        if not actionable:
            return []

        groups: list[VulnerabilityGroup] = []
        grouped_ids: set[str] = set()

        # Strategy 1: Same dependency (SCA — most clear-cut grouping)
        dep_groups = self._group_by_dependency(actionable, grouped_ids)
        groups.extend(dep_groups)

        # Strategy 2: Same function (exact co-location)
        func_groups = self._group_by_function(actionable, grouped_ids)
        groups.extend(func_groups)

        # Strategy 3: Same CWE + similar code pattern
        pattern_groups = self._group_by_pattern(actionable, grouped_ids)
        groups.extend(pattern_groups)

        # Strategy 4: Shared unsafe utility function
        utility_groups = self._group_by_shared_utility(actionable, grouped_ids)
        groups.extend(utility_groups)

        # Sort by finding count (most impactful groups first)
        groups.sort(key=lambda g: g.count, reverse=True)

        # Filter out single-finding groups (no value in grouping 1 item)
        groups = [g for g in groups if g.count >= 2]

        return groups

    def generate_summary(self, groups: list[VulnerabilityGroup]) -> dict[str, Any]:
        """Generate a grouping summary."""
        total_findings = sum(g.count for g in groups)
        total_root_causes = len(groups)
        max_reduction = total_findings - total_root_causes if total_root_causes > 0 else 0

        return {
            "total_groups": total_root_causes,
            "total_grouped_findings": total_findings,
            "remediation_reduction": max_reduction,
            "reduction_percentage": round(
                (max_reduction / total_findings * 100) if total_findings > 0 else 0, 1
            ),
            "groups": [g.to_dict() for g in groups],
        }

    def _group_by_dependency(
        self, findings: list[Finding], grouped: set[str]
    ) -> list[VulnerabilityGroup]:
        """Group SCA findings by dependency name."""
        dep_map: dict[str, list[Finding]] = defaultdict(list)

        for f in findings:
            if f.id in grouped:
                continue
            if f.category == ScanCategory.SCA and f.dependency:
                dep_key = f"{f.dependency.name}@{f.dependency.version}"
                dep_map[dep_key].append(f)

        groups: list[VulnerabilityGroup] = []
        for dep_key, dep_findings in dep_map.items():
            if len(dep_findings) < 2:
                continue

            dep = dep_findings[0].dependency
            fix_version = dep.fixed_in if dep else "latest"

            for f in dep_findings:
                grouped.add(f.id)

            group_id = hashlib.md5(f"dep:{dep_key}".encode()).hexdigest()[:10]
            groups.append(VulnerabilityGroup(
                group_id=group_id,
                root_cause=f"Multiple vulnerabilities in {dep_key}",
                strategy="same_dependency",
                findings=dep_findings,
                fix_once_description=f"Upgrade {dep.name if dep else dep_key} to {fix_version} to resolve all {len(dep_findings)} CVEs at once",
                estimated_reduction=len(dep_findings) - 1,
            ))

        return groups

    def _group_by_function(
        self, findings: list[Finding], grouped: set[str]
    ) -> list[VulnerabilityGroup]:
        """Group findings in the same function."""
        func_map: dict[str, list[Finding]] = defaultdict(list)

        for f in findings:
            if f.id in grouped:
                continue
            if f.location.function:
                func_key = f"{f.location.file}:{f.location.function}"
            else:
                # Approximate by file + line range
                func_key = f"{f.location.file}:{f.location.start_line // 20}"
            func_map[func_key].append(f)

        groups: list[VulnerabilityGroup] = []
        for func_key, func_findings in func_map.items():
            if len(func_findings) < 2:
                continue

            for f in func_findings:
                grouped.add(f.id)

            file_path, func_name = func_key.rsplit(":", 1) if ":" in func_key else (func_key, "unknown")
            cwe_types = set(f.type for f in func_findings if f.type)
            group_id = hashlib.md5(f"func:{func_key}".encode()).hexdigest()[:10]

            groups.append(VulnerabilityGroup(
                group_id=group_id,
                root_cause=f"Multiple vulnerabilities in function '{func_name}' ({file_path})",
                strategy="same_function",
                findings=func_findings,
                fix_once_description=f"Refactor '{func_name}' to address {', '.join(cwe_types)} — all {len(func_findings)} findings are in the same function",
                estimated_reduction=len(func_findings) - 1,
            ))

        return groups

    def _group_by_pattern(
        self, findings: list[Finding], grouped: set[str]
    ) -> list[VulnerabilityGroup]:
        """Group findings with the same CWE and similar code patterns."""
        pattern_map: dict[str, list[Finding]] = defaultdict(list)

        for f in findings:
            if f.id in grouped or not f.type:
                continue
            # Normalize the code pattern for comparison
            pattern_key = f"{f.type}:{self._normalize_snippet(f.location.snippet)}"
            pattern_map[pattern_key].append(f)

        groups: list[VulnerabilityGroup] = []
        for pattern_key, pattern_findings in pattern_map.items():
            if len(pattern_findings) < 2:
                continue

            for f in pattern_findings:
                grouped.add(f.id)

            cwe = pattern_findings[0].type
            group_id = hashlib.md5(f"pattern:{pattern_key}".encode()).hexdigest()[:10]

            groups.append(VulnerabilityGroup(
                group_id=group_id,
                root_cause=f"Repeated {cwe} vulnerability pattern across {len(set(f.location.file for f in pattern_findings))} files",
                strategy="same_pattern",
                findings=pattern_findings,
                fix_once_description=f"The same vulnerable code pattern ({cwe}) appears in {len(pattern_findings)} locations — consider creating a safe utility function and replacing all instances",
                estimated_reduction=len(pattern_findings) - 1,
            ))

        return groups

    def _group_by_shared_utility(
        self, findings: list[Finding], grouped: set[str]
    ) -> list[VulnerabilityGroup]:
        """Group findings that call the same unsafe utility function."""
        # Look for common function calls in code snippets
        call_map: dict[str, list[Finding]] = defaultdict(list)

        for f in findings:
            if f.id in grouped:
                continue
            if not f.location.snippet:
                continue

            # Extract function calls from snippet
            calls = re.findall(r"(\w+)\s*\(", f.location.snippet)
            for call in calls:
                if len(call) > 3 and call not in ("print", "len", "str", "int", "self"):
                    call_key = f"{f.type}:{call}"
                    call_map[call_key].append(f)

        groups: list[VulnerabilityGroup] = []
        for call_key, call_findings in call_map.items():
            if len(call_findings) < 2:
                continue

            # Only group if all findings share the same CWE
            cwe_type, func_name = call_key.split(":", 1)
            if not all(f.type == cwe_type for f in call_findings):
                continue

            # Check if these aren't already grouped
            ungrouped = [f for f in call_findings if f.id not in grouped]
            if len(ungrouped) < 2:
                continue

            for f in ungrouped:
                grouped.add(f.id)

            group_id = hashlib.md5(f"utility:{call_key}".encode()).hexdigest()[:10]
            groups.append(VulnerabilityGroup(
                group_id=group_id,
                root_cause=f"Multiple callers of unsafe function '{func_name}' ({cwe_type})",
                strategy="shared_utility",
                findings=ungrouped,
                fix_once_description=f"Fix the '{func_name}' function itself (or create a safe wrapper) — this resolves all {len(ungrouped)} findings that call it",
                estimated_reduction=len(ungrouped) - 1,
            ))

        return groups

    def _normalize_snippet(self, snippet: str) -> str:
        """Normalize a code snippet for pattern comparison.

        Strips variable names, strings, and whitespace to compare
        the structural pattern rather than exact characters.
        """
        if not snippet:
            return ""
        # Replace string literals
        normalized = re.sub(r'["\'][^"\']*["\']', '""', snippet)
        # Replace variable names with placeholder
        normalized = re.sub(r'\b[a-z_]\w*\b', 'VAR', normalized)
        # Collapse whitespace
        normalized = re.sub(r'\s+', ' ', normalized).strip()
        # Hash for consistent keys
        return hashlib.md5(normalized.encode()).hexdigest()[:8]
