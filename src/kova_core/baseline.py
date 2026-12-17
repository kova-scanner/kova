"""Versioned, count-aware finding baselines for native scans."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from kova_core.models.finding import Finding, ScanCategory, ScanResult


def fingerprint(finding: Finding) -> str:
    """Exclude line numbers and code snippets so formatting edits do not break matches."""
    identity = [
        finding.source_scanner,
        finding.source_rule,
        finding.location.file,
        finding.effective_severity.value,
        finding.metadata.get("resource"),
        [(loc["file"], loc["name"]) for loc in finding.metadata.get("related", [])],
    ]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()


def write_baseline(path: Path, result: ScanResult) -> None:
    if result.errors:
        raise ValueError("Cannot baseline an incomplete scan")
    # Credential rotation cannot be inferred from a location without retaining secret data.
    keys = sorted(
        fingerprint(f) for f in result.actionable_findings() if f.category != ScanCategory.SECRETS
    )
    payload = json.dumps({"schema": "kova-native-v1", "fingerprints": keys}, indent=2) + "\n"
    with path.open("x", encoding="utf-8") as stream:
        stream.write(payload)


def compare(path: Path, result: ScanResult) -> dict[str, int]:
    if not path.is_file() or path.stat().st_size > 16_000_000:
        raise ValueError("Invalid baseline file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "kova-native-v1":
        raise ValueError("Unsupported baseline schema")
    keys = data.get("fingerprints")
    if not isinstance(keys, list) or any(
        not isinstance(k, str) or not re.fullmatch("[a-f0-9]{64}", k) for k in keys
    ):
        raise ValueError("Invalid baseline fingerprints")
    remaining = Counter(keys)
    summary = {"new": 0, "unchanged": 0}
    for finding in result.actionable_findings():
        key = fingerprint(finding)
        state = "new"
        if finding.category != ScanCategory.SECRETS and remaining[key]:
            state = "unchanged"
            remaining[key] -= 1
        summary[state] += 1
        finding.metadata["baseline_state"] = state
    if not result.errors:
        summary["absent"] = sum(remaining.values())
    result.metadata.baseline = summary
    return summary
