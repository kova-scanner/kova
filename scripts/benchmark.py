"""Repeatable, offline benchmark. External examples are supplied locally by the caller."""

import argparse
import hashlib
import json
import statistics
import tempfile
import time
from pathlib import Path
from kova_core.native import scan_native


def measure(folder, runs):
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        result = scan_native(folder, [".git", "node_modules", ".venv", "__pycache__"])
        times.append(round((time.perf_counter() - start) * 1000, 2))
        if result.errors:
            raise ValueError(result.errors)
    return {
        "artifacts": result.metadata.total_files_scanned,
        "findings": len(result.findings),
        "median_ms": statistics.median(times),
        "max_ms": max(times),
    }, result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--examples", type=Path)
    parser.add_argument("--repository", type=Path)
    parser.add_argument("--runs", type=int, default=5)
    options = parser.parse_args()
    output = {"runs": options.runs}
    if options.examples:
        manifest = json.loads((Path(__file__).parents[1] / "benchmarks/manifest.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            for item in manifest:
                data = (options.examples / item["path"]).read_bytes()
                if (
                    hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
                    != item["blob"]
                ):
                    raise ValueError(item["path"])
                target = Path(tmp) / item["path"]
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(data)
            output["public_examples"], result = measure(tmp, options.runs)
            if result.metadata.total_files_scanned != len(manifest):
                raise AssertionError("Skipped example")
    if options.repository:
        output["repository"], _ = measure(options.repository, options.runs)
    for size in (100, 1000):
        with tempfile.TemporaryDirectory() as tmp:
            expected = set()
            for i in range(size):
                file = Path(tmp) / str(i) / "agent.json"
                file.parent.mkdir()
                file.write_text(json.dumps({"sandbox": i % 5 != 0, "tools": ["read"]}))
                if i % 5 == 0:
                    expected.add(f"{i}/agent.json")
            stats, result = measure(tmp, options.runs)
            actual = {f.location.file for f in result.findings}
            stats.update(
                false_positives=len(actual - expected),
                false_negatives=len(expected - actual),
                true_positives=len(actual & expected),
                true_negatives=size - len(actual | expected),
            )
            output[f"synthetic_{size}"] = stats
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
