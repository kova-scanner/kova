# Offline measurements

The [recorded sample](results.json) uses five local runs under Linux and Python 3.12. It measures elapsed native scan time including file reads and excludes CLI startup, report generation and network calls. Timings depend on the machine.

- The public set contains eleven examples from four OpenAI SDK repositories. The [manifest](manifest.json) lists repository, path and exact Git blob ID. Place the matching files at their manifest paths under one directory. No third-party source is bundled or executed.
- The reference tree was the agents directory from the openai-agents 0.27.0 Python distribution. Only the files recognized by Kova count toward artifacts. This is a package sample, not a full application audit.
- Synthetic fixtures contain one agent.json per folder. Every fifth agent disables its sandbox. The other agents explicitly enable it. The measured confusion counts concern AGT-003 only. The public inputs are unlabeled. Zero matches on those inputs does not establish that they are secure or establish a general false-positive rate.
- The unit tests also exercise matching and contrasting cases across the rule catalog. Some fixtures are generated from rule definitions, so they validate execution but cannot independently establish provider semantics.

Run `python scripts/benchmark.py` for synthetic measurements. Add `--examples /path/to/examples-root --repository /path/to/agents --runs 5` to include both external samples. The script verifies example hashes before scanning.
