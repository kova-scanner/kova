# Contributing to Kova

## Development Setup

```bash
git clone https://github.com/kova-security/kova.git
cd kova
pip install -e ".[dev]"
```

## Running Tests

```bash
# All 191 tests
pytest tests/ -v

# Specific test file
pytest tests/unit/test_compliance.py -v

# With coverage
pytest tests/ --cov=src --cov-report=html
open htmlcov/index.html
```

## Code Quality

```bash
ruff check src/          # Lint
ruff format src/         # Format
mypy src/ --ignore-missing-imports   # Type check
```

## Project Structure

```
src/
├── kova_core/           # Core engine
│   ├── cli.py            # Typer CLI
│   ├── orchestrator.py   # Pipeline coordinator (7 phases)
│   ├── language_detector.py
│   ├── plugin_loader.py
│   ├── config/           # Layered config with .env support
│   ├── models/           # Finding schema (Pydantic)
│   ├── compliance/       # PCI-DSS, SOC 2, NIST, CIS, HIPAA, ISO 27001
│   │                       MITRE ATT&CK, OWASP Top 10
│   └── analysis/         # EPSS, call graph, playbooks, grouping
├── kova_agents/         # AI pipeline agents
│   ├── context_agent.py  # Reachability, test code detection
│   ├── triage_agent.py   # False positive detection (LLM + heuristic)
│   ├── fix_agent.py      # Code patch generation
│   ├── policy_agent.py   # Severity enforcement + compliance mapping
│   └── llm/              # Multi-provider LLM router
├── kova_scanners/       # Scanner plugins (6 built-in)
└── kova_formatters/     # Output format plugins (9 built-in)
```

## Adding a New Scanner

1. Create `src/kova_scanners/my_scanner/plugin.py` implementing `ScannerPlugin`
2. Register in `pyproject.toml` entry points
3. Add tests in `tests/unit/`
4. Run `pytest tests/ -v` — all 191+ tests must pass

## Adding a New Output Format

1. Create `src/kova_formatters/my_format.py` implementing `OutputPlugin`
2. Register in `pyproject.toml` entry points
3. Add tests in `tests/unit/test_formatters.py`

## Adding a New Language

Add extension mapping in `src/kova_core/language_detector.py` → `EXTENSION_MAP`.
Add manifest mapping in `MANIFEST_MAP` if applicable.
Add test in `tests/unit/test_language_detector.py`.

## Pull Request Process

1. Fork → feature branch → make changes with tests
2. `pytest tests/ -v` — all pass
3. `ruff check src/` — no lint errors
4. Submit PR with description of changes
