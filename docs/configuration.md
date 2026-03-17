# Configuration Reference

## Loading Priority

Kova merges config from these sources (highest priority wins):

1. CLI arguments (`--provider anthropic`)
2. Environment variables (`KOVA_LLM_PROVIDER=anthropic`)
3. `.env` file (project root, auto-discovered)
4. `.kova.toml` (project root)
5. `~/.config/kova/config.toml` (user defaults)
6. Built-in defaults

## .env File

Kova auto-discovers `.env` from: `--env-file` flag → `.env` → `.env.kova` → `~/.config/kova/.env`.
Values never override real environment variables.

## All Config Options

### Scan Settings

| Option | Type | Default | CLI Flag | Env Var |
|--------|------|---------|----------|---------|
| `severity_threshold` | string | `low` | `--severity` | `KOVA_SEVERITY_THRESHOLD` |
| `categories` | list | `[sast, sca, secrets, iac]` | — | — |
| `exclude_paths` | list | `[node_modules, .git, ...]` | — | — |
| `formats` | list | `[table]` | `--format` | `KOVA_FORMATS` |
| `output_dir` | string | null | `--output` | `KOVA_OUTPUT_DIR` |
| `max_findings` | int | 1000 | — | — |
| `timeout_seconds` | int | 300 | — | — |
| `changed_only` | bool | false | `--changed-only` | — |

### LLM Settings (`[llm]`)

| Option | Type | Default | CLI Flag | Env Var |
|--------|------|---------|----------|---------|
| `provider` | string | `anthropic` | `--provider` | `KOVA_LLM_PROVIDER` |
| `model` | string | `claude-sonnet-4-20250514` | `--model` | `KOVA_LLM_MODEL` |
| `api_key` | string | null | — | Per-provider env var |
| `fallback_provider` | string | null | — | `KOVA_LLM_FALLBACK_PROVIDER` |
| `fallback_model` | string | null | — | `KOVA_LLM_FALLBACK_MODEL` |
| `local_model` | string | null | — | — |
| `offline_mode` | bool | false | `--offline` | `KOVA_LLM_OFFLINE` |
| `cache_enabled` | bool | true | — | — |
| `cache_ttl_hours` | int | 168 (7d) | — | — |
| `max_cost_per_scan` | float | 1.0 | — | `KOVA_MAX_COST_PER_SCAN` |
| `timeout_seconds` | int | 60 | — | — |
| `max_retries` | int | 3 | — | — |
| `temperature` | float | 0.0 | — | — |
| `aws_region` | string | null | — | `AWS_DEFAULT_REGION` |
| `gcp_project` | string | null | — | `GOOGLE_CLOUD_PROJECT` |
| `gcp_location` | string | `us-central1` | — | `GOOGLE_CLOUD_LOCATION` |
| `azure_deployment` | string | null | — | — |
| `azure_api_version` | string | null | — | — |

### Policy Settings (`[policy]`)

| Option | Type | Default |
|--------|------|---------|
| `block_on_critical` | bool | true |
| `block_on_high` | bool | false |
| `auto_fix_enabled` | bool | true |
| `auto_fix_max_severity` | string | `medium` |
| `sla_days.critical` | int | 1 |
| `sla_days.high` | int | 7 |
| `sla_days.medium` | int | 30 |
| `sla_days.low` | int | 90 |

### Agent Toggles

| Option | Type | Default | CLI Flag |
|--------|------|---------|----------|
| `enable_context_agent` | bool | true | — |
| `enable_triage_agent` | bool | true | `--no-triage` |
| `enable_fix_agent` | bool | true | `--no-fix` |
| `enable_policy_agent` | bool | true | — |

### Scanner Overrides (`[scanners.<name>]`)

| Option | Type | Default |
|--------|------|---------|
| `enabled` | bool | true |
| `timeout_seconds` | int | 120 |
| `extra_args` | list | [] |
| `rules` | list | [] |
| `exclude_rules` | list | [] |
