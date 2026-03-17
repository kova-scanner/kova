# LLM Provider Configuration

## Provider Quick Reference

| Provider | Config Value | Default Model | Auth Env Var |
|----------|-------------|---------------|--------------|
| Anthropic Claude | `anthropic` | `claude-sonnet-4-20250514` | `ANTHROPIC_API_KEY` |
| OpenAI ChatGPT | `openai` | `gpt-4o` | `OPENAI_API_KEY` |
| Google Gemini | `gemini` | `gemini-2.5-pro` | `GEMINI_API_KEY` |
| AWS Bedrock | `bedrock` | `anthropic.claude-3-sonnet-*` | AWS IAM |
| GCP Vertex AI | `vertex_ai` | `gemini-2.5-pro` | `GOOGLE_APPLICATION_CREDENTIALS` |
| Azure OpenAI | `azure` | `gpt-4o` | `AZURE_API_KEY` |
| Ollama (local) | `ollama` | `deepseek-coder-v2` | None |

## Setup Per Provider

### Anthropic Claude (Recommended)

```bash
echo 'ANTHROPIC_API_KEY=sk-ant-api03-...' >> .env
kova scan . --provider anthropic
```

### OpenAI ChatGPT

```bash
echo 'OPENAI_API_KEY=sk-...' >> .env
kova scan . --provider openai --model gpt-4o
```

### Google Gemini

```bash
echo 'GEMINI_API_KEY=...' >> .env
kova scan . --provider gemini --model gemini-2.5-pro
```

### AWS Bedrock

```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="us-east-1"
kova scan . --provider bedrock --model anthropic.claude-3-sonnet-20240229-v1:0
```

### GCP Vertex AI

```bash
export GOOGLE_APPLICATION_CREDENTIALS="/path/to/sa.json"
export GOOGLE_CLOUD_PROJECT="my-project"
kova scan . --provider vertex_ai --model gemini-2.5-pro
```

### Azure OpenAI

```toml
# .kova.toml
[llm]
provider = "azure"
model = "gpt-4o"
api_base = "https://my-resource.openai.azure.com"
azure_deployment = "my-deployment"
azure_api_version = "2024-02-01"
```

### Ollama (Local / Offline)

```bash
ollama serve
ollama pull deepseek-coder-v2
kova scan . --provider ollama --model deepseek-coder-v2
```

### Offline Mode (No Cloud APIs)

```bash
kova scan . --offline
```

Heuristic triage detects: test code, generated code, placeholder secrets, unreachable code. Template fixes still work. LLM-generated fixes are skipped.

## Fallback Chain

```toml
[llm]
provider = "anthropic"
model = "claude-sonnet-4-20250514"
fallback_provider = "openai"
fallback_model = "gpt-4o"
local_model = "deepseek-coder-v2"
```

Order: primary → fallback → local Ollama → heuristic-only.

## Where LLMs Are Used

| Agent | LLM Usage | Without LLM |
|-------|-----------|-------------|
| Context Agent | Minimal | File-based heuristics |
| Triage Agent | Primary | Rule-based FP detection |
| Fix Agent | Complex fixes only | Template fixes + dep upgrades |
| Policy Agent | None | Always rule-based |

Typical cost: $0.05–0.15 per scan for a 50-file PR with Claude Sonnet.
