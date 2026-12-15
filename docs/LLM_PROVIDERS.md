# Bring-Your-Own LLM Providers

`sap-config-code-agent` ships with **zero API keys and zero shared endpoints**. Every reasoning and ABAP Cloud codegen call uses your own configured LLM provider.

## Supported Providers

| Provider (`SAPCC_LLM_PROVIDER`) | Required Env Vars | Default Model | Status |
| --- | --- | --- | --- |
| `anthropic` (default) | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` | Live-ready (BYOK) |
| `openai` | `OPENAI_API_KEY` | `gpt-4o-mini` | Live-ready (BYOK) |
| `gemini` | `GEMINI_API_KEY` | `gemini-2.5-flash` | Live-ready (BYOK) |
| `openai_compatible` | `SAPCC_LLM_BASE_URL`, `SAPCC_LLM_MODEL` (+ optional `SAPCC_LLM_API_KEY`) | *(required)* | Live-ready (Azure OpenAI, OpenRouter, Groq, Mistral, Ollama, vLLM) |
| `bedrock` | `AWS_REGION` (+ AWS credentials, `pip install boto3`) | `us.anthropic.claude-sonnet-4-20250514-v1:0` | Implemented (optional BYO AWS) |
| `sap-genai-hub` | `AICORE_AUTH_URL`, `AICORE_CLIENT_ID`, `AICORE_CLIENT_SECRET`, `AICORE_BASE_URL` | `anthropic--claude-3.5-sonnet` | **Implemented, not live-verified** (no SAP AI Core tenant available; verified with local HTTP unit tests only) |

All providers respect `SAPCC_LLM_MAX_TOKENS` (and `[llm] max_tokens` in `policy.toml`), defaulting to `4096` for general reasoning and `8192` for ABAP Cloud codegen. If a model hits its output token cap, the provider raises `LlmResponseError` naming `SAPCC_LLM_MAX_TOKENS` and `[llm] max_tokens`.

---

## SAP Generative AI Hub (SAP AI Core) Setup (`sap-genai-hub`)

> **Verification note:** `sap-genai-hub` is implemented against the documented SAP AI Core REST API (OAuth2 client credentials, `AI-Resource-Group`, Orchestration service, and direct Anthropic/OpenAI deployment inference) and covered by unit tests using local HTTP stubs. Because this project does not own an SAP AI Core tenant, it is **not live-verified** against a live BTP tenant.

### Step 1: Create an SAP AI Core Service Key

1. Open **SAP BTP Cockpit** -> your subaccount -> **Services** -> **Instances and Subscriptions**.
2. Create (or open) an **SAP AI Core** service instance with the `extended` plan (required for Generative AI Hub).
3. Create a **Service Key** and inspect the JSON values (never commit this JSON to git):
   - `url` -> `AICORE_AUTH_URL` (OAuth2 token endpoint; `/oauth/token` is appended automatically if omitted)
   - `clientid` -> `AICORE_CLIENT_ID`
   - `clientsecret` -> `AICORE_CLIENT_SECRET`
   - `serviceurls.AI_API_URL` -> `AICORE_BASE_URL` (`/v2` is appended automatically if omitted)

### Step 2: Deploy a Model in SAP AI Launchpad

1. Open **SAP AI Launchpad** and select your AI Core connection and resource group (default: `default`).
2. Choose either:
   - **Orchestration service** (recommended): deploy the `orchestration` scenario and note its deployment ID (`AICORE_ORCHESTRATION_DEPLOYMENT_ID` or `AICORE_DEPLOYMENT_ID` with `AICORE_MODE=orchestration`).
   - **Direct foundation-model deployment**: under **ML Operations -> Configurations**, create a configuration for an Anthropic model (e.g. `anthropic--claude-3.5-sonnet`) or OpenAI model (e.g. `gpt-4o`), create a deployment, wait until status is `RUNNING`, and copy the deployment ID (`AICORE_DEPLOYMENT_ID`).
3. If you omit `AICORE_DEPLOYMENT_ID`, the provider queries `GET /v2/lm/deployments?status=RUNNING` in your `AI-Resource-Group` to find a matching running deployment for `SAPCC_LLM_MODEL`.

### Step 3: Export Environment Variables

Never put `AICORE_CLIENT_ID` or `AICORE_CLIENT_SECRET` in `policy.toml` or git. Export them in your shell or secret manager:

```bash
export SAPCC_LLM_PROVIDER="sap-genai-hub"
export AICORE_AUTH_URL="https://<your-subdomain>.authentication.<region>.hana.ondemand.com"
export AICORE_CLIENT_ID="<your-service-key-clientid>"
export AICORE_CLIENT_SECRET="<your-service-key-clientsecret>"
export AICORE_BASE_URL="https://api.ai.<region>.aws.ml.hana.ondemand.com"
export AICORE_RESOURCE_GROUP="default"

# Option A: Direct Anthropic Claude deployment
export AICORE_DEPLOYMENT_ID="<your-running-deployment-id>"
export SAPCC_LLM_MODEL="anthropic--claude-3.5-sonnet"

# Option B: SAP AI Core Orchestration service
# export AICORE_MODE="orchestration"
# export AICORE_ORCHESTRATION_DEPLOYMENT_ID="<your-orchestration-deployment-id>"
# export SAPCC_LLM_MODEL="anthropic--claude-3.5-sonnet"

# Option C: Direct OpenAI deployment
# export AICORE_DEPLOYMENT_ID="<your-openai-deployment-id>"
# export SAPCC_LLM_MODEL="gpt-4o"
# export AICORE_API_VERSION="2024-02-01"
```

Non-secret defaults (`resource_group`, `deployment_id`, `aicore_mode`, `model`, `max_tokens`) may optionally be placed under `[llm]` in `config/policy.toml`.

### Step 4: Run

```bash
export SAP_API_KEY="<your-sap-hub-api-key>"
bash scripts/real_walkthrough.sh
```

### Troubleshooting

- **`401 Unauthorized`**: Check `AICORE_AUTH_URL`, `AICORE_CLIENT_ID`, and `AICORE_CLIENT_SECRET`. The provider caches OAuth2 tokens and refreshes them automatically before expiry (and retries once on `401`).
- **`403 Forbidden`**: Check that your service key has access to the configured `AICORE_RESOURCE_GROUP` (`AI-Resource-Group` header).
- **`404` deployment not found**: Confirm the deployment is `RUNNING` in the specified `AICORE_RESOURCE_GROUP` in SAP AI Launchpad, or pass `AICORE_DEPLOYMENT_ID` explicitly.
- **Truncated JSON response**: Increase `SAPCC_LLM_MAX_TOKENS` (e.g. `12000` or `16384`) or `[llm] max_tokens` in `policy.toml`.
