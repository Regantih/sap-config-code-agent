# sap-config-code-agent

> **Take it and make it your own for your company.**

Clean-room, MIT-licensed MCP server for **human-approved SAP S/4HANA sandbox configuration AND ABAP development** — built with real SAP backends (OData v2/v4, ADT REST, Windows SAP GUI COM), real LLM reasoning (Anthropic / OpenAI + `ffmpeg` keyframes), and real TabPFN tabular ML screening and triage.

Mocks exist **only inside unit tests**. Every product code path talks to a real SAP system or real model and raises an explicit configuration error if credentials are missing.

## Two Front Doors, One Safety-Gated Pipeline

1. **Issue-to-Fix (`type: fix`)**: Submit a production screen recording (MP4) + transcript -> `ffmpeg` keyframes + vision LLM extract structured steps/errors/tcodes -> PII is redacted -> real OData master data is pulled from SAP Business Accelerator Hub (masked) and screened with TabPFN -> issue is reproduced in your sandbox -> LLM root-causes config vs. code -> human approves fix package by SHA-256 hash -> applied, tested (ATC + ABAP Unit + regression replay), verified, and delivered with a conflict/approval/risk Fix Report.
2. **Request-to-Build (`type: build`)**: Submit a requirement (text, spec doc, or walkthrough recording) -> TabPFN triages `fix | build` and `config | code | extension` -> LLM runs Clean Core fit-gap analysis -> masked master data is replicated -> human approves build package by hash -> built, verified against acceptance criteria, and delivered with a unified Delivery Report.

## Real Backends (Selected in `config/policy.toml`)

### Live Verification Status (v1.1.0)

- **Ran live**: SAP Business Accelerator Hub sandbox OData (`sandbox.api.sap.com`) with PII redaction, TabPFN (`[ml]`), LLM fit-gap, and LLM ABAP codegen of CDS view + ABAP Unit class.
- **Built and unit-tested only**: ADT write / ATC / ABAP Unit run, SAP GUI scripting config, `sap-genai-hub` provider, and codegen compile.
- **Not live-verified until SAP trials return in 2027**: live ABAP/GUI sandbox execution (SAP discontinued the ABAP Cloud Developer Trial Docker image on 2026-11-17 and SAP BTP trials are offline until 2027; bring your own S/4HANA or BTP ABAP sandbox to run live today).

| Capability | Real Backend | Optional Extra | Live Verification Status (v1.1.0) | Credentials Required |
| --- | --- | --- | --- | --- |
| **OData v2/v4 Config & Master-Data Replication** | `ODataConfigBackend` (`APIKey`, Basic, OAuth2 Client Credentials, CSRF, `$batch`, paging, retries, ETag/`If-Match`) | built-in | **Ran live** against SAP Business Accelerator Hub (`sandbox.api.sap.com`) with PII redaction | `SAP_API_KEY` (Hub sandbox) or `SAP_ODATA_USER`/`SAP_ODATA_PASSWORD` or `SAP_ODATA_CLIENT_ID`/`SAP_ODATA_CLIENT_SECRET` |
| **LLM Vision, Root-Cause, Fit-Gap & ABAP Cloud Codegen** | `AnthropicProvider` (default), `OpenAIProvider`, `OpenAICompatibleProvider` (Azure/OpenRouter/Groq/Mistral/Ollama/vLLM), `GeminiProvider`, optional `BedrockProvider`, `SapGenAiHubProvider` (`sap-genai-hub`) + `ffmpeg` keyframes + Clean Core static linter | built-in (`ffmpeg` for MP4; `boto3` for Bedrock) | **Ran live** (LLM fit-gap and LLM ABAP codegen of CDS view + ABAP Unit class); **Built and unit-tested only** (`sap-genai-hub` provider and codegen compile — not live-verified until SAP trials return in 2027) | Any BYO LLM key below (auto-detected) |
| **Tabular ML Screening & Triage** | `TabPFNClassifier` (`sap_ml_screen_master_data`, `sap_ml_triage`) | `pip install -e ".[ml]"` | **Ran live** with `[ml]` extra (open-source `tabpfn`; no weights vendored; see [`docs/ML.md`](docs/ML.md)) | None (optional `[ml]` install) |
| **ABAP Development (ADT REST)** | `HttpAdtBackend` (`/sap/bc/adt/...`: login/OAuth + CSRF, lock/unlock, CLAS/PROG/DDLS/BDEF/SRVD, syntax, ATC, ABAP Unit, activate, transport assign) | built-in | **Built and unit-tested only** (ADT write / ATC / ABAP Unit run) — **not live-verified until SAP trials return in 2027** | `SAP_ADT_URL`, `SAP_ADT_USER`, `SAP_ADT_PASSWORD` (or `SAP_ADT_BEARER_TOKEN`) |
| **SAP GUI Scripting (Windows)** | `WindowsSapGuiBackend` (`pywin32` COM against running SAP Logon, policy-guarded) | `pip install -e ".[gui]"` | **Built and unit-tested only** (SAP GUI scripting config) — **not live-verified until SAP trials return in 2027** | Human-authenticated SAP Logon sandbox session on Windows |

## Bring Your Own Keys

This repository ships **zero API keys, zero default passwords, and zero shared endpoints**. Every user supplies their own credentials via environment variables (never commit them to git or `policy.toml`):

| Environment Variable | Where to Get It | Behavior If Unset |
| --- | --- | --- |
| `SAP_API_KEY` | Free SAP Business Accelerator Hub account at [api.sap.com](https://api.sap.com) -> Profile -> Show API Key | `ODataClient` raises `ODataError("SAP_API_KEY is required...")`; `scripts/real_walkthrough.sh` exits with setup instructions; `@pytest.mark.live` OData tests skip |
| `SAP_ODATA_USER` / `SAP_ODATA_PASSWORD` | Your S/4HANA sandbox admin (Basic auth mode) | `ODataClient` raises `ODataError` |
| `SAP_ODATA_CLIENT_ID` / `SAP_ODATA_CLIENT_SECRET` + `SAP_ODATA_TOKEN_URL` | Your SAP BTP / S/4HANA Cloud Communication Arrangement (OAuth2 mode) | `ODataClient` raises `ODataError` |
| `SAP_ADT_URL`, `SAP_ADT_USER`, `SAP_ADT_PASSWORD` (or `SAP_ADT_BEARER_TOKEN`) | Your own S/4HANA sandbox or BTP ABAP Environment (SAP free Docker & BTP trials are offline until 2027) | `SapOrchestrator` raises `PolicyViolation("ADT_URL_MISSING")`; `@pytest.mark.live` ADT tests skip (`no ABAP system available until SAP trials return in 2027`) |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `SAPCC_LLM_BASE_URL` (+ `SAPCC_LLM_API_KEY`), `AICORE_*` (`sap-genai-hub`), or AWS Bedrock | Any supported LLM provider (auto-detected, or set `SAPCC_LLM_PROVIDER`); see [`docs/LLM_PROVIDERS.md`](docs/LLM_PROVIDERS.md) | `build_llm_provider` raises `LlmConfigError`; never silently falls back to a mock |
| `SAPCC_LLM_PROVIDER` / `SAPCC_LLM_MODEL` / `SAPCC_LLM_MAX_TOKENS` (optional) | Override auto-detected provider (`sap-genai-hub`, `anthropic`, `openai`, `openai_compatible`, `gemini`, `bedrock`), model (`claude-sonnet-5-5`, `gpt-4o-mini`, `gemini-2.5-flash`, `anthropic--claude-3.5-sonnet`, etc.), and max output tokens (or set `[llm] max_tokens` in `policy.toml`) | Auto-detects provider; uses provider default model and `4096` tokens (`8192` for ABAP codegen) |
| `TABPFN_TOKEN` (optional) | Only needed if you intentionally install `tabpfn >= 2.1 / 10.x` instead of the pinned `[ml]` extra (`tabpfn>=2.0,<2.1`) | Pinned `[ml]` extra downloads ungated v2 weights; unpinned versions raise `MlRuntimeError` with setup instructions |

### One-Line Setup per LLM Provider (BYOK)

Set whichever provider you prefer (auto-detected automatically, or override with `SAPCC_LLM_PROVIDER`):

- **Anthropic (default)**: `export ANTHROPIC_API_KEY="<key>"` (default `claude-sonnet-5-5`)
- **OpenAI**: `export OPENAI_API_KEY="<key>"` (default `gpt-4o-mini`)
- **Google Gemini**: `export GEMINI_API_KEY="<key>"` (default `gemini-2.5-flash`)
- **OpenRouter**: `export SAPCC_LLM_BASE_URL="https://openrouter.ai/api/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="anthropic/claude-sonnet-4"`
- **Azure OpenAI**: `export SAPCC_LLM_BASE_URL="https://<res>.openai.azure.com/openai/deployments/<dep>?api-version=2024-10-21" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="<dep>"`
- **Groq**: `export SAPCC_LLM_BASE_URL="https://api.groq.com/openai/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="llama-3.3-70b-versatile"`
- **Mistral**: `export SAPCC_LLM_BASE_URL="https://api.mistral.ai/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="mistral-large-latest"`
- **Local Ollama / vLLM (no key)**: `export SAPCC_LLM_BASE_URL="http://localhost:11434/v1" SAPCC_LLM_MODEL="qwen2.5-coder:14b"`
- **AWS Bedrock (optional `pip install boto3`)**: `export SAPCC_LLM_PROVIDER="bedrock" AWS_REGION="us-east-1" SAPCC_LLM_MODEL="us.anthropic.claude-sonnet-4-20250514-v1:0"`
- **SAP Generative AI Hub / SAP AI Core (`sap-genai-hub` — implemented, not live-verified)**: `export SAPCC_LLM_PROVIDER="sap-genai-hub" AICORE_AUTH_URL="<token-url>" AICORE_CLIENT_ID="<id>" AICORE_CLIENT_SECRET="<secret>" AICORE_BASE_URL="<api-url>" AICORE_RESOURCE_GROUP="default" AICORE_DEPLOYMENT_ID="<deployment-id>"` (see [`docs/LLM_PROVIDERS.md`](docs/LLM_PROVIDERS.md))

## Non-Negotiable Safety Controls

- **Sandbox-only**: Production SIDs (`PRD`, `P01`, `PS4`, `P00`), production host patterns (`prod`, `prd`), and production window titles are refused on OData, ADT, and SAP GUI.
- **Human approval by SHA-256 hash**: Change packages are approved only from a human terminal (`sapcc approve`); MCP tools can never self-approve.
- **Transports assigned only**: Never releases, imports, or deletes transport requests; `SE01`/`SE09`/`SE10`/`STMS` are hard-blocked.
- **Append-only HMAC-SHA256 audit chain**: Verified via `sapcc verify-audit`.
- **Prompt-injection isolation**: Every SAP payload is wrapped inside `untrusted_sap_data` before reaching any model.
- **Clean-room & secret-scan CI**: Every push runs `gitleaks`, `ruff`, `scripts/check_clean_room.py --clone-ref`, unit tests, and live integration tests when CI secrets are configured.

## Quick Run Against Real Endpoints

```bash
pip install -e ".[dev]"
export SAP_API_KEY="<your-sap-hub-api-key>"
# Optional: export ANTHROPIC_API_KEY="<your-anthropic-key>"
# Optional: export SAP_ADT_URL="http://localhost:50000" SAP_ADT_USER="DEVELOPER" SAP_ADT_PASSWORD="<pwd>"
bash scripts/real_walkthrough.sh
```

## Documentation

- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — 10-minute setup & Bring Your Own Keys guide
- [`docs/LLM_PROVIDERS.md`](docs/LLM_PROVIDERS.md) — BYOK LLM provider guide including SAP Generative AI Hub (SAP AI Core) setup
- [`docs/REAL_SYSTEM.md`](docs/REAL_SYSTEM.md) — Standing up Docker SAP ABAP Platform Trial, BTP ABAP, Hub OData, and Windows SAP GUI
- [`docs/ML.md`](docs/ML.md) — TabPFN installation, screening/triage usage, and model weights licensing
- [`docs/MAKE_IT_YOURS.md`](docs/MAKE_IT_YOURS.md) — Forking and customizing for your company under MIT
- [`docs/ISSUE_TO_FIX.md`](docs/ISSUE_TO_FIX.md) | [`docs/REQUEST_TO_BUILD.md`](docs/REQUEST_TO_BUILD.md) | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | [`docs/SECURITY.md`](docs/SECURITY.md)

## License

MIT License — `Copyright (c) 2026 Hemanth Reganti`. See [`LICENSE`](LICENSE).
