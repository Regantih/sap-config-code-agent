# Quickstart (10 Minutes)

Get `sap-config-code-agent` running against real SAP endpoints with your own keys.

## 1. Install

```bash
git clone https://github.com/Regantih/sap-config-code-agent.git
cd sap-config-code-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Optional extras:
# pip install -e ".[ml]"    # Real TabPFN master-data screening & work-item triage
# pip install -e ".[gui]"   # Real Windows SAP GUI Scripting COM (Windows only)
```

## 2. Bring Your Own Keys

This project is strictly **bring-your-own-key**. No API keys or shared SAP endpoints are bundled. Export only the keys for the real backends you use:

| Variable | Where to Get It | What Fails Gracefully Without It |
| --- | --- | --- |
| `SAP_API_KEY` | Free account at [api.sap.com](https://api.sap.com) -> Profile -> Show API Key | Real Hub OData calls raise `ODataError("SAP_API_KEY is required...")`; `scripts/real_walkthrough.sh` exits immediately; live OData tests skip |
| `SAP_ODATA_USER` / `SAP_ODATA_PASSWORD` | Your SAP S/4HANA sandbox admin (Basic auth) | Basic-auth OData calls raise `ODataError` |
| `SAP_ODATA_CLIENT_ID` / `SAP_ODATA_CLIENT_SECRET` / `SAP_ODATA_TOKEN_URL` | Your SAP BTP / S/4HANA Cloud Communication Arrangement (OAuth2) | OAuth2 OData calls raise `ODataError` |
| `SAP_ADT_URL`, `SAP_ADT_USER`, `SAP_ADT_PASSWORD` (or `SAP_ADT_BEARER_TOKEN`) | Your own S/4HANA sandbox or BTP ABAP Environment (SAP free Docker & BTP trials are offline until 2027; see [`docs/REAL_SYSTEM.md`](REAL_SYSTEM.md)) | Live ADT mode raises `PolicyViolation("ADT_URL_MISSING")`; live ADT tests skip (`no ABAP system available until SAP trials return in 2027`) |
| `ANTHROPIC_API_KEY` (default) or `OPENAI_API_KEY` | [console.anthropic.com](https://console.anthropic.com) or [platform.openai.com](https://platform.openai.com) | LLM reasoning raises `LlmConfigError` (no silent mock fallback) |

Never commit credentials to git or put them inside `config/policy.toml`.

## 3. Run the Real Walkthrough

```bash
export SAP_API_KEY="<your-sap-hub-api-key>"
# Optional: export ANTHROPIC_API_KEY="<your-anthropic-key>"
# Optional: export SAP_ADT_URL="http://localhost:50000" SAP_ADT_USER="DEVELOPER" SAP_ADT_PASSWORD="<pwd>"
bash scripts/real_walkthrough.sh
```

This pulls real Business Partner, Customer, Supplier, Product, and Sales Order samples from SAP Business Accelerator Hub (`https://sandbox.api.sap.com`), masks PII with the built-in redactor, screens the dataset with TabPFN (if `[ml]` is installed), runs LLM fit-gap analysis (if an LLM key is set), and checks ADT discovery (if `SAP_ADT_URL` is set).

## 4. Initialize Local Signing Key & Policy

```bash
cp config/policy.example.toml config/policy.toml
sapcc init-key --policy config/policy.toml
```

## 5. Run Tests

```bash
# Offline unit tests (mocks used ONLY inside unit tests)
pytest -v -m "not live"

# Live integration tests (run automatically for every credential exported in your env)
pytest -v -m live
```

## 6. Start the MCP Server

```bash
sapcc serve --policy config/policy.toml
```

Connect your MCP client (Claude Code, Codex, Cursor) — see [`docs/MAKE_IT_YOURS.md`](MAKE_IT_YOURS.md) for client configuration snippets.
