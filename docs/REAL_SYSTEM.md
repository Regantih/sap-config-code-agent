# Connecting to a Real SAP System (ABAP Platform Trial, BTP ABAP, S/4HANA Cloud)

`sap-config-code-agent` v1.1 talks to real SAP systems and real models. Mocks are only used inside unit tests.

## 1. Bring Your Own Keys & Credentials

Every user supplies their own credentials via environment variables or `config/policy.toml`. No shared keys or default credentials are shipped with this repository.

| Variable | Purpose | Where to get it |
| --- | --- | --- |
| `SAP_API_KEY` | SAP Business Accelerator Hub sandbox OData APIs (`https://sandbox.api.sap.com`) | Free account at [api.sap.com](https://api.sap.com) -> Profile -> Show API Key |
| `SAP_ODATA_USER` / `SAP_ODATA_PASSWORD` | Basic auth for S/4HANA Cloud / on-premise OData tenants | Your SAP sandbox administrator |
| `SAP_ODATA_CLIENT_ID` / `SAP_ODATA_CLIENT_SECRET` | OAuth2 Client Credentials for BTP / S/4HANA Cloud OData | Your BTP / Communication Arrangement setup |
| `SAP_ADT_URL` | Base URL for ADT REST (`/sap/bc/adt/...`) | Local Docker ABAP Trial (`http://localhost:50000`) or BTP ABAP / S/4 sandbox |
| `SAP_ADT_USER` / `SAP_ADT_PASSWORD` | ABAP developer credentials for ADT REST | Trial default `DEVELOPER` (or your BTP/sandbox user) |
| `SAP_ADT_BEARER_TOKEN` | Optional OAuth bearer token for BTP ABAP Environment | BTP XSUAA / UAA token |
| `SAP_ADT_VERIFY_SSL` | Set to `false` only for local self-signed Docker trial certs | Optional (default `true`) |
| `ANTHROPIC_API_KEY` | Default LLM provider (Claude) for video vision analysis, root-cause, and fit-gap | [console.anthropic.com](https://console.anthropic.com) |
| `OPENAI_API_KEY` | Optional LLM provider (OpenAI) when `llm_provider = "openai"` | [platform.openai.com](https://platform.openai.com) |

If a required key or credential is missing, the corresponding real backend raises an explicit configuration error rather than silently falling back to a mock.

---

## 2. Standing Up the Free SAP ABAP Platform Trial (Docker)

### Prerequisites
- Linux/macOS/Windows with Docker Engine (`>= 16 GB RAM`, `>= 60 GB` free disk).
- Review SAP's Developer Trial license terms before setting `AGREE_TO_SAP_LICENSE=true`.

### Start the container
```bash
docker compose -f docker-compose.abap-trial.yml up -d
docker logs -f sap-abap-trial
```

Wait until the log prints `A4H started` (typically 5-10 minutes on first boot).

### Verify ADT REST reachability
```bash
export SAP_ADT_URL="http://localhost:50000"
export SAP_ADT_USER="DEVELOPER"
export SAP_ADT_PASSWORD="<your-trial-password>"
export SAP_ADT_CLIENT="001"
export SAP_ADT_VERIFY_SSL="false"

curl -i -u "$SAP_ADT_USER:$SAP_ADT_PASSWORD" \
  "$SAP_ADT_URL/sap/bc/adt/discovery?sap-client=$SAP_ADT_CLIENT"
```

### Run live ADT integration tests
```bash
pytest -v -m live tests/test_live_adt.py
```

---

## 3. Connecting to SAP BTP ABAP Environment

1. Create a Service Key for your BTP ABAP Environment instance.
2. Point `sandboxes[0].adt_url` in `config/policy.toml` (or `SAP_ADT_URL`) to your BTP ABAP host (never a production host).
3. Provide `SAP_ADT_BEARER_TOKEN` (from XSUAA) or Basic credentials (`SAP_ADT_USER` / `SAP_ADT_PASSWORD`).
4. Set `[server] backend = "live"` (or `adt_backend = "http_adt"`).

---

## 4. Connecting to SAP Business Accelerator Hub Sandbox (OData)

1. Export `SAP_API_KEY` from your [api.sap.com](https://api.sap.com) profile.
2. Run the live OData integration tests:
   ```bash
   pytest -v -m live tests/test_live_odata.py
   ```
3. Or run the full real walkthrough:
   ```bash
   bash scripts/real_walkthrough.sh
   ```

---

## 5. Connecting to Windows SAP GUI Scripting (`[gui]` extra)

1. Install the optional Windows extra on a Windows host running SAP Logon:
   ```powershell
   pip install -e ".[gui]"
   ```
2. Enable SAP GUI Scripting on the sandbox application server (`sapgui/user_scripting = TRUE`) and in SAP Logon options.
3. Log on to your approved sandbox manually (the agent never types or stores SAP GUI passwords).
4. Set `config_backend = "gui"` in `config/policy.toml`.
