# Installation & Sandbox Connection Guide

## Local / Mock Installation (Zero SAP)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp config/policy.example.toml policy.toml
sapcc --config policy.toml init-key
bash scripts/demo_walkthrough.sh
```

## Connecting to a Real S/4HANA Sandbox (ADT REST)

1. Verify your S/4HANA **sandbox** has SICF node `/sap/bc/adt` active and TLS enabled.
2. Create a sandbox-only technical user with restricted developer authorizations (`S_DEVELOP` limited to `Z*`/`Y*` packages, **without** `S_TRANSPRT` release/import authorizations).
3. Set environment variables (never put credentials in `policy.toml` or git):
   ```bash
   export SAP_ADT_USER="DEV_SANDBOX_USER"
   export SAP_ADT_PASSWORD="..."        # or SAP_ADT_BEARER_TOKEN for OAuth/SSO
   ```
4. Update `policy.toml`:
   ```toml
   [server]
   backend = "http_adt"
   max_mode = "change"

   [[sandboxes]]
   sid = "S4S"
   client = "100"
   role = "sandbox"
   adt_url = "https://s4s-sandbox.corp.internal:44300"
   ```
5. Start the MCP server: `sapcc --config policy.toml serve`.
