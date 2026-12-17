# Make It Yours (Enterprise Adoption Guide)

> **Take it and make it your own for your company.**

`sap-config-code-agent` is MIT-licensed so your SAP platform team can fork it into your company GitHub organization, rebrand it, enforce your own sandbox policies, integrate your identity provider, and plug in your internal playbooks and ABAP templates.

---

## 1. Fork Into Your Company GitHub Org

```bash
gh repo fork Regantih/sap-config-code-agent --org your-company --clone
cd sap-config-code-agent
git checkout -b main
```

Keep `LICENSE` intact — MIT only requires preserving the copyright notice and license text (`Copyright (c) 2026 Hemanth Reganti`).

## 2. Rename & Rebrand the MCP Server

1. Update package & CLI name in `pyproject.toml`:
   ```toml
   [project]
   name = "acme-sap-mcp"
   [project.scripts]
   acme-sap = "sap_cc_agent.cli:main"
   ```
2. Update `serverInfo.name` in `src/sap_cc_agent/mcp_server.py`:
   ```python
   "serverInfo": {"name": "acme-sap-mcp", "version": "1.0.0"}
   ```

## 3. Set Your Company Sandbox Allowlist & Policy

Edit `config/policy.example.toml` (store your org policy in a protected repo or config management):

```toml
[server]
max_mode = "change"        # start with "read" or "plan" during rollout
backend = "http_adt"       # or "mock" in CI

[[sandboxes]]
sid = "SBX"
client = "200"
role = "sandbox"
adt_url = "https://sbx-s4.corp.internal:44300"

[safety]
production_sids = ["PRD", "P01", "P02", "QAS"]
navigate_allowlist = ["OBB8", "OBA3", "OB52", "SE16"]
allowed_abap_namespaces = ["ZACME_", "YACME_"]
max_atc_priority_block = 2
require_unit_tests_pass = true
```

## 4. Plug In Company SSO / Identity for Approvers

`ApprovalStore` (`src/sap_cc_agent/core/packages.py`) records the OS user and signs approvals with the local HMAC key. To bind approvals to corporate SSO (Okta / Entra ID / OIDC):

- Require an OIDC ID token or short-lived SSH/hardware-key signature inside `cli.py`'s `cmd_approve`.
- Record `approver_sub`, `approver_email`, and `change_ticket` (ServiceNow / Jira / ChaRM ID) in the signed approval payload.
- Run the MCP server under a dedicated service account whose OS user cannot write to the human-owned `approvals.json` or `signing.key` files.

## 5. Add Company Config Playbooks & ABAP Templates

- Store reusable change-package templates under `packages/templates/` (e.g., FI payment terms, SD pricing, clean-core RAP BOs, CDS `ZI_*` / `ZC_*` views).
- Add your company ABAP naming prefixes (`ZACME_CL_*`, `ZI_ACME_*`) to `allowed_abap_namespaces` in policy.
- Enforce your internal ATC check variant by passing your variant name in `HttpAdtBackend.run_atc`.

## 6. Add or Remove MCP Tools

All MCP tools are declared in one dictionary: `TOOL_REGISTRY` in `src/sap_cc_agent/mcp_server.py`.

- **Remove a tool** (e.g., disable `code_delete` completely): delete its entry from `TOOL_REGISTRY`.
- **Add a tool** (e.g., `sap_charm_link_ticket`): add a `tool_charm_link_ticket` method on `SapOrchestrator` and register `"charm_link_ticket"` in `TOOL_REGISTRY`.

## 7. Connect Your Team's MCP Client

### Claude Code
```bash
claude mcp add acme-sap -- /path/to/.venv/bin/acme-sap --config /etc/acme-sap/policy.toml serve
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "acme-sap": {
      "command": "/path/to/.venv/bin/acme-sap",
      "args": ["--config", "/etc/acme-sap/policy.toml", "serve"]
    }
  }
}
```

### Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.acme-sap]
command = "/path/to/.venv/bin/acme-sap"
args = ["--config", "/etc/acme-sap/policy.toml", "serve"]
```

## 8. Plug In Your Company's LLM Provider (BYOK)

`sap-config-code-agent` works with any LLM via `SAPCC_LLM_PROVIDER` (or auto-detects from whichever key is exported; keys are never logged or committed):

- **Anthropic**: `export ANTHROPIC_API_KEY="<key>"`
- **OpenAI**: `export OPENAI_API_KEY="<key>"`
- **Google Gemini**: `export GEMINI_API_KEY="<key>"`
- **Azure OpenAI**: `export SAPCC_LLM_BASE_URL="https://<res>.openai.azure.com/openai/deployments/<dep>?api-version=2024-10-21" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="<dep>"`
- **OpenRouter**: `export SAPCC_LLM_BASE_URL="https://openrouter.ai/api/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="<model>"`
- **Groq**: `export SAPCC_LLM_BASE_URL="https://api.groq.com/openai/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="llama-3.3-70b-versatile"`
- **Mistral**: `export SAPCC_LLM_BASE_URL="https://api.mistral.ai/v1" SAPCC_LLM_API_KEY="<key>" SAPCC_LLM_MODEL="mistral-large-latest"`
- **Local Ollama / vLLM**: `export SAPCC_LLM_BASE_URL="http://localhost:11434/v1" SAPCC_LLM_MODEL="qwen2.5-coder:14b"`
- **AWS Bedrock (`pip install boto3`)**: `export SAPCC_LLM_PROVIDER="bedrock" AWS_REGION="us-east-1" SAPCC_LLM_MODEL="us.anthropic.claude-sonnet-4-20250514-v1:0"`

## 9. Wire Into CI & Change Management

- **CI**: Run `ruff check src tests`, `pytest -v`, and `bash scripts/demo_walkthrough.sh` on every PR (see `.github/workflows/ci.yml`).
- **Change Management (ChaRM / ServiceNow / Jira)**: Attach the generated Markdown Delivery / Fix / Build Reports (`state/records/*.md`) and `sapcc verify-audit` output to your change ticket before any human Transport Owner manually releases a transport.

## 9. Keep the Safety Gates On

When customizing, **do not disable**:
1. Production SID/host/title refusal (`Policy.check_sandbox`).
2. Interactive human SHA-256 package approval (`sapcc approve`).
3. No transport release/import/delete.
4. ATC + ABAP Unit + diff-review gates before activation.
5. `wrap_untrusted` prompt-injection isolation and PII redaction.

## 10. MIT Attribution

Keep the `LICENSE` file (`Copyright (c) 2026 Hemanth Reganti`) in your fork. Beyond that, you have full freedom to modify, rebrand, deploy internally, or distribute under MIT.
