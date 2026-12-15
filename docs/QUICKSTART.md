# Quickstart (10 Minutes, Zero SAP Required)

Get `sap-config-code-agent` installed, verified, and connected to your MCP client using deterministic local mocks — no SAP system and no paid API keys required.

## 1. Prerequisites

- Python **3.11+**
- `git`

## 2. Clone & Install (2 minutes)

```bash
git clone https://github.com/Regantih/sap-config-code-agent.git
cd sap-config-code-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## 3. Run the Full 3-Scenario Mock Walkthrough (1 minute)

```bash
bash scripts/demo_walkthrough.sh
```

This runs:
1. **Scenario 1 (9 steps)**: Config (`OBB8`) + ABAP (`CLAS:ZCL_PAYMENT_HELPER` + ABAP Unit) + ATC/Unit gates + transport assignment + delivery record + HMAC audit verification.
2. **Scenario 2 (`type: fix`)**: Production screen recording -> PII redaction -> masked sandbox master data -> reproduction -> root-cause + conflicts -> fix + regression -> Fix Report.
3. **Scenario 3 (`type: build`)**: New requirement -> fit-gap (`standard_config` + `CDS extension`) -> masked master data -> build + acceptance check -> Build Report.

## 4. Run Tests & Linter (1 minute)

```bash
ruff check src tests
pytest -v
```

## 5. Initialize a Local Key & Start the MCP Server (3 minutes)

```bash
cp config/policy.example.toml policy.toml
sapcc --config policy.toml init-key
sapcc --config policy.toml serve
```

## 6. Connect Your MCP Client (3 minutes)

Example for **Claude Code / Cursor / Codex** (`mcp.json`):

```json
{
  "mcpServers": {
    "sap-config-code-agent": {
      "command": "/path/to/.venv/bin/sapcc",
      "args": ["--config", "/path/to/policy.toml", "serve"]
    }
  }
}
```

When the agent proposes a change package under `packages/proposed/`, review it and approve from **your own terminal**:

```bash
sapcc --config policy.toml approve packages/proposed/cfg-z045.toml
```

Verify your tamper-evident audit chain anytime:

```bash
sapcc --config policy.toml verify-audit
```

Next: read [MAKE_IT_YOURS.md](MAKE_IT_YOURS.md) to fork and customize this server for your company.
