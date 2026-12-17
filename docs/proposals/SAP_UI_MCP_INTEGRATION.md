# Scope Proposal: Integrating `DidroAI/sap-ui-mcp` (`sap-ui-automation`) as the Live UI-Driving Layer

**Status:** Scoping only (no product code changes yet)  
**Target Branch:** `develop`  
**Candidate Dependency:** [`DidroAI/sap-ui-mcp`](https://github.com/DidroAI/sap-ui-mcp) — npm package `sap-ui-automation` (MIT license; README cites v0.6 maturity, repository `package.json` is at `0.7.5`)

---

## Executive Summary

Today, `sap-config-code-agent` ships a Windows-only SAP GUI COM backend (`WindowsSapGuiBackend` in `src/sap_cc_agent/config_mod/sapgui_win.py`) that is **implemented, not live-verified** and only covers classic SAP GUI for Windows via `pywin32`. Meanwhile, `sap-ui-automation` provides an MIT-licensed, out-of-process MCP server / CLI / SDK that reads and drives four SAP UI surfaces — **SAP GUI for Windows**, **SAP GUI for HTML (Web GUI)**, **SAP Fiori**, and **Web Dynpro** — using compact structured screen models, diff views, record/replay, and a fail-closed `SAP_WRITE=off` read-only guard.

**Recommendation:** Adopt `sap-ui-automation` as an **optional, pinned external runtime dependency** behind our existing `ConfigBackend` protocol (`SapUiMcpBackend`), keeping `sap-config-code-agent` as the sole control plane ("the brain"): intake, PII redaction, TabPFN screening, LLM fit-gap and ABAP Cloud codegen, SHA-256 human-approved change packages, sandbox-only enforcement, transport-assignment-only guardrails, and hash-chained audit logs.

---

## 1. Capability Comparison: `sap-ui-automation` vs. Current `WindowsSapGuiBackend`

| Dimension | Current `WindowsSapGuiBackend` (`sapgui_win.py`) | With `sap-ui-automation` (`SapUiMcpBackend`) |
| --- | --- | --- |
| **Supported UI surfaces** | SAP GUI for Windows (COM scripting) only | SAP GUI for Windows (scripting + experimental DIAG), Web GUI, SAP Fiori, Web Dynpro |
| **OS support** | Windows only (`win32com` / `pywin32`) | Windows (all 4 surfaces); macOS & Linux (Web GUI, Fiori, Web Dynpro via Chrome/Edge/Docker) |
| **Control coverage** | Shallow recursive walk (`depth <= 6`) of text/combo/checkbox fields only | Full SAP screen model: ALV grids, table controls, trees (`path`), tabs, menus, dropdowns, F4 value help, popups, status bar |
| **Token & round-trip efficiency** | Full flat field map on every call | Compact text/structured view (`SAP_STRUCTURED=on`) + screen diffs + batched `actions` (up to 20 steps) |
| **Record / replay** | None | Built-in action recording, deterministic replay, and export (Playwright, VBScript, Gherkin, Cloud ALM) |
| **Live verification status** | Implemented, not live-verified | Upstream tested on live ECC & S/4HANA; our adapter will remain **implemented, not live-verified** until an SAP sandbox is available |

### Gaps It Closes
- **Cross-platform browser-based SAP UI:** Unlocks Web GUI, Fiori, and Web Dynpro on Linux/macOS (including headless Chromium in Docker) without needing Windows COM.
- **Rich SAP controls:** Replaces our minimal 4-control COM tree walk with native handling for ALV grids, SPRO/IMG tree nodes (`tree` by `path`), table scrolling, F4 value help, and popup state.
- **Defense-in-depth read-only guard:** Adds a second fail-closed write classifier (`SAP_WRITE=off`) inside the UI driver itself, beneath our Python policy engine.
- **Deterministic replay:** Allows approved customizing runs to be recorded and replayed as regression checks.

### Gaps It Does NOT Close (Must Stay in `sap-config-code-agent`)
- **SPRO / IMG customizing semantics:** `sap-ui-automation` is a generic screen driver; it has no awareness of IMG activity IDs, maintenance view structures (`SM30`/`OBB8`/etc.), or customizing vs. business-data transactions. SPRO tree navigation (`path`) is possible, but customizing intent, view selection, and verification expectations remain our pipeline's responsibility.
- **Transport request lifecycle:** `sap-ui-automation` has no concept of workbench/customizing transport requests, `KO008-TRKORR` popup binding, or preventing transport release/import (`SE01`/`SE09`/`SE10`/`STMS`). Our `ConfigService.assign_transport()` and `blocked_transactions` policy remain authoritative.
- **Human SHA-256 package approval & field-value binding:** Upstream only relies on MCP client tool-approval prompts and does not validate typed field values against a signed/hashed change package.
- **PII redaction, untrusted-data isolation, and hash-chained audit trail:** Upstream writes a local JSONL ledger containing typed values; our `sanitize.wrap_untrusted`, PII redactor, SQLite journal, and tamper-evident audit chain must wrap every call and output.
- **OData / ADT / LLM / ML pipeline:** Master-data replication, TabPFN screening, fit-gap analysis, and ABAP Cloud codegen remain entirely inside `sap-config-code-agent`.

---

## 2. Integration Design (Zero Vendored Code)

- **Dependency model (no vendoring, no copied source):**
  - Do **not** copy or vendor any files from `DidroAI/sap-ui-mcp`.
  - Users who enable the UI-MCP backend install the pinned npm package externally (Node.js `>= 22`), e.g. `npm install -g sap-ui-automation@0.7.5` (exact pinned version, upgraded only after contract tests pass), or configure `npx --no-install sap-ui-automation` / explicit binary path in `policy.toml`.
  - Core Python installation (`pip install -e .`) stays Node-free; this backend is strictly optional (`[config] backend = "sap_ui_mcp"`).
- **Adapter architecture (`src/sap_cc_agent/config_mod/sap_ui_mcp.py`):**
  - Implements the existing `ConfigBackend` protocol (`src/sap_cc_agent/config_mod/backend.py`): `health`, `list_sessions`, `select_session`, `read_screen`, `start_transaction`, `execute_batch`, `assign_transport`, and `command_ledger_status` (`apply_api_config`/`read_api_config` raise `API_NOT_SUPPORTED_ON_GUI`, matching `WindowsSapGuiBackend`).
  - Communicates over **MCP stdio** (preferred for lower latency and persistent session state, with `SAP_STRUCTURED=on` for machine-readable JSON payloads) or **CLI subprocess** (`sap-ui-automation --json` fallback for stateless scripting).
  - Translates our `ConfigService` batch steps (`set_text`, `set_combo`, `set_checkbox`, `press`, `key`) into `sap_act` calls after all Python policy and package-value checks have passed.
- **Branding, License & Attribution (no co-branding):**
  - The product is **`sap-config-code-agent` only** — no co-branding. `DidroAI/sap-ui-mcp` (`sap-ui-automation`) must appear **only** as an optional third-party dependency and must **not** appear in the `README.md` headline, tagline, logo, release titles, or explainer videos.
  - `DidroAI/sap-ui-mcp` (both main package and `extension/`) is MIT-licensed (`Copyright (c) 2026 Didro`).
  - Place the MIT credit strictly in a top-level `THIRD_PARTY_NOTICES` file, noting `sap-ui-automation` is an optional external dependency and not bundled.
  - Keep `scripts/check_clean_room.py` intact (and never copy code from any third-party repo).

---

## 3. Guardrail Mapping

Our Python `Policy`, `ChangePackage`, `ConfigService`, and `AuditLog` remain the **primary security boundary**; `sap-ui-automation`'s environment variables act as a **second, fail-closed layer** enforced on the child process:

| `sap-config-code-agent` Guardrail | How It Maps to `sap-ui-automation` |
| --- | --- |
| **Sandbox-only SID/client enforcement & production refusal** | Our `Policy.check_sandbox()` runs before `select_session` and on every screen response (checking SID, client, window title, host). In addition, the adapter sets `SAP_ALLOW_SYSTEMS=<allowed_sid>/<allowed_client>` on the child process so non-sandbox sessions are hidden and refused at the driver layer. |
| **Approve-by-hash before any write** | `ConfigService` requires an active run backed by a human-approved SHA-256 `ChangePackage` and verifies every field/checkbox value against the package before dispatching. |
| **`SAP_WRITE=off` by default; on only after approval** | **Critical:** Upstream defaults `SAP_WRITE=on`. Our adapter must **always** launch the read/navigate subprocess with `SAP_WRITE=off` explicitly set in `env`. Only during `execute_batch(..., allow_save=True)` or `assign_transport()` inside an active, hash-approved `change` run does the adapter issue a scoped write call (and immediately reverts/uses a read-only process for all other operations). |
| **Transports assigned only — never released or imported** | `SE01`, `SE09`, `SE10`, `STMS` (and all other `policy.blocked_transactions`) are passed in `SAP_BLOCK_TCODES` alongside our Python `check_transaction` / `check_post_action_transaction` checks. When a package declares allowed transactions, `SAP_ALLOW_TCODES` is also populated. `assign_transport()` only fills the approved transport ID (`pkg.customizing_transport`) in the transport popup (`wnd[1]`) and never opens transport organizer transactions. |
| **No credentials to the agent** | `sap-ui-automation` never accepts or types passwords and blocks password fields / logon screens. Our adapter keeps `SAP_ALLOW_LOGOFF=off`, `SAP_RECORD_TOOLS=off`, `SAP_CODE_TOOLS=off`, and does **not** expose `sap_logon` unless a human explicitly opts into the Chrome extension's OS-keychain logon flow. |
| **No raw `okcd` typing & halt patterns** | `ConfigService` blocks `okcd` in `set_text` (upstream also restricts `okcd` to `{"do": "okcode"}` checked against `SAP_ALLOW_TCODES`/`SAP_BLOCK_TCODES`). Every screen/popup/statusbar returned by `sap-ui-automation` passes through `ConfigService._post_check()` (halt patterns, blocked tcodes) and `wrap_untrusted()`. |

---

## 4. Test Plan

- **Unit tests (mocks/fakes only — no live SAP system required):**
  - Inject a fake MCP stdio / CLI subprocess transport in `tests/test_sap_ui_mcp_backend.py`.
  - Verify `SAP_WRITE=off` is explicitly passed for `health`, `list_sessions`, `select_session`, `read_screen`, `start_transaction`, and `execute_batch(..., allow_save=False)`.
  - Verify `SAP_WRITE=on` is **only** enabled when `allow_save=True` under an active hash-approved `change` run (and refused otherwise).
  - Verify `SAP_ALLOW_SYSTEMS`, `SAP_ALLOW_TCODES`, `SAP_BLOCK_TCODES` (including `SE01`/`SE09`/`SE10`/`STMS`), and `SAP_ALLOW_LOGOFF=off` are always injected into the subprocess environment.
  - Verify production SID / title refusal, `okcd` refusal, halt-pattern triggering on returned popups/statusbar, `assign_transport` popup binding (`KO008-TRKORR`), subprocess timeout/crash recovery, and structured-output parsing errors.
  - Verify `gitleaks`, `ruff`, and `scripts/check_clean_room.py` remain green.
- **Live verification status:**
  - We have **no live SAP sandbox** available (ABAP Docker trial discontinued 2026-11-17; SAP BTP trials offline until 2027).
  - Add an `@pytest.mark.live` integration test skipped by default with the clear reason: `"no SAP GUI / Web GUI sandbox available until SAP trials return in 2027"`.
  - Document `sap_ui_mcp` explicitly in `README.md`, `CHANGELOG.md`, and `docs/REAL_SYSTEM.md` as **implemented, not live-verified** — never claim a live run occurred.

---

## 5. Effort Estimate and Risks

### Effort Estimate
- **Total:** ~1–2 Devin sessions (~1 week of human engineering effort) when greenlit for implementation:
  1. `SapUiMcpBackend` adapter (MCP stdio client + env-guardrail builder + `ConfigBackend` mapping) + `policy.toml` / `orchestrator.py` wiring (~0.5 session).
  2. Mocked unit test suite + skipped `@pytest.mark.live` test (~0.5 session).
  3. `THIRD_PARTY_NOTICES`, `docs/REAL_SYSTEM.md`, and `config/policy.example.toml` documentation (keeping `sap-config-code-agent`-only branding with no co-branding) + CI verification (~0.25–0.5 session).

### Risks & Mitigations

| Risk | Severity | Details & Mitigation |
| --- | --- | --- |
| **Pre-1.0 maturity (`0.6.x` / `0.7.x`)** | Medium | Upstream README notes v0.6 maturity while `package.json` is at `0.7.5` with active iteration (`SAP_STRUCTURED`, DIAG reader experimental). **Mitigation:** Pin an exact npm version in docs/config, validate `sap-ui-automation --version` in `health()`, and keep a narrow adapter interface so upstream schema changes stay isolated to one file. |
| **Windows-only SAP GUI scripting** | Medium | Classic SAP GUI for Windows still requires Windows + SAP Logon + `sapgui/user_scripting = TRUE`. **Mitigation:** Document clearly that cross-platform Linux/macOS support uses **Web GUI / Fiori / Web Dynpro** in Chrome/Edge/Docker, not SAP GUI for Windows. |
| **Chrome extension license & enterprise permissions** | Low (license) / Medium (IT policy) | Verified `extension/LICENSE` is **MIT (`Copyright (c) 2026 Didro`)** — fully compatible with our MIT repository. However, `extension/manifest.json` requests Chrome `debugger`, `nativeMessaging`, and `optional_host_permissions` (`http(s)://*/*`), which enterprise IT teams frequently restrict. **Mitigation:** Support `SAP_BROWSER=launch` or `SAP_CHROME_CDP` as extension-free defaults; treat the Chrome extension as strictly optional. |
| **Upstream default `SAP_WRITE=on`** | High if misconfigured | Leaving `SAP_WRITE` unset allows writes in `sap-ui-automation`. **Mitigation:** Adapter always constructs an explicit environment dict with `SAP_WRITE=off` by default and unit-tests that `SAP_WRITE` is never omitted. |
| **Node.js `>= 22` runtime dependency** | Low | Introduces Node.js alongside Python for users who choose this backend. **Mitigation:** Keep it an optional backend; `health()` returns a clear diagnostic if `node` or `sap-ui-automation` is not installed. |
| **Upstream ledger stores typed values** | Low | `SAP_LEDGER` defaults to `on` and logs typed values locally. **Mitigation:** Adapter sets `SAP_LEDGER=off` by default (relying on our own PII-redacted, hash-chained `AuditLog`) unless explicitly enabled by policy. |
