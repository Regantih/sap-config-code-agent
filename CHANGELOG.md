# Changelog

All notable changes to `sap-config-code-agent` will be documented in this file.

## [1.1.0] - 2026-12-16

### Added
- **Real OData v2/v4 Backend (`ODataClient` & `ODataConfigBackend`)**: Supports SAP Business Accelerator Hub (`APIKey`), Basic auth, and OAuth2 Client Credentials; gzip/deflate decompression, CSRF token fetch, `$batch` multipart requests, paging (`@odata.nextLink` / `d.__next`), retries, and ETag/`If-Match`. Includes real Hub sandbox master-data replication (`sap_odata_replicate_master_data`) for Business Partner, Customer, Supplier, Product, and Sales Order with PII redaction.
- **Hardened Real ADT REST Backend (`HttpAdtBackend`)**: Dynamic sandbox rebinding on `select_sandbox`, HTTP 404 new-object diff support, activation status metadata check on `read_object`, `CLAS`/`PROG` ADT XML creation payloads, production-host refusal, `docker-compose.abap-trial.yml`, and `docs/REAL_SYSTEM.md`.
- **Real Windows SAP GUI Scripting Backend (`WindowsSapGuiBackend`, `[gui]` extra)**: `pywin32` COM automation against an authenticated Windows SAP Logon sandbox session with full policy enforcement.
- **Real LLM Reasoning, ABAP Cloud Codegen & Multi-Provider BYOK**: Supports Anthropic (`claude-sonnet-5-5` default), OpenAI, Google Gemini (`GEMINI_API_KEY`), generic OpenAI-compatible endpoints (`SAPCC_LLM_BASE_URL` for Azure OpenAI, OpenRouter, Groq, Mistral, Ollama/vLLM), optional AWS Bedrock (`bedrock`), and **SAP Generative AI Hub / SAP AI Core (`sap-genai-hub`)** with OAuth2 client-credentials token caching/refresh, `AI-Resource-Group`, Orchestration + direct Anthropic/OpenAI deployment inference, and configurable `max_tokens` (`SAPCC_LLM_MAX_TOKENS` / `[llm] max_tokens`, default `8192` for codegen) with clear truncation errors. Includes `llm/codegen.py` (ABAP Cloud `CLAS`/`DDLS`/`BDEF` + ABAP Unit generation, Clean Core static linter), bounded write-test-fix loop (`sap_code_write_test_fix`, `sap_code_generate`, `codegen_max_iterations = 3`), and offline package generation clearly labeled not compiled.
- **Real TabPFN ML Module (`[ml]` extra)**: Pinned open-source `tabpfn>=2.0,<2.1` + `scikit-learn>=1.4,<1.8` per-entity master-data anomaly screening (`sap_ml_screen_master_data`) and work-item triage (`sap_ml_triage`) with `data/ticket_history_seed.csv`, held-out accuracy reporting, `TABPFN_TOKEN` BYO error handling, and weights licensing documentation (`docs/ML.md`).
- **Real Walkthrough & Live CI**: `scripts/real_walkthrough.sh`, `@pytest.mark.live` integration tests, `gitleaks` CI secret scanning, and Bring Your Own Keys documentation in `README.md`, `docs/QUICKSTART.md`, and `docs/LLM_PROVIDERS.md`.

### Live Verification Status (v1.1.0)
- **Ran live**: SAP Business Accelerator Hub sandbox OData (`sandbox.api.sap.com`) with PII redaction, TabPFN (`[ml]`), LLM fit-gap, and LLM ABAP codegen of CDS view + ABAP Unit class.
- **Built and unit-tested only**: ADT write / ATC / ABAP Unit run, SAP GUI scripting config, `sap-genai-hub` provider, and codegen compile.
- **Not live-verified until SAP trials return in 2027**: Live ABAP/GUI sandbox execution (SAP discontinued the ABAP Cloud Developer Trial Docker image on 2026-11-17 and SAP BTP trials are offline until 2027; `@pytest.mark.live` ADT tests skip with `"no ABAP system available until SAP trials return in 2027"` unless a user supplies their own `SAP_ADT_URL` + credentials).

## [1.0.0] - 2026-12-15

### Added
- **Safety & Approval Core**: Domain-separated HMAC-SHA256 envelopes (`v`, `purpose`, `kid`, `exp`), sandbox allowlist with production SID/host/title refusal, default-deny transaction navigation, per-field/per-checkbox/per-code-object TOML change packages, human-terminal SHA-256 approval CLI (`sapcc approve`), append-only HMAC hash-chained audit log, SQLite WAL run journal, and `untrusted_sap_data` prompt-injection isolation.
- **Config Module**: API-first (`odata:`, `bcset:`) and guarded GUI configuration execution, partial-batch dirty-state tracking, F8/execute and post-action blocked-transaction guards, customizing transport assignment (never released), verification by re-read, and timeout recovery.
- **ABAP Code Module (ADT REST)**: Real `HttpAdtBackend` (`CLAS`, `PROG`, `DDLS`, `BDEF`, `SRVD`) plus deterministic `MockAdtBackend`, customer namespace enforcement (`Z*`/`Y*`), mandatory unified diff review, syntax check, ATC priority gate, ABAP Unit gate, activation, and explicit deletion guard.
- **Unified Work-Item Pipeline (`fix | build`)**:
  - **Issue-to-Fix (`type: fix`)**: Production screen recording analysis behind a pluggable `VideoAnalyzer` interface + deterministic mock, PII redaction before downstream use, masked sandbox master-data replication package, sandbox reproduction (with stop-on-missing-prerequisites), root-cause classification, conflict detection, regression replay, and Fix Report.
  - **Request-to-Build (`type: build`)**: Requirement intake (text, spec doc, or walkthrough recording), structured user story & acceptance criteria, fit-gap analysis (standard config vs. custom code vs. BAdI/RAP/CDS extension), masked sandbox master data, build/test/verify, and unified Delivery Report with functional/technical spec and test evidence.
- **MCP Server**: Zero-dependency stdio JSON-RPC 2.0 server exposing 37 `sap_*` tools.
- **Zero-SAP Demo & Enterprise Docs**: `scripts/demo_walkthrough.sh` (3 scenarios), `docs/QUICKSTART.md`, `docs/MAKE_IT_YOURS.md`, `docs/ISSUE_TO_FIX.md`, `docs/REQUEST_TO_BUILD.md`, `docs/INSTALL.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and GitHub Actions CI.
