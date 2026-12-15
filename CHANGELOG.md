# Changelog

All notable changes to `sap-config-code-agent` will be documented in this file.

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
