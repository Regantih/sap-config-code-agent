# Architecture

## Module Layout

```text
src/sap_cc_agent/
├── core/
│   ├── envelope.py     # Versioned, domain-separated HMAC-SHA256 envelopes (v, purpose, kid, exp)
│   ├── policy.py       # Sandbox allowlist, production blocks, default-deny tcodes, ABAP namespace guard
│   ├── packages.py     # TOML change packages (per-field/checkbox/code scope) + signed human approvals
│   ├── audit.py        # Append-only HMAC-authenticated hash-chained audit log (with file locking)
│   ├── journal.py      # SQLite WAL run journal (runs, commands, checkpoints, verifications, code_gates)
│   ├── sanitize.py     # Prompt-injection isolation (untrusted_sap_data) + secret/control-char redaction
│   └── docs_gen.py     # Markdown delivery record generator
├── config_mod/
│   ├── backend.py      # ConfigBackend protocol (API-first OData/BC Set + guarded GUI)
│   ├── mock_backend.py # Deterministic mock SAP customizing backend
│   └── service.py      # Batch execution, dirty tracking, F8/post-action guards, transport assignment, recovery
├── code_mod/
│   ├── backend.py      # AdtBackend protocol
│   ├── adt_http.py     # Real SAP ADT REST client (CSRF, lock/unlock, CLAS/PROG/DDLS/BDEF/SRVD, ATC, Unit)
│   ├── mock_backend.py # Deterministic mock ADT backend
│   └── service.py      # Diff review, syntax, ATC, ABAP Unit, activation, and explicit deletion gates
├── issue_mod/
│   ├── analyzer.py     # Pluggable VideoAnalyzer protocol + deterministic MockVideoAnalyzer
│   ├── redactor.py     # PII redaction (email, IBAN, tax ID, phone, card, entity names)
│   └── service.py      # Unified WorkItem (fix | build) 9-stage pipeline + conflict/delivery reports
├── orchestrator.py     # Single-lock SapOrchestrator coordinating all 37 MCP tools
├── mcp_server.py       # Zero-dependency stdio JSON-RPC 2.0 MCP server
└── cli.py              # Human-only CLI (init-key, approve, revoke, clear-halt, verify-audit, runs, serve)
```

## Unified Work-Item Pipeline (`fix | build`)

Both **Issue-to-Fix** (`type: fix`) and **Request-to-Build** (`type: build`) share one 9-stage pipeline:
`intake -> understand -> replicate_data -> plan_package -> approve -> implement -> test -> verify -> deliver_report`.

## MCP Tool Groups (37 Tools)

- **Governance (9)**: `sap_status`, `sap_select_sandbox`, `sap_list_packages`, `sap_propose_package`, `sap_begin_run`, `sap_checkpoint`, `sap_end_run`, `sap_generate_record`, `sap_verify_audit`
- **Config (9)**: `sap_cfg_list_sessions`, `sap_cfg_get_screen`, `sap_cfg_start_transaction`, `sap_cfg_apply_batch`, `sap_cfg_apply_api`, `sap_cfg_assign_transport`, `sap_cfg_verify`, `sap_cfg_diagnose`, `sap_cfg_recover`
- **Code / ADT (10)**: `sap_code_search`, `sap_code_read`, `sap_code_diff`, `sap_code_create`, `sap_code_edit`, `sap_code_syntax_check`, `sap_code_run_atc`, `sap_code_run_unit_tests`, `sap_code_activate`, `sap_code_delete`
- **Issue-to-Fix & Request-to-Build (9)**: `sap_issue_analyze_recording`, `sap_issue_propose_master_data`, `sap_issue_reproduce`, `sap_issue_root_cause`, `sap_issue_verify_regression`, `sap_issue_fix_report`, `sap_req_intake`, `sap_req_fit_gap`, `sap_work_deliver_report`
