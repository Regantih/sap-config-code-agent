# SAP Config + ABAP Code Agent (`sap-config-code-agent`)

> **Take it and make it your own for your company.**

An MIT-licensed, human-gated MCP server for **SAP S/4HANA sandbox automation** that handles both **customizing configuration** and **ABAP development (ADT REST)** — whether you are **fixing broken functionality** or **building new functionality**.

---

## Two Front Doors, One Safety-First Pipeline

Every request flows through a single unified Work-Item model (`type: fix | build`) and one 9-stage pipeline:

```text
intake -> understand -> replicate data -> plan package -> approve -> implement -> test -> verify -> deliver report
```

- **Issue-to-Fix (`type: fix`)**: Submit a screen recording (`.mp4`) of a production issue. The agent samples frames/OCR + transcript, **redacts all PII first**, replicates minimal masked master data into an approved **sandbox** (never touching production), reproduces the bug (or stops and lists what is missing), root-causes config vs. code, applies the human-approved fix, runs ATC + ABAP Unit + regression replay, and delivers a Fix Report with conflicts, required approvals, risks, and recommendations. See [docs/ISSUE_TO_FIX.md](docs/ISSUE_TO_FIX.md).
- **Request-to-Build (`type: build`)**: Submit a requirement as text, a spec doc, or a process walkthrough recording. The agent structures a user story and acceptance criteria, runs a **fit-gap analysis** (standard config vs. custom code vs. clean-core extension like BAdI/RAP/CDS), replicates masked sandbox master data, proposes a build package, builds & tests after human hash approval, and delivers the same report plus functional/technical specification and test evidence. See [docs/REQUEST_TO_BUILD.md](docs/REQUEST_TO_BUILD.md).

---

## Hard Safety Guarantees

- **Sandbox only**: Production SIDs (`PRD`, `P01`, `PS4`, etc.), hosts, and window titles are refused in code. The agent **never connects to or writes to production**.
- **Human hash approval**: Change packages (TOML) are approved strictly by SHA-256 hash from the human's interactive terminal (`sapcc approve`). No MCP tool can self-approve.
- **Per-field & per-checkbox scope**: Every field value, checkbox state, and ABAP object (`Z*`/`Y*` namespace only) must be explicitly declared in the approved package.
- **Code quality gates**: Unified diff review, syntax check, ATC priority gate (0 P1/P2 findings), and ABAP Unit gate (0 failures) are enforced before activation. Object deletion is hard-blocked unless explicitly approved.
- **Transports assigned, never released**: Customizing and workbench transports are assigned only. Release, import, and delete are never implemented or allowed.
- **Tamper-evident audit**: Append-only HMAC-authenticated hash chain (`sapcc verify-audit`) + SQLite WAL run journal.
- **Prompt-injection isolation**: All SAP screen, ADT, and recording content is sanitized and wrapped as `untrusted_sap_data`.

---

## Run the Zero-SAP Demo in 60 Seconds

```bash
git clone https://github.com/Regantih/sap-config-code-agent.git
cd sap-config-code-agent
bash scripts/demo_walkthrough.sh
```

The walkthrough runs all three scenarios end-to-end against deterministic local mocks (no SAP system, no paid APIs):
1. **Config + ABAP Code lifecycle** (9 steps: intent -> propose -> hash approve -> OBB8 config -> ABAP class + unit test -> ATC/Unit gates -> verify -> transport assigned -> delivery record)
2. **Issue-to-Fix** from a mocked production screen recording with PII redaction and sandbox reproduction
3. **Request-to-Build** from a new requirement with fit-gap analysis and CDS extension

---

## Documentation

| Guide | What it covers |
|---|---|
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Install in 10 minutes and run end-to-end with zero SAP |
| [docs/MAKE_IT_YOURS.md](docs/MAKE_IT_YOURS.md) | Fork into your company GitHub org, rebrand, set policy/SSO, add playbooks & templates |
| [docs/ISSUE_TO_FIX.md](docs/ISSUE_TO_FIX.md) | Fixing broken functionality from a production screen recording |
| [docs/REQUEST_TO_BUILD.md](docs/REQUEST_TO_BUILD.md) | Building new functionality from a text spec or walkthrough |
| [docs/INSTALL.md](docs/INSTALL.md) | Local, CI, and real S/4HANA sandbox ADT setup |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, 37 MCP tools, trust boundaries, and journal/audit design |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, cryptographic envelopes, and safety invariants |

---

## License

MIT License — Copyright (c) 2026 Hemanth Reganti. See [LICENSE](LICENSE).
