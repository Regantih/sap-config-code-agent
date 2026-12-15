# Request-to-Build (`type: build`)

Build new SAP S/4HANA functionality starting from a **text requirement, specification document, or process walkthrough recording** — sharing the exact same safety core and 9-stage pipeline as Issue-to-Fix.

---

## Shared 9-Stage Pipeline

```text
intake -> understand -> replicate_data -> plan_package -> approve -> implement -> test -> verify -> deliver_report
```

Both `type: fix` (Issue-to-Fix) and `type: build` (Request-to-Build) produce a unified `WorkItem` persisted under `state/issues/` and audited in the same HMAC hash chain.

---

## End-to-End Flow

1. **Requirement Intake (`sap_req_intake`)**
   - Accepts free-text requirements, an optional `spec_path` (Markdown/text spec doc), and/or an optional `recording_path` (walkthrough video).
   - Redacts PII immediately and emits a structured `WorkItem(work_type="build")` with:
     - **User Story**
     - **Acceptance Criteria** (`AC-1`, `AC-2`, ...)
     - **Impacted Objects** (customizing views + ABAP/CDS/RAP objects)
     - **Masked Master Data Needed**
2. **Fit-Gap & Conflict Analysis (`sap_req_fit_gap`)**
   - Classifies each impacted object:
     - `standard_config` (standard SPRO/IMG transaction or official API)
     - `extension` (clean-core `BAdI`, `RAP`, or `CDS` view in `Z*`/`Y*`)
     - `custom_code` (custom ABAP class/report when no standard/extension point exists)
   - Flags customizing overlaps, transport locks, and version clashes early.
3. **Replicate Masked Master Data (`sap_issue_propose_master_data`)**
   - Proposes an approvable masked master-data package for the approved sandbox (never production).
4. **Propose & Approve Build Package**
   - Agent proposes Config + Code TOML packages via `sap_propose_package`.
   - Human reviews and approves by SHA-256 hash (`sapcc approve`).
5. **Implement & Test in Sandbox**
   - Applies standard config (`sap_cfg_apply_batch` / `sap_cfg_apply_api`) and ABAP/CDS/RAP changes (`sap_code_diff` -> `sap_code_create`/`edit` -> `sap_code_syntax_check` -> `sap_code_run_atc` -> `sap_code_run_unit_tests` -> `sap_code_activate`).
6. **Verify Against Acceptance Criteria (`sap_issue_verify_regression`)**
   - Replays and verifies every acceptance criterion in the sandbox.
7. **Unified Delivery Report (`sap_work_deliver_report`)**
   - Generates a Markdown Build Report containing:
     - Functional & Technical Specification (user story + fit-gap decisions)
     - Test & Verification Evidence (ATC, ABAP Unit, acceptance checks)
     - Conflicts Detected
     - Approvals Required (Functional Owner, ABAP Lead, Transport Owner)
     - Risks & Recommendations
     - Assigned Customizing & Workbench Transports (**never released or imported**)
