# Security Model

## Core Invariants

1. **Sandbox-Only Enforcement**: `Policy.check_sandbox` refuses production SIDs, hosts, and window titles (`PRODUCTION_SID`, `PRODUCTION_HOST`, `PRODUCTION_TITLE`) and requires explicit allowlist membership.
2. **Human-Only Hash Approvals**: Package approvals are signed with domain-separated HMAC subkeys (`purpose="approval"`) and can only be written from an interactive human terminal (`sapcc approve`). Any post-approval file edit invalidates the SHA-256 hash (`PACKAGE_CHANGED`) and halts the run.
3. **Domain-Separated Envelopes**: `core/envelope.py` derives distinct HMAC-SHA256 subkeys per `(purpose, kid)` (`cmd`, `res`, `hb`, `approval`, `audit`), checks schema version `v=1`, expiry (`exp`), and future clock skew.
4. **Tamper-Evident Audit Log**: `core/audit.py` links every entry with `prev_mac` and computes an HMAC-SHA256 `mac` using the `audit` subkey under an exclusive file lock. Rewriting history without the signing key is detected by `sapcc verify-audit`.
5. **Strict Action & Value Scoping**:
   - Default-deny transaction navigation (`navigate_allowlist`) plus an explicit blocked-transaction list (`STMS`, `SE01`, `SE09`, `SE10`, `SU01`, `PFCG`, `SE16N`, `SE11`, `SCPR20`, `SM59`, `AL11`, etc.).
   - Post-action blocked-transaction check halts immediately if a popup or F-code redirects into a forbidden transaction.
   - Per-field text values and per-checkbox boolean states must match the approved change package.
   - `F8` (`execute`) is blocked unless the current transaction is in `execute_allowed_transactions`.
6. **ABAP Code Gates**:
   - Customer namespace enforcement (`Z*`, `Y*` only; standard SAP objects refused).
   - Mandatory unified diff review before create/edit.
   - Mandatory syntax check, ATC priority gate, and ABAP Unit gate before activation.
   - Object deletion is hard-blocked unless explicitly listed in `code_deletions` with `allow_delete = true`.
7. **No Transport Release or Import**: Neither the Config backend nor `HttpAdtBackend` implements transport release, import, or deletion.
8. **Prompt-Injection & PII Isolation**:
   - All SAP screen, ADT, and recording outputs are stripped of control characters, scrubbed of tokens/passwords, and wrapped in `untrusted_sap_data`.
   - Recording and requirement inputs pass through deterministic PII redaction (`email`, `iban`, `tax_id`, `phone`, `card`, entity names) before persistence or downstream use.
