## Summary
- What does this PR change?

## Safety Checklist
- [ ] Sandbox-only enforcement & production refusal preserved
- [ ] Human SHA-256 package approval preserved (no MCP self-approval)
- [ ] Transports remain assigned-only (never released/imported/deleted)
- [ ] PII redaction & `untrusted_sap_data` isolation preserved

## Verification
- [ ] `ruff check src tests` passes
- [ ] `pytest -v` passes
- [ ] `bash scripts/demo_walkthrough.sh` passes
