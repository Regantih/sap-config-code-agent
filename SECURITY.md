# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities responsibly using **GitHub Private Vulnerability Reporting** on this repository:

1. Go to the **Security** tab of `Regantih/sap-config-code-agent`.
2. Click **Report a vulnerability** to open a private security advisory.

Do **not** open a public GitHub issue for security vulnerabilities.

## Scope

We treat the following as high-priority security issues:
- Any bypass of the sandbox allowlist or production SID/host refusal
- Any bypass of human SHA-256 package approval or per-field/checkbox/code-object scope
- Any way to release, import, or delete a transport request
- Tampering or forgery of HMAC envelopes or the audit hash chain
- PII leakage in Issue-to-Fix or Request-to-Build records
- Prompt-injection escapes out of `untrusted_sap_data` wrappers

## Response

We aim to acknowledge private advisories within 72 hours and coordinate a fix and disclosure timeline with the reporter.
