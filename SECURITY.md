# Security policy

## Reporting

Please do not open a public issue for security problems. Contact the repository owner privately with:
impact, a minimal reproduction, and the fix window you expect.

## Scope and honest limits

`guardrail-kit` intercepts **tool calls** (DSH plugin or the optional MCP stdio adapter); it is not a sandbox.

- It cannot see network connections: the file sandbox does not cover TCP.
- Known bypasses: assembling DDL in a variable, base64-decoding then `sh`, reading files via `python -c`.
  Rules match literal text, not evaluated results.
- Known false positives: a command mentioning `curl` without executing it is blocked. Calibrate in `dry-run` first.
- `tools/result` is observation-only; it cannot rewrite tool results, so masking PII in output is out of scope.
- Mounting the DSH plugin must be verified in your own environment; if mounting fails the plugin abstains and writes
  an audit entry rather than taking the session down.

## Rule faults

A rule that throws is treated as **deny** (fail-closed). If you see `rule-fault` in the audit log, treat it as a bug:
report it and keep enforcement on until fixed.

## Sensitive data

The repository contains no credentials, client identifiers or real personal data. PII path test cases are synthetic
and live in `fixtures/pii-path.json`.
