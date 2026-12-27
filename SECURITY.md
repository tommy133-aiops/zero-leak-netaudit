# Security Policy

## Scope & Guarantees

`zero-leak-netaudit` is designed to run **100% offline** with zero telemetry, zero outbound network calls, and automatic secret redaction on audit evidence (`sanitize_evidence=True` by default).

- Credentials, PEM private keys, SNMP communities, and vendor cipher strings are redacted one-way and are **never** stored in local re-hydration mapping files.
- Always treat local `--map-out` files as sensitive operational artifacts and keep them outside version control.

## Reporting a Vulnerability or Sanitization Bypass

If you discover a vendor secret-redaction bypass (false negative) or security issue:

1. **Do not** open a public issue containing real production configs or credentials.
2. Email a synthetic minimal reproduction to `hi@tommy133.org` or use GitHub Private Vulnerability Reporting once enabled.
3. Confirmed bypasses will receive a regression fixture in `fixtures/golden_vectors.json` and a patch release.
