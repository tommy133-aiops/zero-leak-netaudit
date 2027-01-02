# zero-leak-netaudit

**Deterministic multi-vendor network configuration sanitizer and CIS/Zero-Trust compliance auditor with native SARIF v2.1.0 CI gating.**

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest%20%7C%20gitleaks-0ea5e9)](.github/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3b82f6)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](LICENSE)

Built for **NetDevOps, Network Security, and Guardrailed AIOps** workflows where raw production router/firewall configurations must **never** touch an LLM API or leak secrets into CI logs.

- **6 Enterprise Vendors**: Cisco IOS-XE / NX-OS, Huawei VRP, Juniper Junos, Palo Alto PAN-OS (CLI & XML), FortiGate FortiOS, and F5 BIG-IP TMSH.
- **Zero-Hardware, Zero-LLM Core**: 100% offline deterministic PEP 561 typed Python SDK (`py.typed`) with a single runtime dependency (`pydantic`).
- **Topology-Preserving Anonymization**: Redacts credentials one-way while mapping IPv4/IPv6/ASNs into RFC 6598 / RFC 5737 / RFC 3849 / RFC 5398 ranges so L3 peering & subnet semantics stay intact — with boundary-safe local re-hydration.
- **DevSecOps Ready**: Outputs CLI text, PR Markdown, Pydantic JSON, and **SARIF v2.1.0** (for GitHub Code Scanning) with automatic evidence redaction.

---

## Architecture

```mermaid
flowchart LR
    A["Raw Multi-Vendor Config\n(Cisco / Huawei / Juniper / PAN-OS / FortiGate / F5)"] --> B["Vendor Detector\n(detector.py)"]
    A --> C["Zero-Leak Sanitizer\n(sanitizer.py)"]
    B --> D["Deterministic CIS / Zero-Trust Auditor\n(auditor.py: ZLN-001..ZLN-016)"]
    C -->|"One-way redacted secrets +\nRFC 5737/6598/3849 topology"| E["Safe for LLM / MCP Agent"]
    C -->|"Local-only reversible map\n(Zero secrets stored)"| F["Boundary-Safe Re-Hydrator"]
    D -->|"Auto-sanitized evidence"| G["Reporters\n(Text / Markdown / JSON / SARIF v2.1.0)"]
    G --> H["GitHub Actions CI Gate\n& Code Scanning"]
```

Design rationale is documented in [`docs/ADR/`](docs/ADR/):
- [ADR-001: Deterministic Rule Engine Before Any LLM Reasoning](docs/ADR/ADR-001-deterministic-engine-before-llm.md)
- [ADR-002: Topology-Preserving Anonymization & Boundary-Safe Re-Hydration](docs/ADR/ADR-002-topology-preserving-anonymization.md)
- [ADR-003: Native SARIF v2.1.0 Emission as a Reusable CI Compliance Gate](docs/ADR/ADR-003-sarif-ci-compliance-gate.md)

---

## 60-Second Zero-Hardware Quickstart

### Option A: Local with `uv`

```bash
uv sync --dev
uv run zero-leak-netaudit demo
```

### Option B: Docker (Zero Local Python Setup)

```bash
docker build -t zero-leak-netaudit .
docker run --rm zero-leak-netaudit
```

---

## CLI Usage

### 1. Sanitize a Config Before AI Triage (and Re-Hydrate Locally)

```bash
# Redact secrets one-way, preserve subnet topology, and save local IP/hostname map
uv run zero-leak-netaudit sanitize fixtures/cisco_core.cfg \
  --out /tmp/sanitized.cfg \
  --map-out /tmp/local_map.json \
  --mask-asns

# Restore masked IPs/hostnames locally in an LLM response (secrets stay redacted)
uv run zero-leak-netaudit rehydrate /tmp/sanitized.cfg --map /tmp/local_map.json
```

### 2. Run Deterministic CIS / Zero-Trust Compliance Audit

```bash
# Human-readable terminal summary
uv run zero-leak-netaudit audit fixtures/huawei_vrp.cfg

# Generate SARIF v2.1.0 and fail CI (exit code 2) on High or Critical findings
uv run zero-leak-netaudit audit fixtures/cisco_core.cfg \
  --format sarif \
  --fail-on high \
  --out report.sarif

# Batch-audit an entire directory recursively and emit a merged multi-file SARIF report
uv run zero-leak-netaudit audit fixtures/ \
  --format sarif \
  --fail-on critical \
  --out fleet.sarif
```

### 3. Python SDK

```python
from zero_leak_netaudit import (
    SanitizeOptions,
    audit_network_config,
    rehydrate_text,
    sanitize_network_config,
)

raw = open("fixtures/paloalto_fw.set", encoding="utf-8").read()
san = sanitize_network_config(raw, SanitizeOptions(mask_asns=True))
report = audit_network_config(raw, target="paloalto_fw.set", sanitize_evidence=True)

print(f"Redacted secrets: {san.stats.secrets_redacted} | Score: {report.summary.score}/100")
```

---

## Deterministic Audit Rule Catalog

| Rule ID | Severity | Focus |
| :--- | :--- | :--- |
| `ZLN-001` | CRITICAL | Cleartext / Type-7 / simple passwords and SNMPv1/v2c communities |
| `ZLN-002` | CRITICAL | Overly permissive `any-any` ACLs and firewall policies (incl. multi-line FortiGate blocks) |
| `ZLN-003` | HIGH | Cleartext management protocols (`telnet`, HTTP without HTTPS, SSHv1) |
| `ZLN-004` | HIGH | Unsafe VTY transport restrictions (`transport input all` / `telnet`) |
| `ZLN-005` | HIGH | Deprecated IPsec/IKE crypto (`DES`, `3DES`, `MD5`, DH Group 1/2/5) |
| `ZLN-006` | MEDIUM | Unauthenticated OSPF/BGP dynamic routing stanzas |
| `ZLN-007` | MEDIUM | Missing remote Syslog / SIEM forwarding |
| `ZLN-008` | MEDIUM | Missing NTP synchronization (critical for cross-vendor RCA correlation) |
| `ZLN-009` | MEDIUM | Shadowed ACL entries & cross-vendor implicit-deny hazards (Cisco IOS vs Huawei VRP) |
| `ZLN-010` | LOW | Permissive rules missing explicit hit logging |
| `ZLN-011` | HIGH | F5 BIG-IP weak SSL/TLS ciphers (`SSLv3`/`TLSv1`/`TLSv1.1`/`DEFAULT`) or plaintext HTTP `:80` VS without redirect |
| `ZLN-012` | MEDIUM | F5 BIG-IP LTM Pool missing explicit health `monitor` |
| `ZLN-013` | HIGH | Juniper Junos insecure services (`web-management http`, `ftp`, `rlogin`, `finger`) or `ssh root-login allow` |
| `ZLN-014` | CRITICAL | Juniper Junos overly permissive `any-any` security policy (`source/destination/application any` + `then permit`) |
| `ZLN-015` | HIGH | BGP peering configured without `maximum-prefix` / `route-limit` / `prefix-limit` route-leak protection (RFC 7454) |
| `ZLN-016` | MEDIUM | Campus access ports (`switchport mode access` / `port link-type access`) missing STP BPDU Guard protection |

---

## Testing & Verification

```bash
uv run ruff check .
uv run mypy src
uv run pytest --cov=zero_leak_netaudit --cov-report=term-missing
```

---

## Related Live Tools & Author

- **Live Browser Edition**: [aiops.tommy133.org](https://aiops.tommy133.org) (Module 01 shares the same golden sanitization test vectors in `fixtures/golden_vectors.json`)
- **Architecture & Enterprise RCA Case Studies**: [tommy133.org](https://tommy133.org)
- **Disclaimer**: See [DISCLAIMER.md](DISCLAIMER.md) — all fixtures and test vectors are 100% synthetic RFC 5737 / RFC 5398 lab data.
