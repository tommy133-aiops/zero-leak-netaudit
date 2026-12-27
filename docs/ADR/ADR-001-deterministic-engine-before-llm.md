# ADR-001: Deterministic Rule Engine Before Any LLM Reasoning

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Modern Network AIOps prototypes frequently send raw router/firewall configurations directly to Large Language Models (LLMs) for compliance checks or troubleshooting. In regulated enterprise environments (financial services, aviation, critical infrastructure), this creates two unacceptable risks:

1. **Confidentiality Breach**: Encrypted/cleartext secrets, internal RFC 1918 addressing, ASN topology, and hostnames leave the enterprise trust boundary.
2. **Non-Deterministic Compliance Audits**: LLMs hallucinate line numbers, silently miss vendor-specific syntax differences (e.g., Cisco IOS implicit-deny vs Huawei VRP context-dependent ACL defaults), and fail reproducibility requirements during CAB or regulatory audits.

## Decision

`zero-leak-netaudit` separates **deterministic security/compliance mechanics** from **LLM reasoning**:

- All secret redaction, topology-preserving anonymization, vendor detection, and CIS/Zero-Trust compliance checks (`ZLN-001`..`ZLN-010`) execute 100% offline using pure Python regex/state-machine logic and strongly-typed Pydantic v2 schemas.
- Audit evidence snippets are automatically sanitized (`sanitize_evidence=True` by default) before emitting CLI, JSON, Markdown, or SARIF outputs.
- Downstream AI agents (such as an MCP Server) consume **only** the sanitized output and structured findings — never raw device credentials.

## Consequences

- **Positive**: 100% reproducible CI/CD gates, sub-50ms execution time, zero external API dependency, and zero credential exposure in SARIF/CI logs.
- **Trade-off**: Regex/block parsers require explicit unit test fixtures per vendor syntax rather than relying on fuzzy LLM interpretation. This trade-off is intentional and enforced via shared Golden Test Vectors (`fixtures/golden_vectors.json`).
