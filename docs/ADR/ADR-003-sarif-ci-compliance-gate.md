# ADR-003: Native SARIF v2.1.0 Emission as a Reusable CI Compliance Gate

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Network-as-Code pipelines often fail to integrate with enterprise DevSecOps governance because network audit scripts output ad-hoc plain text that security teams cannot track in GitHub Code Scanning or SIEM dashboards.

## Decision

`zero-leak-netaudit` emits standards-compliant **SARIF v2.1.0** (`--format sarif`) alongside Markdown PR summaries and deterministic exit codes (`0` pass, `2` threshold breach via `--fail-on`):

- Every finding maps cleanly to SARIF `level` (`critical`/`high` -> `error`, `medium` -> `warning`, `low`/`info` -> `note`), exact `startLine`, and sanitized `evidence`.
- A reusable GitHub Composite Action (`action.yml`) wraps the CLI so any Network-as-Code repository can gate Pull Requests before CAB approval.

## Consequences

- Security teams view network configuration findings alongside application SAST alerts in the native GitHub Security tab.
- Zero external SaaS vendor lock-in.
