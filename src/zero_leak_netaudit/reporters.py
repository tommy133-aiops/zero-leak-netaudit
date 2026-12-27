"""Output formatters: CLI text, PR Markdown, Pydantic JSON, and SARIF v2.1.0."""

from __future__ import annotations

import json
from typing import Any

from zero_leak_netaudit.models import AuditReport, Severity

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_json(report: AuditReport) -> str:
    """Serialize an AuditReport to formatted JSON."""
    return report.model_dump_json(indent=2)


def render_text(report: AuditReport) -> str:
    """Render a crisp, human-readable terminal audit summary."""
    s = report.summary
    lines = [
        f"Target   : {report.target}",
        f"Vendor   : {report.vendor.value}",
        f"Score    : {s.score}/100 (Grade {s.grade})",
        (
            f"Findings : {s.total_findings} "
            f"[critical={s.critical}, high={s.high}, medium={s.medium}, low={s.low}, info={s.info}]"
        ),
        f"Evidence : {'sanitized' if report.evidence_sanitized else 'raw'}",
    ]

    if not report.findings:
        lines.append("\nNo compliance findings detected.")
        return "\n".join(lines)

    lines.append("\nDetailed Findings:")
    for f in report.findings:
        lines.append(
            f"  - [{f.severity.value.upper():8}] {f.rule_id} (line {f.line}): {f.title}\n"
            f"      Evidence   : {f.evidence}\n"
            f"      Remediation: {f.remediation}"
        )
    return "\n".join(lines)


def render_markdown(report: AuditReport) -> str:
    """Render a GitHub PR-comment friendly Markdown audit report."""
    s = report.summary
    out = [
        f"## Zero-Leak NetAudit Report — `{report.target}`",
        "",
        f"- **Detected Vendor**: `{report.vendor.value}`",
        f"- **Compliance Score**: **{s.score}/100** (Grade **{s.grade}**)",
        (
            f"- **Findings**: `{s.total_findings}` "
            f"(Critical: `{s.critical}` | High: `{s.high}` | Medium: `{s.medium}` | Low: `{s.low}`)"
        ),
        f"- **Evidence Redaction**: `{'enabled' if report.evidence_sanitized else 'disabled'}`",
        "",
    ]

    if not report.findings:
        out.append("All deterministic compliance checks passed.")
        return "\n".join(out)

    out.append("| Severity | Rule | Line | Finding | Evidence (Sanitized) |")
    out.append("| :--- | :--- | ---: | :--- | :--- |")
    for f in report.findings:
        safe_ev = f.evidence.replace("|", "\\|")
        sev = f.severity.value.upper()
        out.append(f"| **{sev}** | `{f.rule_id}` | {f.line} | {f.title} | `{safe_ev}` |")
    return "\n".join(out)


def render_sarif(
    report: AuditReport,
    *,
    tool_version: str = "0.1.0",
    artifact_uri: str | None = None,
) -> str:
    """Render a SARIF v2.1.0 document compatible with GitHub Code Scanning."""
    uri = artifact_uri or report.target.replace("\\", "/")

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation},
                "help": {"text": f"{f.remediation}\nReference: {f.reference}"},
                "properties": {
                    "category": f.category,
                    "severity": f.severity.value,
                    "tags": ["security", "networking", f.category],
                },
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title} | Evidence: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "zero-leak-netaudit",
                        "version": tool_version,
                        "informationUri": "https://tommy133.org",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
