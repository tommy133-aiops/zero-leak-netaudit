"""Deterministic multi-vendor network config sanitizer and compliance auditor."""

from zero_leak_netaudit.auditor import audit_directory, audit_network_config
from zero_leak_netaudit.detector import detect_vendor
from zero_leak_netaudit.models import (
    AuditReport,
    AuditSummary,
    BatchAuditReport,
    Finding,
    SanitizeMapping,
    SanitizeOptions,
    SanitizeResult,
    SanitizeStats,
    Severity,
    Vendor,
)
from zero_leak_netaudit.reporters import (
    render_batch_json,
    render_batch_markdown,
    render_batch_sarif,
    render_batch_text,
    render_json,
    render_markdown,
    render_sarif,
    render_text,
)
from zero_leak_netaudit.sanitizer import rehydrate_text, sanitize_network_config

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AuditReport",
    "AuditSummary",
    "BatchAuditReport",
    "Finding",
    "SanitizeMapping",
    "SanitizeOptions",
    "SanitizeResult",
    "SanitizeStats",
    "Severity",
    "Vendor",
    "audit_directory",
    "audit_network_config",
    "detect_vendor",
    "rehydrate_text",
    "render_batch_json",
    "render_batch_markdown",
    "render_batch_sarif",
    "render_batch_text",
    "render_json",
    "render_markdown",
    "render_sarif",
    "render_text",
    "sanitize_network_config",
]
