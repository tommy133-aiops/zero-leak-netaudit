"""Strongly-typed Pydantic v2 models for zero-leak-netaudit."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Vendor(StrEnum):
    """Supported enterprise network vendors."""

    CISCO = "cisco"
    HUAWEI = "huawei"
    JUNIPER = "juniper"
    PALOALTO = "paloalto"
    FORTIGATE = "fortigate"
    F5 = "f5"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    """Compliance finding severity aligned with SARIF & enterprise CAB risk tiers."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @property
    def penalty(self) -> int:
        penalties = {
            Severity.INFO: 0,
            Severity.LOW: 3,
            Severity.MEDIUM: 8,
            Severity.HIGH: 15,
            Severity.CRITICAL: 25,
        }
        return penalties[self]


MappingKind = Literal["secret", "ip", "ipv6", "hostname", "asn", "keyword"]


class SanitizeOptions(BaseModel):
    """Configuration options controlling deterministic config sanitization."""

    mask_secrets: bool = True
    mask_ips: bool = True
    mask_hostnames: bool = True
    mask_asns: bool = False
    custom_keywords: list[str] = Field(default_factory=list)


class SanitizeMapping(BaseModel):
    """Single deterministic reversible mapping record (never emitted for secrets)."""

    original: str
    masked: str
    kind: MappingKind


class SanitizeStats(BaseModel):
    """Summary counts for a sanitization run."""

    secrets_redacted: int = 0
    ips_mapped: int = 0
    ipv6_mapped: int = 0
    hostnames_masked: int = 0
    asns_mapped: int = 0
    keywords_masked: int = 0


class SanitizeResult(BaseModel):
    """Full output of deterministic sanitization."""

    sanitized: str
    stats: SanitizeStats
    mappings: list[SanitizeMapping] = Field(default_factory=list)


class Finding(BaseModel):
    """Single deterministic compliance or architectural risk finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    vendor: Vendor
    line: int = Field(ge=1)
    evidence: str
    remediation: str
    reference: str


class AuditSummary(BaseModel):
    """Aggregate compliance metrics for an audited configuration."""

    score: int = Field(ge=0, le=100)
    grade: Literal["A", "B", "C", "D", "F"]
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class AuditReport(BaseModel):
    """Complete deterministic compliance audit report."""

    target: str
    vendor: Vendor
    evidence_sanitized: bool
    summary: AuditSummary
    findings: list[Finding] = Field(default_factory=list)


class BatchAuditReport(BaseModel):
    """Aggregate compliance report for directory-level multi-file auditing."""

    directory: str
    files_scanned: int = 0
    average_score: float = 100.0
    lowest_score: int = 100
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    reports: list[AuditReport] = Field(default_factory=list)
