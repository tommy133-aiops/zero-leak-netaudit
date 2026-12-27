"""Deterministic multi-vendor CIS / Zero-Trust compliance auditing engine."""

from __future__ import annotations

import re
from typing import Literal

from zero_leak_netaudit.detector import detect_vendor
from zero_leak_netaudit.models import (
    AuditReport,
    AuditSummary,
    Finding,
    SanitizeOptions,
    Severity,
    Vendor,
)
from zero_leak_netaudit.sanitizer import sanitize_network_config

_CLEARTEXT_OR_WEAK_CRED_RE = re.compile(
    r"(?:\b(?:enable\s+password|password\s+(?:0|7)\s+\S+|secret\s+0\s+\S+|key-string\s+7\s+\S+)\b"
    r"|\bpassword\s+simple\s+\S+"
    r"|\bsnmp-server\s+community\s+\S+"
    r"|\bsnmp-agent\s+community\s+(?:read|write)\s+simple\b)",
    re.IGNORECASE,
)

_ANY_ANY_RE = re.compile(
    r"(?:\bpermit\s+ip\s+any\s+any\b"
    r"|\brule\s+(?:\d+\s+)?permit\s+ip\s*$"
    r"|\bapplication\s+any\s+service\s+any\s+action\s+allow\b)",
    re.IGNORECASE,
)

_INSECURE_MGMT_RE = re.compile(
    r"(?:\bip\s+http\s+server\b"
    r"|\btelnet\s+server\s+enable\b"
    r"|\bip\s+ssh\s+version\s+1\b"
    r"|\bset\s+allowaccess\b.*\b(?:telnet|http)\b"
    r"|\bset\s+system\s+services\s+telnet\b"
    r"|\bprotocol\s+inbound\s+(?:telnet|all)\b)",
    re.IGNORECASE,
)

_VTY_UNSAFE_RE = re.compile(r"\btransport\s+input\s+(?:all|telnet)\b", re.IGNORECASE)

_WEAK_CRYPTO_RE = re.compile(
    r"\b(?:3des|des-cbc|encryption\s+des|proposal\s+.*\b(?:des|3des|md5)\b"
    r"|authentication\s+md5|dh-group\s+(?:group)?(?:1|2|5)\b|group\s+(?:1|2|5)\b"
    r"|dhgrp\s+(?:1|2|5)\b)\b",
    re.IGNORECASE,
)

_DYNAMIC_ROUTING_RE = re.compile(
    r"^\s*(?:router\s+(?:ospf|bgp)|bgp\s+\d+|ospf\s+\d+|set\s+protocols\s+(?:bgp|ospf)|config\s+router\s+(?:bgp|ospf)|set\s+network\s+virtual-router\s+\S+\s+protocol\s+(?:bgp|ospf))",
    re.IGNORECASE | re.MULTILINE,
)

_ROUTING_AUTH_RE = re.compile(
    r"\b(?:message-digest-key|ip\s+ospf\s+authentication|authentication-mode\s+(?:md5|hmac-sha256|sha256|keychain)|neighbor\s+\S+\s+password|peer\s+\S+\s+password|authentication-key|auth-profile|key-chain)\b",
    re.IGNORECASE,
)

_SYSLOG_RE = re.compile(
    r"\b(?:logging\s+(?:host|\d+\.\d+\.\d+\.\d+)|info-center\s+loghost|set\s+system\s+syslog|config\s+log\s+syslogd|log-setting|sys\s+syslog)\b",
    re.IGNORECASE,
)

_NTP_RE = re.compile(
    r"\b(?:ntp\s+server|ntp-service\s+unicast-server|set\s+system\s+ntp|config\s+system\s+ntp|deviceconfig\s+system\s+ntp-servers|sys\s+ntp)\b",
    re.IGNORECASE,
)


def _safe_evidence(line_text: str, sanitize_evidence: bool) -> str:
    stripped = line_text.strip()
    if not sanitize_evidence:
        return stripped
    res = sanitize_network_config(
        stripped,
        SanitizeOptions(mask_secrets=True, mask_ips=False, mask_hostnames=False),
    )
    return res.sanitized


def _compute_grade(score: int) -> Literal["A", "B", "C", "D", "F"]:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def _check_fortigate_any_any(lines: list[str]) -> list[tuple[int, str]]:
    """Detect FortiGate firewall policy blocks combining srcaddr all + dstaddr all + service ALL."""
    hits: list[tuple[int, str]] = []
    in_policy = False
    block_start = 1
    has_src_all = False
    has_dst_all = False
    has_svc_all = False
    is_accept = False

    for idx, line in enumerate(lines, start=1):
        low = line.strip().lower()
        if low.startswith("config firewall policy"):
            in_policy = True
            continue
        if in_policy and low == "end":
            in_policy = False
            continue
        if not in_policy:
            continue
        if low.startswith("edit "):
            block_start = idx
            has_src_all = has_dst_all = has_svc_all = is_accept = False
        elif "set srcaddr" in low and '"all"' in low:
            has_src_all = True
        elif "set dstaddr" in low and '"all"' in low:
            has_dst_all = True
        elif "set service" in low and '"all"' in low:
            has_svc_all = True
        elif "set action accept" in low:
            is_accept = True
        elif low == "next":
            if has_src_all and has_dst_all and has_svc_all and is_accept:
                hits.append(
                    (
                        block_start,
                        'FortiGate policy: srcaddr "all" -> dstaddr "all" '
                        'service "ALL" action accept',
                    )
                )
            has_src_all = has_dst_all = has_svc_all = is_accept = False
    return hits


def _check_acl_shadow_and_implicit_deny(
    lines: list[str], vendor: Vendor
) -> list[tuple[int, str, str]]:
    """Detect shadowed rules after a catch-all rule and cross-vendor implicit-deny hazards."""
    findings: list[tuple[int, str, str]] = []
    in_acl = False
    catch_all_line: int | None = None
    acl_name = "unnamed"

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        low = stripped.lower()

        # Enter ACL block (Cisco IOS-XE / Huawei VRP)
        if low.startswith("ip access-list ") or low.startswith("acl "):
            in_acl = True
            catch_all_line = None
            acl_name = stripped
            continue

        # Exit ACL block on top-level non-indented section break
        if in_acl and stripped and not line[0].isspace() and stripped != "!":
            in_acl = False
            catch_all_line = None
            continue

        if not in_acl or not stripped or stripped.startswith(("!", "#", "remark", "description")):
            continue

        is_rule = bool(re.match(r"^(?:rule\s+\d+\s+)?(?:permit|deny)\b", low))
        if not is_rule:
            continue

        if catch_all_line is not None:
            findings.append(
                (
                    idx,
                    stripped,
                    (
                        f"Rule is unreachable/shadowed by catch-all entry at line "
                        f"{catch_all_line} in `{acl_name}`. Remove dead rule or reorder "
                        "with explicit least-privilege entries."
                    ),
                )
            )
            continue

        if re.search(r"\b(?:permit|deny)\s+ip\s+any\s+any\b", low) or re.match(
            r"^rule\s+(?:\d+\s+)?(?:permit|deny)\s+ip\s*$", low
        ):
            catch_all_line = idx

    # Cross-vendor Huawei VRP ACL default behavior note if ACL present without explicit deny
    if vendor == Vendor.HUAWEI:
        has_huawei_acl = any(line.strip().lower().startswith("acl ") for line in lines)
        has_explicit_deny = any(
            re.match(r"^\s*rule\s+(?:\d+\s+)?deny\b", line, re.IGNORECASE) for line in lines
        )
        if has_huawei_acl and not has_explicit_deny:
            first_acl_line = next(
                (i for i, ln in enumerate(lines, start=1) if ln.strip().lower().startswith("acl ")),
                1,
            )
            findings.append(
                (
                    first_acl_line,
                    lines[first_acl_line - 1].strip(),
                    (
                        "Huawei VRP ACL behavior varies by application context "
                        "(traffic-filter vs route-policy vs NAT) unlike Cisco IOS "
                        "universal implicit deny. Add an explicit terminal "
                        "`rule 9999 deny ip` to guarantee deterministic intent."
                    ),
                )
            )

    return findings


def audit_network_config(
    raw_config: str,
    *,
    target: str = "<stdin>",
    vendor: Vendor | None = None,
    sanitize_evidence: bool = True,
) -> AuditReport:
    """Run deterministic CIS & Zero-Trust checks on a network configuration."""
    resolved_vendor = vendor if (vendor and vendor != Vendor.UNKNOWN) else detect_vendor(raw_config)
    lines = raw_config.splitlines()
    findings: list[Finding] = []

    if not raw_config.strip():
        return AuditReport(
            target=target,
            vendor=resolved_vendor,
            evidence_sanitized=sanitize_evidence,
            summary=AuditSummary(score=100, grade="A"),
            findings=[],
        )

    # Line-level checks: ZLN-001..ZLN-005 & ZLN-010
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("!", "#")):
            continue

        # ZLN-001: Weak/cleartext credentials or SNMPv1/v2c
        if _CLEARTEXT_OR_WEAK_CRED_RE.search(stripped):
            findings.append(
                Finding(
                    rule_id="ZLN-001",
                    title="Weak, Cleartext, or Reversible Credential / SNMPv2c Community",
                    severity=Severity.CRITICAL,
                    category="credentials",
                    vendor=resolved_vendor,
                    line=idx,
                    evidence=_safe_evidence(stripped, sanitize_evidence),
                    remediation=(
                        "Replace cleartext/Type-7/simple passwords with "
                        "scrypt/PBKDF2/irreversible-cipher and migrate SNMPv1/v2c "
                        "communities to SNMPv3 authPriv with ACL restrictions."
                    ),
                    reference="CIS Benchmark 1.x / NIST SP 800-53 IA-5",
                )
            )

        # ZLN-002: Overly permissive any-any policy
        if _ANY_ANY_RE.search(stripped):
            findings.append(
                Finding(
                    rule_id="ZLN-002",
                    title="Overly Permissive Any-to-Any Security Policy or ACL",
                    severity=Severity.CRITICAL,
                    category="zero-trust-segmentation",
                    vendor=resolved_vendor,
                    line=idx,
                    evidence=_safe_evidence(stripped, sanitize_evidence),
                    remediation=(
                        "Enforce Zero-Trust least privilege: scope source/destination "
                        "CIDRs, restrict L4/L7 ports, and require CAB approval for waivers."
                    ),
                    reference="NIST SP 800-207 Zero Trust / CIS Firewall Controls",
                )
            )

            # ZLN-010: Missing explicit logging on permit-any rule
            if not re.search(r"\blog\b", stripped, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="ZLN-010",
                        title="Permissive Rule Missing Explicit Hit Logging",
                        severity=Severity.LOW,
                        category="observability",
                        vendor=resolved_vendor,
                        line=idx,
                        evidence=_safe_evidence(stripped, sanitize_evidence),
                        remediation=(
                            "Enable session/ACL hit logging (`log` / `log-end yes`) on "
                            "high-risk rules to support SOC forensics and tightening."
                        ),
                        reference="CIS Control 8 — Audit Log Management",
                    )
                )

        # ZLN-003: Insecure management protocols
        if _INSECURE_MGMT_RE.search(stripped):
            findings.append(
                Finding(
                    rule_id="ZLN-003",
                    title="Insecure Cleartext Management Protocol Enabled (Telnet / HTTP / SSHv1)",
                    severity=Severity.HIGH,
                    category="management-plane",
                    vendor=resolved_vendor,
                    line=idx,
                    evidence=_safe_evidence(stripped, sanitize_evidence),
                    remediation=(
                        "Disable Telnet, unencrypted HTTP, and SSHv1. Restrict management "
                        "to SSHv2 / HTTPS (TLS 1.2+) bound to a dedicated OOB VRF."
                    ),
                    reference="CIS Benchmark — Management Plane Hardening",
                )
            )

        # ZLN-004: Unsafe VTY transport input
        if _VTY_UNSAFE_RE.search(stripped):
            findings.append(
                Finding(
                    rule_id="ZLN-004",
                    title="VTY Management Line Allows Unencrypted Transport",
                    severity=Severity.HIGH,
                    category="management-plane",
                    vendor=resolved_vendor,
                    line=idx,
                    evidence=_safe_evidence(stripped, sanitize_evidence),
                    remediation=(
                        "Configure `transport input ssh` and apply an explicit management "
                        "`access-class` ACL on all VTY lines."
                    ),
                    reference="CIS Cisco IOS Benchmark 2.1.x",
                )
            )

        # ZLN-005: Weak IPsec/IKE crypto
        if _WEAK_CRYPTO_RE.search(stripped):
            findings.append(
                Finding(
                    rule_id="ZLN-005",
                    title="Deprecated Cryptographic Suite in VPN / Tunnel Proposal",
                    severity=Severity.HIGH,
                    category="cryptography",
                    vendor=resolved_vendor,
                    line=idx,
                    evidence=_safe_evidence(stripped, sanitize_evidence),
                    remediation=(
                        "Replace DES/3DES/MD5/DH-Group 1-5 with AES-256-GCM (or "
                        "AES-256-CBC + SHA-256/384) and DH Group 14/19/20/21 under IKEv2."
                    ),
                    reference="RFC 8221 / NIST SP 800-77r1",
                )
            )

    # Multi-line FortiGate any-any block check (ZLN-002)
    for line_no, desc in _check_fortigate_any_any(lines):
        findings.append(
            Finding(
                rule_id="ZLN-002",
                title="Overly Permissive FortiGate Any-to-Any Accept Policy",
                severity=Severity.CRITICAL,
                category="zero-trust-segmentation",
                vendor=resolved_vendor,
                line=line_no,
                evidence=_safe_evidence(desc, sanitize_evidence),
                remediation=(
                    "Replace `all`/`ALL` with explicit address objects, application "
                    "control profiles, and specific TCP/UDP services."
                ),
                reference="CIS FortiGate Benchmark / NIST SP 800-207",
            )
        )

    # ZLN-006: Dynamic routing present without authentication
    routing_match = _DYNAMIC_ROUTING_RE.search(raw_config)
    if routing_match and not _ROUTING_AUTH_RE.search(raw_config):
        routing_line = raw_config[: routing_match.start()].count("\n") + 1
        findings.append(
            Finding(
                rule_id="ZLN-006",
                title="Dynamic Routing Protocol Configured Without Neighbor Authentication",
                severity=Severity.MEDIUM,
                category="routing-security",
                vendor=resolved_vendor,
                line=routing_line,
                evidence=_safe_evidence(lines[routing_line - 1], sanitize_evidence),
                remediation=(
                    "Enable HMAC-SHA256 / TCP-AO (or MD5 key-chain where hardware requires) "
                    "for OSPF areas and BGP peering sessions to prevent rogue route injection."
                ),
                reference="RFC 7454 (BGP Ops Security) / CIS Routing Controls",
            )
        )

    # ZLN-007: Missing remote Syslog
    if not _SYSLOG_RE.search(raw_config):
        findings.append(
            Finding(
                rule_id="ZLN-007",
                title="Missing Remote Syslog / SIEM Forwarding Configuration",
                severity=Severity.MEDIUM,
                category="observability",
                vendor=resolved_vendor,
                line=1,
                evidence="No remote syslog/loghost directive detected in configuration.",
                remediation=(
                    "Forward structured syslogs over TLS/TCP (or dedicated OOB management VLAN) "
                    "to centralized SIEM/AIOps collector for tamper-resistant RCA."
                ),
                reference="CIS Control 8.2 / HKMA Cyber Resilience",
            )
        )

    # ZLN-008: Missing NTP synchronization
    if not _NTP_RE.search(raw_config):
        findings.append(
            Finding(
                rule_id="ZLN-008",
                title="Missing NTP Time Synchronization Configuration",
                severity=Severity.MEDIUM,
                category="observability",
                vendor=resolved_vendor,
                line=1,
                evidence="No NTP server directive detected in configuration.",
                remediation=(
                    "Configure authenticated redundant internal NTP servers so cross-vendor logs "
                    "and packet captures correlate accurately during incident triage."
                ),
                reference="CIS Control 8.4 — Standardize Time Synchronization",
            )
        )

    # ZLN-009: Shadowed ACL rules & cross-vendor implicit-deny hazard
    for line_no, raw_line, remediation in _check_acl_shadow_and_implicit_deny(
        lines, resolved_vendor
    ):
        findings.append(
            Finding(
                rule_id="ZLN-009",
                title="ACL Shadowed Rule or Cross-Vendor Implicit-Deny Hazard",
                severity=Severity.MEDIUM,
                category="policy-hygiene",
                vendor=resolved_vendor,
                line=line_no,
                evidence=_safe_evidence(raw_line, sanitize_evidence),
                remediation=remediation,
                reference="Enterprise Policy Hygiene / Multi-Vendor ACL Semantics",
            )
        )

    # Compute deterministic score & severity counts
    counts = {s: 0 for s in Severity}
    total_penalty = 0
    for f in findings:
        counts[f.severity] += 1
        total_penalty += f.severity.penalty

    score = max(0, 100 - total_penalty)
    grade = _compute_grade(score)

    summary = AuditSummary(
        score=score,
        grade=grade,
        total_findings=len(findings),
        critical=counts[Severity.CRITICAL],
        high=counts[Severity.HIGH],
        medium=counts[Severity.MEDIUM],
        low=counts[Severity.LOW],
        info=counts[Severity.INFO],
    )

    return AuditReport(
        target=target,
        vendor=resolved_vendor,
        evidence_sanitized=sanitize_evidence,
        summary=summary,
        findings=findings,
    )
