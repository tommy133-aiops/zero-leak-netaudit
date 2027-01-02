"""Deterministic multi-vendor CIS / Zero-Trust compliance auditing engine."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from zero_leak_netaudit.detector import detect_vendor
from zero_leak_netaudit.models import (
    AuditReport,
    AuditSummary,
    BatchAuditReport,
    Finding,
    SanitizeOptions,
    Severity,
    Vendor,
)
from zero_leak_netaudit.sanitizer import sanitize_network_config

DEFAULT_CONFIG_EXTENSIONS: frozenset[str] = frozenset({".cfg", ".conf", ".set", ".tmsh", ".txt"})
IGNORED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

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

_F5_WEAK_TLS_RE = re.compile(
    r"(?<![!-])\b(?:sslv3|tlsv1(?:[._][01])?(?![._]\d)|tls1_[01])\b"
    r"|\bno-tlsv1\.2\b",
    re.IGNORECASE,
)

_F5_DEFAULT_CIPHER_RE = re.compile(r"^\s*ciphers\s+DEFAULT\s*$", re.IGNORECASE)

_JUNOS_INSECURE_SVC_RE = re.compile(
    r"\bset\s+system\s+services\s+(?:ftp|rlogin|finger|web-management\s+http(?:\s|$)"
    r"|ssh\s+root-login\s+allow)\b",
    re.IGNORECASE,
)

_JUNOS_POLICY_KEY_RE = re.compile(
    r"^\s*set\s+security\s+policies\s+(from-zone\s+\S+\s+to-zone\s+\S+\s+policy\s+\S+)\s+(.+)$",
    re.IGNORECASE,
)

_BGP_PEER_RE = re.compile(
    r"^\s*(?:neighbor\s+\S+\s+remote-as\s+\d+"
    r"|peer\s+\S+\s+as-number\s+\d+"
    r"|set\s+protocols\s+bgp\s+group\s+\S+\s+neighbor\s+\S+"
    r"|set\s+remote-as\s+\d+"
    r"|set\s+network\s+virtual-router\s+\S+\s+protocol\s+bgp\s+peer-group\s+\S+\s+peer\s+\S+)",
    re.IGNORECASE | re.MULTILINE,
)

_BGP_PREFIX_LIMIT_RE = re.compile(
    r"^(?!\s*(?:no|undo|delete)\s).*?\b(?:maximum-prefix|route-limit|prefix-limit\s+maximum|max-prefixes)\b",
    re.IGNORECASE | re.MULTILINE,
)

_CISCO_GLOBAL_BPDUGUARD_RE = re.compile(
    r"^\s*spanning-tree\s+portfast\s+(?:edge\s+)?bpduguard\s+default\b",
    re.IGNORECASE | re.MULTILINE,
)

_HUAWEI_GLOBAL_BPDU_PROT_RE = re.compile(
    r"^\s*stp\s+bpdu-protection\b",
    re.IGNORECASE | re.MULTILINE,
)

_HUAWEI_GLOBAL_EDGED_DEFAULT_RE = re.compile(
    r"^\s*stp\s+edged-port\s+default\b",
    re.IGNORECASE | re.MULTILINE,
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


def _check_f5_rules(lines: list[str]) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Detect F5 BIG-IP weak TLS/HTTP virtual servers (ZLN-011) and unmonitored pools (ZLN-012)."""
    weak_tls_hits: list[tuple[int, str]] = []
    unmonitored_pools: list[tuple[int, str]] = []

    block_kind: str | None = None
    block_start = 1
    block_header = ""
    brace_depth = 0
    pool_has_monitor = False
    vs_has_port80 = False
    vs_has_redirect = False

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        low = stripped.lower()
        if not stripped or stripped.startswith("#"):
            continue

        if _F5_WEAK_TLS_RE.search(stripped) or _F5_DEFAULT_CIPHER_RE.match(stripped):
            weak_tls_hits.append((idx, stripped))

        if block_kind is None:
            if low.startswith("ltm pool ") and "{" in stripped:
                block_kind = "pool"
                block_start = idx
                block_header = stripped
                brace_depth = stripped.count("{") - stripped.count("}")
                pool_has_monitor = "monitor " in low
            elif low.startswith("ltm virtual ") and "{" in stripped:
                block_kind = "virtual"
                block_start = idx
                block_header = stripped
                brace_depth = stripped.count("{") - stripped.count("}")
                vs_has_port80 = bool(re.search(r":(?:80|http)\b", low))
                vs_has_redirect = bool(re.search(r"(?:redirect|https|_sys_https_redirect)", low))
            if block_kind is not None and brace_depth <= 0:
                if block_kind == "pool" and not pool_has_monitor:
                    unmonitored_pools.append((block_start, block_header))
                elif block_kind == "virtual" and vs_has_port80 and not vs_has_redirect:
                    weak_tls_hits.append((block_start, f"{block_header} (plaintext HTTP :80)"))
                block_kind = None
            continue

        brace_depth += stripped.count("{") - stripped.count("}")
        if block_kind == "pool" and re.match(r"^monitor\s+\S+", low):
            pool_has_monitor = True
        elif block_kind == "virtual":
            if re.search(r":(?:80|http)\b", low):
                vs_has_port80 = True
            if re.search(r"(?:redirect|https|_sys_https_redirect)", low):
                vs_has_redirect = True

        if brace_depth <= 0:
            if block_kind == "pool" and not pool_has_monitor:
                unmonitored_pools.append((block_start, block_header))
            elif block_kind == "virtual" and vs_has_port80 and not vs_has_redirect:
                weak_tls_hits.append((block_start, f"{block_header} (plaintext HTTP :80)"))
            block_kind = None

    return weak_tls_hits, unmonitored_pools


def _check_juniper_any_any(lines: list[str]) -> list[tuple[int, str]]:
    """Detect Juniper Junos security policies combining any src, any dst, any app, and permit."""
    policies: dict[str, dict[str, object]] = {}
    for idx, raw in enumerate(lines, start=1):
        m = _JUNOS_POLICY_KEY_RE.match(raw)
        if not m:
            continue
        key = m.group(1).lower()
        rest = m.group(2).lower()
        state = policies.setdefault(
            key,
            {
                "line": idx,
                "label": m.group(1),
                "src_any": False,
                "dst_any": False,
                "app_any": False,
                "permit": False,
            },
        )
        if re.search(r"\bsource-address\s+any(?:-ipv[46])?\b", rest):
            state["src_any"] = True
        if re.search(r"\bdestination-address\s+any(?:-ipv[46])?\b", rest):
            state["dst_any"] = True
        if re.search(r"\bapplication\s+any\b", rest):
            state["app_any"] = True
        if re.search(r"\bthen\s+permit\b", rest):
            state["permit"] = True

    hits: list[tuple[int, str]] = []
    for state in policies.values():
        if state["src_any"] and state["dst_any"] and state["app_any"] and state["permit"]:
            hits.append(
                (
                    int(str(state["line"])),
                    f"Junos policy `{state['label']}` permits any -> any (application any)",
                )
            )
    return hits


def _check_access_port_bpdu_guard(
    raw_config: str,
    lines: list[str],
    vendor: Vendor,
) -> list[tuple[int, str, str]]:
    """Detect Cisco/Huawei campus access ports missing STP BPDU Guard protection (ZLN-016)."""
    if vendor not in {Vendor.CISCO, Vendor.HUAWEI}:
        return []

    cisco_global_guard = bool(_CISCO_GLOBAL_BPDUGUARD_RE.search(raw_config))
    huawei_global_bpdu = bool(_HUAWEI_GLOBAL_BPDU_PROT_RE.search(raw_config))
    huawei_global_edged = bool(_HUAWEI_GLOBAL_EDGED_DEFAULT_RE.search(raw_config))

    findings: list[tuple[int, str, str]] = []
    in_iface = False
    iface_line = 1
    iface_header = ""
    is_access = False
    has_cisco_bpduguard = False
    cisco_bpduguard_disabled = False
    has_huawei_edged = False
    huawei_edged_disabled = False

    def _flush() -> None:
        if not in_iface or not is_access:
            return
        if vendor == Vendor.CISCO:
            protected = has_cisco_bpduguard or (cisco_global_guard and not cisco_bpduguard_disabled)
            if not protected:
                findings.append(
                    (
                        iface_line,
                        iface_header,
                        (
                            "Enable `spanning-tree bpduguard enable` on access interfaces "
                            "(or global `spanning-tree portfast bpduguard default` without "
                            "per-port disable) to shut down ports receiving rogue BPDUs."
                        ),
                    )
                )
        elif vendor == Vendor.HUAWEI:
            edged_ok = has_huawei_edged or (huawei_global_edged and not huawei_edged_disabled)
            if not (huawei_global_bpdu and edged_ok):
                findings.append(
                    (
                        iface_line,
                        iface_header,
                        (
                            "Configure both `stp edged-port enable` on Huawei access ports "
                            "and global `stp bpdu-protection` to prevent rogue switch L2 loops."
                        ),
                    )
                )

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        low = stripped.lower()

        if re.match(r"^interface\s+\S+", low):
            _flush()
            in_iface = True
            iface_line = idx
            iface_header = stripped
            is_access = False
            has_cisco_bpduguard = False
            cisco_bpduguard_disabled = False
            has_huawei_edged = False
            huawei_edged_disabled = False
            continue

        if in_iface and stripped and not line[0].isspace() and stripped not in {"!", "#"}:
            _flush()
            in_iface = False
            continue

        if not in_iface:
            continue

        if vendor == Vendor.CISCO:
            if re.match(r"^switchport\s+mode\s+access\b", low):
                is_access = True
            elif re.match(r"^spanning-tree\s+bpduguard\s+enable\b", low):
                has_cisco_bpduguard = True
                cisco_bpduguard_disabled = False
            elif re.match(
                r"^(?:no\s+spanning-tree\s+bpduguard\s+enable|spanning-tree\s+bpduguard\s+disable)\b",
                low,
            ):
                has_cisco_bpduguard = False
                cisco_bpduguard_disabled = True
        elif vendor == Vendor.HUAWEI:
            if re.match(r"^port\s+link-type\s+access\b", low):
                is_access = True
            elif re.match(r"^stp\s+edged-port\s+enable\b", low):
                has_huawei_edged = True
                huawei_edged_disabled = False
            elif re.match(
                r"^(?:undo\s+stp\s+edged-port\s+enable|stp\s+edged-port\s+disable)\b",
                low,
            ):
                has_huawei_edged = False
                huawei_edged_disabled = True

    _flush()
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

    # ZLN-011 & ZLN-012: F5 BIG-IP dedicated TLS / HTTP VS and LTM Pool monitor checks
    if resolved_vendor == Vendor.F5:
        f5_tls_hits, f5_pool_hits = _check_f5_rules(lines)
        for line_no, raw_line in f5_tls_hits:
            findings.append(
                Finding(
                    rule_id="ZLN-011",
                    title="F5 BIG-IP Weak SSL/TLS Profile or Unencrypted HTTP Virtual Server",
                    severity=Severity.HIGH,
                    category="cryptography",
                    vendor=resolved_vendor,
                    line=line_no,
                    evidence=_safe_evidence(raw_line, sanitize_evidence),
                    remediation=(
                        "Harden client-ssl ciphers (disable SSLv3/TLSv1.0/TLSv1.1 via "
                        "`!SSLv3:!TLSv1:!TLSv1_1`) and attach `_sys_https_redirect` to HTTP :80 VS."
                    ),
                    reference="F5 TLS Hardening Guide / PCI-DSS 4.0 Req 4.2",
                )
            )
        for line_no, raw_line in f5_pool_hits:
            findings.append(
                Finding(
                    rule_id="ZLN-012",
                    title="F5 BIG-IP LTM Pool Missing Explicit Health Monitor",
                    severity=Severity.MEDIUM,
                    category="resilience",
                    vendor=resolved_vendor,
                    line=line_no,
                    evidence=_safe_evidence(raw_line, sanitize_evidence),
                    remediation=(
                        "Attach an explicit L4/L7 health monitor (with TLS SNI & expected status "
                        "string for HTTPS pools) to prevent blackholing traffic to failed backends."
                    ),
                    reference="F5 BIG-IP LTM High-Availability Best Practices",
                )
            )

    # ZLN-013 & ZLN-014: Juniper Junos dedicated system services and security policy checks
    if resolved_vendor == Vendor.JUNIPER:
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if _JUNOS_INSECURE_SVC_RE.search(stripped):
                findings.append(
                    Finding(
                        rule_id="ZLN-013",
                        title="Juniper Junos Insecure System Service or Direct Root SSH Allowed",
                        severity=Severity.HIGH,
                        category="management-plane",
                        vendor=resolved_vendor,
                        line=idx,
                        evidence=_safe_evidence(stripped, sanitize_evidence),
                        remediation=(
                            "Disable HTTP/FTP/rlogin/finger services and set "
                            "`set system services ssh root-login deny` with named AAA accounts."
                        ),
                        reference="CIS Juniper Junos OS Benchmark 2.x",
                    )
                )
        for line_no, desc in _check_juniper_any_any(lines):
            findings.append(
                Finding(
                    rule_id="ZLN-014",
                    title="Juniper Junos Overly Permissive Any-to-Any Security Policy",
                    severity=Severity.CRITICAL,
                    category="zero-trust-segmentation",
                    vendor=resolved_vendor,
                    line=line_no,
                    evidence=_safe_evidence(desc, sanitize_evidence),
                    remediation=(
                        "Restrict source/destination address-book entries and explicit "
                        "application objects; attach `log session-close` for audit visibility."
                    ),
                    reference="CIS Juniper SRX Benchmark / NIST SP 800-207",
                )
            )

    # ZLN-015: BGP peering configured without prefix-limit blast-radius protection
    bgp_peer_match = _BGP_PEER_RE.search(raw_config)
    if bgp_peer_match and not _BGP_PREFIX_LIMIT_RE.search(raw_config):
        bgp_line = raw_config[: bgp_peer_match.start()].count("\n") + 1
        findings.append(
            Finding(
                rule_id="ZLN-015",
                title="BGP Peering Missing Maximum-Prefix Route-Leak Protection",
                severity=Severity.HIGH,
                category="routing-security",
                vendor=resolved_vendor,
                line=bgp_line,
                evidence=_safe_evidence(lines[bgp_line - 1], sanitize_evidence),
                remediation=(
                    "Configure explicit BGP prefix limits (`maximum-prefix` on Cisco/FortiGate, "
                    "`route-limit` on Huawei VRP, `prefix-limit maximum` on Junos) to contain "
                    "upstream route leaks and prevent control-plane memory exhaustion."
                ),
                reference="RFC 7454 Section 8 (BGP Prefix Limit) / MANRS",
            )
        )

    # ZLN-016: Campus access ports missing STP BPDU Guard protection
    for line_no, iface_hdr, remediation in _check_access_port_bpdu_guard(
        raw_config, lines, resolved_vendor
    ):
        findings.append(
            Finding(
                rule_id="ZLN-016",
                title="Campus Access Port Missing STP BPDU Guard Protection",
                severity=Severity.MEDIUM,
                category="l2-resilience",
                vendor=resolved_vendor,
                line=line_no,
                evidence=_safe_evidence(iface_hdr, sanitize_evidence),
                remediation=remediation,
                reference="Cisco Enterprise Campus L2 Hardening / Huawei STP Security",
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


def audit_directory(
    root_dir: str | Path,
    *,
    recursive: bool = True,
    extensions: frozenset[str] = DEFAULT_CONFIG_EXTENSIONS,
    vendor: Vendor | None = None,
    sanitize_evidence: bool = True,
) -> BatchAuditReport:
    """Deterministically audit all supported network config files inside a directory."""
    base = Path(root_dir)
    if not base.is_dir():
        raise NotADirectoryError(f"Expected a directory path, got `{root_dir}`.")

    candidates: list[Path] = []
    iterator = base.rglob("*") if recursive else base.iterdir()
    for path in iterator:
        if not path.is_file():
            continue
        rel_parts = path.relative_to(base).parts
        if any(part in IGNORED_DIR_NAMES for part in rel_parts[:-1]):
            continue
        if path.suffix.lower() not in extensions:
            continue
        candidates.append(path)

    candidates.sort(key=lambda p: p.relative_to(base).as_posix())

    reports: list[AuditReport] = []
    for fp in candidates:
        rel_target = fp.relative_to(base).as_posix()
        raw = fp.read_text(encoding="utf-8", errors="replace")
        reports.append(
            audit_network_config(
                raw,
                target=rel_target,
                vendor=vendor,
                sanitize_evidence=sanitize_evidence,
            )
        )

    if not reports:
        return BatchAuditReport(directory=str(base))

    avg_score = round(sum(r.summary.score for r in reports) / len(reports), 1)
    low_score = min(r.summary.score for r in reports)

    return BatchAuditReport(
        directory=str(base),
        files_scanned=len(reports),
        average_score=avg_score,
        lowest_score=low_score,
        total_findings=sum(r.summary.total_findings for r in reports),
        critical=sum(r.summary.critical for r in reports),
        high=sum(r.summary.high for r in reports),
        medium=sum(r.summary.medium for r in reports),
        low=sum(r.summary.low for r in reports),
        info=sum(r.summary.info for r in reports),
        reports=reports,
    )
