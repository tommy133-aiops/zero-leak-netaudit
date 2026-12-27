"""Deterministic vendor auto-detection from network configuration syntax."""

from __future__ import annotations

import re

from zero_leak_netaudit.models import Vendor

_VENDOR_SIGNATURES: dict[Vendor, tuple[re.Pattern[str], ...]] = {
    Vendor.PALOALTO: (
        re.compile(r"^\s*set\s+(?:rulebase|network|shared|deviceconfig)\b", re.IGNORECASE | re.M),
        re.compile(r"<(?:config|devices|vsys|rulebase|phash)>", re.IGNORECASE),
    ),
    Vendor.FORTIGATE: (
        re.compile(
            r"^\s*config\s+(?:system|firewall|vpn|router|log)\b",
            re.IGNORECASE | re.M,
        ),
        re.compile(r"^\s*set\s+(?:psksecret|allowaccess|srcaddr|dstaddr)\b", re.IGNORECASE | re.M),
    ),
    Vendor.HUAWEI: (
        re.compile(r"^\s*sysname\s+\S+", re.IGNORECASE | re.M),
        re.compile(
            r"\b(?:interface\s+Vlanif|ip\s+binding\s+vpn-instance|snmp-agent|info-center|irreversible-cipher)\b",
            re.IGNORECASE,
        ),
    ),
    Vendor.JUNIPER: (
        re.compile(
            r"^\s*set\s+(?:system\s+host-name|security\s+(?:policies|zones|ike)|interfaces\s+\S+\s+unit)\b",
            re.IGNORECASE | re.M,
        ),
        re.compile(
            r"\b(?:encrypted-password|pre-shared-key\s+ascii-text|routing-options|security\s*\{)\b",
            re.IGNORECASE,
        ),
    ),
    Vendor.F5: (
        re.compile(
            r"^\s*(?:ltm|net|sys|cm|auth|gtm)\s+(?:virtual|pool|node|self|vlan|route|global-settings)\b",
            re.IGNORECASE | re.M,
        ),
        re.compile(r"\btmsh\b|\bdestination\s+/Common/", re.IGNORECASE),
    ),
    Vendor.CISCO: (
        re.compile(
            r"^\s*(?:enable\s+secret|ip\s+access-list|router\s+(?:ospf|bgp|eigrp)|interface\s+(?:Vlan|GigabitEthernet|TenGigabitEthernet|Loopback))\b",
            re.IGNORECASE | re.M,
        ),
        re.compile(
            r"^\s*(?:snmp-server\s+community|line\s+vty|service\s+password-encryption|hostname\s+)\b",
            re.IGNORECASE | re.M,
        ),
    ),
}


def detect_vendor(raw_config: str) -> Vendor:
    """Detect the most likely enterprise network vendor using syntax fingerprints."""
    if not raw_config or not raw_config.strip():
        return Vendor.UNKNOWN

    scores: dict[Vendor, int] = {}
    for vendor, patterns in _VENDOR_SIGNATURES.items():
        score = 0
        for pat in patterns:
            matches = pat.findall(raw_config)
            if matches:
                score += min(len(matches), 5)
        if score > 0:
            scores[vendor] = score

    if not scores:
        return Vendor.UNKNOWN

    return max(scores, key=lambda v: scores[v])
