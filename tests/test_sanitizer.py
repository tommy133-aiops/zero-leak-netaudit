"""Tests for multi-vendor deterministic sanitization and boundary-safe rehydration."""

from __future__ import annotations

import json
from pathlib import Path

from zero_leak_netaudit.models import SanitizeOptions
from zero_leak_netaudit.sanitizer import rehydrate_text, sanitize_network_config

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_golden_vectors_parity() -> None:
    data = json.loads((FIXTURES_DIR / "golden_vectors.json").read_text(encoding="utf-8"))
    for vec in data["vectors"]:
        res = sanitize_network_config(vec["input"], SanitizeOptions())
        for expected in vec["must_contain"]:
            assert expected in res.sanitized, f"Vector {vec['id']} missing {expected}"
        for forbidden in vec["must_not_contain"]:
            assert forbidden not in res.sanitized, f"Vector {vec['id']} leaked {forbidden}"


def test_pem_block_and_f5_secrets_redacted() -> None:
    raw = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQSyntheticPemBody
-----END PRIVATE KEY-----
auth radius-server /Common/ise {
  shared-secret SyntheticRadiusSecret99
  bind-pw SyntheticBindPw11
}
"""
    res = sanitize_network_config(raw)
    assert "<REDACTED_PEM_BLOCK>" in res.sanitized
    assert "SyntheticPemBody" not in res.sanitized
    assert "SyntheticRadiusSecret99" not in res.sanitized
    assert "SyntheticBindPw11" not in res.sanitized
    assert res.stats.secrets_redacted == 3


def test_non_secret_keywords_not_falsely_redacted() -> None:
    raw = """crypto ikev2 proposal STRONG
 encryption aes-cbc-256
 integrity sha256
 group 14
"""
    res = sanitize_network_config(raw)
    assert "aes-cbc-256" in res.sanitized
    assert "sha256" in res.sanitized
    assert res.stats.secrets_redacted == 0


def test_topology_preserving_ipv4_and_mask_preservation() -> None:
    raw = """interface Vlan10
 ip address 10.128.110.2 255.255.255.0
 vrrp 10 ip 10.128.110.1
!
router ospf 10
 network 10.128.110.0 0.0.0.255 area 0
!
ip route 0.0.0.0 0.0.0.0 198.51.100.1
"""
    res = sanitize_network_config(raw)
    # Subnet masks, wildcards, and 0.0.0.0 must remain intact
    assert "255.255.255.0" in res.sanitized
    assert "0.0.0.255" in res.sanitized
    assert "0.0.0.0 0.0.0.0" in res.sanitized
    # Same /24 private prefix stays in the same 100.64.10.x bucket
    assert "100.64.10.2" in res.sanitized
    assert "100.64.10.1" in res.sanitized
    assert "100.64.10.0" in res.sanitized
    assert "10.128.110.2" not in res.sanitized


def test_boundary_safe_rehydration_never_corrupts_longer_ip() -> None:
    raw = """peer 10.50.1.10
peer 10.50.1.100
hostname LAB-CORE-01
"""
    san = sanitize_network_config(raw)
    assert "100.64.10.10" in san.sanitized
    assert "100.64.10.100" in san.sanitized
    assert "EDGE-NODE-01" in san.sanitized

    ai_reply = "Check BGP timer on EDGE-NODE-01 for peers 100.64.10.10 and 100.64.10.100."
    restored = rehydrate_text(ai_reply, san.mappings)
    assert "10.50.1.10 and 10.50.1.100." in restored
    assert "LAB-CORE-01" in restored
    assert "10.50.1.100" in restored
    assert "10.50.1.1000" not in restored


def test_custom_keywords_and_asn_anonymization() -> None:
    raw = """hostname ACME-HK-SW01
router bgp 65552
 neighbor 203.0.113.1 remote-as 65010
 description ACME Core Link
"""
    res = sanitize_network_config(
        raw,
        SanitizeOptions(mask_asns=True, custom_keywords=["ACME"]),
    )
    assert "ACME" not in res.sanitized
    assert "CORP_ENTITY_1" in res.sanitized
    # Public/unassigned ASN 65552 mapped into RFC 5398 (64496-64511), private ASN 65010 preserved
    assert "router bgp 64496" in res.sanitized
    assert "remote-as 65010" in res.sanitized
    assert res.stats.asns_mapped == 1
    assert res.stats.keywords_masked >= 1


def test_paloalto_deviceconfig_hostname_masked() -> None:
    raw = (FIXTURES_DIR / "paloalto_fw.set").read_text(encoding="utf-8")
    res = sanitize_network_config(raw)
    assert "LAB-PA-FW01" not in res.sanitized
    assert "set deviceconfig system hostname EDGE-NODE-01" in res.sanitized
    assert res.stats.hostnames_masked == 1
