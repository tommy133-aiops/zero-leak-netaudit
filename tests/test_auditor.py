"""Tests for deterministic multi-vendor compliance auditing and negative edge cases."""

from __future__ import annotations

from pathlib import Path

from zero_leak_netaudit.auditor import audit_network_config
from zero_leak_netaudit.detector import detect_vendor
from zero_leak_netaudit.models import Severity, Vendor

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_vendor_auto_detection_all_six_fixtures() -> None:
    expected = {
        "cisco_core.cfg": Vendor.CISCO,
        "huawei_vrp.cfg": Vendor.HUAWEI,
        "juniper_srx.conf": Vendor.JUNIPER,
        "paloalto_fw.set": Vendor.PALOALTO,
        "fortigate_wan.conf": Vendor.FORTIGATE,
        "f5_bigip.tmsh": Vendor.F5,
    }
    for filename, vendor in expected.items():
        cfg = (FIXTURES_DIR / filename).read_text(encoding="utf-8")
        assert detect_vendor(cfg) == vendor, f"Misdetected {filename}"


def test_cisco_fixture_triggers_expected_rules_and_sanitizes_evidence() -> None:
    cfg = (FIXTURES_DIR / "cisco_core.cfg").read_text(encoding="utf-8")
    report = audit_network_config(cfg, target="cisco_core.cfg", sanitize_evidence=True)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.vendor == Vendor.CISCO
    assert {"ZLN-001", "ZLN-002", "ZLN-003", "ZLN-004", "ZLN-007", "ZLN-008", "ZLN-009"}.issubset(
        rule_ids
    )
    # Zero secrets may appear in emitted audit evidence
    for finding in report.findings:
        assert "LabSyntheticRO2026" not in finding.evidence
        assert "0822455D0A1606181C" not in finding.evidence
        assert "045802150C2E" not in finding.evidence


def test_huawei_implicit_deny_cross_vendor_hazard() -> None:
    cfg = (FIXTURES_DIR / "huawei_vrp.cfg").read_text(encoding="utf-8")
    report = audit_network_config(cfg, target="huawei_vrp.cfg")
    zln_009 = [f for f in report.findings if f.rule_id == "ZLN-009"]
    assert len(zln_009) == 1
    assert "Huawei VRP ACL behavior varies" in zln_009[0].remediation


def test_fortigate_multiline_any_any_and_weak_crypto() -> None:
    cfg = (FIXTURES_DIR / "fortigate_wan.conf").read_text(encoding="utf-8")
    report = audit_network_config(cfg, target="fortigate_wan.conf")
    rule_ids = {f.rule_id for f in report.findings}
    assert "ZLN-002" in rule_ids
    assert "ZLN-003" in rule_ids
    assert "ZLN-005" in rule_ids
    assert report.summary.critical >= 1
    assert report.summary.score < 70


def test_juniper_weak_ike_and_unauthenticated_bgp() -> None:
    cfg = (FIXTURES_DIR / "juniper_srx.conf").read_text(encoding="utf-8")
    report = audit_network_config(cfg, target="juniper_srx.conf")
    rule_ids = {f.rule_id for f in report.findings}
    assert {"ZLN-003", "ZLN-005", "ZLN-006"}.issubset(rule_ids)


def test_hardened_config_scores_grade_a() -> None:
    hardened = """hostname HARDENED-CORE-01
service password-encryption
logging host 10.255.0.10
ntp server 10.255.0.11
!
router bgp 65001
 neighbor 198.51.100.2 remote-as 64500
 neighbor 198.51.100.2 password 6 SyntheticEncryptedKey
 neighbor 198.51.100.2 maximum-prefix 1000 80
!
line vty 0 4
 transport input ssh
"""
    report = audit_network_config(hardened, target="hardened.cfg")
    assert report.summary.score == 100
    assert report.summary.grade == "A"
    assert report.summary.total_findings == 0


def test_empty_and_malformed_configs_are_resilient() -> None:
    empty_rep = audit_network_config("   \n\n  ")
    assert empty_rep.vendor == Vendor.UNKNOWN
    assert empty_rep.summary.score == 100

    malformed = "!!! GARBAGE_BINARY_LIKE \x00\xff ??? router bgp ???\npermit ip any any\n"
    rep = audit_network_config(malformed)
    assert any(f.severity == Severity.CRITICAL and f.rule_id == "ZLN-002" for f in rep.findings)
