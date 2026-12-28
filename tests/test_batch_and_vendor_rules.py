"""Tests for batch directory auditing and F5 BIG-IP / Juniper Junos rules (ZLN-011..ZLN-014)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zero_leak_netaudit.auditor import audit_directory, audit_network_config
from zero_leak_netaudit.cli import main
from zero_leak_netaudit.models import Vendor

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_f5_rules_zln011_and_zln012_trigger_on_unhardened_tmsh() -> None:
    cfg = (FIXTURES_DIR / "f5_bigip.tmsh").read_text(encoding="utf-8")
    rep = audit_network_config(cfg, target="f5_bigip.tmsh")
    assert rep.vendor == Vendor.F5
    rule_ids = {f.rule_id for f in rep.findings}
    assert {"ZLN-011", "ZLN-012"}.issubset(rule_ids)
    # Secrets must stay redacted in evidence
    for finding in rep.findings:
        assert "SyntheticF5RadiusSecret2026" not in finding.evidence


def test_f5_hardened_tmsh_passes_zln011_and_zln012() -> None:
    hardened = """sys syslog { remote-servers { siem { host 10.255.0.10 } } }
sys ntp { servers { 10.255.0.11 } }
ltm profile client-ssl /Common/clientssl_strict {
    ciphers ECDHE:TLSv1.2:TLSv1.3:!SSLv3:!TLSv1:!TLSv1_1
}
ltm pool /Common/pool_app_443 {
    monitor /Common/https_sni_mon
    members {
        10.255.14.21:443 { address 10.255.14.21 }
    }
}
ltm virtual /Common/vs_http_redirect {
    destination /Common/203.0.113.25:80
    rules { /Common/_sys_https_redirect }
}
"""
    rep = audit_network_config(hardened, target="hardened_f5.tmsh")
    assert rep.vendor == Vendor.F5
    assert rep.summary.total_findings == 0
    assert rep.summary.score == 100

    # Unnegated TLSv1_1 must trigger ZLN-011
    weak_v11 = "ltm profile client-ssl /Common/weak { ciphers TLSv1_1 }\n"
    weak_rep = audit_network_config(weak_v11, target="weak_v11.tmsh", vendor=Vendor.F5)
    assert any(f.rule_id == "ZLN-011" for f in weak_rep.findings)


def test_juniper_rules_zln013_and_zln014_trigger_and_pass_when_hardened() -> None:
    cfg = (FIXTURES_DIR / "juniper_srx.conf").read_text(encoding="utf-8")
    rep = audit_network_config(cfg, target="juniper_srx.conf")
    assert rep.vendor == Vendor.JUNIPER
    rule_ids = {f.rule_id for f in rep.findings}
    assert {"ZLN-013", "ZLN-014"}.issubset(rule_ids)

    hardened = (
        "set system host-name LAB-SRX-HARDENED\n"
        "set system services ssh root-login deny\n"
        "set system services web-management https system-generated-certificate\n"
        "set system syslog host 10.255.0.10 any info\n"
        "set system ntp server 10.255.0.11\n"
        "set security policies from-zone trust to-zone untrust policy ALLOW_HTTPS "
        "match source-address NET_CORP\n"
        "set security policies from-zone trust to-zone untrust policy ALLOW_HTTPS "
        "match destination-address NET_WEB\n"
        "set security policies from-zone trust to-zone untrust policy ALLOW_HTTPS "
        "match application junos-https\n"
        "set security policies from-zone trust to-zone untrust policy ALLOW_HTTPS "
        "then permit\n"
    )
    clean_rep = audit_network_config(hardened, target="hardened_srx.conf")
    assert clean_rep.vendor == Vendor.JUNIPER
    assert not any(f.rule_id in {"ZLN-013", "ZLN-014"} for f in clean_rep.findings)


def test_audit_directory_recursive_ignore_and_empty(tmp_path: Path) -> None:
    # Empty directory
    empty_batch = audit_directory(tmp_path)
    assert empty_batch.files_scanned == 0
    assert empty_batch.average_score == 100.0

    # Non-directory raises NotADirectoryError
    non_dir = tmp_path / "single.cfg"
    non_dir.write_text("hostname LAB-01\n", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        audit_directory(non_dir)

    # Nested directory + ignored directories + non-config file
    sub = tmp_path / "branch"
    sub.mkdir()
    (sub / "edge.cfg").write_text(
        (FIXTURES_DIR / "cisco_core.cfg").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    ignored = tmp_path / ".git"
    ignored.mkdir()
    (ignored / "should_ignore.cfg").write_text("permit ip any any\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("permit ip any any\n", encoding="utf-8")

    rec_batch = audit_directory(tmp_path, recursive=True)
    assert rec_batch.files_scanned == 2
    targets = [r.target for r in rec_batch.reports]
    assert targets == ["branch/edge.cfg", "single.cfg"]

    flat_batch = audit_directory(tmp_path, recursive=False)
    assert flat_batch.files_scanned == 1
    assert flat_batch.reports[0].target == "single.cfg"


def test_cli_batch_audit_all_formats_and_merged_sarif(tmp_path: Path) -> None:
    sarif_out = tmp_path / "fleet.sarif"
    md_out = tmp_path / "fleet.md"
    json_out = tmp_path / "fleet.json"
    txt_out = tmp_path / "fleet.txt"

    rc = main(
        [
            "audit",
            str(FIXTURES_DIR),
            "--format",
            "sarif",
            "--fail-on",
            "critical",
            "--out",
            str(sarif_out),
        ]
    )
    assert rc == 2

    sarif_raw = sarif_out.read_text(encoding="utf-8")
    # Zero secrets in merged fleet SARIF
    assert "LabSyntheticRO2026" not in sarif_raw
    assert "SyntheticF5RadiusSecret2026" not in sarif_raw

    doc = json.loads(sarif_raw)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]
    }
    assert {"cisco_core.cfg", "f5_bigip.tmsh", "juniper_srx.conf"}.issubset(uris)

    assert main(["audit", str(FIXTURES_DIR), "--format", "markdown", "--out", str(md_out)]) == 0
    assert "| File | Vendor | Score |" in md_out.read_text(encoding="utf-8")

    assert main(["audit", str(FIXTURES_DIR), "--format", "json", "--out", str(json_out)]) == 0
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed["files_scanned"] == 6

    assert main(["audit", str(FIXTURES_DIR), "--format", "text", "--out", str(txt_out)]) == 0
    assert "Files Scanned : 6" in txt_out.read_text(encoding="utf-8")
