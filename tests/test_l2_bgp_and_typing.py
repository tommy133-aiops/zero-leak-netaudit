"""Tests for PEP 561 py.typed marker, BGP prefix limits (ZLN-015), and STP BPDU Guard (ZLN-016)."""

from __future__ import annotations

from pathlib import Path

import zero_leak_netaudit
from zero_leak_netaudit.auditor import audit_network_config
from zero_leak_netaudit.models import Vendor


def test_pep561_py_typed_marker_is_packaged() -> None:
    pkg_dir = Path(zero_leak_netaudit.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()


def test_zln015_bgp_prefix_limit_triggers_and_passes_across_vendors() -> None:
    cisco_unprotected = """hostname LAB-BGP-R1
logging host 10.255.0.10
ntp server 10.255.0.11
router bgp 65010
 neighbor 198.51.100.2 remote-as 64500
 neighbor 198.51.100.2 password 6 SyntheticAuth
"""
    rep_bad = audit_network_config(cisco_unprotected, target="cisco_bgp.cfg")
    assert any(f.rule_id == "ZLN-015" for f in rep_bad.findings)

    cisco_hardened = cisco_unprotected + " neighbor 198.51.100.2 maximum-prefix 500 80\n"
    rep_ok = audit_network_config(cisco_hardened, target="cisco_bgp_ok.cfg")
    assert not any(f.rule_id == "ZLN-015" for f in rep_ok.findings)

    huawei_unprotected = """sysname LAB-HW-BGP01
info-center loghost 10.255.0.10
ntp-service unicast-server 10.255.0.11
bgp 65011
 peer 203.0.113.2 as-number 64501
 peer 203.0.113.2 password cipher %^%#SyntheticAuthHash123456%^%#
"""
    hw_bad = audit_network_config(huawei_unprotected, target="hw_bgp.cfg")
    assert hw_bad.vendor == Vendor.HUAWEI
    assert any(f.rule_id == "ZLN-015" for f in hw_bad.findings)

    hw_ok = audit_network_config(
        huawei_unprotected + " peer 203.0.113.2 route-limit 1000 80\n",
        target="hw_bgp_ok.cfg",
    )
    assert not any(f.rule_id == "ZLN-015" for f in hw_ok.findings)

    junos_ok = """set system host-name LAB-J-BGP01
set system syslog host 10.255.0.10 any info
set system ntp server 10.255.0.11
set protocols bgp group EBGP peer-as 64502
set protocols bgp group EBGP neighbor 192.0.2.2 authentication-key "$9$SyntheticKey"
set protocols bgp group EBGP neighbor 192.0.2.2 family inet unicast prefix-limit maximum 500
"""
    assert not any(f.rule_id == "ZLN-015" for f in audit_network_config(junos_ok).findings)


def test_zln016_cisco_access_port_bpdu_guard_per_iface_and_global() -> None:
    unprotected = """hostname LAB-ACC-SW01
logging host 10.255.0.10
ntp server 10.255.0.11
!
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 110
!
interface GigabitEthernet1/0/48
 switchport mode trunk
"""
    rep_bad = audit_network_config(unprotected, target="acc_sw.cfg")
    z16 = [f for f in rep_bad.findings if f.rule_id == "ZLN-016"]
    assert len(z16) == 1
    assert "GigabitEthernet1/0/1" in z16[0].evidence

    per_iface_ok = unprotected.replace(
        " switchport access vlan 110",
        " switchport access vlan 110\n spanning-tree bpduguard enable",
    )
    assert not any(f.rule_id == "ZLN-016" for f in audit_network_config(per_iface_ok).findings)

    global_ok = "spanning-tree portfast bpduguard default\n" + unprotected
    assert not any(f.rule_id == "ZLN-016" for f in audit_network_config(global_ok).findings)

    # Explicit per-port disable must override global default and trigger ZLN-016
    global_overridden = global_ok.replace(
        " switchport access vlan 110",
        " switchport access vlan 110\n spanning-tree bpduguard disable",
    )
    assert any(f.rule_id == "ZLN-016" for f in audit_network_config(global_overridden).findings)

    # Negated `no spanning-tree bpduguard enable` must NOT be treated as enabled
    negated_cisco = unprotected.replace(
        " switchport access vlan 110",
        " switchport access vlan 110\n no spanning-tree bpduguard enable",
    )
    assert any(f.rule_id == "ZLN-016" for f in audit_network_config(negated_cisco).findings)


def test_zln016_huawei_access_port_requires_edged_and_bpdu_protection() -> None:
    # Missing global stp bpdu-protection and per-port stp edged-port enable
    hw_unprotected = """sysname LAB-HW-ACC01
info-center loghost 10.255.0.10
ntp-service unicast-server 10.255.0.11
!
interface GigabitEthernet0/0/12
 port link-type access
 port default vlan 200
"""
    rep_bad = audit_network_config(hw_unprotected, target="hw_acc.cfg")
    assert any(f.rule_id == "ZLN-016" for f in rep_bad.findings)

    # Having only edged-port without global stp bpdu-protection is still insufficient
    hw_half = hw_unprotected + " stp edged-port enable\n"
    assert any(f.rule_id == "ZLN-016" for f in audit_network_config(hw_half).findings)

    # Both global stp bpdu-protection and edged-port enable pass cleanly
    hw_ok = "stp bpdu-protection\n" + hw_half
    assert not any(f.rule_id == "ZLN-016" for f in audit_network_config(hw_ok).findings)

    # Global edged-port default overridden by per-port disable must trigger ZLN-016
    hw_overridden = (
        "stp bpdu-protection\nstp edged-port default\n"
        + hw_unprotected
        + " stp edged-port disable\n"
    )
    assert any(f.rule_id == "ZLN-016" for f in audit_network_config(hw_overridden).findings)

    # Negated `undo stp edged-port enable` must NOT satisfy ZLN-016
    hw_negated = "stp bpdu-protection\n" + hw_unprotected + " undo stp edged-port enable\n"
    assert any(f.rule_id == "ZLN-016" for f in audit_network_config(hw_negated).findings)
