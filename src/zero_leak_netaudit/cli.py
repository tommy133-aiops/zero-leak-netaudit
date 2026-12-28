"""Command-line interface for zero-leak-netaudit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from zero_leak_netaudit import __version__
from zero_leak_netaudit.auditor import audit_directory, audit_network_config
from zero_leak_netaudit.models import SanitizeMapping, SanitizeOptions, Severity, Vendor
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

_BUILTIN_DEMO_CONFIGS: dict[str, tuple[Vendor, str]] = {
    "cisco_core.cfg": (
        Vendor.CISCO,
        """hostname LAB-CORE-SW01
enable password 7 0822455D0A1606181C
snmp-server community LabReadOnly2026 RO
ip http server
!
interface Vlan110
 ip address 10.128.110.2 255.255.255.0
 ipv6 address fd00:133:110::2/64
!
router ospf 10
 router-id 10.128.255.1
 network 10.128.110.0 0.0.0.255 area 0
!
ip access-list extended PERMIT_MGMT
 permit ip any any
 permit tcp 10.128.10.0 0.0.0.255 any eq 22
line vty 0 4
 transport input telnet ssh
""",
    ),
    "huawei_vrp.cfg": (
        Vendor.HUAWEI,
        """sysname LAB-DIST-S5731
telnet server enable
aaa
 local-user netops password irreversible-cipher $1c$SyntheticHuaweiHash9988$
snmp-agent community read simple SyntheticCommunityRO
!
acl number 3001
 rule 5 permit ip
!
interface Vlanif200
 ip binding vpn-instance LAB_VRF
 ip address 10.160.200.2 255.255.255.0
""",
    ),
    "paloalto_fw.set": (
        Vendor.PALOALTO,
        "set shared ike gateway IKE-DC-PEER authentication pre-shared-key key "
        "-AQ==SyntheticKeyHash99==\n"
        "set network interface ethernet ethernet1/1 layer3 ip 203.0.113.14/29\n"
        "set rulebase security rules ALLOW_WEB_ANY from untrust to dmz source any "
        "destination 10.90.10.25 application any service any action allow\n",
    ),
}


def _read_input(path_arg: str) -> tuple[str, str]:
    if path_arg == "-":
        return "<stdin>", sys.stdin.read()
    p = Path(path_arg)
    return str(p), p.read_text(encoding="utf-8")


def _write_output(content: str, out_path: str | None) -> None:
    if out_path:
        Path(out_path).write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def _cmd_sanitize(args: argparse.Namespace) -> int:
    _, raw = _read_input(args.file)
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else []
    opts = SanitizeOptions(
        mask_secrets=not args.keep_secrets,
        mask_ips=not args.keep_ips,
        mask_hostnames=not args.keep_hostnames,
        mask_asns=args.mask_asns,
        custom_keywords=keywords,
    )
    result = sanitize_network_config(raw, opts)
    _write_output(result.sanitized, args.out)
    if args.map_out:
        payload = [m.model_dump() for m in result.mappings]
        Path(args.map_out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return 0


def _cmd_rehydrate(args: argparse.Namespace) -> int:
    _, raw = _read_input(args.file)
    map_data = json.loads(Path(args.map).read_text(encoding="utf-8"))
    mappings = [SanitizeMapping.model_validate(item) for item in map_data]
    restored = rehydrate_text(raw, mappings)
    _write_output(restored, args.out)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    vendor = None if args.vendor == "auto" else Vendor(args.vendor)
    sanitize_ev = not args.no_sanitize_evidence

    if args.file != "-" and Path(args.file).is_dir():
        batch = audit_directory(
            args.file,
            recursive=not args.no_recursive,
            vendor=vendor,
            sanitize_evidence=sanitize_ev,
        )
        if args.format == "json":
            rendered = render_batch_json(batch)
        elif args.format == "markdown":
            rendered = render_batch_markdown(batch)
        elif args.format == "sarif":
            rendered = render_batch_sarif(batch, tool_version=__version__)
        else:
            rendered = render_batch_text(batch)

        _write_output(rendered, args.out)

        if args.fail_on != "none":
            threshold = Severity(args.fail_on).rank
            if any(f.severity.rank >= threshold for r in batch.reports for f in r.findings):
                return 2
        return 0

    target, raw = _read_input(args.file)
    report = audit_network_config(
        raw,
        target=target,
        vendor=vendor,
        sanitize_evidence=sanitize_ev,
    )

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "sarif":
        rendered = render_sarif(report, tool_version=__version__)
    else:
        rendered = render_text(report)

    _write_output(rendered, args.out)

    if args.fail_on != "none":
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return 2
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    fixtures_dir = Path(args.fixtures_dir) if args.fixtures_dir else Path("fixtures")
    items: list[tuple[str, str]] = []

    if fixtures_dir.is_dir():
        for fp in sorted(fixtures_dir.iterdir()):
            if fp.is_file() and fp.suffix in {".cfg", ".conf", ".set", ".tmsh", ".txt"}:
                items.append((fp.name, fp.read_text(encoding="utf-8")))

    if not items:
        items = [(name, cfg) for name, (_v, cfg) in _BUILTIN_DEMO_CONFIGS.items()]

    sys.stdout.write(f"zero-leak-netaudit v{__version__} — Zero-Hardware Multi-Vendor Demo\n")
    sys.stdout.write("=" * 76 + "\n")
    hdr = (
        f"{'Fixture':20} {'Vendor':10} {'Secrets':>7} {'IPs':>5} "
        f"{'Score':>7} {'Grade':>5} {'Findings':>8}\n"
    )
    sys.stdout.write(hdr)
    sys.stdout.write("-" * 76 + "\n")

    for name, cfg in items:
        san = sanitize_network_config(cfg, SanitizeOptions(mask_asns=True))
        rep = audit_network_config(cfg, target=name, sanitize_evidence=True)
        sys.stdout.write(
            f"{name:20} {rep.vendor.value:10} "
            f"{san.stats.secrets_redacted:7d} {san.stats.ips_mapped:5d} "
            f"{rep.summary.score:7d} {rep.summary.grade:>5} {rep.summary.total_findings:8d}\n"
        )
    sys.stdout.write("=" * 76 + "\n")
    sys.stdout.write(
        "All evidence snippets are sanitized before emission. Run `zero-leak-netaudit audit <file> "
        "--format sarif` for GitHub Code Scanning integration.\n"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zero-leak-netaudit",
        description="Deterministic multi-vendor network sanitizer and CIS/Zero-Trust auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_san = sub.add_parser("sanitize", help="Deterministically redact secrets and anonymize IPs.")
    p_san.add_argument("file", help="Path to config file or '-' for stdin.")
    p_san.add_argument("--out", help="Output file path (default: stdout).")
    p_san.add_argument("--map-out", help="Write local reversible mapping JSON to file.")
    p_san.add_argument("--keywords", default="", help="Comma-separated custom NDA keywords.")
    p_san.add_argument("--keep-secrets", action="store_true", help="Skip secret redaction.")
    p_san.add_argument("--keep-ips", action="store_true", help="Skip IPv4/IPv6 anonymization.")
    p_san.add_argument("--keep-hostnames", action="store_true", help="Skip hostname masking.")
    p_san.add_argument("--mask-asns", action="store_true", help="Anonymize public ASNs (RFC 5398).")
    p_san.set_defaults(func=_cmd_sanitize)

    p_reh = sub.add_parser("rehydrate", help="Locally restore masked IPs/hostnames from a map.")
    p_reh.add_argument("file", help="Path to sanitized/LLM-output text or '-' for stdin.")
    p_reh.add_argument("--map", required=True, help="Path to JSON mapping created by `sanitize`.")
    p_reh.add_argument("--out", help="Output file path (default: stdout).")
    p_reh.set_defaults(func=_cmd_rehydrate)

    p_aud = sub.add_parser("audit", help="Run deterministic CIS & Zero-Trust compliance checks.")
    p_aud.add_argument("file", help="Path to config file, directory, or '-' for stdin.")
    p_aud.add_argument(
        "--no-recursive",
        action="store_true",
        help="When auditing a directory, scan only top-level config files.",
    )
    p_aud.add_argument(
        "--vendor",
        default="auto",
        choices=["auto", *[v.value for v in Vendor if v != Vendor.UNKNOWN]],
        help="Explicit vendor override (default: auto-detect).",
    )
    p_aud.add_argument(
        "--format",
        default="text",
        choices=["text", "json", "markdown", "sarif"],
        help="Output report format (default: text).",
    )
    p_aud.add_argument(
        "--fail-on",
        default="none",
        choices=["none", "low", "medium", "high", "critical"],
        help="Exit with code 2 if any finding meets/exceeds this severity.",
    )
    p_aud.add_argument(
        "--no-sanitize-evidence",
        action="store_true",
        help="Disable automatic secret redaction in report evidence snippets.",
    )
    p_aud.add_argument("--out", help="Output file path (default: stdout).")
    p_aud.set_defaults(func=_cmd_audit)

    p_demo = sub.add_parser("demo", help="Run zero-hardware 6-vendor synthetic demo.")
    p_demo.add_argument("--fixtures-dir", help="Optional path to custom synthetic fixtures folder.")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = args.func
    return int(func(args))


if __name__ == "__main__":
    raise SystemExit(main())
