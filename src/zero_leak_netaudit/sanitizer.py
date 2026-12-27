"""Zero-leak deterministic multi-vendor config sanitizer and boundary-safe re-hydrator.

Maintains rule parity with https://aiops.tommy133.org (Module 01) while adding
Python SDK typing and optional RFC 5398 ASN anonymization for Pre-LLM / CI pipelines.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from zero_leak_netaudit.models import (
    SanitizeMapping,
    SanitizeOptions,
    SanitizeResult,
    SanitizeStats,
)

GENERIC_NON_SECRET_WORDS: frozenset[str] = frozenset(
    {
        "key",
        "cipher",
        "irreversible-cipher",
        "simple",
        "enc",
        "ascii-text",
        "hexadecimal",
        "encryption",
        "min-length",
        "policy",
        "chain",
        "id",
        "lifetime",
        "size",
        "usage",
        "exchange",
        "management",
        "rsa",
        "ecdsa",
        "auto",
        "md5",
        "sha",
        "sha256",
        "sha512",
        "aes",
        "null",
        "none",
        "level",
    }
)

_PUBLIC_TEST_PREFIXES: tuple[str, ...] = ("198.51.100", "203.0.113", "192.0.2")

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"
    r"[\s\S]*?"
    r"-----END [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"
)

_HOSTNAME_RE = re.compile(
    r"^(\s*(?:hostname|sysname|set\s+system\s+host-name"
    r"|set\s+deviceconfig\s+system\s+hostname|set\s+hostname)\s+)"
    r'("?)([A-Za-z0-9._-]{2,64})("?)',
    re.IGNORECASE | re.MULTILINE,
)

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

_IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])"
    r"((?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5}"
    r"|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:)"
    r"(?![0-9a-fA-F:])"
)

_TIMESTAMP_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}$")
_COLON_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

_ASN_RE = re.compile(
    r"(\b(?:router\s+bgp|bgp|remote-as|local-as|peer\s+\S+\s+as-number|autonomous-system|set\s+as)\s+)(\d{1,10})\b",
    re.IGNORECASE,
)


def _is_subnet_mask(ip: str) -> bool:
    parts = [int(p) for p in ip.split(".")]
    if len(parts) != 4 or any(n < 0 or n > 255 for n in parts):
        return False
    int_val = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    if int_val in (0, 0xFFFFFFFF):
        return True
    inv = (~int_val) & 0xFFFFFFFF
    is_netmask = (inv & (inv + 1)) == 0
    is_wildcard = (int_val & (int_val + 1)) == 0
    return is_netmask or is_wildcard


def _is_special_non_routable(ip: str) -> bool:
    return (
        ip in ("0.0.0.0", "127.0.0.1", "255.255.255.255")
        or ip.startswith("224.")
        or ip.startswith("239.")
        or ip.startswith("169.254.")
    )


def _is_private_ip(ip: str) -> bool:
    a, b, _, _ = (int(p) for p in ip.split("."))
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def _is_private_or_doc_asn(asn: int) -> bool:
    return (
        (64496 <= asn <= 64511)
        or (64512 <= asn <= 65534)
        or (65536 <= asn <= 65551)
        or (4200000000 <= asn <= 4294967294)
    )


def sanitize_network_config(
    raw_input: str,
    options: SanitizeOptions | None = None,
) -> SanitizeResult:
    """Deterministically redact secrets and preserve topology while anonymizing IPs/hostnames."""
    opts = options or SanitizeOptions()
    output = raw_input or ""

    mappings: list[SanitizeMapping] = []
    ip_map: dict[str, str] = {}
    ipv6_map: dict[str, str] = {}
    hostname_map: dict[str, str] = {}
    asn_map: dict[str, str] = {}
    private_prefix_map: dict[str, int] = {}
    public_prefix_map: dict[str, int] = {}
    ipv6_prefix_map: dict[str, int] = {}

    secrets_redacted = 0
    hostnames_masked = 0
    keywords_masked = 0

    def _mark_secret(replacement: str) -> str:
        nonlocal secrets_redacted
        secrets_redacted += 1
        return replacement

    # 1. Redact Secrets & Keys — SPECIFIC MULTI-TOKEN VENDOR DIRECTIVES FIRST
    if opts.mask_secrets:

        def _replace_pem(_m: re.Match[str]) -> str:
            return _mark_secret("<REDACTED_PEM_BLOCK>")

        output = _PEM_BLOCK_RE.sub(_replace_pem, output)

        secret_rules: list[tuple[re.Pattern[str], Callable[[re.Match[str]], str]]] = [
            # Palo Alto XML <phash>, <key>, <pre-shared-key>, <password>, <secret>
            (
                re.compile(
                    r"(<(?:phash|key|pre-shared-key|password|secret)>)([^<]+)"
                    r"(</(?:phash|key|pre-shared-key|password|secret)>)",
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_PAN_XML_SECRET>{m.group(3)}"),
            ),
            # Palo Alto CLI: `pre-shared-key key <VAL>` or `phash <VAL>`
            (
                re.compile(
                    r'(\b(?:pre-shared-key\s+key|phash)\s+)("[^"]+"|[^\s\r\n;]+)',
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_PAN_SECRET>"),
            ),
            # FortiGate: `set password|secret|psksecret|authpasswd|privpasswd|passwd [ENC] <VAL>`
            (
                re.compile(
                    r"(\bset\s+(?:password|secret|psksecret|authpasswd|privpasswd|passwd)"
                    r'\s+(?:ENC\s+)?)("[^"]+"|[^\s\r\n]+)',
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_FORTI_SECRET>"),
            ),
            # Huawei VRP directives with irreversible-cipher|cipher|simple
            (
                re.compile(
                    r"(\b(?:password|shared-key|authentication-mode\s+(?:md5|hmac-sha256|sha256|simple)"
                    r"|community\s+(?:read|write))\s+(?:irreversible-cipher|cipher|simple)\s+)([^\s\r\n]+)",
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_HUAWEI_SECRET>"),
            ),
            # Huawei standalone `cipher %^%#...` or `irreversible-cipher $...`
            (
                re.compile(
                    r"(\b(?:irreversible-cipher|cipher|simple)\s+)(%\^%#[^\s\r\n]+|\$[^\s\r\n]+)",
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_HUAWEI_CIPHER>"),
            ),
            # Juniper Junos secrets
            (
                re.compile(
                    r"(\b(?:pre-shared-key\s+(?:ascii-text|hexadecimal)|encrypted-password"
                    r'|authentication-key)\s+)("[^"]+"|[^\s\r\n;]+)',
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f'{m.group(1)}"<REDACTED_JUNOS_SECRET>"'),
            ),
            # Cisco IOS/NX-OS `key-string [0|7] <VAL>`
            (
                re.compile(r"(\bkey-string\s+(?:[0-9]+\s+)?)([^\s\r\n]+)", re.IGNORECASE),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_KEY_STRING>"),
            ),
            # Cisco BGP neighbor password & OSPF MD5 key
            (
                re.compile(
                    r"(\b(?:neighbor\s+\S+\s+password|message-digest-key\s+\d+\s+md5)"
                    r"\s+(?:[0-9]+\s+)?)([^\s\r\n]+)",
                    re.IGNORECASE,
                ),
                lambda m: _mark_secret(f"{m.group(1)}<REDACTED_ROUTING_AUTH>"),
            ),
            # SNMP community strings
            (
                re.compile(
                    r"(\bsnmp-server\s+community\s+|\bsnmp-agent\s+community\s+(?:read|write)\s+"
                    r'|\bcommunity\s+)("[^"]+"|[^\s\r\n]+)',
                    re.IGNORECASE,
                ),
                lambda m: (
                    m.group(0)
                    if m.group(2).strip('"').lower() in GENERIC_NON_SECRET_WORDS
                    or m.group(2).upper().startswith("<REDACTED")
                    else _mark_secret(f"{m.group(1)}<REDACTED_SNMP_COMMUNITY>")
                ),
            ),
            # F5 TMSH / AAA secrets
            (
                re.compile(
                    r"(\b(?:passphrase|bind-pw|shared-secret|tacacs-key|radius-key)"
                    r'\s+(?:[0-9]+\s+)?)("[^"]+"|[^\s\r\n;]+)',
                    re.IGNORECASE,
                ),
                lambda m: (
                    m.group(0)
                    if m.group(2).strip('"').lower() in GENERIC_NON_SECRET_WORDS
                    or m.group(2).upper().startswith("<REDACTED")
                    else _mark_secret(f"{m.group(1)}<REDACTED_SECRET>")
                ),
            ),
            # Generic fallback (enable secret/password, username secret, key <val>)
            (
                re.compile(
                    r"(\b(?:enable\s+(?:secret|password)|secret|password|pre-shared-key|key)"
                    r'\s+(?:[0-9]+\s+)?)("[^"]+"|[^\s\r\n;]+)',
                    re.IGNORECASE,
                ),
                lambda m: (
                    m.group(0)
                    if m.group(2).strip('"').lower() in GENERIC_NON_SECRET_WORDS
                    or m.group(2).strip('"').upper().startswith("<REDACTED")
                    else _mark_secret(f"{m.group(1)}<REDACTED_SECRET>")
                ),
            ),
        ]

        for pattern, replacer in secret_rules:
            output = pattern.sub(replacer, output)

    # 2. Mask Device Hostnames / Sysnames
    if opts.mask_hostnames:
        host_seq = 1

        def _replace_hostname(m: re.Match[str]) -> str:
            nonlocal host_seq, hostnames_masked
            prefix, q1, host, q2 = m.group(1), m.group(2), m.group(3), m.group(4)
            if re.match(r"^(?:<REDACTED|EDGE-NODE-)", host, re.IGNORECASE):
                return m.group(0)
            masked = hostname_map.get(host)
            if masked is None:
                masked = f"EDGE-NODE-{host_seq:02d}"
                host_seq += 1
                hostname_map[host] = masked
                mappings.append(SanitizeMapping(original=host, masked=masked, kind="hostname"))
                hostnames_masked += 1
            return f"{prefix}{q1}{masked}{q2}"

        output = _HOSTNAME_RE.sub(_replace_hostname, output)

    # 3. Mask Custom Keywords / Domains / Company Names Consistently
    clean_keywords = [k.strip() for k in opts.custom_keywords if len(k.strip()) >= 2]
    for idx, kw in enumerate(clean_keywords, start=1):
        kw_re = re.compile(re.escape(kw), re.IGNORECASE)
        token = f"CORP_ENTITY_{idx}"
        hit = False

        def _replace_kw(_m: re.Match[str], tok: str = token) -> str:
            nonlocal hit, keywords_masked
            hit = True
            keywords_masked += 1
            return tok

        output = kw_re.sub(_replace_kw, output)
        if hit:
            mappings.append(SanitizeMapping(original=kw, masked=token, kind="keyword"))

    # 4. Optional Public ASN Anonymization -> RFC 5398 (64496-64511)
    if opts.mask_asns:
        asn_seq = 64496

        def _replace_asn(m: re.Match[str]) -> str:
            nonlocal asn_seq
            prefix, raw_asn = m.group(1), m.group(2)
            asn_val = int(raw_asn)
            if asn_val == 0 or _is_private_or_doc_asn(asn_val):
                return m.group(0)
            masked = asn_map.get(raw_asn)
            if masked is None:
                doc_asn = 64496 + ((asn_seq - 64496) % 16)
                asn_seq += 1
                masked = str(doc_asn)
                asn_map[raw_asn] = masked
                mappings.append(SanitizeMapping(original=raw_asn, masked=masked, kind="asn"))
            return f"{prefix}{masked}"

        output = _ASN_RE.sub(_replace_asn, output)

    # 5. Topology-Preserving Deterministic IPv4 & IPv6 Anonymization
    if opts.mask_ips:
        private_bucket_seq = 10
        public_bucket_seq = 0

        def _replace_ipv4(m: re.Match[str]) -> str:
            nonlocal private_bucket_seq, public_bucket_seq
            match = m.group(1)
            octets = [int(p) for p in match.split(".")]
            if any(n > 255 for n in octets):
                return match
            if _is_subnet_mask(match) or _is_special_non_routable(match):
                return match

            existing = ip_map.get(match)
            if existing is not None:
                return existing

            prefix24 = f"{octets[0]}.{octets[1]}.{octets[2]}"
            if _is_private_ip(match):
                bucket = private_prefix_map.get(prefix24)
                if bucket is None:
                    bucket = private_bucket_seq
                    private_bucket_seq += 1
                    private_prefix_map[prefix24] = bucket
                second_octet = 64 + (bucket // 250)
                third_octet = bucket % 250
                masked = f"100.{second_octet}.{third_octet}.{octets[3]}"
            else:
                bucket = public_prefix_map.get(prefix24)
                if bucket is None:
                    bucket = public_bucket_seq
                    public_bucket_seq += 1
                    public_prefix_map[prefix24] = bucket
                base = _PUBLIC_TEST_PREFIXES[bucket % len(_PUBLIC_TEST_PREFIXES)]
                masked = f"{base}.{octets[3]}"

            ip_map[match] = masked
            mappings.append(SanitizeMapping(original=match, masked=masked, kind="ip"))
            return masked

        output = _IPV4_RE.sub(_replace_ipv4, output)

        v6_bucket_seq = 1
        v6_host_seq = 10

        def _replace_ipv6(m: re.Match[str]) -> str:
            nonlocal v6_bucket_seq, v6_host_seq
            match = m.group(1)
            lower = match.lower()
            if _TIMESTAMP_RE.match(match) or _COLON_MAC_RE.match(lower):
                return match
            if (
                lower in ("::1", "::")
                or lower.startswith("fe80:")
                or lower.startswith("ff")
                or lower.startswith("2001:db8:")
            ):
                return match

            existing = ipv6_map.get(match)
            if existing is not None:
                return existing

            prefix_key = ":".join(lower.split(":")[:3])
            bucket = ipv6_prefix_map.get(prefix_key)
            if bucket is None:
                bucket = v6_bucket_seq
                v6_bucket_seq += 1
                ipv6_prefix_map[prefix_key] = bucket
            host_hex = format(v6_host_seq, "x")
            v6_host_seq += 1
            masked = f"2001:db8:{bucket:x}::{host_hex}"
            ipv6_map[match] = masked
            mappings.append(SanitizeMapping(original=match, masked=masked, kind="ipv6"))
            return masked

        output = _IPV6_RE.sub(_replace_ipv6, output)

    return SanitizeResult(
        sanitized=output,
        stats=SanitizeStats(
            secrets_redacted=secrets_redacted,
            ips_mapped=len(ip_map),
            ipv6_mapped=len(ipv6_map),
            hostnames_masked=hostnames_masked,
            asns_mapped=len(asn_map),
            keywords_masked=keywords_masked,
        ),
        mappings=mappings,
    )


def rehydrate_text(text: str, mappings: list[SanitizeMapping]) -> str:
    """Boundary-safe local re-hydration so `198.51.100.10` never corrupts `198.51.100.100`."""
    result = text
    sorted_entries = sorted(mappings, key=lambda e: len(e.masked), reverse=True)
    for entry in sorted_entries:
        escaped = re.escape(entry.masked)
        if entry.kind == "ip":
            pattern = re.compile(rf"(?<![\d.]){escaped}(?!(?:\d|\.\d))")
            result = pattern.sub(entry.original, result)
        elif entry.kind == "ipv6":
            pattern = re.compile(rf"(?<![0-9a-fA-F:]){escaped}(?![0-9a-fA-F:])", re.IGNORECASE)
            result = pattern.sub(entry.original, result)
        else:
            pattern = re.compile(rf"\b{escaped}\b")
            result = pattern.sub(entry.original, result)
    return result
