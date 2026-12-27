# ADR-002: Topology-Preserving Deterministic Anonymization & Boundary-Safe Re-Hydration

- **Status**: Accepted
- **Date**: 2026-12-27

## Context

Naive search-and-replace IP anonymizers replace every IP address with an unrelated token (`IP_1`, `IP_2`) or accidentally overwrite subnet masks (`255.255.255.0`), wildcards (`0.0.0.255`), timestamps (`12:34:56`), or colon-delimited MAC addresses (`aa:bb:cc:dd:ee:ff`). Doing so destroys routing relationships (`/30` peering adjacency, VRRP virtual-IP membership, OSPF area networks), rendering troubleshooting impossible.

Furthermore, naive local string re-hydration corrupts overlapping prefixes (e.g., replacing `198.51.100.10` inside `198.51.100.100`).

## Decision

1. **Prefix-Bucketed IPv4 Mapping**:
   - Preserve subnet masks, wildcard masks, `0.0.0.0`, `127.0.0.1`, `255.255.255.255`, multicast (`224.*/239.*`), and link-local (`169.254.*`).
   - Map RFC 1918 private `/24` prefixes deterministically into RFC 6598 CGNAT buckets (`100.64.x.y`), preserving host octets so peers, gateways, and VRRP VIPs remain in the same subnet.
   - Map public `/24` prefixes into RFC 5737 documentation blocks (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`).
2. **Safe IPv6 Mapping**:
   - Map routable IPv6 addresses into RFC 3849 (`2001:db8::/32`) while explicitly skipping timestamps, MAC addresses, `::1`, `fe80::/10`, and multicast `ff00::/8`.
3. **One-Way Secrets, Two-Way Topology**:
   - Credentials, PEM keys, SNMP communities, and cipher strings are redacted one-way and **never** written to the local mapping file.
   - Re-hydration sorts masked tokens by descending length and applies strict boundary lookarounds (`(?<![\d.])` / `(?![\d.])`) so shorter IPs never corrupt longer IPs.

## Consequences

- Engineers and AI reasoning tools preserve full L3 routing semantics without seeing real enterprise IPs or secrets.
- The local mapping file remains safe from containing passwords even if temporarily stored in a working directory.
