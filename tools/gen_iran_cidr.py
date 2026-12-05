#!/usr/bin/env python3
"""Regenerate app/src/main/assets/geoip-iran.cidr.

Sources (fetch both before running, same day):
  curl -sSLo delegated-latest https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest
  curl -sSLo ir.zone https://www.ipdeny.com/ipblocks/data/countries/ir.zone

Rules:
  * every current IR IPv4 allocation/assignment from RIPE is covered;
  * every current IR IPv6 allocation/assignment from RIPE is present (/P from the
    prefix-length column — RIPE writes the prefix length into the count field for IPv6);
  * ranges already in the shipped file are KEPT even when RIPE no longer lists them:
    a stale RIPE record can still be announced by an Iranian ASN (46.209.0.0/16 is
    announced by AS42337 while the registration moved), and dropping it would send
    that Iranian traffic through the tunnel;
  * private/ULA/link-local/documentation/loopback/unspecified/multicast space is
    never written — excluding it blackholes the TUN's own address plan;
  * one CIDR per line, sorted, no duplicates, '#' comments allowed by the parser.

Usage:
  gen_iran_cidr.py --ripe delegated-latest --ipdeny ir.zone \
      --existing app/src/main/assets/geoip-iran.cidr \
      --out app/src/main/assets/geoip-iran.cidr
"""
import argparse
import ipaddress
import sys
from datetime import datetime, timezone

# The parser in MsnGuardVpnService.applyIranBypass skips prefixes <= 7 on purpose:
# a /0.. /7 throw-route can swallow the whole table.
MIN_PREFIX_LEN = 8

V4_NEVER = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",        # unspecified / this network
        "10.0.0.0/8",       # RFC1918 - the tun2socks engines put the TUN here
        "100.64.0.0/10",    # CGNAT - Foxy's mapdns fake range
        "127.0.0.0/8",      # loopback
        "169.254.0.0/16",   # link-local
        "172.16.0.0/12",    # RFC1918
        "192.168.0.0/16",   # RFC1918
        "224.0.0.0/4",      # multicast
        "240.0.0.0/4",      # reserved
    )
]

V6_NEVER = [
    ipaddress.ip_network(n)
    for n in (
        "::/128",           # unspecified
        "::1/128",          # loopback
        "fc00::/7",         # unique local
        "fe80::/10",        # link-local
        "fec0::/10",        # deprecated site-local
        "2001:db8::/32",    # documentation
        "ff00::/8",         # multicast
    )
]


def ripe_prefixes(path, version):
    """Return the CIDRs for every allocated/assigned IR record of one family."""
    nets = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            f = line.rstrip("\n").split("|")
            if len(f) < 7 or f[1] != "IR" or f[2] != version:
                continue
            if f[6] not in ("allocated", "assigned"):
                continue
            start = ipaddress.ip_address(f[3])
            amount = int(f[4])
            if version == "ipv4":
                nets.extend(
                    ipaddress.summarize_address_range(start, start + amount - 1)
                )
            else:
                # RIPE's count column carries the prefix length for IPv6.
                nets.append(ipaddress.ip_network(f"{f[3]}/{amount}", strict=False))
    return nets


def read_file(path):
    nets = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            nets.append(ipaddress.ip_network(text, strict=False))
    return nets


def banned(net):
    if net.prefixlen < (MIN_PREFIX_LEN if net.version == 4 else 8):
        return True
    table = V4_NEVER if net.version == 4 else V6_NEVER
    return any(net.version == b.version and net.subnet_of(b) for b in table)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ripe", required=True)
    ap.add_argument("--ipdeny", required=True)
    ap.add_argument("--existing", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    ripe4 = ripe_prefixes(args.ripe, "ipv4")
    ripe6 = ripe_prefixes(args.ripe, "ipv6")
    old = read_file(args.existing)
    ipdeny = read_file(args.ipdeny)

    # Cross-check: ipdeny answers the same day must not invent IPv4 space RIPE
    # does not list for IR. A difference is reported, never silently applied.
    ripe4_set = set(ripe4)
    diff = sorted(set(ipdeny) - ripe4_set)
    print(
        f"cross-check: ripe4={len(ripe4)} addrs={sum(n.num_addresses for n in ripe4)} "
        f"ipdeny={len(ipdeny)} addrs={sum(n.num_addresses for n in ipdeny)} "
        f"ipdeny-only={len(diff)}"
    )
    for net in diff[:20]:
        print(f"  ipdeny-only {net}")
    if sum(n.num_addresses for n in diff) > sum(n.num_addresses for n in ripe4) // 100:
        print("refusing: ipdeny diverges from RIPE by more than 1%", file=sys.stderr)
        return 2

    keep4 = [n for n in old if n.version == 4]
    keep6 = [n for n in old if n.version == 6]
    # No collapsing: the 231 ranges RIPE no longer lists must stay as their own
    # lines, and the shipped IPv4 block keeps a reviewable diff. Dedupe only.
    merged4 = _union(keep4 + _gaps(keep4, ripe4))
    merged6 = _union(keep6 + ripe6)

    banned_hits = [n for n in merged4 + merged6 if banned(n)]
    final4 = sorted((n for n in merged4 if not banned(n)), key=lambda n: (int(n.network_address), n.prefixlen))
    final6 = sorted((n for n in merged6 if not banned(n)), key=lambda n: (int(n.network_address), n.prefixlen))

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"# Iran IPv4+IPv6 bypass list — regenerated {stamp}",
        "# Sources: RIPE delegated-ripencc-latest (allocated/assigned IR, IPv4+IPv6)",
        "#          cross-checked against ipdeny.com ir.zone",
        "# Consumed by MsnGuardVpnService.applyIranBypass() via Builder.excludeRoute().",
        "# One CIDR per line; blank lines and '#' comments are ignored by the parser.",
        f"# {len(final4)} IPv4 ranges, {len(final6)} IPv6 ranges.",
    ]
    lines += [str(n) for n in final4]
    lines += [str(n) for n in final6]
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"wrote {args.out}: {len(final4)} IPv4 + {len(final6)} IPv6 ranges")
    print(f"  ipv4 addrs={sum(n.num_addresses for n in final4)}")
    print(f"  dropped-as-banned={len(banned_hits)}")
    return 0


def _gaps(covered_by, incoming):
    """CIDRs for the parts of `incoming` not already covered by `covered_by`.

    RIPE may widen a record the shipped file already holds as a narrower prefix
    (5.22.0.0/16 vs the shipped 5.22.0.0/17): adding the whole /16 would ship a
    redundant nested route, so only the uncovered address space is emitted.
    """
    spans = sorted(
        (int(n.network_address), int(n.broadcast_address))
        for n in covered_by
        if n.version == 4
    )
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    out = []
    for net in incoming:
        start, end = int(net.network_address), int(net.broadcast_address)
        cursor = start
        for c_start, c_end in merged:
            if c_end < cursor:
                continue
            if c_start > end:
                break
            if c_start > cursor:
                out.extend(
                    ipaddress.summarize_address_range(
                        ipaddress.ip_address(cursor), ipaddress.ip_address(min(end, c_start - 1))
                    )
                )
            cursor = max(cursor, c_end + 1)
            if cursor > end:
                break
        if cursor <= end:
            out.extend(
                ipaddress.summarize_address_range(
                    ipaddress.ip_address(cursor), ipaddress.ip_address(end)
                )
            )
    return out


def _union(nets):
    """Exact dedupe only: every shipped line survives, coverage is preserved."""
    seen = set()
    out = []
    for net in sorted(
        nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen)
    ):
        if net in seen:
            continue
        seen.add(net)
        out.append(net)
    return out


if __name__ == "__main__":
    sys.exit(main())
