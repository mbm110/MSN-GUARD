#!/usr/bin/env python3
"""Regenerate app/src/main/assets/iran-domains.txt from the two GeoSite feeds.

Sources (both carry an `ir` tag; the union is what the reference client routes
domestically):
  * geosite.dat — Chocolate4U/Iran-v2ray-rules (the reference default), with the
    Loyalsoldier release as fallback;
  * iran.dat    — bootmortis/iran-hosted-domains.

The GeoSite wire format is parsed here directly (no protobuf dependency):

  message GeoSiteList { repeated GeoSite entry = 1; }
  message GeoSite     { string country_code = 1; repeated Domain domain = 2; }
  message Domain      { enum Type { Plain=0; Regex=1; Domain=2; } Type type=1; string value=2; }

Type 0 (`domain:`, suffix) and type 2 (`full:`, exact host) are kept; regex and
keyword entries are counted and dropped — the runtime matcher is a plain hash
lookup and must never see a pattern.

Fail-safe: if a download or a decode fails, or the union is implausibly small,
the SHIPPED list is left untouched, the reason is printed loudly and the exit
code is non-zero so CI can surface it. CI restores the committed asset and keeps
building — an empty or half list must never reach an APK silently.

Usage:
  gen_iran_domains.py --out app/src/main/assets/iran-domains.txt
"""
import argparse
import sys
import urllib.request

GEOSITE_URLS = [
    "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite.dat",
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
]
IRAN_DAT_URL = "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/iran.dat"

TAG = "ir"

# Below this the feed is not "tens of thousands" any more: treat as broken.
MIN_EXPECTED = 10_000

TYPE_PLAIN = 0
TYPE_REGEX = 1
TYPE_FULL = 2


def read_varint(buf, i):
    shift = 0
    value = 0
    while True:
        if i >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[i]
        i += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, i
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def fields(buf):
    """Yield (field_number, wire_type, payload) for one protobuf message."""
    i = 0
    while i < len(buf):
        key, i = read_varint(buf, i)
        number, wire = key >> 3, key & 0x7
        if wire == 0:
            value, i = read_varint(buf, i)
            yield number, wire, value
        elif wire == 2:
            length, i = read_varint(buf, i)
            if i + length > len(buf):
                raise ValueError("truncated length-delimited field")
            yield number, wire, buf[i:i + length]
            i += length
        elif wire == 5:
            yield number, wire, buf[i:i + 4]
            i += 4
        elif wire == 1:
            yield number, wire, buf[i:i + 8]
            i += 8
        else:
            raise ValueError(f"unsupported wire type {wire}")


def decode_geosite_list(data):
    """Return {country_code: [(type, value), ...]} for one GeoSiteList blob."""
    out = {}
    for number, wire, payload in fields(data):
        if number != 1 or wire != 2:
            continue
        code = ""
        domains = []
        for f_number, f_wire, f_payload in fields(payload):
            if f_number == 1 and f_wire == 2:
                code = f_payload.decode("utf-8", "replace")
            elif f_number == 2 and f_wire == 2:
                dtype, value = None, ""
                for d_number, d_wire, d_payload in fields(f_payload):
                    if d_number == 1 and d_wire == 0:
                        dtype = d_payload
                    elif d_number == 2 and d_wire == 2:
                        value = d_payload.decode("utf-8", "replace")
                if value:
                    domains.append((dtype if dtype is not None else TYPE_PLAIN, value))
        if code:
            out.setdefault(code, []).extend(domains)
    return out


def fetch(url, timeout=60):
    request = urllib.request.Request(url, headers={"User-Agent": "msn-guard-build"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def harvest(label, data, accepted, rejected):
    tags = decode_geosite_list(data)
    # v2fly/Chocolate4U tags are upper-case (IR); bootmortis ships lower-case (ir).
    code = next((key for key in tags if key.lower() == TAG), None)
    if code is None:
        raise ValueError(f"{label}: no '{TAG}' tag (tags: {', '.join(sorted(tags))[:200]})")
    got = 0
    for dtype, value in tags[code]:
        if dtype in (TYPE_PLAIN, TYPE_FULL):
            accepted.append(value)
            got += 1
        else:
            rejected.append(dtype)
    return got


def normalize(value):
    host = value.strip().lower().rstrip(".")
    if not host or " " in host or "/" in host or ":" in host:
        return None
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("."):
        host = host[1:]
    labels = host.split(".")
    if len(labels) < 2:
        return None
    if any(not label or len(label) > 63 for label in labels):
        return None
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return None
    if all(ch.isdigit() or ch == "." for ch in host):
        return None
    return host


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    accepted = []
    rejected = []
    sources = []

    geosite_bytes = None
    for url in GEOSITE_URLS:
        try:
            geosite_bytes = fetch(url)
            sources.append(f"geosite.dat <- {url} ({len(geosite_bytes)} bytes)")
            break
        except Exception as exc:  # noqa: BLE001 - reported, never fatal here
            sources.append(f"geosite.dat <- {url} FAILED: {exc}")
    if geosite_bytes is None:
        print("ERROR: every geosite.dat source failed; keeping the shipped list", file=sys.stderr)
        return 3

    try:
        print(f"geosite ir entries: {harvest('geosite.dat', geosite_bytes, accepted, rejected)}")
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: geosite.dat decode failed: {exc}; keeping the shipped list", file=sys.stderr)
        return 3

    try:
        iran_bytes = fetch(IRAN_DAT_URL)
        sources.append(f"iran.dat <- {IRAN_DAT_URL} ({len(iran_bytes)} bytes)")
        print(f"iran.dat ir entries: {harvest('iran.dat', iran_bytes, accepted, rejected)}")
    except Exception as exc:  # noqa: BLE001 - one feed is enough to improve the list
        print(f"WARNING: iran.dat unavailable ({exc}); continuing with geosite only", file=sys.stderr)

    hosts = set()
    for value in accepted:
        normalized = normalize(value)
        if normalized:
            hosts.add(normalized)

    if len(hosts) < MIN_EXPECTED:
        print(
            f"ERROR: only {len(hosts)} usable domains (expected >= {MIN_EXPECTED}); "
            "keeping the shipped list",
            file=sys.stderr,
        )
        return 3

    lines = [
        "# Iranian hostnames dialled directly by the Foxy transport.",
        "# Generated at build time by tools/gen_iran_domains.py — do not edit by hand.",
        "# Sources:",
    ]
    lines += [f"#   {entry}" for entry in sources]
    lines += [
        f"# {len(hosts)} domains, tags: geosite ir + iran.dat ir "
        f"(regex/keyword dropped: {len(rejected)})",
        "# One hostname per line; a suffix matches its subdomains; blank/# ignored.",
        "",
    ]
    lines += sorted(hosts)

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"wrote {args.out}: {len(hosts)} domains, {len(rejected)} regex/keyword dropped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
