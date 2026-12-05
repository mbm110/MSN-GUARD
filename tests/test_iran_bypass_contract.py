"""Iran bypass contract: the shipped CIDR list and the code that applies it.

Two things are pinned here:

1. the list itself — IPv4 coverage equals the RIPE snapshot (zero tolerance),
   the 231 ranges RIPE no longer lists are still carried, IPv6 is present and
   complete, and no private/ULA/link-local/documentation space can ever reach
   an `excludeRoute` call;
2. the code that consumes it — a malformed line is skipped instead of killing
   TUN construction, both families are counted separately in the log, and the
   IPv6 skip rules exist at all.

The RIPE snapshot is committed under tests/data/ so this runs offline and
fails only when the shipped list actually drifts. Regenerate both together with
tools/gen_iran_cidr.py.
"""
import ipaddress
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSET = ROOT / "app/src/main/assets/geoip-iran.cidr"
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()
DATA = ROOT / "tests/data"

NEVER_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
NEVER_V6 = [
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "2001:db8::/32",
    "ff00::/8",
]


def load_list(path):
    out = []
    for line in path.read_text().splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        out.append(text)
    return out


def merge_spans(items):
    """Merge (start, end) pairs into sorted, non-overlapping spans."""
    out = []
    for start, end in sorted(items):
        if out and start <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def spans(nets):
    """Merge networks of one family into sorted, non-overlapping address spans."""
    by_version = {}
    for net in nets:
        by_version.setdefault(net.version, []).append(
            (int(net.network_address), int(net.broadcast_address))
        )
    return {version: merge_spans(items) for version, items in by_version.items()}


def covers(span_list, start, end):
    """True when [start, end] sits inside the merged span list."""
    for a, b in span_list:
        if a <= start and end <= b:
            return True
        if a > end:
            return False
    return False


class IranBypassListTest(unittest.TestCase):
    def setUp(self):
        self.lines = load_list(ASSET)
        self.nets = [ipaddress.ip_network(x, strict=False) for x in self.lines]
        self.v4 = [n for n in self.nets if n.version == 4]
        self.v6 = [n for n in self.nets if n.version == 6]
        self.spans = spans(self.nets)

    def test_every_line_is_a_cidr(self):
        for line in self.lines:
            with self.subTest(line=line):
                self.assertIn("/", line)
                ipaddress.ip_network(line, strict=False)

    def test_no_duplicates_and_sorted(self):
        self.assertEqual(len(self.lines), len(set(self.lines)), "duplicate CIDR lines")
        key = [(n.version, int(n.network_address), n.prefixlen) for n in self.nets]
        self.assertEqual(key, sorted(key), "list is not ordered")

    def test_no_private_ula_linklocal_or_documentation_space(self):
        banned = [ipaddress.ip_network(x) for x in NEVER_V4 + NEVER_V6]
        for net in self.nets:
            for block in banned:
                if net.version != block.version:
                    continue
                with self.subTest(net=str(net), block=str(block)):
                    self.assertFalse(
                        net.subnet_of(block),
                        f"{net} must never be excluded (inside {block}): a throw route "
                        "there blackholes the TUN's own address plan",
                    )

    def test_no_prefix_short_enough_to_swallow_the_table(self):
        for net in self.nets:
            self.assertGreater(net.prefixlen, 7, f"{net} is too broad to exclude")

    def test_ipv4_coverage_matches_ripe_plus_the_kept_stale_ranges(self):
        ripe = [
            ipaddress.ip_network(x, strict=False)
            for x in load_list(DATA / "iran_ripe_ipv4.txt")
        ]
        stale = [
            (ipaddress.ip_address(parts[0]), int(parts[1]))
            for parts in (line.split() for line in load_list(DATA / "iran_stale_ipv4.txt"))
        ]
        expected = spans(ripe)[4]
        stale_spans = [(int(first), int(first) + count - 1) for first, count in stale]
        kept = self.spans[4]
        self.assertEqual(
            kept,
            merge_spans(expected + stale_spans),
            "shipped IPv4 space differs from the RIPE snapshot — regenerate the list "
            "and the fixtures in the same change",
        )
        # The stale ranges are IN the expected set only if they still ship, so
        # check them literally too: a silent deletion must fail here.
        for first, count in stale:
            with self.subTest(stale=str(first), count=count):
                self.assertTrue(
                    covers(kept, int(first), int(first) + count - 1),
                    f"stale range {first}+{count} was dropped — Iranian traffic on it "
                    "would go through the tunnel",
                )

    def test_stale_ranges_still_number_231(self):
        stale = load_list(DATA / "iran_stale_ipv4.txt")
        self.assertEqual(len(stale), 231)
        total = sum(int(line.split()[1]) for line in stale)
        self.assertEqual(total, 1_784_496)

    def test_ipv4_missing_ranges_are_covered(self):
        # A sample of the 140 CIDRs that filled the 121 gaps against the previous file.
        for cidr in (
            "109.203.184.0/21",
            "62.60.228.0/22",
            "62.60.148.0/22",
            "81.31.244.0/22",
            "176.46.128.0/22",
            "185.84.160.0/22",
            "45.81.16.0/23",
            "5.61.27.0/24",
        ):
            net = ipaddress.ip_network(cidr)
            with self.subTest(cidr=cidr):
                self.assertTrue(
                    covers(self.spans[4], int(net.network_address), int(net.broadcast_address)),
                    f"{cidr} (announced for an Iranian operator) is not bypassed",
                )

    def test_ipv6_is_present_and_exactly_the_ripe_set(self):
        ripe = {
            ipaddress.ip_network(x, strict=False)
            for x in load_list(DATA / "iran_ripe_ipv6.txt")
        }
        self.assertEqual(len(ripe), 578)
        self.assertEqual(
            set(self.v6),
            ripe,
            "shipped IPv6 space differs from the RIPE snapshot",
        )
        for anchor in ("2001:3040::/29", "2001:30c0::/29"):
            with self.subTest(anchor=anchor):
                self.assertIn(ipaddress.ip_network(anchor), set(self.v6))

    def test_operator_prefixes_are_covered(self):
        entries = [
            line.split(None, 1)
            for line in load_list(DATA / "iran_operator_prefixes.txt")
        ]
        self.assertEqual(len(entries), 715)
        for asn, cidr in entries:
            net = ipaddress.ip_network(cidr, strict=False)
            with self.subTest(asn=asn, cidr=cidr):
                self.assertTrue(
                    covers(self.spans[net.version], int(net.network_address), int(net.broadcast_address)),
                    f"announced prefix {cidr} of AS{asn} is not in the bypass list",
                )

    def test_list_is_big_enough_to_be_real(self):
        self.assertGreater(len(self.v4), 2300)
        self.assertEqual(len(self.v6), 578)


class IranBypassCodeTest(unittest.TestCase):
    def body(self):
        start = SERVICE.index("private fun Builder.applyIranBypass()")
        end = SERVICE.index("private fun Builder.applyTunnelAddresses", start)
        return SERVICE[start:end]

    def test_malformed_line_is_skipped_not_fatal(self):
        body = self.body()
        self.assertIn("val slash = cidr.indexOf('/')", body)
        # The old code split OUTSIDE the try; that crashed TUN construction on
        # one bad line. The split/parse must sit inside the try block.
        try_at = body.index("try {")
        self.assertGreater(body.index("val slash = cidr.indexOf('/')"), try_at)
        self.assertGreater(body.index("IpPrefix(InetAddress.getByName(address)"), try_at)

    def test_asset_failure_keeps_the_connect_alive(self):
        body = self.body()
        self.assertIn('runCatching {\n            assets.open("geoip-iran.cidr")', body)
        self.assertIn("Iran bypass list unavailable", body)

    def test_log_reports_both_families(self):
        body = self.body()
        self.assertIn("appliedV4", body)
        self.assertIn("appliedV6", body)
        self.assertIn("$appliedV4 IPv4 + $appliedV6 IPv6 ranges excluded", body)
        self.assertIn("Inet6Address", body)

    def test_ipv6_skip_rules_exist(self):
        body = SERVICE[
            SERVICE.index("private fun isNeverExcluded"):SERVICE.index(
                "private fun Builder.applyTunnelAddresses"
            )
        ]
        self.assertIn("0xFC", body)          # fc00::/7 unique local
        self.assertIn("0x80", body)          # fe80::/10 link-local
        self.assertIn("0x0D", body)          # 2001:db8::/32 documentation
        self.assertIn("0xFF", body)          # ff00::/8 multicast
        self.assertIn("isAnyLocalAddress", body)
        self.assertIn("isLoopbackAddress", body)

    def test_private_v4_guard_still_covers_the_shard_address_plan(self):
        body = SERVICE[
            SERVICE.index("private fun isNeverExcluded"):SERVICE.index(
                "private fun Builder.applyTunnelAddresses"
            )
        ]
        for marker in ("a == 10", "172 && b in 16..31", "192 && b == 168", "100 && b in 64..127"):
            with self.subTest(marker=marker):
                self.assertIn(marker, body)

    def test_disabled_and_legacy_paths_unchanged(self):
        body = self.body()
        self.assertIn("if (!iranBypassEnabled()) return this", body)
        self.assertIn("Build.VERSION_CODES.TIRAMISU", body)
        self.assertIn("Iran bypass uses system local routes on Android 12 and older", body)


if __name__ == "__main__":
    unittest.main()
