"""Foxy Iranian-hostname bypass contract.

What is pinned:
  * the asset is a conservative, well-formed list (no bare TLD, no wildcard, no
    entry that would send a foreign service direct);
  * matching is label-boundary suffix matching (unit-tested on the JVM side too,
    see app/src/test/.../IranDomainBypassTest.kt);
  * the direct socket is protected BEFORE it connects — an unprotected one goes
    back into the TUN and loops;
  * any failure (missing asset, protect() refusal, unresolvable name, failed
    connect) falls back to the relay instead of breaking the connection;
  * the bypass is Foxy-only: no TUN transport may reference it.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ASSET = ROOT / "app/src/main/assets/iran-domains.txt"
BYPASS = (ROOT / "app/src/main/java/com/msnguard/vpn/foxy/IranDomainBypass.kt").read_text()
SOCKS = (ROOT / "app/src/main/java/com/msnguard/vpn/foxy/FoxySocksServer.kt").read_text()
TUNNEL = (ROOT / "app/src/main/java/com/msnguard/vpn/foxy/FoxyTunnel.kt").read_text()
UNIT_TEST = (
    ROOT / "app/src/test/java/com/msnguard/vpn/foxy/IranDomainBypassTest.kt"
).read_text()


def entries():
    out = []
    for line in ASSET.read_text().splitlines():
        text = line.split("#", 1)[0].strip()
        if text:
            out.append(text)
    return out


class DomainListTest(unittest.TestCase):
    def test_asset_is_the_generated_union(self):
        self.assertTrue(ASSET.exists())
        size = ASSET.stat().st_size
        # ~127k domains today; the ceiling only catches a runaway generator.
        self.assertLess(size, 4_000_000, "the list must stay a text asset, not a database")
        self.assertGreater(size, 200_000, "a truncated list would silently lose Iranian routing")

    def test_every_entry_is_a_plain_domain(self):
        for entry in entries():
            with self.subTest(entry=entry):
                self.assertEqual(entry, entry.lower())
                self.assertNotIn("*", entry)
                self.assertNotIn("/", entry)
                labels = entry.split(".")
                # A bare TLD would send every domain of that suffix direct.
                self.assertGreaterEqual(len(labels), 2, f"{entry} is a bare TLD")
                for label in labels:
                    self.assertTrue(label)
                    self.assertLessEqual(len(label), 63)
                    self.assertFalse(label.startswith("-"))
                    self.assertFalse(label.endswith("-"))

    def test_no_duplicates(self):
        listed = entries()
        self.assertEqual(len(listed), len(set(listed)))

    def test_list_is_the_full_iranian_union(self):
        listed = set(entries())
        # Tens of thousands, from geosite:ir plus iran.dat — not the old 47.
        self.assertGreater(len(listed), 50_000)
        self.assertLess(len(listed), 300_000)
        for known in ("bankmellat.ir", "mci.ir"):
            self.assertIn(known, listed)
        for foreign in ("google.com", "cloudflare.com", "github.com", "telegram.org"):
            self.assertNotIn(foreign, listed)
        # A bare TLD entry would send every .ir host direct.
        self.assertNotIn("ir", listed)


class MatchingCodeTest(unittest.TestCase):
    def test_label_boundary_suffix_match(self):
        self.assertIn("internal fun matchesListedHost", BYPASS)
        self.assertIn("val dot = candidate.indexOf('.')", BYPASS)
        self.assertIn("candidate = candidate.substring(dot + 1)", BYPASS)
        self.assertIn("listed.contains(candidate)", BYPASS)

    def test_jvm_unit_test_pins_the_semantics(self):
        for needle in (
            "notbankmellat.ir",
            "bankmellat.ir.example.com",
            "evilgov.ir",
            "WWW.BankMellat.IR.",
            "2001:db8::1",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, UNIT_TEST)

    def test_missing_asset_disables_silently(self):
        self.assertIn('assets.open(ASSET)', BYPASS)
        self.assertIn("hostname bypass off:", BYPASS)
        self.assertIn("domains.clear()", BYPASS)
        self.assertIn("enabled = false", BYPASS)


class DirectPathTest(unittest.TestCase):
    def test_only_hostname_targets_take_the_direct_path(self):
        block = SOCKS[SOCKS.index("IranDomainBypass.matches(targetHost)") - 700:]
        self.assertIn("literal == null", block)
        self.assertIn("directIranDialer != null", block)

    def test_direct_socket_is_protected_before_connect(self):
        protect_at = BYPASS.index("if (!protector(socket))")
        connect_at = BYPASS.index("socket.connect(InetSocketAddress(address, port)")
        self.assertLess(protect_at, connect_at, "protect() must run before connect()")
        self.assertIn("return null", BYPASS[protect_at:connect_at])

    def test_mapdns_answers_are_never_dialled_directly(self):
        self.assertIn("100.64.0.0/10", BYPASS)
        self.assertIn("if (a == 100 && b in 64..127) return false", BYPASS)

    def test_failures_fall_back_to_the_relay(self):
        self.assertIn("carrying it on the relay instead", SOCKS)
        # The relayed call must still be there, after the direct attempt.
        direct_at = SOCKS.index("IranDomainBypass.matches(targetHost)")
        relay_at = SOCKS.index("session.openStream(targetHost, targetPort)")
        self.assertLess(direct_at, relay_at)

    def test_direct_connection_reuses_the_control_plane_protector(self):
        self.assertIn("FoxyControlPlaneHttp.socketProtector?.invoke(socket) == true", TUNNEL)
        self.assertIn(
            "directIranDialer = if (IranDomainBypass.ensureLoaded(context) or IranIpRanges.ensureLoaded(context))",
            TUNNEL,
        )

    def test_relay_for_other_hosts_is_untouched(self):
        self.assertIn("val session = awaitUsableSession()", SOCKS)
        self.assertIn("isKnownUnreachable(targetKey)", SOCKS)

    def test_bypass_is_foxy_only(self):
        for path in (ROOT / "app/src/main/java").rglob("*.kt"):
            if path.name in {"IranDomainBypass.kt", "FoxySocksServer.kt", "FoxyTunnel.kt"}:
                continue
            text = path.read_text()
            with self.subTest(file=path.name):
                self.assertNotIn("IranDomainBypass", text)
                self.assertNotIn("DirectIranDialer", text)


class LiteralIpPathTest(unittest.TestCase):
    """geoip:ir for the SOCKS layer: a numeric target must not need the relay."""

    def test_table_is_built_from_the_kernel_list(self):
        self.assertIn("internal object IranIpRanges", BYPASS)
        self.assertIn('private const val ASSET = "geoip-iran.cidr"', BYPASS)
        self.assertIn("internal fun loadFromLines", BYPASS)

    def test_lookup_is_binary_search_not_a_scan(self):
        self.assertIn("java.util.Arrays.binarySearch(v4Starts, value)", BYPASS)
        self.assertIn("while (low <= high)", BYPASS)

    def test_literal_targets_take_the_direct_path(self):
        self.assertIn("IranIpRanges.contains(literal)", SOCKS)
        self.assertIn("directIranDialer.openAddress(literal, targetPort)", SOCKS)
        literal_at = SOCKS.index("IranIpRanges.contains(literal)")
        hostname_at = SOCKS.index("IranDomainBypass.matches(targetHost)")
        self.assertLess(literal_at, hostname_at)

    def test_both_tables_are_loaded_once_per_session(self):
        self.assertIn(
            "IranDomainBypass.ensureLoaded(context) or IranIpRanges.ensureLoaded(context)",
            TUNNEL,
        )
        self.assertIn("Foxy: Iran routing tables", TUNNEL)

    def test_special_space_is_never_dialled_direct(self):
        for marker in ("a == 10", "a == 127", "100 && b in 64..127", "192 && b == 168"):
            with self.subTest(marker=marker):
                self.assertIn(marker, BYPASS)


class PoisonedAnswerTest(unittest.TestCase):
    """A filtering answer must fall back to the relay, never be dialled."""

    def test_ipv4_filter_answer_is_rejected(self):
        self.assertIn("10.10.34.0/24", BYPASS)

    def test_ipv6_filter_answer_is_rejected(self):
        self.assertIn("isPoisonedIpv6", BYPASS)
        self.assertIn("2001:4188:2:600:10:10:34::/120", BYPASS)
        prefix = BYPASS[BYPASS.index("private fun isPoisonedIpv6"):]
        for octet in ("0x41, 0x88", "0x00, 0x34"):
            with self.subTest(octet=octet):
                self.assertIn(octet, prefix)

    def test_mapdns_range_still_rejected(self):
        self.assertIn("if (a == 100 && b in 64..127) return false", BYPASS)


class GeneratorTest(unittest.TestCase):
    """The list is produced at build time; a broken feed must never ship.""" 

    def test_generator_exists_and_is_wired_into_ci(self):
        script = ROOT / "tools/gen_iran_domains.py"
        self.assertTrue(script.exists())
        workflow = (ROOT / ".github/workflows/build.yml").read_text()
        self.assertIn("tools/gen_iran_domains.py", workflow)
        self.assertIn("continue-on-error: true", workflow)

    def test_generator_fails_loudly_and_keeps_the_shipped_list(self):
        text = (ROOT / "tools/gen_iran_domains.py").read_text()
        self.assertIn("MIN_EXPECTED = 10_000", text)
        self.assertIn("keeping the shipped list", text)
        self.assertEqual(text.count("return 3"), 3)

    def test_both_sources_are_declared(self):
        text = (ROOT / "tools/gen_iran_domains.py").read_text()
        self.assertIn("Chocolate4U/Iran-v2ray-rules", text)
        self.assertIn("Loyalsoldier/v2ray-rules-dat", text)
        self.assertIn("bootmortis/iran-hosted-domains", text)


if __name__ == "__main__":
    unittest.main()
