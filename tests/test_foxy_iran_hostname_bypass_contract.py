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
    def test_asset_exists_and_is_small(self):
        self.assertTrue(ASSET.exists())
        size = ASSET.stat().st_size
        self.assertLess(size, 32_000, "the list must stay tiny next to a ~95 MB APK")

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

    def test_list_starts_conservative(self):
        # Banks, operators, payment switch, state services only — not geosite:ir.
        listed = set(entries())
        self.assertIn("bankmellat.ir", listed)
        self.assertIn("mci.ir", listed)
        self.assertIn("gov.ir", listed)
        self.assertLess(len(listed), 120, "keep the first step conservative")
        for foreign in ("google.com", "cloudflare.com", "github.com", "telegram.org"):
            self.assertNotIn(foreign, listed)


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
        self.assertIn("directIranDialer = if (IranDomainBypass.ensureLoaded(context))", TUNNEL)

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


if __name__ == "__main__":
    unittest.main()
