"""3.5.7 (corrected by 3.5.9): the standalone Psiphon interface starts at the in-engine resolver.

Psiphon's listener is CONNECT-only: it has no UDP path, so a real resolver
published on its interface turns every app name into one UDP/53 flow that ends
where nothing answers. The tunnel comes up, an app that already holds an address
works, and no site opens because the query that would resolve it died on the way
out. The engines with a fake-IP table answer DNS in-process, so their synthetic
address alone goes on the interface and the name reaches Psiphon inside a
CONNECT.

The decision is shared with the chained path (`TunnelDns.resolvers`) and proved by
the JVM test beside it (`app/src/test/java/com/msnguard/vpn/TunnelDnsTest.kt`).
3.5.9 corrects the shape without giving up that fix. The synthetic address exists
only inside the TUN: an app reaches it because the app's packets enter the TUN, and
the core does not because its sockets are protected out of it — and the core
resolves before it connects, while the engine that answers that address is started
after. So on this path alone the two public resolvers sit BEHIND the synthetic
address: apps still get the in-process answer first, and the core can still resolve
while the engine is not up. The 3.5.8 device log is the evidence — with the list cut
down to the synthetic address alone, Zeptun spent a minute in `resolve canceled` and
`EstablishTunnelTimeout` and Hev's session died the same way, while the same build
connected on BadVPN, whose list never lost 1.1.1.1. The 3.5 release, whose list was
`router, 1.1.1.1, 8.8.8.8`, connected with both engines in 6–10 s.

What is pinned here is the wiring of this path — and that it is the same function
as the chained one, so the two cannot drift apart again.

Run directly (`python3 tests/test_psiphon_dns_mapdns_357.py`) or under unittest.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
TUNNEL_DNS = (APP / "TunnelDns.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
JVM_TEST = ROOT / "app/src/test/java/com/msnguard/vpn/TunnelDnsTest.kt"


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


def psiphon_builder():
    """The standalone Psiphon TUN builder, comments stripped.

    Cut at the establish() of this builder: `startTunnel` holds other builders
    below it (the WARP/MASQUE pair), and they are not this path.
    """
    body = function_body(SERVICE, "private fun startTunnel(")
    start = body.index('ConnectionLog.record("Creating TUN interface BEFORE Psiphon starts")')
    end = body.index(".establish()", start)
    return code_only(body[start:end])


class TheInterfacePublishesOneResolver(unittest.TestCase):
    def test_it_reads_the_engine_it_will_start(self):
        body = psiphon_builder()
        self.assertIn("TunEnginePref.get(this@MsnGuardVpnService)", body)
        self.assertIn(
            "TunnelDns.resolvers(psiphonEngine, address.router, realFallback = true)", body
        )

    def test_there_is_exactly_one_publication_site(self):
        body = psiphon_builder()
        self.assertEqual(1, body.count("addDnsServer("), "one publication site only")
        self.assertIn("psiphonResolvers.forEach", body)

    def test_the_builder_publishes_no_address_of_its_own(self):
        # The list comes from TunnelDns; a literal here is how the two paths drifted
        # apart the first time. Since 3.5.9 the fallbacks exist, but they are named
        # once, in that shared decision.
        body = psiphon_builder()
        self.assertNotIn("1.1.1.1", body)
        self.assertNotIn("8.8.8.8", body)
        self.assertNotIn("addDnsServer(address.router)", body)

    def test_the_comment_that_justified_that_list_is_gone_with_it(self):
        # Leaving the rationale behind would invite the list back.
        body = function_body(SERVICE, "private fun startTunnel(")
        self.assertNotIn("Strategy A", body)
        self.assertNotIn("DNS bootstrap deadlock", body)

    def test_the_engine_still_reaches_the_tunnel_start_unchanged(self):
        # The DNS decision must not have moved where the engine is started: same
        # key, same port selection, same psiphon flag.
        body = code_only(function_body(SERVICE, "override fun onConnected()"))
        self.assertIn("TunEngineManager.start(this, tunFd, enginePort, mtu = currentTunMtu, psiphon = true)", body)


class OneDecisionServesBothPaths(unittest.TestCase):
    def test_both_builders_call_the_same_function(self):
        chain = code_only(function_body(SERVICE, "private fun startChainTunnel()"))
        self.assertIn("TunnelDns.resolvers(chainEngine, address.router)", chain)
        self.assertIn(
            "TunnelDns.resolvers(psiphonEngine, address.router, realFallback = true)",
            psiphon_builder(),
        )
        # The chained path keeps the single address: only this path opts in.
        self.assertNotIn("realFallback", chain)
        # Exactly one implementation exists, and it is the shared file.
        self.assertIn("object TunnelDns", TUNNEL_DNS)
        self.assertFalse((APP / "ChainDns.kt").exists(), "the chain-only name is gone")

    def test_the_decision_names_the_constant_not_a_literal(self):
        body = code_only(TUNNEL_DNS)
        found = re.findall(r"listOf\((HevEngine\.MAP_DNS_ADDRESS)\)", body)
        self.assertEqual(2, len(found), "one branch per path, both naming the constant")
        self.assertEqual({"HevEngine.MAP_DNS_ADDRESS"}, {f.strip() for f in found})
        self.assertIsNone(re.search(r"198\.18\.", body), "the synthetic address is a constant, not a literal")

    def test_badvpn_keeps_the_list_it_had(self):
        body = code_only(TUNNEL_DNS)
        self.assertIn("else -> listOf(router) + REAL_FALLBACK", body)
        self.assertIn('private val REAL_FALLBACK = listOf("1.1.1.1", "8.8.8.8")', body)

    def test_the_jvm_test_covers_both_engines_and_the_router(self):
        text = JVM_TEST.read_text(encoding="utf-8")
        for name in (
            "hev_publishes_the_synthetic_resolver_alone",
            "zeptun_publishes_the_synthetic_resolver_alone",
            "badvpn_keeps_the_list_this_path_has_always_published",
            "the_router_is_the_one_handed_in",
            "an_unknown_engine_falls_back_to_the_unchanged_list",
        ):
            self.assertIn(name, text)


class NothingElseMoved(unittest.TestCase):
    def test_tor_is_still_pinned_to_legacy_and_its_router(self):
        body = code_only(function_body(SERVICE, "private fun startTorTunnel("))
        self.assertIn("addDnsServer(address.router)", body)
        self.assertIn("forceLegacy = true", body)

    def test_foxy_shard_masterdns_and_lantern_are_untouched(self):
        cases = {
            "private fun startFoxyTunnel(": "FoxyHevConfig.MAPDNS_ADDRESS",
            "private fun startShardTunnel(": "addDnsServer(address.router)",
            "private fun startMasterDnsTunnel(": "Tun2ProxyEngine.VIRTUAL_DNS",
            "private fun establishLanternTun(": "addDnsServer(java.net.InetAddress.getByName(server))",
        }
        for signature, expected in cases.items():
            with self.subTest(signature=signature):
                self.assertIn(expected, code_only(function_body(SERVICE, signature)))

    def test_apply_dns_still_decides_by_engine(self):
        body = code_only(function_body(SERVICE, "private fun Builder.applyDns("))
        self.assertIn("engine == TunEnginePref.HEV", body)
        self.assertIn("engine == TunEnginePref.ZEPTUN", body)
        self.assertIn("aliveCustoms.forEach", body)

    def test_the_four_psiphon_rungs_are_untouched(self):
        # The ladder is what "four paths" means on this transport: every rung is
        # still in the list, chained runs still drop only the WebRTC one.
        body = function_body(SERVICE, "private val psiphonLadder")
        self.assertIn('name = "D"', body)
        self.assertIn('name = "C"', body)
        self.assertIn('psiphonLadder.filter { it.name != "C" }', SERVICE)

    def test_no_feature_was_removed_from_this_path(self):
        body = code_only(function_body(SERVICE, "private fun startTunnel("))
        for kept in (
            "addRoute(\"0.0.0.0\", 0)",
            "applyLanAccess(tun = address)",
            "applyIranBypass()",
            "applySplitTunneling()",
            "setMtu(psiphonMtu)",
        ):
            with self.subTest(kept=kept):
                self.assertIn(kept, body)


class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 617", GRADLE)
        self.assertIn('versionName = "3.5.15"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
