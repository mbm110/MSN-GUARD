"""3.5.6: the chained interface publishes one resolver, and it is the in-engine one.

A chained session's upstream is CONNECT-only and the chain front refuses UDP
ASSOCIATE on purpose. Publishing real resolvers on that interface therefore turns
every app name into one refused UDP flow: the tunnel is up, an app that already
holds an address keeps working, and nothing that needs a name opens. The engines
that own a fake-IP table answer DNS in-process, so their synthetic address alone
goes on the interface and the name reaches the exit inside a CONNECT.

The decision itself is a pure function (`TunnelDns.resolvers`) and is proved by the
JVM test beside this file (`app/src/test/java/com/msnguard/vpn/TunnelDnsTest.kt`).
What is pinned here is the wiring — the chained builder publishes exactly that
list and no other builder moved — because the JVM test cannot see a call site.

Run directly (`python3 tests/test_chain_dns_mapdns_356.py`) or under unittest.
"""

import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
TUNNEL_DNS = (APP / "TunnelDns.kt").read_text(encoding="utf-8")
FRONT = (APP / "ChainSocksFront.kt").read_text(encoding="utf-8")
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


def chain_builder():
    """The chained TUN builder, comments stripped."""
    return code_only(function_body(SERVICE, "private fun startChainTunnel()"))


class TheChainedInterfacePublishesOneResolver(unittest.TestCase):
    def test_the_builder_reads_the_engine_it_will_start(self):
        body = chain_builder()
        # Same key the manager starts, read the same way: the interface and the
        # engine cannot disagree about which resolver answers.
        self.assertIn("TunEnginePref.get(this@MsnGuardVpnService)", body)
        self.assertIn("TunnelDns.resolvers(chainEngine, address.router)", body)

    def test_the_builder_publishes_that_list_and_nothing_else(self):
        body = chain_builder()
        self.assertEqual(1, body.count("addDnsServer("), "one publication site only")
        self.assertIn("chainResolvers.forEach", body)

    def test_the_chained_path_is_not_handed_the_standalone_fallbacks(self):
        # 3.5.9 gives only the standalone path the two public resolvers behind the
        # synthetic one. The chained path works as it is and keeps its single
        # address, so its call site must not grow the flag.
        body = chain_builder()
        self.assertNotIn("realFallback", body)

    def test_no_real_resolver_is_published_on_the_chained_interface(self):
        body = chain_builder()
        self.assertNotIn("1.1.1.1", body)
        self.assertNotIn("8.8.8.8", body)
        self.assertNotIn("addDnsServer(address.router)", body)

    def test_the_direct_path_publication_is_no_longer_copied_here(self):
        # The chained builder used to carry the direct path's "Strategy A" list
        # verbatim. That comment belongs to the direct path only.
        body = function_body(SERVICE, "private fun startChainTunnel()")
        self.assertNotIn("Strategy A", body)
        self.assertNotIn("break the DNS bootstrap deadlock", body)

    def test_the_refusal_of_udp_is_still_there(self):
        # The fix is "stop asking for UDP", not "start carrying UDP": the front
        # keeps refusing and counting.
        self.assertIn("REP_CMD_NOT_SUPPORTED", FRONT)
        self.assertIn("rejected", FRONT)


class TheDecision(unittest.TestCase):
    def test_a_fake_ip_engine_gets_the_synthetic_address_alone(self):
        # The default branch is what the chained builder gets: one address, the
        # in-engine one. The standalone path opts into the fallbacks explicitly.
        body = code_only(TUNNEL_DNS)
        self.assertIn("else listOf(HevEngine.MAP_DNS_ADDRESS)", body)

    def test_badvpn_keeps_the_list_this_path_had(self):
        body = code_only(TUNNEL_DNS)
        self.assertIn("else -> listOf(router) + REAL_FALLBACK", body)
        self.assertIn('private val REAL_FALLBACK = listOf("1.1.1.1", "8.8.8.8")', body)

    def test_no_address_is_written_out_a_second_time(self):
        body = code_only(TUNNEL_DNS)
        found = re.findall(r"listOf\((HevEngine\.MAP_DNS_ADDRESS)\)", body)
        self.assertEqual(2, len(found), "one branch per path, both naming the constant")
        self.assertEqual({"HevEngine.MAP_DNS_ADDRESS"}, {f.strip() for f in found})
        self.assertIsNone(re.search(r"198\.18\.", body), "the synthetic address is a constant, not a literal")

    def test_the_jvm_test_watches_the_same_contract(self):
        text = JVM_TEST.read_text(encoding="utf-8")
        for name in (
            "hev_publishes_the_synthetic_resolver_alone",
            "zeptun_publishes_the_synthetic_resolver_alone",
            "badvpn_keeps_the_list_this_path_has_always_published",
            "no_real_resolver_survives_on_a_mapdns_engine",
        ):
            self.assertIn(name, text)


class NoOtherTransportMoved(unittest.TestCase):
    """Every other builder keeps the resolvers it published before this change."""

    def test_tor_keeps_the_lwip_router(self):
        body = code_only(function_body(SERVICE, "private fun startTorTunnel("))
        self.assertIn("addDnsServer(address.router)", body)

    def test_foxy_keeps_its_own_mapdns_address(self):
        body = code_only(function_body(SERVICE, "private fun startFoxyTunnel("))
        self.assertIn("FoxyHevConfig.MAPDNS_ADDRESS", body)
        self.assertNotIn("1.1.1.1", body)

    def test_shard_keeps_the_lwip_router(self):
        body = code_only(function_body(SERVICE, "private fun startShardTunnel("))
        self.assertIn("addDnsServer(address.router)", body)

    def test_the_dns_tunnel_path_is_untouched(self):
        body = code_only(function_body(SERVICE, "private fun startMasterDnsTunnel("))
        self.assertIn("HevEngine.MAP_DNS_ADDRESS", body)
        self.assertIn("Tun2ProxyEngine.VIRTUAL_DNS", body)

    def test_lantern_keeps_its_own_list(self):
        body = code_only(function_body(SERVICE, "private fun establishLanternTun("))
        self.assertIn("builder.addDnsServer(java.net.InetAddress.getByName(server))", body)

    def test_the_unchained_builders_still_use_applyDns(self):
        # WARP/MASQUE and the native fallback publish through applyDns(), which
        # already decides by engine; this change did not touch them.
        self.assertIn("applyDns(effectiveConfig, addresses, activeEngine)", SERVICE)
        self.assertIn("applyDns(effectiveConfig, fbAddr, TunEnginePref.LEGACY)", SERVICE)

    def test_apply_dns_still_decides_by_engine(self):
        body = code_only(function_body(SERVICE, "private fun Builder.applyDns("))
        self.assertIn("engine == TunEnginePref.HEV", body)
        self.assertIn("engine == TunEnginePref.ZEPTUN", body)
        self.assertIn("aliveCustoms.forEach", body)


class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 614", GRADLE)
        self.assertIn('versionName = "3.5.12"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
