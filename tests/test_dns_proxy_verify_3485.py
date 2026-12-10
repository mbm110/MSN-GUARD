"""3.4.85: a DNS session in SOCKS proxy mode stops sitting on Verifying.

The 3.4.84 field log, 18:04:04, a MasterDNS profile in SOCKS proxy mode:

    Session ready — s0 listener on lo:10808
    HTTP proxy: listening on lo:10887 → s0 lo:10808
    MasterDNS proxy: connected — s0 on lo:10808 (the engine's own listener)

Every layer up, and the dial still on "Verifying · 80%". The gate was asking the
wrong port: `dnsSocksPort()` answers with the ENGINE's constant (10886 for
MasterDNS/StormDNS, the bridge for SlipNet) because in TUN mode that is exactly
where the engine listens. In proxy mode the engine takes the port the user chose
(10808 by default) and 10886 never accepts. The service had already proved the
real one: `startMasterDnsProxy` calls `awaitTcpListener` and refuses to
broadcast STATUS_CONNECTED until something accepts TCP there, 10 s ceiling.

The rule this file pins:

  item 1 — a DNS session in SOCKS proxy mode skips the listener poll and goes
            straight to connected; the dial never waits on a port the engine did
            not open.

  item 2 — VPN-mode DNS keeps `verifyDnsListener` exactly as it was. There the
            engine really does listen on its own port, the service's probe is
            skipped (`Probe: skipped for MASTERDNS — proxy mode, nothing is
            tunneled to test`), and this poll is the only proof the session has.

  item 3 — MAIN's transports are untouched: the DNS branch still precedes the
            SHARD bypass, and the probe and byte rails below it still run.

Structural checks: the branch, the order and the log line. `verifyDnsListener`
itself is exercised on the JVM by `DnsListenerProbeTest.kt`.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = (APP / "MainActivity.kt").read_text(encoding="utf-8")
TUNNEL = (APP / "TunnelStatus.kt").read_text(encoding="utf-8")


def block(src, marker):
    """The balanced {…} block that follows `marker`."""
    at = src.index(marker)
    start = src.index("{", at)
    depth = 0
    i = start
    while i < len(src):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    raise AssertionError("unbalanced block after " + marker)


GATE = block(MAIN, "private fun beginVerification()")
DNS_BRANCH = block(GATE, "if (isDnsSession())")
PROXY = block(DNS_BRANCH, "if (TunnelStatus.isProxyMode)")


class Item1TheProxySessionSkipsTheListenerPoll(unittest.TestCase):
    def test_the_proxy_check_sits_inside_the_dns_branch(self):
        self.assertIn("if (TunnelStatus.isProxyMode)", DNS_BRANCH)

    def test_it_runs_before_the_listener_poll(self):
        # Order is the whole fix: the poll must not be reached in proxy mode.
        self.assertLess(
            DNS_BRANCH.index("if (TunnelStatus.isProxyMode)"),
            DNS_BRANCH.index("verifyDnsListener(request)"),
            "the proxy check must precede verifyDnsListener",
        )

    def test_it_says_why_in_the_log(self):
        self.assertIn("Verification skipped — DNS in SOCKS proxy mode", PROXY)
        # The reason travels with the line: the service's own listener proof is
        # what makes skipping the poll safe, and the next reader has to see it.
        self.assertIn("awaitTcpListener", DNS_BRANCH)

    def test_it_connects_without_the_gate(self):
        # The same four calls the SHARD bypass makes — showVerifying keeps the
        # dial's own transition honest, and the flag is cleared before returning.
        self.assertLess(PROXY.index("showVerifying()"), PROXY.index("showConnected()"))
        self.assertIn("verifyInFlight = false", PROXY)
        self.assertIn("return", PROXY)


class Item2VpnModeDnsKeepsItsGate(unittest.TestCase):
    def test_the_listener_poll_is_still_the_vpn_mode_path(self):
        after = DNS_BRANCH[DNS_BRANCH.index("if (TunnelStatus.isProxyMode)") + len(PROXY) :]
        self.assertIn("verifyDnsListener(request)", after)
        self.assertIn("return", after)

    def test_the_poll_waits_on_the_engines_own_port_unchanged(self):
        poll = block(MAIN, "private fun verifyDnsListener(")
        self.assertIn("while (request == verifyRequest)", poll)
        self.assertIn("dnsListenerAnswers(port)", poll)
        # An expression body, so it is read as a line rather than a brace block.
        at = MAIN.index("private fun dnsSocksPort()")
        port = MAIN[at : MAIN.index("\n\n", at)]
        self.assertIn("SlipNetEngine.BRIDGE_PORT", port)
        self.assertIn("MasterDnsEngine.PORT", port)

    def test_the_proxy_flag_is_the_one_the_service_sets(self):
        self.assertIn("var isProxyMode: Boolean = false", TUNNEL)

    def test_nothing_else_in_the_connect_path_grew_a_proxy_check(self):
        # The removal is this one branch, not a second gate elsewhere: the flag
        # is read once here and not in verifyDnsListener.
        poll = block(MAIN, "private fun verifyDnsListener(")
        self.assertNotIn("isProxyMode", poll)


class Item3TheMainTransportsAreUntouched(unittest.TestCase):
    def test_the_dns_branch_still_comes_first(self):
        self.assertLess(
            GATE.index("if (isDnsSession())"),
            GATE.index("val plainShard"),
            "the DNS branch must precede the SHARD one",
        )

    def test_the_shard_bypass_is_still_whole(self):
        shard = block(GATE, "if (plainShard)")
        self.assertIn("Verification skipped — plain SHARD diagnostic bypass", shard)
        self.assertIn("showConnected()", shard)

    def test_the_probe_and_byte_rails_still_run(self):
        self.assertIn("awaitTunnelBytes(request, rxAtStart, deadline)", GATE)
        self.assertIn("failFakeConnection()", GATE)
        self.assertIn("verifyTimeoutMs", GATE)

    def test_the_engine_death_exit_stays_in_the_poll(self):
        poll = block(MAIN, "private fun verifyDnsListener(")
        self.assertIn("dnsEngineAlive()", poll)


class VersionIdentity(unittest.TestCase):
    """3.4.85 is the only version this tree ships."""

    def test_the_pair(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 600", gradle)
        self.assertIn('versionName = "3.4.92"', gradle)


if __name__ == "__main__":
    unittest.main(verbosity=2)
