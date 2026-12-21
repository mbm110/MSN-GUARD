"""3.4.59: SOCKS proxy mode for every MasterDNS-family transport.

The contract has four independent faces and each is pinned separately:

* the refusal is GONE — no branch may reject MASTERDNS in proxy mode;
* the proxy branch starts the same engine the VPN branch starts, publishes a
  real SOCKS5 listener on the user's configured host and port, and creates no
  TUN, no routing and no tun2socks;
* nothing new is persisted — the port and host come from the preference that
  already exists;
* the session is judged and torn down on the proxy path too, or the watchdog
  would call a healthy listener dead and loop forever.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"

SERVICE = (SRC / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
FRONT = (SRC / "ShardSocksFront.kt").read_text(encoding="utf-8")
PLAN = (SRC / "DnsProxyPlan.kt").read_text(encoding="utf-8")
STRINGS = (SRC / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (SRC / "RussianStrings.kt").read_text(encoding="utf-8")
CORECONFIG = (SRC / "CoreConfig.kt").read_text(encoding="utf-8")
MASTER = (SRC / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SLIPNET = (SRC / "SlipNetEngine.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")


def function_body(text, name):
    """The body of `private fun name(...)`, brace-balanced, comments included."""
    at = text.index("fun " + name + "(")
    opened = text.index("{", at)
    depth, cursor = 0, opened
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[at:cursor + 1]
        cursor += 1
    raise AssertionError(f"{name} has no closing brace")


class RefusalIsGone(unittest.TestCase):
    def test_no_branch_rejects_masterdns_in_proxy_mode(self):
        self.assertNotIn("MasterDNS runs as a VPN", SERVICE)
        # Other protocols keep their own refusal — this release touches the DNS
        # family only, and a blanket removal would have changed SHARD's contract.
        self.assertIn("SHARD runs as a VPN, not a SOCKS proxy", SERVICE)

    def test_the_rejection_string_is_deleted_from_both_tables(self):
        self.assertNotIn("MasterDNS runs as a VPN", STRINGS)
        self.assertNotIn("MasterDNS runs as a VPN", RUSSIAN)

    def test_the_dispatch_still_reaches_the_dns_tunnel(self):
        body = function_body(SERVICE, "startTunnel")
        # The proxy branch lives INSIDE startMasterDnsTunnel, so the dispatch must
        # stay unconditional: a proxyMode guard here would keep refusing.
        at = body.index('currentProtocol.contains("MASTERDNS")')
        self.assertIn("startMasterDnsTunnel()", body[at:at + 200])
        self.assertNotIn("if (proxyMode)", body[at:at + 200])


class ProxyBranch(unittest.TestCase):
    def setUp(self):
        self.body = function_body(SERVICE, "startMasterDnsProxy")

    def test_it_starts_the_engine_the_vpn_branch_starts(self):
        self.assertIn("SlipNetEngine.start(this, config)", self.body)
        # 3.4.75: same engine, same arguments plus the listener — the engine
        # itself binds the user's host and port, so there is no front for the
        # MasterDNS family. SlipNet keeps the front (its listener is not SOCKS).
        self.assertIn("MasterDnsEngine.start(this, config, key, listenHost = host, listenPort = port)",
                      self.body)
        vpn = function_body(SERVICE, "startMasterDnsTunnel")
        self.assertIn("MasterDnsEngine.start(this, config, key)", vpn)

    def test_it_publishes_a_real_socks_listener(self):
        self.assertIn("ShardSocksFront.start(upstream, host, port)", self.body)

    def test_the_port_and_host_come_from_the_existing_preference(self):
        self.assertIn("CoreConfig.proxyBindHost(this)", self.body)
        self.assertIn("CoreConfig.proxyListenPort(this)", self.body)

    def test_it_persists_nothing_new(self):
        self.assertNotIn("preferences(", self.body)
        self.assertNotIn("CARRY_FLAG", self.body)
        self.assertNotIn("putInt(", self.body)
        # One definition, one behaviour: the port preference already exists and
        # is not duplicated anywhere in the service.
        self.assertEqual(CORECONFIG.count("fun proxyListenPort("), 1)
        self.assertEqual(CORECONFIG.count("fun proxyBindHost("), 1)

    def test_it_never_creates_a_vpn_interface(self):
        for forbidden in ("Builder()", "establish()", "addRoute(", "addAddress(",
                          "TunEngineManager.start", "Tun2SocksManager", "addDnsServer(",
                          "vpnModeActive.set(true)"):
            self.assertNotIn(forbidden, self.body, forbidden)

    def test_it_is_a_proxy_session_not_a_vpn_one(self):
        self.assertIn("TunnelStatus.isProxyMode = true", self.body)
        self.assertIn("TunnelStatus.isNativeTunMode = false", self.body)
        self.assertIn("vpnModeActive.set(false)", self.body)

    def test_the_upstream_is_the_engines_own_listener(self):
        self.assertIn("DnsProxyPlan.upstreamPort(slipnet)", self.body)
        self.assertIn("const val PORT = 10886", MASTER)
        self.assertIn("const val BRIDGE_PORT = 10886", SLIPNET)
        self.assertIn("if (slipnet) SlipNetEngine.BRIDGE_PORT else MasterDnsEngine.PORT", PLAN)
        # SlipNet alone is republished; the MasterDNS engines bind the user's
        # port themselves (3.4.75), so the front starts only on that branch.
        self.assertIn("if (slipnet && !ShardSocksFront.start(upstream, host, port)) {", self.body)

    def test_the_published_port_is_the_one_the_watchdog_and_ip_check_use(self):
        self.assertIn("activeSocksPort = port", self.body)
        self.assertIn("socksListenerPortForWatchdog = port", self.body)
        at = self.body.index("activeSocksPort = port")
        self.assertLess(at, self.body.index("STATUS_CONNECTED"))

    def test_a_bare_tcp_accept_is_not_connected(self):
        # 3.4.75: one accept proves the published listener is up. On the
        # MasterDNS family that listener IS the engine, and the engine opens it
        # only after its MTU tests, its handshake and its bind — so the accept is
        # the strong signal, and no greeting round-trip is added on top.
        handshake = self.body.index("awaitTcpListener(host, port)")
        self.assertLess(handshake, self.body.index("STATUS_CONNECTED"))
        self.assertNotIn("awaitSocksHandshake", self.body)
        probe = function_body(SERVICE, "awaitTcpListener")
        self.assertIn("TCP_READY_PROBE_MS", probe)
        self.assertIn("connect(java.net.InetSocketAddress(probeHost, port), TCP_READY_PROBE_MS)", probe)
        self.assertIn("if (accepted) return true", probe)
        self.assertIn('if (host == "0.0.0.0"', probe)

    def test_the_proxy_branch_runs_before_any_tun_work(self):
        body = function_body(SERVICE, "startMasterDnsTunnel")
        branch = body.index("if (proxyMode) {")
        self.assertLess(branch, body.index("Tun2SocksManager.selectPrivateAddress()"))
        self.assertLess(branch, body.index("Builder()"))
        self.assertIn("startMasterDnsProxy(config, slipnet, key)", body[branch:branch + 200])
        self.assertIn("return@execute", body[branch:branch + 300])

    def test_the_vpn_path_is_left_intact(self):
        body = function_body(SERVICE, "startMasterDnsTunnel")
        self.assertIn(".establish() ?: error(", body)
        self.assertIn("TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)", body)
        self.assertIn("HevEngine.MAP_DNS_ADDRESS", body)


class FrontPublishing(unittest.TestCase):
    def setUp(self):
        self.start = function_body(FRONT, "start")

    def test_the_publish_address_is_a_parameter(self):
        self.assertIn('listenHost: String = "127.0.0.1"', self.start)
        self.assertIn("listenPort: Int = LISTEN_PORT", self.start)
        self.assertIn("InetAddress.getByName(listenHost), listenPort", self.start)

    def test_non_shard_caller_keeps_default_behavior(self):
        calls = re.findall(r"ShardSocksFront\.start\(([^)]*)\)", SERVICE)
        # SHARD opts in; shared SlipNet proxy preserves its original arguments.
        scoped = [c for c in calls if "shardSession = true" in c]
        defaults = [c for c in calls if "shardSession" not in c]
        # 3.5.41: SHARD and the saved V2Ray-family session (same xray front).
        self.assertEqual(scoped, ["ShardManager.liveSocksPort, shardSession = true",
                                  "ShardManager.liveSocksPort, shardSession = true"])
        self.assertEqual(defaults, ["upstream, host, port"])
        self.assertIn("shardSession: Boolean = false", FRONT)

    def test_a_udp_flow_is_refused_out_loud(self):
        # 3.4.75: on the MasterDNS family the engine's own listener answers UDP
        # ASSOCIATE for DNS/53, so the front — and its refusal — left that path.
        # SlipNet still publishes through the front, and the front still says so
        # out loud: a silent TCP-only proxy stays forbidden.
        self.assertTrue("reportUdpRefusal(host, port)" in FRONT, "UDP refusal is silent again")
        self.assertTrue("no UDP path to the exit" in FRONT, "the refusal does not explain itself")
        body = function_body(SERVICE, "startMasterDnsProxy")
        self.assertNotIn("ShardSocksFront.start", body.split("val upstream =")[0],
                         "the front came back in front of the engine's own listener")
        self.assertIn("if (slipnet && !ShardSocksFront.start(upstream, host, port)) {", body)
        # The log line the user reads names the shape, so a silent change to a
        # front would show up in any field log.
        self.assertIn("(no front)", body)
        self.assertLess(body.index("(no front)"), body.index("STATUS_CONNECTED"))

    def test_the_udp_translation_is_unchanged(self):
        # The front's UDP ASSOCIATE handling already exists for the SHARD path;
        # this release only changes where the front binds, never what it says.
        self.assertTrue("UDPGW_PORT = 7300" in FRONT, "udpgw rendezvous port moved")
        self.assertTrue("CMD_UDP_ASSOCIATE" in FRONT, "UDP ASSOCIATE handling disappeared")
        self.assertTrue("upstreamPort" in self.start, "the front no longer reads its upstream")


class LivenessAndTeardown(unittest.TestCase):
    def setUp(self):
        self.dead = function_body(SERVICE, "tunnelIsDead")

    def test_the_watchdog_does_not_require_a_core_on_this_path(self):
        at = self.dead.index('proxyMode && currentProtocol.contains("MASTERDNS")')
        branch = self.dead[at:at + 900]
        self.assertIn("MasterDnsEngine.isRunning", branch)
        self.assertIn("SlipNetEngine.isRunning", branch)
        # 3.4.75: the front is only part of the data path while SlipNet is the
        # running engine — the MasterDNS engines publish themselves.
        self.assertIn("if (SlipNetEngine.isRunning && !ShardSocksFront.isRunning)", branch)
        self.assertIn("return null", branch)

    def test_that_branch_precedes_the_generic_core_check(self):
        at = self.dead.index('proxyMode && currentProtocol.contains("MASTERDNS")')
        generic = self.dead.index('if (proxyMode && !currentProtocol.contains("PSIPHON"))')
        self.assertLess(at, generic)

    def test_teardown_returns_the_port_before_stopping_the_engine(self):
        stop = function_body(SERVICE, "stopTunnel")
        at = stop.index('currentProtocol.contains("MASTERDNS")')
        # The branch grew in 3.4.61; search to the end of the file instead of a
        # fixed window, then assert the order inside the MASTERDNS block.
        front = stop.index("ShardSocksFront.stop()", at)
        # 3.4.83: cancelStartup() (flag, then stop) took the bare stop()'s place.
        engine = stop.index("MasterDnsEngine.cancelStartup()", at)
        self.assertLess(front, engine)

    def test_a_failed_start_also_releases_the_port(self):
        body = function_body(SERVICE, "startMasterDnsTunnel")
        catch = body[body.index("} catch (e: Exception) {"):]
        self.assertLess(catch.index("ShardSocksFront.stop()"), catch.index("MasterDnsEngine.stop()"))


class Version(unittest.TestCase):
    def test_version(self):
        self.assertIn("versionCode = 648", GRADLE)
        self.assertIn('versionName = "3.5.46"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)