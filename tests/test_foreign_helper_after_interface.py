"""FOREIGN IP: the helper dials on the interface, not before it.

The 3.5.14 device log (09:00:57–09:02:47) shows the cost of the old order:

  09:01:04  FOREIGN IP: helper tn up after 4s (exit country GB)
  09:01:04  Creating Android VPN interface
  09:01:05  FOREIGN IP: helper dialling its tn
  09:01:05  FOREIGN IP: helper request failed: no active helper connection
  09:01:05  bootstrap attempt 1..8 failed: the upstream proxy refused the request with code 1
  09:01:09  [handoff] trying again in 5s     (then 10s, 20s, 40s)
  09:02:36  FOREIGN IP: handshake attempt 5 started
  09:02:43  FOREIGN IP: bootstrap attempt 2 connected

The helper's tunnel came up, the interface was created one second later, and the
controller re-dialled at once: its own network monitor reacts to the VPN network
appearing. Every bootstrap candidate then hit a SOCKS listener with no active
tunnel, and the engine paid four escalating backoffs for it.

So the helper is started after the interface exists — the order the chain already
uses ("Chain: creating TUN before either tunnel starts") and the one that keeps
its tunnel for the whole session. Everything here is FOREIGN IP only: every other
transport keeps its own order.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (SRC / "MsnGuardVpnService.kt").read_text()


class HelperFollowsTheInterface(unittest.TestCase):
    def test_the_connect_worker_no_longer_starts_it_before_the_env(self):
        # The only start call in the connect worker was the one above baseEnv.
        before = SERVICE[: SERVICE.index("val patchedEnv = baseEnv")]
        tail = before[before.rindex("val baseEnv = CoreConfig.envFromEffectiveConfig("):]
        # Comments mention the call by name to explain the order; only a real
        # statement counts as starting the helper.
        code = "\n".join(l for l in tail.splitlines() if not l.strip().startswith("//"))
        self.assertNotIn("startForeignHandshakeHelper()", code)
        self.assertIn("val foreignHelperPending = !_exitCustom", tail)

    def test_the_rung_starts_it_right_after_the_interface_is_up(self):
        rung = SERVICE[SERVICE.index("private fun runWarpWithMtuRetry("):]
        rung = rung[: rung.index("private fun waitForSocksReadyBudget(")]
        establish = rung.index(".establish() ?: run {", rung.index("tun = Builder()"))
        start = rung.index("startForeignHandshakeHelper()")
        engine = rung.index("TunEngineManager.start(this, tun!!, socksForEngine")
        self.assertLess(establish, start)
        self.assertLess(start, engine)
        # Only the rung may start it, and only when the connect asked for it.
        self.assertIn("if (foreignHelper) {", rung)
        self.assertEqual(1, rung.count("startForeignHandshakeHelper()"))

    def test_the_handshake_url_reaches_the_engine_after_the_helper_publishes(self):
        rung = SERVICE[SERVICE.index("private fun runWarpWithMtuRetry("):]
        rung = rung[: rung.index("private fun waitForSocksReadyBudget(")]
        block = rung[rung.index("if (foreignHelper) {"):]
        block = block[: block.index("\n            }", block.index("AETHER_EXIT_LOC"))]
        # Same source the env is built from, so the URL cannot drift from it.
        self.assertIn('CoreConfig.envFromEffectiveConfig(this, effectiveConfig)', block)
        self.assertIn('NativeCore.setEnv("AETHER_HANDSHAKE_VIA", it)', block)
        self.assertIn('NativeCore.setEnv("AETHER_EXIT_LOC", it)', block)
        # A helper that never comes up still refuses the connect.
        self.assertIn("failAndStop(\"FOREIGN IP: the foreign handshake hop did not come up\")", block)

    def test_a_redial_revokes_readiness(self):
        host = SERVICE[SERVICE.index("private class ForeignHelperHost("):]
        host = host[: host.index("private fun regionsSuffix()")]
        connecting = host[host.index("override fun onConnecting() {"):]
        connecting = connecting[: connecting.index("\n        }")]
        # onConnected published a tunnel; onConnecting means that tunnel is gone.
        self.assertIn("onRedial()", connecting)
        self.assertIn("onRedial = { foreignHelperConnected = false }", SERVICE)

    def test_the_log_carries_the_milliseconds_the_helper_took(self):
        idx = SERVICE.index("private fun startForeignHandshakeHelper(): Boolean")
        block = SERVICE[idx:SERVICE.index("private fun stopForeignHandshakeHelper", idx)]
        self.assertIn("helper tunnel up after ${seconds}s", block)
        self.assertIn("${elapsed} ms", block)


class NothingElseMoved(unittest.TestCase):
    def test_the_other_transports_keep_their_order(self):
        # Every non-FOREIGN run reaches the rung with the flag false, so the
        # helper cannot start there. The flag is derived only from FOREIGN.
        flag = SERVICE[SERVICE.index("val foreignHelperPending ="):]
        flag = flag[: flag.index("\n                val patchedEnv")]
        self.assertIn('_warpProto == "masque"', flag)
        self.assertIn("== CoreConfig.MasqueMode.FOREIGN", flag)
        self.assertIn("!_exitCustom", flag)
        self.assertIn("runWarpWithMtuRetry(effectiveConfig, warpMethod, socksForEngine, activeEngine, warpListen, generation, foreignHelperPending)", SERVICE)

    def test_mtu_and_the_ladder_are_untouched(self):
        rung = SERVICE[SERVICE.index("private fun runWarpWithMtuRetry("):]
        rung = rung[: rung.index("private fun waitForSocksReadyBudget(")]
        self.assertIn("addMtu(1500)", SERVICE)
        self.assertIn('patched["AETHER_MASQUE_MTU"] = mtu.toString()', rung)


if __name__ == "__main__":
    unittest.main()
