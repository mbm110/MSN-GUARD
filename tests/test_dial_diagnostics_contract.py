"""Contract tests for the connect-time diagnostics work (the "!" fix).

Four parts, each pinned so a later refactor cannot quietly undo it:

 1. dead custom resolvers are demoted for one connection only, and never when
    no public fallback answers;
 2. "Connected" waits, bounded and fail-open, for the routing engine's listener,
    and the tunnel self-test is one-shot, async, log-only, never retried;
 3. Foxy brings its relay up before the TUN, bounded, and falls back to the old
    order on expiry;
 4. the diagnostics log names the method, the DNS mode and the time from
    establish to the first answer through the tunnel.

The golden rule of the change is pinned in `GoldenRuleTest`: nothing added here
may run per packet, poll in the background, or touch the user's saved settings.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text()
DIAG = (ROOT / "app/src/main/java/com/msnguard/vpn/TunnelDiagnostics.kt").read_text()
DNS = (ROOT / "app/src/main/java/com/msnguard/vpn/TunnelDnsHealth.kt").read_text()
DNS_TEST = (ROOT / "app/src/test/java/com/msnguard/vpn/TunnelDnsHealthTest.kt").read_text()


def between(text, start_marker, end_marker):
    start = text.index(start_marker)
    return text[start:text.index(end_marker, start)]


class PartOneDnsHealthTest(unittest.TestCase):
    def body(self):
        return between(
            SERVICE,
            "private fun Builder.applyDns(",
            "// ── ConnectionLog ──",
        )

    def test_custom_resolvers_are_probed_before_being_published(self):
        body = self.body()
        probe_at = body.index("TunnelDnsHealth.assess(customs)")
        first_publish = body.index("aliveCustoms.forEach { runCatching { addDnsServer(it) } }")
        self.assertLess(probe_at, first_publish, "publish must follow the liveness probe")

    def test_dead_resolvers_move_behind_the_public_fallbacks(self):
        body = self.body()
        alive = body.index("aliveCustoms.forEach")
        fallback = body.index('fallback.forEach { ip ->')
        demoted = body.index("demotedCustoms.forEach")
        self.assertLess(alive, fallback)
        self.assertLess(fallback, demoted, "demoted resolvers must come after the fallbacks")

    def test_no_demotion_without_a_live_fallback(self):
        body = self.body()
        self.assertIn("assessment.dead.isNotEmpty() && assessment.fallbackAlive", body)
        self.assertIn("no public fallback answered either", body)

    def test_saved_settings_are_never_written(self):
        body = self.body()
        for forbidden in ("preferences().edit()", "profiled().edit()", "putString(\"dns_servers\""):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, body)

    def test_empty_custom_list_keeps_the_old_path(self):
        body = self.body()
        self.assertIn("if (customs.isNotEmpty()) {\n            val assessment", body)

    def test_probe_is_liveness_not_google(self):
        # Any answer counts: only a timeout is death.
        self.assertIn("Any well-formed answer counts, including NXDOMAIN/SERVFAIL", DNS)
        self.assertIn("PROBE_NAME = \"irnic.ir\"", DNS)

    def test_budget_is_under_one_second(self):
        self.assertIn("TOTAL_BUDGET_MS = 900L", DNS)
        self.assertIn("TunnelDnsHealth.TOTAL_BUDGET_MS <= 1_000L", DNS_TEST)


class PartTwoReadinessTest(unittest.TestCase):
    def body(self):
        start = SERVICE.index("private fun sendStatus(")
        return SERVICE[start:start + 6000]

    def test_connected_waits_for_the_engine_then_fails_open(self):
        body = self.body()
        wait_at = body.index("TunnelDiagnostics.awaitCoreReady(readinessPort)")
        broadcast_at = body.index("sendBroadcast(Intent(ACTION_STATUS)")
        self.assertLess(wait_at, broadcast_at, "the wait must happen before the UI is told")
        self.assertIn("(fail-open)", body)

    def test_wait_cannot_block_the_main_thread(self):
        self.assertIn("Looper.myLooper() == Looper.getMainLooper()", DIAG)
        self.assertIn("READINESS_BUDGET_MS = 900L", DIAG)

    def test_self_test_is_one_shot_and_never_retried(self):
        self.assertIn("compareAndSet(false, true)", DIAG)
        probe = between(DIAG, "private fun fetchProbeCode()", "\n}")
        self.assertNotIn("for (", probe)
        self.assertNotIn("while (", probe)
        self.assertIn("PROBE_CONNECT_TIMEOUT_MS = 3_000", DIAG)
        self.assertIn("diagnosis only", DIAG)

    def test_self_test_cannot_reach_the_ui(self):
        for forbidden in ("sendBroadcast", "Intent(", "Strings.t", "sendStatus"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, DIAG)

    def test_probe_rearms_per_session(self):
        self.assertIn("TunnelDiagnostics.resetSession()", SERVICE)
        self.assertIn("selfTestFired.set(false)", DIAG)


class PartThreeFoxyOrderTest(unittest.TestCase):
    """The relay precheck was removed again: TUN first, dial second.

    It existed for one build to close the egress-less window the validation
    probe sees; the user chose the original order because it costs up to 8 s of
    waiting, so this pins the restored order and nothing else.
    """

    def body(self):
        return between(SERVICE, "private fun startFoxyTunnel()", "private fun ControlPlane_HookProtect()")

    def test_tun_is_created_before_the_relay_is_dialed(self):
        body = self.body()
        establish = body.index("val address = Tun2SocksManager.selectPrivateAddress()")
        dial = body.index("FoxyTunnel.start(this@MsnGuardVpnService)")
        self.assertLess(establish, dial, "the TUN must exist before the relay is dialed")

    def test_relay_dial_is_unconditional(self):
        body = self.body()
        self.assertNotIn("foxyRelayReady", body)
        self.assertNotIn("if (!foxyRelayReady)", body)
        self.assertIn("kotlinx.coroutines.runBlocking {\n                    com.msnguard.vpn.foxy.FoxyTunnel.start", body)

    def test_no_precheck_budget_or_fail_open_branch_remains(self):
        for forbidden in (
            "FOXY_RELAY_PRECHECK_MS",
            "relay ready in",
            "no relay within",
            "relay precheck failed",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, SERVICE)

    def test_protect_hook_is_armed_before_the_tun_again(self):
        body = self.body()
        hook = body.index("ControlPlane_HookProtect()")
        establish = body.index("val address = Tun2SocksManager.selectPrivateAddress()")
        self.assertLess(hook, establish)


class PartFourLoggingTest(unittest.TestCase):
    def test_probe_line_names_method_dns_and_timing(self):
        self.assertIn("Probe: $method — $PROBE_URL answered $code in ${elapsed}ms", DIAG)
        self.assertIn("dns=$dnsMode", DIAG)
        self.assertIn("after the TUN came up", DIAG)

    def test_every_dns_branch_records_its_mode(self):
        for mode in ('"virtual resolver"', '"mapdns"', '"custom+fallback"', '"public"'):
            with self.subTest(mode=mode):
                self.assertIn(f"TunnelDiagnostics.noteDnsMode({mode})", SERVICE)

    def test_resolver_timings_are_logged(self):
        self.assertIn("DNS health: ${assessment.describe()}", SERVICE)
        self.assertIn("\"${result.address} $timing\"", DNS)


class GoldenRuleTest(unittest.TestCase):
    def test_nothing_polls_in_the_background(self):
        for name, text in (("TunnelDiagnostics.kt", DIAG), ("TunnelDnsHealth.kt", DNS)):
            for forbidden in ("scheduleAtFixedRate", "scheduleWithFixedDelay", "Handler(", "Timer("):
                with self.subTest(file=name, forbidden=forbidden):
                    self.assertNotIn(forbidden, text)

    def test_no_data_path_reference(self):
        # The diagnostics live on the connect path only; the engines never see them.
        allowed = {
            "MsnGuardVpnService.kt",
            "TunnelDiagnostics.kt",
            "TunnelDnsHealth.kt",
        }
        for path in (ROOT / "app/src/main/java").rglob("*.kt"):
            if path.name in allowed:
                continue
            text = path.read_text()
            with self.subTest(file=path.name):
                self.assertNotIn("TunnelDiagnostics", text)
                self.assertNotIn("TunnelDnsHealth", text)

    def test_no_new_user_facing_strings(self):
        strings = (ROOT / "app/src/main/res/values/strings.xml").read_text()
        for marker in ("generate_204", "Readiness", "DNS health"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, strings)


if __name__ == "__main__":
    unittest.main()
