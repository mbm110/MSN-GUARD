"""3.4.80 — the synced MTU made visible, and four small parity fixes.

3.4.79 connects and holds, but downloads at ~20 KB/s against WhiteDNS's much
higher rate, and the log could not explain it: the engine prints its synced MTU
once, at the top of the session, and an export taken mid-session carried none of
it. The suspected cause is exactly that number — the global synced MTU is the
minimum across every valid resolver, so one bad resolver can drag the whole
session's download MTU to its floor.

Work 1 makes that number survive in the log (read-only). Work 2 removes the
COMPRESSION_MIN_SIZE we wrote where WhiteDNS writes nothing. Work 3 points the
country probe at the port that is actually listening on this transport. Work 4
stops the profile label claiming Fast when the live parallelism is 32 or the Fast
switch is off. Work 5, from the correction, puts the app-side keepalive back on
the VPN path, after startWatchdog().
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SYNCED = (APP / "MasterDnsSyncedMtu.kt").read_text(encoding="utf-8")
ACTIVITY = (APP / "MainActivity.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app" / "src" / "main" / "assets" / "masterdns_tuning_base.toml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


CODE = code_only(SYNCED)
SVC = code_only(SERVICE)


class Work1TheSyncedMtuSurvives(unittest.TestCase):
    """The engine's pair, read once, repeated every 60 s."""

    def test_the_engine_lines_are_parsed(self):
        self.assertIn(r"MTU state applied:\s*UP\s*=\s*(\d+)\s+DOWN\s*=\s*(\d+)", SYNCED)
        self.assertIn(r"Selected Synced Upload MTU:\s*(\d+)", SYNCED)
        self.assertIn(r"Selected Synced Download MTU:\s*(\d+)", SYNCED)

    def test_every_engine_line_is_offered_to_it(self):
        self.assertIn("MasterDnsSyncedMtu.offer(line)", ENGINE)

    def test_it_is_reset_when_a_connect_starts(self):
        at = ENGINE.index("MasterDnsSyncedMtu.reset()")
        self.assertIn("MasterDnsStats.reset()", ENGINE[max(0, at - 400):at])

    def test_the_pair_is_written_as_one_app_line(self):
        self.assertIn('"Synced MTU — upload $up / download $down"', SYNCED)

    def test_a_half_pair_is_never_stored_or_published(self):
        self.assertIn("if (newUp == null || newDown == null || newUp <= 0 || newDown <= 0) return", CODE)

    def test_the_same_pair_is_not_written_twice(self):
        self.assertIn("if (line == lastLogged) return", CODE)

    def test_the_beat_is_sixty_seconds(self):
        self.assertIn("SYNCED_MTU_BEAT_MS = 60_000L", SVC)
        self.assertIn("beatNow - lastSyncedMtuBeatAt >= SYNCED_MTU_BEAT_MS", SVC)

    def test_the_beat_runs_while_the_session_is_up(self):
        at = SVC.index("MasterDnsSyncedMtu.beat()")
        window = SVC[max(0, at - 700):at]
        self.assertIn("if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) return", window)

    def test_silence_is_named_once(self):
        self.assertIn('"Synced MTU — not reported by engine"', SYNCED)
        self.assertIn("notReportedLogged = true", CODE)

    def test_it_is_read_only(self):
        for forbidden in ("MTU =", "TEST_PARALLELISM", "MIN_UPLOAD_MTU", "setText"):
            self.assertNotIn(forbidden, CODE)


class Work2CompressionMinSizeIsGone(unittest.TestCase):
    def test_the_key_is_not_in_the_base(self):
        assigned = [ln for ln in BASE.splitlines()
                    if ln.strip().startswith("COMPRESSION_MIN_SIZE")]
        self.assertEqual([], assigned, "the key is written again")

    def test_the_rest_of_the_compression_section_is_untouched(self):
        self.assertIn("UPLOAD_COMPRESSION_TYPE = 3", BASE)
        self.assertIn("DOWNLOAD_COMPRESSION_TYPE = 3", BASE)


class Work3TheCountryProbeUsesTheLivePort(unittest.TestCase):
    def port_function(self):
        at = SVC.index("private fun exitProbeSocksPort(")
        return SVC[at:SVC.index("}", at)]

    def test_masterdns_on_the_vpn_path_uses_10886(self):
        body = self.port_function()
        self.assertIn('currentProtocol.contains("MASTERDNS") && !TunnelStatus.isProxyMode -> MasterDnsEngine.PORT', body)
        self.assertIn("const val PORT = 10886", (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8"))

    def test_the_masterdns_branch_comes_before_the_proxy_fallbacks(self):
        body = self.port_function()
        self.assertLess(body.index('contains("MASTERDNS")'),
                        body.index("TunnelStatus.isProxyMode -> CoreConfig.proxyListenPort"))

    def test_the_other_branches_are_untouched(self):
        body = self.port_function()
        for branch in ("TorManager.isTorActive -> TorManager.FRONT_SOCKS_PORT",
                       "currentProtocol.contains(\"LANTERN\") && LanternEngine.isRunning -> LanternEngine.SOCKS_PORT",
                       "ShardSocksFront.isRunning -> ShardSocksFront.LISTEN_PORT",
                       "TunnelStatus.isProxyMode -> CoreConfig.proxyListenPort(this)",
                       "else -> CoreConfig.SOCKS_PORT"):
            self.assertIn(branch, body)


class Work4TheFastLabelTellsTheTruth(unittest.TestCase):
    """Fast is a claim about what will run, not about what the values look like."""

    def state_function(self):
        at = ACTIVITY.index("private fun masterDnsProfileState(")
        return ACTIVITY[at:ACTIVITY.index("private fun masterDnsProfilePicker(", at)]

    def test_a_config_without_overrides_uses_the_live_parallelism(self):
        body = self.state_function()
        # 3.4.81: the default moved into MasterDnsTuning.DEFAULT_MTU_PARALLELISM
        # (parse() skips the key, so reading it from the field list was dead code).
        self.assertIn("userOverrides[MasterDnsProfiles.PARALLELISM_KEY]\n            ?: MasterDnsTuning.DEFAULT_MTU_PARALLELISM.toString()", body)
        self.assertNotIn("userOverrides[MasterDnsProfiles.PARALLELISM_KEY] ?: MasterDnsProfiles.FAST_PARALLELISM", body)

    def test_the_base_default_parallelism_is_fast_s_number(self):
        # 3.4.81: the base now ships the editor's own 50, so a config with no
        # overrides derives as Fast exactly when the Fast switch is on.
        self.assertIn("MTU_TEST_PARALLELISM_RESOLVERS = 50", BASE)
        self.assertIn('const val FAST_PARALLELISM = "50"', (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8"))

    def test_the_switch_gates_the_label_both_ways(self):
        body = self.state_function()
        self.assertIn("if (!masterDnsFastValue) return MasterDnsProfiles.Kind.CUSTOM", body)
        at = ACTIVITY.index("private fun refreshMasterDnsProfileLabel(")
        refresh = ACTIVITY[at:at + 700]
        self.assertIn("if (!masterDnsFastValue) MasterDnsProfiles.Kind.CUSTOM", refresh)

    def test_moving_the_switch_refreshes_the_label(self):
        at = ACTIVITY.index("val fastSwitch = dnsSwitch(")
        block = ACTIVITY[at:at + 600]
        self.assertIn("masterDnsFastValue = on", block)
        self.assertIn("masterDnsProfileRefresh?.invoke()", block)

    def test_nothing_about_the_connection_values_changed(self):
        self.assertIn('const val FAST_PARALLELISM = "50"', (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8"))
        self.assertIn('const val NORMAL_PARALLELISM = "100"', (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8"))


class Work5TheKeepaliveIsBackOnTheVpnPath(unittest.TestCase):
    def tunnel_body(self):
        at = SVC.index("private fun startMasterDnsTunnel(")
        return SVC[at:SVC.index("private fun startMasterDnsProxy(", at)]

    def test_it_starts_after_the_watchdog(self):
        body = self.tunnel_body()
        self.assertIn("DnsKeepalive.start(dnsSocksPort)", body)
        self.assertLess(body.index("startWatchdog()"), body.index("DnsKeepalive.start(dnsSocksPort)"))

    def test_it_starts_after_connected(self):
        body = self.tunnel_body()
        self.assertLess(body.index("sendStatus(STATUS_CONNECTED"), body.index("DnsKeepalive.start(dnsSocksPort)"))

    def test_the_proxy_path_still_starts_its_own(self):
        at = SVC.index("private fun startMasterDnsProxy(")
        self.assertIn("DnsKeepalive.start(port)", SVC[at:])

    def test_the_probe_itself_is_untouched(self):
        keepalive = (APP / "DnsKeepalive.kt").read_text(encoding="utf-8")
        self.assertIn("const val WARMUP_PROBES = 4", keepalive)
        self.assertIn("const val INTERVAL_MS = 2_000L", keepalive)

    def test_the_stop_path_is_untouched(self):
        self.assertIn("DnsKeepalive.stop()", SVC)


class NothingElseMoved(unittest.TestCase):
    def test_the_boot_mode_is_the_dynamic_rule_with_a_bounded_fallback(self):
        # 3.4.81 fixed the order; 3.4.82 made it the freshness rule's call again
        # (see test_dynamic_boot_and_pool_cards_3482), with both budgets kept.
        engine = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
        self.assertIn("val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS", engine)
        self.assertIn("attempt(firstMode, waitFor(firstMode), whatFor(firstMode))", engine)
        self.assertIn("attempt(fallbackMode, waitFor(fallbackMode), whatFor(fallbackMode))", engine)

    def test_the_connected_signal_is_still_after_publish_progress_90(self):
        at = SVC.index("publishProgress(90)")
        self.assertIn("sendStatus(STATUS_CONNECTED", SVC[at:at + 900])

    def test_the_tun2proxy_command_still_carries_the_program_name(self):
        engine = (APP / "Tun2ProxyEngine.kt").read_text(encoding="utf-8")
        self.assertIn('append("tun2proxy-bin")', engine)
        self.assertIn('ConnectionLog.record("Tun2Proxy: run loop returned $rc")', engine)

    def test_the_background_refresh_stays_off(self):
        self.assertNotIn("ResolverCacheRefresh.start", SVC)

    def test_slipnet_is_still_on_hev(self):
        body = code_only(SERVICE)
        at = body.index("private fun startMasterDnsTunnel(")
        region = body[at:body.index("private fun startMasterDnsProxy(", at)]
        self.assertIn("TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)", region)

    def test_the_version_is_3_4_80(self):
        self.assertIn("versionCode = 590", GRADLE)
        self.assertIn('versionName = "3.4.82"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
