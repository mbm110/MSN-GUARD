"""3.4.82/3.4.83 — the boot is dynamic, deadline-free, and the pool is on the page.

3.4.81 booted from the full roster on every connect. Its own field log is why
that did not hold: the 7,629-resolver sweep found two or three healthy resolvers
inside 60 s, the SOCKS listener never opened, the pool stopped at three and the
download was zero — while WhiteDNS, at the same MTU_TEST_PARALLELISM_RESOLVERS of
50, boots from its cache and holds 23–27. The mode was the difference, not the
parallelism.

Work 1, then, is 3.4.35's rule back: a fresh cache (< 7 days) boots \"logs\", and
no fresh cache boots \"resolvers\". 3.4.83 removed the deadline 3.4.82 had kept on
each attempt — the same sweep tested 362 of 7,629 resolvers in 60 s and had three
valid ones (`WD_PROGRESS … completed=362 total=7629 valid=3 rejected=359`), while
the engine only early-starts at max(uploadSetup, downloadSetup) = 8, so the clock
cut the attempt before its listener could open. The wait is now unbounded on both
modes, the fallback fires only on an engine failure (and only into a mode the
cache supports), and the cache is never deleted.

Work 2 puts the engine's own pool counts on the DNS page as two live cards —
Active Resolvers and Valid Resolvers — read from the parser that already exists
for the main screen, and reads a dash when no session is up.

Everything 3.4.81 fixed has to survive: the pool line stays summarised before the
clamp, ConnectionLog keeps 1,000 entries and a 2 MB mirror, the live TOML still
carries MTU_TEST_PARALLELISM_RESOLVERS = 50 and MTU_TEST_PARALLELISM_LOGS = 32,
the editor field still spans the whole path, and MIN_DOWNLOAD_MTU is still 320.
"""

import re
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
ACTIVITY = (APP / "MainActivity.kt").read_text(encoding="utf-8")
STATS = (APP / "MasterDnsStats.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


ENG = code_only(ENGINE)
ACT = code_only(ACTIVITY)


class Work1TheBootIsDynamic(unittest.TestCase):
    """A fresh cache means the log roster; no fresh cache means the full scan —
    and, since 3.4.83, no deadline on either attempt."""

    def test_a_fresh_cache_chooses_logs(self):
        self.assertIn("val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS", ENG)

    def test_the_other_mode_is_the_fallback(self):
        self.assertIn("val fallbackMode = if (freshCache) STARTUP_RESOLVERS else STARTUP_LOGS", ENG)

    def test_the_first_attempt_is_the_chosen_mode(self):
        self.assertIn("attempt(firstMode, whatFor(firstMode))", ENG)

    def test_the_fallback_is_the_other_mode(self):
        self.assertIn("attempt(fallbackMode, whatFor(fallbackMode))", ENG)

    def test_no_deadline_exists_anywhere_in_the_boot(self):
        # 3.4.83 (work 1): the constants are removed, not renumbered.
        self.assertNotIn("RESOLVERS_READY_WAIT_MS", ENGINE)
        self.assertNotIn("LOGS_READY_WAIT_MS", ENGINE)
        self.assertNotIn("READY_WAIT", ENGINE)
        # And no ad-hoc numeric budget took their place in the start path.
        start_path = ENGINE[ENGINE.index("fun start("):ENGINE.index("fun stop()")]
        for gone in ("waitFor(", "waitMs", "val deadline", "READY_WAIT_MS"):
            self.assertNotIn(gone, start_path)

    def test_the_wait_loop_ends_only_on_the_listener_or_the_engine(self):
        at = ENGINE.index("fun attempt(mode: String, what: String) {")
        body = ENGINE[at:ENGINE.index("attempt(firstMode", at)]
        self.assertIn("while (proc.isAlive) {", body)
        self.assertIn("if (portOpen(probeHost, listenPort)) return", body)
        self.assertIn('error("MasterDNS startup cancelled")', body)
        self.assertIn('error("MasterDNS refused to start: $message (exit code $code)")', body)
        self.assertIn('error("MasterDNS engine exited before its listener opened', body)
        # Nothing in the loop can expire: no clock comparison at all.
        self.assertNotIn("currentTimeMillis() >=", body)

    def test_the_timeout_messages_are_gone(self):
        for gone in ("opened no SOCKS listener within", "neither mode opened a SOCKS listener"):
            self.assertNotIn(gone, ENGINE)

    def test_the_fallback_rides_on_an_engine_failure_not_a_clock(self):
        at = ENG.index("try {")
        body = ENG[at:ENG.index("attempt(fallbackMode, whatFor(fallbackMode)", at)]
        self.assertIn("} catch (failure: Exception) {", body)
        self.assertIn("if (cancelled.get()) throw failure", body)
        self.assertIn("if (fallbackMode == STARTUP_LOGS && !freshCache) throw failure", body)
        self.assertIn('record("Startup mode: $firstMode failed — ${failure.message}")', body)

    def test_the_engine_stops_before_the_second_attempt(self):
        at = ENG.index("} catch (failure: Exception) {")
        body = ENG[at:at + 700]
        self.assertIn("stop()", body)
        self.assertLess(body.index("stop()"), body.index("record(\"Startup mode: $firstMode failed"))

    def test_the_mode_is_in_the_toml_of_each_attempt(self):
        self.assertIn('appendLine("STARTUP_MODE = \\"$startupMode\\"")', ENGINE)
        # Written inside attempt(), so the fallback writes a different mode.
        at = ENGINE.index("fun attempt(mode: String, what: String) {")
        body = ENGINE[at:ENGINE.index("attempt(firstMode", at)]
        self.assertIn("startupMode = mode", body)
        self.assertIn('writeText(', body)

    def test_both_attempts_and_the_final_mode_are_logged(self):
        self.assertIn('record("Session ready — SOCKS listener on $listenHost:$listenPort (startup: $firstMode)")', ENG)
        self.assertIn('(startup: $fallbackMode)', ENG)
        self.assertIn("Startup mode: falling back to $fallbackMode", ENG)
        self.assertIn("Startup mode: $mode — $what", ENGINE)

    def test_the_freshness_window_is_seven_days(self):
        self.assertIn("internal const val RESOLVER_CACHE_FRESH_MS = 7L * 24 * 60 * 60 * 1000", ENG)
        self.assertIn("files.any { it.lastModified() >= cutoff && it.length() > 0 }", ENG)

    def test_the_cache_is_never_deleted(self):
        # stop() removes the run directory only; nothing in this file touches
        # <root>/logs, which is where resolver_cache_*.log accumulates.
        for forbidden in ('File(root, "logs").deleteRecursively',
                          'File(root, "logs").delete()',
                          'deleteTree(File(root, "logs"))'):
            self.assertNotIn(forbidden, ENGINE)
        self.assertIn('logDir = File(root, "logs").absolutePath', ENGINE)

    def test_the_engine_is_started_with_the_same_arguments(self):
        self.assertIn('"--config", configFile.absolutePath', ENG)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENG)

    def test_the_mode_is_not_taken_from_the_fast_switch(self):
        # 3.4.35 keyed the mode on the Fast switch; 3.4.82 keys it on freshness
        # alone, because the field log had Fast on in both cases.
        self.assertNotIn("config.fastMode &&", ENG)
        self.assertNotIn("config.fastMode ||", ENG)


class Work1bTheWaitCanBeCancelled(unittest.TestCase):
    """No deadline means the cancel path has to work — it is the only exit.

    start() is @Synchronized and now waits unbounded, so a plain stop() from the
    teardown thread would block on that monitor until a sweep that may take
    minutes finished. cancelStartup() sets the flag first (the loop polls every
    150 ms) and stops the engine second, and the worker's catch must not paint the
    user's own disconnect as a failure.
    """

    def test_the_teardown_cancels_before_it_stops(self):
        # The teardown branch is the LAST one in stopTunnel.
        block = SERVICE.split('if (currentProtocol.contains("MASTERDNS")) {')[-1]
        self.assertIn("MasterDnsEngine.cancelStartup()", block[:3000])
        # One call, not two: cancelStartup() stops the engine itself.
        self.assertNotIn("MasterDnsEngine.stop()", block[:3000])

    def test_cancel_sets_the_flag_before_stopping(self):
        at = ENGINE.index("fun cancelStartup()")
        body = ENGINE[at:at + 120]
        self.assertLess(body.index("cancelled.set(true)"), body.index("stop()"))

    def test_the_loop_polls_the_flag(self):
        at = ENGINE.index("while (proc.isAlive) {")
        self.assertIn("if (cancelled.get())", ENGINE[at:at + 300])

    def test_a_user_stop_is_not_reported_as_a_failure(self):
        at = SERVICE.index('ConnectionLog.record("MasterDNS start failed: ${e.message}")')
        body = SERVICE[at:at + 1600]
        self.assertIn("if (stopRequested.get() || userInitiatedStop.get()) return@execute", body)
        self.assertLess(body.index("return@execute"), body.index("failAndStop("))


class Work2ThePoolIsOnThePage(unittest.TestCase):
    """Active and Valid, from WD_RESOLVERS, live, and a dash when idle."""

    def test_two_cards_are_built(self):
        self.assertIn('masterDnsPoolCard(Strings.t("Active Resolvers"))', ACT)
        self.assertIn('masterDnsPoolCard(Strings.t("Valid Resolvers"))', ACT)

    def test_they_are_added_to_the_page_and_survive_a_rebuild(self):
        at = ACT.index("private fun rebuildMasterDnsCards()")
        body = ACT[at:ACT.index("private fun masterDnsPoolCards()", at)]
        self.assertIn("body.addView(masterDnsPoolCards()", body)
        # before the empty-list early return, so the cards exist with no configs
        self.assertLess(body.index("body.addView(masterDnsPoolCards()"), body.index("if (configs.isEmpty())"))
        self.assertIn("refreshMasterDnsResolverCards()", body)

    def test_the_numbers_come_from_the_existing_parser(self):
        at = ACT.index("private fun refreshMasterDnsResolverCards()")
        body = ACT[at:at + 700]
        self.assertIn("MasterDnsStats.resolvers()", body)
        self.assertIn("pool?.active", body)
        self.assertIn("pool?.valid", body)
        # No second parser: the page never looks at the engine line itself.
        self.assertNotIn("WD_RESOLVERS", ACT)

    def test_standby_is_not_shown(self):
        # standbyDomains is the Cotten domain field, not the pool cell; the pool
        # cards themselves never mention it.
        self.assertNotIn('Strings.t("Standby")', ACT)
        cards = re.findall(r'masterDnsPoolCard\(Strings\.t\("([^"]+)"\)\)', ACT)
        self.assertEqual(["Active Resolvers", "Valid Resolvers"], cards)

    def test_a_dash_when_no_session_runs(self):
        at = ACT.index("private fun refreshMasterDnsResolverCards()")
        body = ACT[at:at + 700]
        self.assertIn("if (MasterDnsEngine.isRunning) MasterDnsStats.resolvers() else null", body)
        self.assertIn('MASTERDNS_POOL_NONE = "—"', ACT)
        self.assertIn("?: MASTERDNS_POOL_NONE", body)

    def test_the_traffic_tick_refreshes_them(self):
        at = ACT.index("refreshMasterDnsResolverCards()")
        self.assertIn("renderHomeMetrics()", ACT[at - 400:at])

    def test_a_disconnect_clears_them(self):
        at = ACT.index("private fun showDisconnected(")
        self.assertIn("refreshMasterDnsResolverCards()", ACT[at:at + 1400])
        at = ACT.index("private fun showFailure(")
        self.assertIn("refreshMasterDnsResolverCards()", ACT[at:at + 900])

    def test_the_parser_still_counts_valid_and_active_the_engines_way(self):
        self.assertIn("active = count(m.groupValues[1])", STATS)
        self.assertIn("valid = count(m.groupValues[3])", STATS)


class The3_4_81FixesSurvive(unittest.TestCase):
    def test_the_pool_line_is_still_summarised_before_the_clamp(self):
        at = ENG.index("val logged = summarizePool(line)")
        self.assertIn("MAX_LOG_LINE", ENG[at:at + 400])
        self.assertIn('ConnectionLog.record("MasterDNS: $clamped")', ENG)

    def test_the_mirror_and_the_ring_are_still_raised(self):
        self.assertIn("private const val MAX_FILE_BYTES = 2L * 1024 * 1024", SERVICE)
        self.assertIn("private const val MAX_ENTRIES = 1000", SERVICE)

    def test_the_parallelism_is_untouched(self):
        self.assertIn("MTU_TEST_PARALLELISM_RESOLVERS = 50", BASE)
        # 3.4.84 (work 2): the logs-phase key left the base entirely — a fixed 32
        # here overrode the user's field on every boot-from-logs scan. The app
        # now writes both keys from that one value (MasterDnsTuning.render).
        self.assertEqual([], re.findall(r"(?m)^MTU_TEST_PARALLELISM_LOGS\s*=", BASE))

    def test_the_floor_is_still_320(self):
        self.assertIn("MIN_DOWNLOAD_MTU = 320", BASE)

    def test_no_other_tuning_key_moved(self):
        keys = [ln.split("=")[0].strip() for ln in BASE.splitlines()
                if "=" in ln and not ln.strip().startswith("#")]
        self.assertNotIn("COMPRESSION_MIN_SIZE", keys)
        self.assertIn("UPLOAD_COMPRESSION_TYPE", keys)
        self.assertIn("STATS_REPORT_INTERVAL_SECONDS", keys)

    def test_the_editor_field_is_still_global(self):
        tuning = (APP / "MasterDnsTuning.kt").read_text(encoding="utf-8")
        self.assertIn("DEFAULT_MTU_PARALLELISM", tuning)


class Version(unittest.TestCase):
    def test_the_build_is_3_4_83(self):
        self.assertIn("versionCode = 592", GRADLE)
        self.assertIn('versionName = "3.4.84"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
