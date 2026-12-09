"""3.4.82 — the boot is dynamic again, and the pool is on the DNS page.

3.4.81 booted from the full roster on every connect. Its own field log is why
that did not hold: the 7,629-resolver sweep found two or three healthy resolvers
inside 60 s, the SOCKS listener never opened, the pool stopped at three and the
download was zero — while WhiteDNS, at the same MTU_TEST_PARALLELISM_RESOLVERS of
50, boots from its cache and holds 23–27. The mode was the difference, not the
parallelism.

Work 1, then, is 3.4.35's rule back on top of 3.4.81's bounded attempts: a fresh
cache (< 7 days) boots \"logs\", no fresh cache boots \"resolvers\", each attempt
keeps its own 60 s, every attempt is logged, the cache is never deleted, and a
connect with nothing left to try fails with the reason instead of sitting on
CONNECTING.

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
    """A fresh cache means the log roster; no fresh cache means the full scan."""

    def test_a_fresh_cache_chooses_logs(self):
        self.assertIn("val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS", ENG)

    def test_the_other_mode_is_the_fallback(self):
        self.assertIn("val fallbackMode = if (freshCache) STARTUP_RESOLVERS else STARTUP_LOGS", ENG)

    def test_the_first_attempt_is_the_chosen_mode(self):
        self.assertIn("if (attempt(firstMode, waitFor(firstMode), whatFor(firstMode)))", ENG)

    def test_the_fallback_is_the_other_mode(self):
        self.assertIn("attempt(fallbackMode, waitFor(fallbackMode), whatFor(fallbackMode))", ENG)

    def test_each_mode_keeps_its_own_sixty_seconds(self):
        self.assertIn("internal const val RESOLVERS_READY_WAIT_MS = 60_000L", ENG)
        self.assertIn("internal const val LOGS_READY_WAIT_MS = 60_000L", ENG)
        self.assertIn("if (mode == STARTUP_LOGS) LOGS_READY_WAIT_MS else RESOLVERS_READY_WAIT_MS", ENG)

    def test_the_mode_is_in_the_toml_of_each_attempt(self):
        self.assertIn('appendLine("STARTUP_MODE = \\"$startupMode\\"")', ENGINE)
        # Written inside attempt(), so the fallback writes a different mode.
        at = ENGINE.index("fun attempt(mode: String, waitMs: Long?, what: String): Boolean {")
        body = ENGINE[at:ENGINE.index("if (attempt(firstMode", at)]
        self.assertIn("startupMode = mode", body)
        self.assertIn('writeText(', body)

    def test_the_stall_is_logged_before_the_next_attempt(self):
        at = ENG.index("opened no SOCKS listener within")
        self.assertIn("record(", ENG[at - 60:at])
        self.assertLess(at, ENG.index("falling back to $fallbackMode"))

    def test_both_attempts_and_the_final_mode_are_logged(self):
        self.assertIn('record("Session ready — SOCKS listener on $listenHost:$listenPort (startup: $firstMode)")', ENG)
        self.assertIn('(startup: $fallbackMode)', ENG)
        self.assertIn("Startup mode: $firstMode opened no SOCKS listener within", ENG)
        self.assertIn("Startup mode: $fallbackMode opened no SOCKS listener within", ENG)

    def test_no_cache_and_a_stalled_scan_fails_with_the_reason(self):
        at = ENG.index("if (!freshCache) {")
        body = ENG[at:at + 500]
        self.assertIn("error(", body)
        self.assertIn("there is no fresh resolver cache to fall back to", body)

    def test_both_stalled_fails_with_both_budgets(self):
        self.assertIn("neither mode opened a SOCKS listener", ENG)
        self.assertIn("($firstMode ${waitFor(firstMode) / 1000}s", ENG)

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
        self.assertIn("MTU_TEST_PARALLELISM_LOGS = 32", BASE)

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
    def test_the_build_is_3_4_82(self):
        self.assertIn("versionCode = 590", GRADLE)
        self.assertIn('versionName = "3.4.82"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
