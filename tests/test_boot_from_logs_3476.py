#!/usr/bin/env python3
"""The boot machinery — mode choice, per-attempt TOML, and (3.4.83) no deadline.

History this file has to keep straight:

  3.4.75  pinned STARTUP_MODE to "resolvers" and dropped the freshness check, so
          a stalled sweep left the app on CONNECTING with no exit.
  3.4.76  sent Fast + a fresh cache to "logs". The field log for 3.4.80 showed
          why that is unsafe on its own: BootstrapFromLogs accepts any cached
          entry with a positive MTU, so one session that measured 320 wrote 320
          and every later boot — and the live MTU — inherited it.
  3.4.81  booted from the roster always, with a 60 s deadline per attempt.
  3.4.82  made the order dynamic again (fresh cache → "logs") and kept 3.4.81's
          60 s budgets.
  3.4.83  removed the deadlines entirely. The 3.4.82 field log:
          `WD_PROGRESS … completed=362 total=7629 valid=3 rejected=359` — 362 of
          7,629 resolvers tested in 60 s, three valid, and the engine only
          early-starts at max(uploadSetup, downloadSetup) = 8, so the deadline
          cut the sweep before its listener could ever open. 3.4.80 waited with
          no deadline, found 33 and connected; WhiteDNS has no deadline either.

What is pinned here now:

  * the mode argument comes from the freshness rule, never from fastMode
  * each attempt writes its own TOML and its own resolver file (stop() wipes the
    run directory, so the second attempt must recreate both)
  * NO deadline exists: no READY_WAIT constant, no numeric budget, no timer that
    can end an attempt
  * the only exits from the wait are the engine's own failure and the user
    cancelling, and the fallback into "logs" needs a fresh cache
  * the freshness rules themselves are unchanged (7 days, non-empty cache log,
    stable logs dir)
  * 3.4.75's work stays: no background refresh, ARQ keys gone, tun2proxy, the
    SOCKS port on 10886
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
BASE = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def body_of(text, marker):
    """The text from `marker` to the closing brace at the marker's own indent."""
    at = text.index(marker)
    indent = text.rindex("\n", 0, at) + 1
    pad = at - indent
    lines = text[at:].splitlines(keepends=True)
    out = [lines[0]]
    for line in lines[1:]:
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


class Version(unittest.TestCase):
    def test_the_build_is_3_4_83(self):
        self.assertIn("versionCode = 598", GRADLE)
        self.assertIn('versionName = "3.4.90"', GRADLE)


class TheModeSelection(unittest.TestCase):
    def setUp(self):
        self.call = code_only(body_of(ENGINE, "fun start("))
        self.attempt = code_only(body_of(ENGINE, "fun attempt("))

    def test_the_first_attempt_is_the_chosen_mode(self):
        # 3.4.82 put the dynamic rule back on top of these bounded attempts: a
        # fresh cache boots "logs", no fresh cache boots "resolvers" — see
        # test_dynamic_boot_and_pool_cards_3482. What this file pins is that the
        # first attempt is whatever the rule chose and carries that mode's budget.
        self.assertIn("attempt(firstMode, whatFor(firstMode))", self.call)
        self.assertIn("val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS", self.call)

    def test_fast_mode_no_longer_picks_the_mode(self):
        # The bug 3.4.81 removes: a fast toggle that decided where MTU numbers
        # came from. The toggle itself stays; it just does not gate the roster.
        self.assertNotIn('if (config.fastMode && hasFreshResolverCache(root)) "logs"', ENGINE)
        self.assertNotIn('if (config.fastMode) "logs"', ENGINE)

    def test_both_modes_are_spelled_once(self):
        self.assertIn('internal const val STARTUP_RESOLVERS = "resolvers"', ENGINE)
        self.assertIn('internal const val STARTUP_LOGS = "logs"', ENGINE)

    def test_the_mode_reaches_the_toml_as_identity(self):
        self.assertIn("startupMode: String,", ENGINE)
        self.assertIn("startupMode = mode,", self.attempt)
        # Written in the identity block, which the base cannot override.
        self.assertIn(r'appendLine("STARTUP_MODE = \"$startupMode\"")', ENGINE)
        self.assertNotIn("STARTUP_MODE", re.sub(r"(?m)^#.*$", "", BASE))
        self.assertIn('"STARTUP_MODE",', ENGINE)  # reserved key


class TheFallback(unittest.TestCase):
    def setUp(self):
        self.call = code_only(body_of(ENGINE, "fun start("))
        self.attempt = code_only(body_of(ENGINE, "fun attempt("))

    def test_there_is_no_deadline_constant(self):
        # 3.4.83 (work 1): the numbers are gone, not changed.
        self.assertNotIn("RESOLVERS_READY_WAIT_MS", ENGINE)
        self.assertNotIn("LOGS_READY_WAIT_MS", ENGINE)
        self.assertNotIn("READY_WAIT", ENGINE)

    def test_the_wait_has_no_deadline_machinery(self):
        for gone in ("val deadline", "waitMs", "System.currentTimeMillis() + it"):
            self.assertNotIn(gone, self.attempt)
        self.assertIn("while (proc.isAlive) {", self.attempt)
        self.assertIn("if (portOpen(probeHost, listenPort)) return", self.attempt)

    def test_the_timeout_messages_are_gone(self):
        for gone in ("opened no SOCKS listener within", "neither mode opened a SOCKS listener"):
            self.assertNotIn(gone, self.call)
            self.assertNotIn(gone, ENGINE)

    def test_the_fallback_rides_on_an_engine_failure(self):
        self.assertIn("attempt(fallbackMode, whatFor(fallbackMode))", self.call)
        self.assertIn("} catch (failure: Exception) {", self.call)
        self.assertIn("record(\"Startup mode: $firstMode failed — ${failure.message}\")", self.call)

    def test_a_failed_first_attempt_is_stopped_before_the_second(self):
        at = self.call.index("if (fallbackMode == STARTUP_LOGS && !freshCache) throw failure")
        before = self.call[:at]
        self.assertIn("stop()", before)
        self.assertLess(before.index("stop()"), at)

    def test_a_cancel_is_not_a_reason_for_a_second_attempt(self):
        at = self.call.index("} catch (failure: Exception) {")
        window = self.call[at:at + 400]
        self.assertIn("if (cancelled.get()) throw failure", window)

    def test_falling_back_into_logs_needs_a_cache(self):
        self.assertIn("if (fallbackMode == STARTUP_LOGS && !freshCache) throw failure", self.call)

    def test_each_attempt_rebuilds_what_stop_deleted(self):
        # stop() deletes the run directory, so attempt() must re-create it and
        # rewrite the roster file before the engine is spawned.
        self.assertIn("runDir.mkdirs()", self.attempt)
        self.assertIn("runtimeDir = runDir", self.attempt)
        self.assertIn("writeText(resolvers)", self.attempt)
        self.assertIn('File(runDir, "client_config.toml")', self.attempt)

    def test_both_attempts_are_visible_in_the_log(self):
        self.assertIn('record("Startup mode: $mode — $what")', self.attempt)
        self.assertIn("(startup: $firstMode)", self.call)
        self.assertIn("(startup: $fallbackMode)", self.call)

    def test_the_old_single_launch_is_gone(self):
        # One ProcessBuilder in the whole module: inside attempt().
        self.assertEqual(1, code_only(ENGINE).count("= ProcessBuilder("))


class TheFreshness(unittest.TestCase):
    def setUp(self):
        self.fn = body_of(ENGINE, "internal fun hasFreshResolverCache(")

    def test_the_window_is_seven_days(self):
        self.assertIn("internal const val RESOLVER_CACHE_FRESH_MS = 7L * 24 * 60 * 60 * 1000", ENGINE)
        self.assertIn("System.currentTimeMillis() - RESOLVER_CACHE_FRESH_MS", self.fn)

    def test_only_a_non_empty_resolver_cache_log_counts(self):
        self.assertIn('name.startsWith("resolver_cache_") && name.endsWith(".log")', self.fn)
        self.assertIn("it.lastModified() >= cutoff && it.length() > 0", self.fn)

    def test_it_reads_the_stable_logs_directory_not_the_run_directory(self):
        self.assertIn('val logs = File(configRoot, "logs")', self.fn)
        self.assertIn('File(root, "logs").mkdirs()', ENGINE)
        self.assertNotIn("runDir", self.fn)

    def test_the_root_it_is_asked_about_is_the_configs_own_root(self):
        self.assertIn("val root = configRoot(context, config).apply { mkdirs() }", ENGINE)
        self.assertIn("hasFreshResolverCache(root)", ENGINE)


class LogsModeStaysBounded(unittest.TestCase):
    def test_the_cached_roster_is_capped_at_128(self):
        self.assertIn("LOG_SCAN_MAX_RESOLVERS = 128", BASE)
        self.assertIn("LOG_SCAN_MAX_DAYS = 14", BASE)
        self.assertIn("LOG_TO_FILE = true", BASE)

    def test_the_full_roster_is_still_passed_to_the_engine(self):
        self.assertIn('val resolversFile = File(runDir, "client_resolvers.txt").apply { writeText(resolvers) }',
                      ENGINE)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENGINE)
        self.assertIn("SOURCE_7629", (APP / "MasterDnsResolvers.kt").read_text(encoding="utf-8"))


class TheWorkOf3475IsUntouched(unittest.TestCase):
    def test_no_background_refresh_is_wired(self):
        self.assertNotIn("startResolverCacheRefresh", SERVICE)
        self.assertNotIn("Resolver cache refresh", SERVICE)

    def test_the_arp_keys_and_the_rest_of_3_4_75_stay(self):
        for gone in ("ARQ_INITIAL_RTO_SECONDS", "ARQ_MAX_CONTROL_RETRIES",
                     "ARQ_MAX_DATA_RETRIES", "ARQ_DATA_NACK_MAX_GAP",
                     "ARQ_DATA_NACK_INITIAL_DELAY_SECONDS"):
            self.assertNotIn(gone, BASE)
        self.assertIn("Tun2ProxyEngine", SERVICE)
        self.assertIn("const val PORT = 10886", ENGINE)

    def test_slipnet_and_the_advanced_settings_are_untouched(self):
        self.assertIn("BRIDGE_PORT = 10886", (APP / "SlipNetEngine.kt").read_text(encoding="utf-8"))
        self.assertIn('"2.5"', (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
