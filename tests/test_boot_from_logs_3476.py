#!/usr/bin/env python3
"""3.4.76 — the boot-from-log mode comes back for Fast.

3.4.75 pinned STARTUP_MODE to "resolvers" and deleted the freshness check, so a
Fast connect paid for a full MTU sweep of all 7629 resolvers (~30 min at ~4/s)
while the UI waited on CONNECTING. The engine only opens its SOCKS port after
that sweep, so the app never connected at all.

This file pins the restored behaviour and nothing else:

  * Fast + a fresh cache  -> "logs"     (bootstrap from the cached roster)
  * Fast off / stale cache -> "resolvers" (full scan, the honest fallback)
  * a fresh cache is a non-empty `resolver_cache_*.log` younger than 7 days,
    under the config's STABLE logs directory (never the per-start run dir)
  * "logs" tests at most LOG_SCAN_MAX_RESOLVERS (128) cached resolvers, so the
    port opens in seconds instead of after the whole roster
  * the 3.4.75 work that must stay: no background refresh, ARQ keys gone,
    tun2proxy, the 1 s watchdog, the SOCKS port on 10886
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
    def test_the_build_is_3_4_76(self):
        self.assertIn("versionCode = 584", GRADLE)
        self.assertIn('versionName = "3.4.76"', GRADLE)


class TheModeSelection(unittest.TestCase):
    def setUp(self):
        self.call = code_only(body_of(ENGINE, "fun start("))

    def test_fast_and_a_fresh_cache_boot_from_the_log(self):
        # Exactly one line decides it, and it reads both facts.
        self.assertIn(
            'startupMode = if (config.fastMode && hasFreshResolverCache(root)) "logs" else "resolvers"',
            ENGINE,
        )

    def test_fast_alone_is_not_enough(self):
        # The ternary's condition, not a bare fastMode check: a stale cache must
        # still take the full scan.
        cond = 'if (config.fastMode && hasFreshResolverCache(root)) "logs" else "resolvers"'
        self.assertNotIn('if (config.fastMode) "logs"', ENGINE)
        self.assertIn(cond, self.call)

    def test_the_mode_reaches_the_toml_as_identity(self):
        self.assertIn("startupMode: String,", ENGINE)
        self.assertIn("startupMode = if (config.fastMode && hasFreshResolverCache(root))", self.call)
        # Written in the identity block, which the base cannot override.
        self.assertIn(r'appendLine("STARTUP_MODE = \"$startupMode\"")', ENGINE)
        self.assertNotIn("STARTUP_MODE", re.sub(r"(?m)^#.*$", "", BASE))
        self.assertIn('"STARTUP_MODE",', ENGINE)  # reserved key

    def test_fast_mode_itself_is_untouched(self):
        # The toggle stays; only the mode selection came back.
        self.assertIn("fastMode", CONFIGS)
        self.assertIn("config.fastMode", ENGINE)


class TheFreshness(unittest.TestCase):
    def setUp(self):
        self.fn = body_of(ENGINE, "internal fun hasFreshResolverCache(")

    def test_it_is_restored_at_all(self):
        self.assertIn("internal fun hasFreshResolverCache(configRoot: File): Boolean", ENGINE)

    def test_the_window_is_seven_days(self):
        self.assertIn("internal const val RESOLVER_CACHE_FRESH_MS = 7L * 24 * 60 * 60 * 1000", ENGINE)
        self.assertIn("System.currentTimeMillis() - RESOLVER_CACHE_FRESH_MS", self.fn)

    def test_only_a_non_empty_resolver_cache_log_counts(self):
        self.assertIn('name.startsWith("resolver_cache_") && name.endsWith(".log")', self.fn)
        self.assertIn("it.lastModified() >= cutoff && it.length() > 0", self.fn)

    def test_it_reads_the_stable_logs_directory_not_the_run_directory(self):
        # LOG_DIR is pinned to <configRoot>/logs so the cache outlives each
        # per-start runtime directory; the freshness check must read the same
        # place, or it would always answer false.
        self.assertIn('val logs = File(configRoot, "logs")', self.fn)
        self.assertIn('File(root, "logs").mkdirs()', ENGINE)
        self.assertIn('val logOverride = if (logDir == null) "" else "LOG_DIR = ${tomlString(logDir)}"',
                      ENGINE)
        # The run dir is per-start and is wiped at every start; the check must
        # not mention it.
        self.assertNotIn("runDir", self.fn)

    def test_the_root_it_is_asked_about_is_the_configs_own_root(self):
        self.assertIn("val root = configRoot(context, config).apply { mkdirs() }", ENGINE)
        self.assertIn("hasFreshResolverCache(root)", ENGINE)


class LogsModeStaysBounded(unittest.TestCase):
    def test_the_cached_roster_is_capped_at_128(self):
        # The engine's own cap, from the base asset — this is why "logs" opens
        # the port in seconds while "resolvers" sweeps all 7629.
        self.assertIn("LOG_SCAN_MAX_RESOLVERS = 128", BASE)
        self.assertIn("LOG_SCAN_MAX_DAYS = 14", BASE)
        self.assertIn("LOG_TO_FILE = true", BASE)

    def test_the_full_roster_is_still_passed_for_the_resolvers_mode(self):
        # "logs" is a shortcut over the engine's cache, not a replacement of the
        # roster: the file the full scan reads is still written every start.
        self.assertIn('val resolversFile = File(runDir, "client_resolvers.txt").apply { writeText(resolvers) }',
                      ENGINE)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENGINE)
        self.assertIn("SOURCE_7629", (APP / "MasterDnsResolvers.kt").read_text(encoding="utf-8"))

    def test_the_code_says_why_logs_is_the_shortcut(self):
        # A future reader must not "simplify" the branch back to a full scan.
        at = ENGINE.index('startupMode = if (config.fastMode')
        window = ENGINE[max(0, at - 900):at]
        self.assertIn("128", window)
        self.assertIn("7629", window)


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
        self.assertIn("const val PORT = 10886", (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8"))

    def test_slipnet_and_the_advanced_settings_are_untouched(self):
        self.assertIn("BRIDGE_PORT = 10886", (APP / "SlipNetEngine.kt").read_text(encoding="utf-8"))
        self.assertIn('"2.5"', (APP / "MasterDnsProfiles.kt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
