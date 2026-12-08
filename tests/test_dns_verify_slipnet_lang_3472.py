"""3.4.72: the gate fails a dead engine, SlipNet shows its scan, words agree.

Three items, one release after 3.4.71:

  item 1 — `verifyDnsListener` polled only the listener. An engine that exited
           during the wait kept the row on "Connecting…" until the user
           disconnected by hand, because the service's own death watcher only
           runs once a session is connected. WhiteDNS fails that wait instead
           (`waitForProxyPort` checks the process every iteration), and so does
           this: each 500 ms tick asks whether the engine is still there, and a
           dead one ends the wait as a failed connect. A live engine with a
           silent listener still waits with no deadline.

  item 2 — a SlipNet connect showed a bare "Connecting…": its sidecar prints no
           counts and the two-phase scan lives in the editor. The same scan now
           runs beside the connect, on this config's own list, domain and DNS
           payload size, with the editor's Workers value for phase 1 — display
           only, started after the engine is up, cancelled by Connected, a
           disconnect, or its own end.

  item 3 — one word for a gateway in Persian ("درگاه"), one spelling of
           "ریزالور", technical names left in Latin by the 2026-12-04 rules.

Structural checks live here; the pure logic is exercised on the JVM by
`DnsVerifyGateTest.kt` and the 3.4.72 cases in `DnsScanProgressTest.kt`.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
MAIN = (APP / "MainActivity.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
ENGINE = (APP / "SlipNetEngine.kt").read_text(encoding="utf-8")
SCAN = (APP / "SlipNetResolverScan.kt").read_text(encoding="utf-8")
DISPLAY = (APP / "DnsDisplayScan.kt").read_text(encoding="utf-8")
GATE = (APP / "DnsVerifyGate.kt").read_text(encoding="utf-8")
PROGRESS = (APP / "DnsScanProgress.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")


def body(name, src=None):
    text = MAIN if src is None else src
    start = text.index(name)
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    raise AssertionError(f"{name}: unbalanced braces")


def catalog_entry(key):
    """The whole Triple(...) entry for [key], Persian and Chinese included."""
    start = STRINGS.index(f'"{key}" to Triple(')
    end = STRINGS.index("\n", STRINGS.index("),", start))
    return STRINGS[start:end]


class VersionPins(unittest.TestCase):
    def test_the_build_is_3_4_72(self):
        self.assertIn("versionCode = 580", GRADLE)
        self.assertIn('versionName = "3.4.72"', GRADLE)


class Item1ADeadEngineEndsTheWait(unittest.TestCase):
    def test_every_tick_asks_whether_the_engine_is_still_there(self):
        fn = body("private fun verifyDnsListener(")
        loop = fn[fn.index("while (request == verifyRequest)"):]
        alive = loop.index("if (!dnsEngineAlive())")
        listen = loop.index("dnsListenerAnswers(port)")
        self.assertLess(alive, listen, "the engine check comes first in every tick")

    def test_a_dead_engine_fails_the_connect_instead_of_hanging(self):
        fn = body("private fun verifyDnsListener(")
        branch = fn[fn.index("if (!dnsEngineAlive())"):]
        branch = branch[: branch.index("return@Thread")]
        self.assertIn("stopDnsScanTicker()", branch)
        self.assertIn("MsnGuardVpnService.ACTION_DISCONNECT", branch)
        self.assertIn("showFailure(", branch)
        # The engine is named in the log when it can be known.
        self.assertIn("activeDnsEngineLabel()", branch)
        self.assertIn("exited before its listener answered", branch)
        self.assertIn("suppressNextDisconnectedPaint = true", branch)

    def test_the_wait_still_has_no_deadline(self):
        fn = body("private fun verifyDnsListener(")
        self.assertIn("while (request == verifyRequest)", fn)
        for forbidden in ("verifyTimeoutMs", "deadline >", "deadline <", "elapsed >"):
            self.assertNotIn(forbidden, fn, f"no deadline may be added ({forbidden})")
        # A live engine with a quiet listener keeps the 500 ms poll.
        self.assertIn("Thread.sleep(DNS_LISTENER_POLL_MS)", fn)

    def test_the_liveness_verdict_is_the_two_engines_and_the_child(self):
        self.assertIn("object DnsVerifyGate", GATE)
        self.assertIn("masterRunning || (slipnetRunning && slipnetChildAlive)", GATE)
        fn = body("private fun dnsEngineAlive(", MAIN)
        self.assertIn("MasterDnsEngine.isRunning", fn)
        self.assertIn("SlipNetEngine.isRunning", fn)
        self.assertIn("SlipNetEngine.isAlive", fn)
        # The flag alone would read a crashed sidecar as running.
        self.assertIn("val isAlive: Boolean get() = process?.isAlive == true", ENGINE)

    def test_the_failure_has_its_own_words_in_four_languages(self):
        key = "The DNS engine stopped before its listener answered — tap the dial to retry"
        self.assertIn(key, body("private fun verifyDnsListener("))
        entry = catalog_entry(key)
        self.assertIn("موتور DNS پیش از پاسخ شنونده‌اش متوقف شد", entry)
        self.assertIn("DNS 引擎在监听器响应之前已停止", entry)
        self.assertIn(key, RUSSIAN)
        self.assertIn("Движок DNS остановился", RUSSIAN)

    def test_the_other_rails_keep_every_rail_they_had(self):
        gate = body("private fun beginVerification()")
        dns = gate.index("if (isDnsSession())")
        self.assertIn("verifyDnsListener(request)", gate[dns:])
        self.assertIn("awaitTunnelBytes(request, rxAtStart, deadline)", gate)
        self.assertIn("failFakeConnection()", gate)
        self.assertIn("plainShard", gate)
        # MAIN methods keep their own gate: the DNS branch returns before them.
        self.assertLess(dns, gate.index("val plainShard"))


class Item2SlipNetShowsItsScan(unittest.TestCase):
    def test_the_scan_starts_only_after_the_engine_is_up(self):
        starts = [m.start() for m in re.finditer(r"SlipNetEngine\.start\(this, config\)", SERVICE)]
        self.assertEqual(2, len(starts), "both connect paths start the SlipNet engine")
        for at in starts:
            after = SERVICE[at : at + 700]
            self.assertIn("DnsDisplayScan.start(this, config)", after, "the display scan rides the same path")
            self.assertLess(
                after.index("SlipNetEngine.start(this, config)"),
                after.index("DnsDisplayScan.start(this, config)"),
            )

    def test_the_engine_start_and_its_list_are_untouched(self):
        self.assertIn("fun start(context: Context, config: MasterDnsConfigs.Config): Boolean", ENGINE)
        # The display scan never starts, stops or rewrites the engine.
        for forbidden in ("SlipNetEngine.start(", "MasterDnsEngine.start(", "resolvers =", "config.copy"):
            self.assertNotIn(forbidden, DISPLAY, f"the display scan must not touch the engine ({forbidden})")

    def test_the_scan_runs_with_this_configs_own_numbers(self):
        self.assertIn("SlipNetEngine.resolverText(context, config)", DISPLAY)
        self.assertIn("SlipNetSettings.resolverTokens(", DISPLAY)
        self.assertIn("domain = domain", DISPLAY)
        self.assertIn("querySize = config.slipnet.dnsPayloadSize", DISPLAY)
        self.assertIn("phase1Workers = ResolverScanTuning.slipnetPhase1For(workers)", DISPLAY)
        self.assertIn("ResolverScanTuning.WORKERS_KEY", DISPLAY)
        self.assertIn("ResolverScanTuning.parseWorkers(", DISPLAY)

    def test_done_is_settled_and_the_row_reaches_the_total_only_at_the_end(self):
        self.assertIn("DnsScanProgress.updateFrom(p.settled, p.total, p.healthy, flag.get())", DISPLAY)
        fn = body("fun updateFrom(", PROGRESS)
        self.assertIn("if (cancelled) return false", fn)
        self.assertIn("update(settled, total, healthy)", fn)
        # `settled` really is the final-verdict counter in the scan.
        self.assertIn("val settled: Int", SCAN)

    def test_a_scan_that_fails_cannot_stop_the_connect(self):
        fn = body("fun start(context: Context, config: MasterDnsConfigs.Config)", DISPLAY)
        self.assertIn("try {", fn)
        self.assertIn("catch (t: Throwable)", fn)
        self.assertNotIn("error(", fn, "the service's error() would abort the connect")
        # No domain or no resolvers: the scan is simply not started.
        self.assertIn("if (domain.isEmpty() || tokens.isEmpty())", fn)
        self.assertIn("return", fn[fn.index("if (domain.isEmpty() || tokens.isEmpty())"):])

    def test_one_flag_ends_the_run(self):
        self.assertIn("cancelled = { flag.get() }", DISPLAY)
        self.assertIn("AtomicBoolean", DISPLAY)
        # Connected ends it, and so does tearing the session down.
        self.assertIn("DnsDisplayScan.cancel()", body("private fun showConnected("))
        stop = SERVICE[SERVICE.index("if (currentProtocol.contains(\"MASTERDNS\")) {"):]
        self.assertIn("DnsDisplayScan.cancel()", stop[: stop.index("SlipNetEngine.stop()") + 40])

    def test_connected_shows_no_scan_numbers(self):
        fn = body("private fun showConnected(")
        self.assertIn("stopDnsScanTicker()", fn)
        self.assertIn("DnsDisplayScan.cancel()", fn)
        self.assertNotIn("dnsScanLabelLine()", fn)

    def test_the_scan_is_display_only(self):
        # Nothing in the scan touches what the engine is told to dial.
        self.assertIn("display only, the engine's list is untouched", DISPLAY)
        self.assertNotIn("EngineScanner", DISPLAY)
        self.assertNotIn("MasterDnsConfigs.save", DISPLAY)


class Item3TheWordsAgree(unittest.TestCase):
    def test_gateway_is_one_persian_word(self):
        self.assertIn("یافتن بهترین درگاه MASQUE", catalog_entry("Finding the best MASQUE gateway"))
        self.assertIn("درگاه جواب نداد", catalog_entry("Gateway did not answer"))
        for wrong in ("گره‌گاه", "گیت‌وی"):
            self.assertNotIn(wrong, STRINGS, f"«{wrong}» is not the approved word for gateway")

    def test_chinese_and_russian_keep_their_gateway_word(self):
        self.assertIn("网关", catalog_entry("Gateway did not answer"))
        self.assertIn("网关", catalog_entry("Finding the best MASQUE gateway"))
        self.assertIn('"Gateway did not answer" to "Шлюз не ответил"', RUSSIAN)
        self.assertIn("Поиск лучшего шлюза MASQUE", RUSSIAN)

    def test_resolver_is_spelled_one_way(self):
        self.assertIn("ریزالور", catalog_entry("Scanning resolvers %s / %s · %s healthy"))
        self.assertNotIn("رزولور", STRINGS)
        self.assertNotIn("رزولور", RUSSIAN)

    def test_technical_names_stay_latin_in_every_language(self):
        entry = catalog_entry("Scanning resolvers %s / %s · %s healthy")
        self.assertIn("Scanning resolvers %s / %s · %s healthy", entry)
        # The SNI block: the names that are protocol words stay Latin.
        for key in ("MASQUE SNI", "Custom SNI", "Invalid domain name", "Healthy", "Blocked", "Current"):
            e = catalog_entry(key)
            self.assertNotIn("MASQUE ", e.replace("MASQUE SNI", ""), key)
            if "SNI" in key:
                self.assertIn("SNI", e)
        self.assertIn("SNI", catalog_entry("Custom SNI"))
        self.assertIn("ClientHello", STRINGS)
        self.assertNotIn("کلاینت‌هلو", STRINGS)

    def test_no_persian_value_starts_with_a_latin_word(self):
        # The bidi rule: a value that starts with Latin type looks RTL-broken.
        keys = [
            "Scanning resolvers %s / %s · %s healthy",
            "Gateway did not answer",
            "The DNS engine stopped before its listener answered — tap the dial to retry",
        ]
        for key in keys:
            entry = catalog_entry(key)
            # key, English, Persian, Chinese — in that order inside the Triple.
            parts = re.findall(r'"((?:[^"\\]|\\.)*)"', entry)
            self.assertGreaterEqual(len(parts), 3, key)
            fa = parts[2]
            self.assertTrue(fa, key)
            self.assertFalse(re.match(r"[A-Za-z]", fa), f"Persian value starts with Latin: {key}")

    def test_the_new_words_are_in_every_table(self):
        key = "The DNS engine stopped before its listener answered — tap the dial to retry"
        self.assertIn(f'"{key}" to Triple(', STRINGS)
        self.assertIn(f'"{key}" to "', RUSSIAN)


class KotlinTestsExist(unittest.TestCase):
    def test_the_liveness_verdict_is_pinned_on_the_jvm(self):
        text = (ROOT / "app/src/test/java/com/msnguard/vpn/DnsVerifyGateTest.kt").read_text(encoding="utf-8")
        self.assertIn("DnsVerifyGate.engineAlive", text)
        self.assertIn("slipnetChildAlive = false", text)

    def test_the_slipnet_tick_is_pinned_on_the_jvm(self):
        text = (ROOT / "app/src/test/java/com/msnguard/vpn/DnsScanProgressTest.kt").read_text(encoding="utf-8")
        self.assertIn("DnsScanProgress.updateFrom(p.settled, p.total, p.healthy, cancelled = false)", text)
        self.assertIn("cancelled = true", text)


if __name__ == "__main__":
    unittest.main()
