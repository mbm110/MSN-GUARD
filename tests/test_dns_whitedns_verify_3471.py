"""3.4.71: a DNS connect is never killed by an HTTP probe, and it shows its scan.

Two items, one field log. On 2026-12-08 11:34 a 3.4.69 StormDNS session with
7629 resolvers came up, logged `connected — StormDNS up on port 18000`, carried
22 seconds of real DNS and TCP — and at 11:36:04 the verification gate tore it
down with `No reachability after 1 probe(s)`. One sweep of `pingAnyEndpoint` is
four generate_204 hosts at up to 5s each, so a single miss already spent the
whole 18s budget; the gate never measured the tunnel, only a probe.

  item 1 — the WhiteDNS rule: a DNS session is up when its engine is up and its
            own local SOCKS port accepts TCP. The probe stays a latency figure
            and can never end, stop or close anything; a DNS session ends on the
            user's disconnect, the engine dying, or the listener dying.

  item 2 — the scan is visible: the engine's own counts (its `Accepted (16/7629)
            … totals: valid=8` line and `WD_SCAN event=complete`, both verified
            against the shipped `libstormdns.so`) reach `DnsScanProgress`, and
            both the DNS bar and MAIN print the same line — `Connecting… ·
            Scanning resolvers 16 / 7629 · 8 healthy` — at most four times a
            second. No count is invented: the engine's `WD_PROGRESS phase=…
            percent=…` line has no denominator and never becomes a fraction.

These are structural checks. The parse, the line and the gate's TCP sensor are
exercised for real on the JVM by `DnsScanProgressTest.kt` and
`DnsListenerProbeTest.kt`; this file pins that the wiring is the one described
above and that the other rails were not touched.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn"
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
MAIN = (APP / "MainActivity.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SLIPNET = (APP / "SlipNetEngine.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
PROGRESS = (APP / "DnsScanProgress.kt").read_text(encoding="utf-8")
PROBE = (APP / "DnsListenerProbe.kt").read_text(encoding="utf-8")


def body(name, text=None):
    """The function body, from its signature to the next top-level closing brace."""
    src = MAIN if text is None else text
    start = src.index(name)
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
    raise AssertionError(f"{name}: unbalanced braces")


class VersionPins(unittest.TestCase):
    def test_the_build_is_3_4_71(self):
        self.assertIn("versionCode = 590", GRADLE)
        self.assertIn('versionName = "3.4.82"', GRADLE)


class Item1TheGateDoesNotKillDns(unittest.TestCase):
    def test_a_dns_session_takes_its_own_branch_before_the_probe_gate(self):
        gate = body("private fun beginVerification()")
        dns = gate.index("if (isDnsSession())")
        branch = gate[dns:]
        self.assertIn("verifyDnsListener(request)", branch)
        # The branch returns, so none of the HTTP-probe code below it runs.
        self.assertLess(dns, gate.index("val plainShard"), "the DNS branch must precede the SHARD one")
        self.assertIn("return", branch[: branch.index("}") + 1], "the DNS branch must return")

    def test_the_dns_wait_never_times_out_and_never_tears_down(self):
        fn = body("private fun verifyDnsListener(")
        self.assertIn("while (request == verifyRequest)", fn)
        self.assertIn("dnsListenerAnswers(port)", fn)
        self.assertIn("DNS_LISTENER_POLL_MS", fn)
        # No give-up budget, and no HTTP-probe teardown from this path. (3.4.72
        # added the engine-death exit — see test_dns_verify_slipnet_lang_3472;
        # it disconnects on a dead engine, never on a failed probe, and adds no
        # deadline of its own.)
        for forbidden in ("verifyTimeoutMs", "failFakeConnection", "MasterDnsEngine.stop", "SlipNetEngine.stop", "TunEngineManager.stop", "deadline >", "deadline <"):
            self.assertNotIn(forbidden, fn, f"the DNS gate must not call {forbidden}")

    def test_the_gate_waits_on_the_engines_own_port(self):
        fn = body("private fun dnsSocksPort()")
        self.assertIn("SlipNetEngine.BRIDGE_PORT", fn)
        self.assertIn("MasterDnsEngine.PORT", fn)
        fn = body("private fun dnsListenerAnswers(", MAIN)
        self.assertIn("DnsListenerProbe.answers", fn)
        self.assertIn("127.0.0.1", PROBE)
        self.assertIn("connect(", PROBE)

    def test_a_dns_session_is_the_dns_engine_running(self):
        fn = body("private fun isDnsSession()")
        self.assertIn("Protocol.MASTERDNS", fn)
        self.assertIn("MasterDnsEngine.isRunning", fn)
        self.assertIn("SlipNetEngine.isRunning", fn)

    def test_the_health_probe_cannot_count_against_a_dns_session(self):
        fn = body("private fun pingConnection()")
        dns = fn.index("if (isDnsSession())")
        streak = fn.index("pingFailureStreak++")
        self.assertLess(dns, streak, "the DNS guard must sit before the strike counter")
        guard = fn[dns:streak]
        self.assertIn("pingFailureStreak = 0", guard)
        self.assertIn("return@runOnUiThread", guard)

    def test_the_engine_death_path_is_kept_for_dns(self):
        self.assertIn('"the DNS engine exited"', SERVICE)
        fn = SERVICE[SERVICE.index("private fun tunnelIsDead()"):]
        self.assertIn('if (currentProtocol.contains("MASTERDNS") && !proxyMode)', fn[: len(fn) // 2])

    def test_the_other_rails_keep_their_gate(self):
        gate = body("private fun beginVerification()")
        # Native byte gate, probe gate and the two engine bypasses are untouched.
        self.assertIn("awaitTunnelBytes(request, rxAtStart, deadline)", gate)
        self.assertIn("failFakeConnection()", gate)
        self.assertIn("plainShard", gate)
        self.assertIn("reverseWireguardEngine", gate)


class Item2TheScanIsVisible(unittest.TestCase):
    def test_the_engines_own_lines_are_the_source(self):
        # Real formats, read out of the shipped binaries.
        self.assertIn(r"Accepted|Rejected", PROGRESS)
        self.assertIn(r"totals: valid=(\d+), rejected=(\d+)", PROGRESS)
        self.assertIn(r"WD_SCAN event=complete total=", PROGRESS)
        self.assertIn(r"completed=(\d+)", PROGRESS)
        # A percent with no denominator must not become numbers.
        self.assertIsNone(re.search(r"percent=\(\\d\+\)", PROGRESS), "a percent must not be parsed as a count")

    def test_the_master_engines_record_tap_feeds_it(self):
        fn = body("private fun record(", ENGINE)
        self.assertIn("DnsScanProgress.offer(line)", fn)

    def test_slipnet_feeds_it_too(self):
        self.assertIn("DnsScanProgress.offer(line)", SLIPNET)
        self.assertNotIn("SlipNetResolverScan.scan(", SLIPNET, "connect logic must not start a scan of its own")

    def test_the_state_is_cleared_with_the_session(self):
        self.assertIn("DnsScanProgress.reset()", ENGINE)
        self.assertIn("DnsScanProgress.reset()", SLIPNET)

    def test_the_line_is_the_one_asked_for_in_four_languages(self):
        self.assertIn('"Scanning resolvers %s / %s · %s healthy"', STRINGS)
        start = STRINGS.index('"Scanning resolvers %s / %s · %s healthy" to Triple(')
        entry = STRINGS[start : STRINGS.index(")", STRINGS.index("正在", start))]
        self.assertIn("در حال اسکن ریزالورها", entry, "Persian missing")
        self.assertIn("正在扫描解析器", entry, "Chinese missing")
        self.assertIn("Сканирование резолверов", RUSSIAN)

    def test_both_surfaces_print_the_same_string(self):
        fn = body("private fun dnsScanLabelLine()")
        self.assertIn("DnsScanProgress.line(", fn)
        self.assertIn('Strings.t("Scanning resolvers %s / %s · %s healthy")', fn)
        bar = body("private fun renderMasterDnsBar()")
        self.assertIn("dnsScanLabelLine()", bar)
        self.assertIn("status.text = shownLabel", bar)
        # The MAIN detail line is the same call, not a second format.
        self.assertIn("connectionDetail.text = line", body("private val dnsScanRunnable"))

    def test_the_repaint_is_limited_to_250_ms(self):
        self.assertIn("const val DNS_SCAN_REFRESH_MS = 250L", MAIN)
        self.assertIn("DNS_SCAN_REFRESH_MS", body("private val dnsScanRunnable"))

    def test_connected_clears_the_line(self):
        self.assertIn("stopDnsScanTicker()", body("private fun showConnected("))
        self.assertIn("stopDnsScanTicker()", body("private fun showDisconnected("))

    def test_a_main_rail_never_starts_the_ticker_or_prints_scan_numbers(self):
        fn = body("private fun showConnecting(")
        self.assertIn("if (selectedProtocol == Protocol.MASTERDNS) startDnsScanTicker()", fn)


class KotlinTestsExist(unittest.TestCase):
    def test_the_parse_and_the_line_are_tested_on_the_jvm(self):
        text = (TEST / "DnsScanProgressTest.kt").read_text(encoding="utf-8")
        self.assertIn("Accepted (16/7629)", text)
        self.assertIn("WD_SCAN event=complete total=7629 valid=41 rejected=7588", text)
        self.assertIn("Connecting… · Scanning resolvers 16 / 7629 · 8 healthy", text)
        self.assertIn("percent=12", text)

    def test_the_gates_sensor_is_tested_against_real_sockets(self):
        text = (TEST / "DnsListenerProbeTest.kt").read_text(encoding="utf-8")
        self.assertIn("ServerSocket", text)
        self.assertIn("DnsListenerProbe.answers", text)


if __name__ == "__main__":
    unittest.main()
