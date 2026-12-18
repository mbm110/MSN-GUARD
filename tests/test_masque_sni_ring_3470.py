"""3.4.70: the SNI test walks the gateway ring, and a miss is not a block.

The field log is the whole story. On 2026-12-08 at 11:14 a 3.4.69 build tested
eight names in thirty seconds and every one came back
`blocked — masque-h2: the masque check did not come up`; a minute later the
connect with `chatgpt.com` came up on the carrier, `cached gateway … no longer
answers; trying the next one`, connect-ip 200, real traffic through. The name was
fine. The one gateway in `lastconn.peer` was dead, and the probe had no ring to
walk, while the connect walked `lastconn::usable_peers` — `peer` then `recent` —
and moved on.

Two changes, each with its own owner:

  item 1 — the probe walks the ring: `peer`, then `recent` in order,
            deduplicated, capped at five, with the fallback edge last; a record
            written for WireGuard is not a MASQUE ring; entries the engine's own
            `SocketAddr` parse would drop are dropped here too, so the test dials
            what the connect would dial;

  item 2 — the verdict needs a live gateway: a full miss is re-tested with the
            shipped default name, and only a control that comes up somewhere
            turns the candidate red. Nothing answering is `no gateway` — its own
            row state, grey, never ✗.

These are structural checks: they prove the source says this. The parse and the
verdict rule are exercised for real by `MasqueSniRingTest.kt` on the JVM, which
is where the cases (second gateway answers, control answers, nothing answers,
default not tested twice) actually run; this file pins that those tests exist and
that the wiring between probe, sheet and log is the one described above.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn"
PROBE = (APP / "MasqueSniProbe.kt").read_text(encoding="utf-8")
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST = (TEST / "MasqueSniRingTest.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
LASTCONN = (ROOT / "core/aether/src/lastconn.rs").read_text(encoding="utf-8")


def body_of(text, signature):
    """Brace-balanced body of the function starting at [signature]."""
    at = text.index(signature)
    cursor, depth = text.index("(", at), 0
    while True:
        char = text[cursor]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        cursor += 1
    opened = text.index("{", cursor)
    depth, cursor = 0, opened
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[at:cursor + 1]
        cursor += 1
    raise AssertionError(f"{signature} has no closing brace")


SCREEN = body_of(UI, "private fun openWarpSettingScreen()")
SHEET = body_of(SCREEN, "fun showMasqueSniSheet()")
RING = body_of(PROBE, "fun ringOf(")
JUDGE = body_of(PROBE, "fun judge(")
DETAIL = body_of(PROBE, "fun detail(")
ENTRY = body_of(PROBE, "fun entryOf(")
RECENT = body_of(PROBE, "fun recentOf(")


# ---- item 1: the ring ------------------------------------------------------

class Item1TheRing(unittest.TestCase):

    def test_the_ring_is_the_engines_own_walk(self):
        # usable_peers: peer, then recent in the order written, deduplicated.
        # 3.5.26: the walk takes the family the run asked for, so a gateway proved
        # on the other family is never handed back to the caller.
        self.assertTrue("pub fn usable_peers(cached: &LastConnection, carrier: &str, want: &str) -> Vec<SocketAddr>" in LASTCONN, "")
        self.assertTrue("std::iter::once(&cached.peer).chain(cached.recent.iter())" in LASTCONN, "")
        self.assertTrue("peerRaw(toml)?.let { entries.add(it) }" in RING, "the record's own peer leads")
        self.assertTrue("entries.addAll(recentOf(toml))" in RING, "then recent, in order")
        self.assertTrue("if (seen.add(peerText(entry))) ring.add(entry)" in RING, "each gateway once")

    def test_a_wireguard_record_is_not_a_masque_ring(self):
        # The engine's reader ignores a record saved for another carrier; a WG
        # gateway answers a different handshake and says nothing about a name.
        self.assertTrue("if !cached.carrier.is_empty() && cached.carrier != carrier" in LASTCONN, "")
        self.assertTrue(
            "val masqueRecord = carrier.isEmpty() || carrier == CARRIER_H2 || carrier == CARRIER_H3" in RING, "")
        self.assertTrue('const val CARRIER_H2 = "masque-h2"' in PROBE, "")
        self.assertTrue('const val CARRIER_H3 = "masque-h3"' in PROBE, "")

    def test_the_ring_is_capped_at_five_and_closed_with_the_edge(self):
        self.assertTrue("const val RING_CAP = 5" in PROBE, "")
        self.assertTrue("if (ring.size >= RING_CAP) break" in RING, "")
        self.assertTrue("if (ring.none { it == fallback }) ring.add(fallback)" in RING, "the edge closes the ring")
        self.assertTrue('const val FALLBACK_EDGE = "162.159.192.1"' in PROBE, "")
        # A device that has never connected has no record at all: the ring is the
        # edge alone, never empty.
        self.assertTrue('ringOf(runCatching { File(filesDir, LASTCONN_FILE).readText() }.getOrDefault(""))' in PROBE, "")

    def test_only_entries_the_engine_would_parse_are_dialled(self):
        # SocketAddr parse: a port is required and must fit, a host must be an
        # address. A lenient reader here would report on a gateway no connect uses.
        self.assertTrue("fun entryOf(raw: String): Target?" in PROBE, "")
        self.assertTrue("if (text.count { it == ':' } != 1) return null" in ENTRY, "")
        self.assertTrue("val port = text.substringAfter(':').toIntOrNull() ?: return null" in ENTRY, "")
        self.assertTrue("return if (isAddress(host) && port in 1..65535) Target(host, port) else null" in ENTRY, "")
        self.assertTrue("if (host.count { it == ':' } >= 2) return true" in PROBE, "IPv6 literals")
        self.assertTrue("parts.size == 4 &&" in PROBE, "IPv4 literals")

    def test_the_record_fields_are_read_by_name(self):
        self.assertTrue('const val LASTCONN_FILE = "aether-masque-lastconn.toml"' in PROBE, "")
        self.assertTrue('Regex("(?m)^\\\\s*peer\\\\s*=\\\\s*\\"([^\\"]*)\\"")' in PROBE, "")
        self.assertTrue('Regex("(?m)^\\\\s*carrier\\\\s*=\\\\s*\\"([^\\"]*)\\"")' in PROBE, "")
        self.assertTrue('Regex("(?s)\\\\brecent\\\\s*=\\\\s*\\\\[(.*?)\\\\]")' in RECENT, "a multi-line array")
        self.assertTrue('Regex("\\"([^\\"]*)\\"").findAll(block)' in RECENT, "in the order written")


# ---- item 2: the verdict ---------------------------------------------------

class Item2TheVerdict(unittest.TestCase):

    def test_a_block_needs_a_gateway_that_answers(self):
        # The candidate sweep, then the control sweep, then the verdicts: the
        # order is the rule — a block is only reachable through the control.
        sweep = JUDGE.index("if (check(sni, target))")
        guard = JUDGE.index("if (sni.equals(CoreConfig.MASQUE_SNI_DEFAULT, ignoreCase = true))")
        control = JUDGE.index("if (check(CoreConfig.MASQUE_SNI_DEFAULT, target))")
        blocked = JUDGE.index("return Report(Verdict.BLOCKED, target, tried")
        self.assertTrue(sweep < guard, "the candidate is tried first")
        self.assertTrue(guard < control, "the default is skipped when it was the candidate")
        self.assertTrue(control < blocked, "a block is what the control proves")
        self.assertTrue("return Report(Verdict.NO_GATEWAY, null, tried" in JUDGE, "")

    def test_the_default_is_not_tested_twice(self):
        self.assertTrue(
            "if (sni.equals(CoreConfig.MASQUE_SNI_DEFAULT, ignoreCase = true)) {\n"
            "            return Report(Verdict.NO_GATEWAY, null, tried" in JUDGE, "")

    def test_the_three_states_are_named(self):
        self.assertTrue("enum class Verdict" in PROBE, "")
        for state in ("HEALTHY", "BLOCKED", "NO_GATEWAY"):
            self.assertTrue(state + "," in PROBE, state)
        self.assertTrue("data class Report(val verdict: Verdict, val witness: Target?, val tried: Int, val millis: Long)" in PROBE, "")

    def test_the_whole_test_runs_on_the_ring(self):
        self.assertTrue("fun check(filesDir: File, sni: String, identityConfig: File): Report" in PROBE, "")
        self.assertTrue(
            "judge(sni, ring(filesDir)) { name, target -> probe(target, name, identityConfig).healthy }" in PROBE, "")
        self.assertTrue("MasqueSniProbe.check(\n" in SHEET, "the sheet runs the ring, not one gateway")
        self.assertTrue("MasqueSniProbe.target(" not in SHEET, "the single-gateway entry is gone")

    def test_the_log_names_the_check_and_the_gateway(self):
        self.assertTrue('const val DETAIL = "masque-h2"' in PROBE, "")
        self.assertTrue('Verdict.HEALTHY -> DETAIL + " @ " + at' in DETAIL, "")
        self.assertTrue(
            'Verdict.BLOCKED -> DETAIL + ": " + CoreConfig.MASQUE_SNI_DEFAULT + " came up on " + at' in DETAIL, "")
        self.assertTrue('Verdict.NO_GATEWAY -> DETAIL + ": " + report.tried + " dialled, no gateway answered"' in DETAIL, "")
        self.assertTrue('"MASQUE SNI: $name " + words' in SHEET, "")
        self.assertTrue(
            'MasqueSniProbe.Verdict.NO_GATEWAY -> "no gateway"' in SHEET, "the log says which of the three it was")
        self.assertTrue("MasqueSniProbe.detail(report)" in SHEET, "")


# ---- item 3: the row -------------------------------------------------------

class Item3TheRow(unittest.TestCase):

    def test_the_row_has_three_states(self):
        self.assertTrue('verdict.text = "\\u2713"' in SHEET, "")
        self.assertTrue("verdict.setTextColor(connected)" in SHEET, "")
        self.assertTrue('verdict.text = "\\u2717"' in SHEET, "")
        self.assertTrue("verdict.setTextColor(0xFFFF5F56.toInt())" in SHEET, "")
        self.assertTrue('verdict.text = "?"' in SHEET, "")
        self.assertTrue("verdict.setTextColor(MUTED)" in SHEET, "grey, not red")

    def test_no_gateway_says_so_in_words_on_its_own_row(self):
        # A glyph alone cannot carry "this is not about your name".
        self.assertTrue('Strings.t("Gateway did not answer")' in SHEET, "")
        self.assertTrue("val gatewayNote = label(" in SHEET, "")
        self.assertTrue("column.addView(gatewayNote)" in SHEET, "")
        self.assertTrue("visibility = View.GONE" in SHEET, "")
        self.assertTrue("gatewayNote.visibility = View.VISIBLE" in SHEET, "")
        self.assertTrue("gatewayNote.visibility = View.GONE" in SHEET, "a new test clears the old note")

    def test_the_sheet_never_locks_up(self):
        self.assertTrue("if (masqueSniTesting) return@setOnClickListener" in SHEET, "one test at a time")
        self.assertTrue("Thread {" in SHEET, "on a worker")
        self.assertTrue("runOnUiThread {" in SHEET, "and painted back on the UI thread")

    def test_the_third_state_has_words_in_every_language(self):
        self.assertTrue(
            '"Gateway did not answer" to Triple("Gateway did not answer", "درگاه جواب نداد", "网关无响应")' in STRINGS, "")
        self.assertTrue('"Gateway did not answer" to "Шлюз не ответил"' in RUSSIAN, "")


# ---- the tests that prove the rule ----------------------------------------

class Item4PinnedByUnitTests(unittest.TestCase):

    def test_the_ring_cases_run_on_the_jvm(self):
        for case in (
            "fun the_record_comes_out_in_the_order_the_core_walks_it()",
            "fun a_gateway_listed_twice_is_dialled_once()",
            "fun a_record_written_for_wireguard_is_not_a_masque_ring()",
            "fun the_ring_is_capped_and_the_fallback_edge_closes_it()",
            "fun the_fallback_is_never_dialled_twice()",
            "fun junk_entries_are_dropped_like_the_engines_own_reader_drops_them()",
        ):
            self.assertTrue(case in KTEST, case)

    def test_the_verdict_cases_run_on_the_jvm(self):
        for case in (
            "fun a_name_that_answers_on_a_later_gateway_is_healthy()",
            "fun a_name_that_fails_where_the_default_comes_up_is_blocked()",
            "fun nothing_answering_is_no_gateway_and_not_blocked()",
            "fun the_default_name_is_not_tested_twice()",
            "fun a_dead_gateway_before_a_live_one_still_gives_a_verdict()",
            "fun the_log_names_the_gateway_that_answered()",
        ):
            self.assertTrue(case in KTEST, case)


class Version(unittest.TestCase):
    def test_version(self):
        self.assertTrue("versionCode = 642" in GRADLE, "")
        self.assertTrue('versionName = "3.5.40"' in GRADLE, "")


if __name__ == "__main__":
    unittest.main()