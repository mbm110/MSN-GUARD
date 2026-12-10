"""3.4.66: the SlipNet scan's "done" counts FINAL verdicts, its status line
shows the alive count again, and "Save Scanned Resolvers" stores only what a
scan called healthy.

One test per clause, pinned on the source that owns it:

  item 1 — phase 2 no longer reports total / total while it is still working:
            the count the line and the notification print is the number of
            resolvers holding a final verdict (dead in phase 1, or run through
            phase 2), it never goes backwards, and it reaches the total only
            when the scan has really finished; the engine's path, whose
            `processed` is already a final verdict, is untouched;
  item 2 — the alive count is back on the SlipNet status line and in its
            notification («done / total · alive · healthy»), it falls as phase
            2 finishes survivors, and the engine's two-number line stays;
  item 3 — the save button's list is the scan's healthy list and nothing else:
            an unscanned box (Custom, or a saved list) no longer turns it on.

Structural checks only: they prove the code says this, not that a phone
behaves this way.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
SESSION = (APP / "ResolverScanSession.kt").read_text(encoding="utf-8")
SCANNER = (APP / "SlipNetResolverScan.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST = (TEST / "DnsMethodNameTest.kt").read_text(encoding="utf-8")
SKTEST = (TEST / "SlipNetResolverScanTest.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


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


def line_of(text, needle):
    """The single source line holding [needle] (for expression-bodied helpers)."""
    hits = [line for line in text.splitlines() if needle in line]
    if len(hits) != 1:
        raise AssertionError(f"expected one line with {needle!r}, found {len(hits)}")
    return hits[0]


def code_only(text):
    """Source without comments, so a pin reads CODE, not prose."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))


SCAN = body_of(SCANNER, "fun scan(")
SCAN_CODE = code_only(SCAN)
PROGRESS = SCANNER[SCANNER.index("data class Progress("):]
PROGRESS = PROGRESS[:PROGRESS.index("data class Outcome(")]
SERVICE_START = body_of(SERVICE, "private fun startScan(intent: Intent)")
POST_PROGRESS = body_of(SERVICE, "private fun postProgress(")
NOTICE = body_of(SERVICE, "private fun buildNotification(")
EDIT = body_of(UI, "private fun editMasterDnsConfig(")
RENDER_STATE = body_of(UI, "fun renderScanState(")
RENDER_END = body_of(UI, "fun renderScanEnd(")
START_SCAN = body_of(UI, "fun startScan(resume: Boolean)")
SAVE_PROMPT = body_of(UI, "fun promptSaveScannedList()")
PLINE = body_of(UI, "fun progressLine(")
SESSION_PROGRESS = body_of(SESSION, "fun progress(")
SESSION_BEGIN = body_of(SESSION, "fun begin(")


# ---- item 1: "done" counts final verdicts ---------------------------------

class Item1FinalVerdicts(unittest.TestCase):
    def test_the_progress_report_carries_the_final_verdict_count(self):
        self.assertTrue("val settled: Int," in PROGRESS, PROGRESS[:400])

    def test_phase_one_reports_what_it_has_settled(self):
        # Dead candidates settle where they are rejected; the alive ones do not
        # settle until phase 2 has run them.
        # 3.4.84: the report is built inside the progress lock and emitted from
        # that one snapshot, so the numbers it carries cannot disagree with each
        # other (see tests/test_scan_progress_race_3484.py).
        self.assertTrue("val progress = Progress(p, total, scanned.size, a, healthyCount.get())" in SCAN, "")
        self.assertTrue("onProgress(progress)" in SCAN, "")

    def test_phase_two_reports_the_same_list_not_the_total(self):
        # The whole bug: phase 2 used to send `Progress(total, total, ...)`.
        self.assertTrue("settled = scanned.size," in SCAN, "")
        self.assertTrue("onProgress(Progress(total, total, aliveCount.get(), healthyCount.get()))" not in SCAN,
                        "phase 2 still reports total / total")

    def test_phase_two_takes_each_survivor_out_of_the_alive_set_as_it_finishes(self):
        self.assertTrue("val phase2Finished = java.util.concurrent.atomic.AtomicInteger(0)" in SCAN, "")
        self.assertTrue("val finished = phase2Finished.incrementAndGet()" in SCAN, "")
        self.assertTrue("alive = (aliveCount.get() - finished).coerceAtLeast(0)," in SCAN, "")

    def test_the_service_takes_done_from_the_final_verdicts(self):
        self.assertTrue("postProgress(s, scannedBefore + p.settled, s.total, healthyBefore + p.healthy, p.alive)"
                        in SERVICE_START, "")

    def test_the_engines_own_path_is_untouched(self):
        # `processed` already counts final verdicts there, and the engine has
        # no alive count to hand in.
        self.assertTrue("postProgress(s, scannedBefore + p.processed, s.total, healthyBefore + p.healthy)"
                        in SERVICE_START, "")
        self.assertTrue("alive: Int = -1," in POST_PROGRESS, "the engine call needs the defaulted alive")

    def test_the_count_never_goes_backwards(self):
        self.assertTrue("if (doneNow > done) done = doneNow" in SESSION_PROGRESS, "")
        self.assertTrue(SESSION_PROGRESS.index("if (doneNow > done) done = doneNow")
                        < SESSION_PROGRESS.index("return false"), "")

    def test_the_rule_is_pinned_by_a_unit_test(self):
        self.assertTrue("fun phase_two_counts_final_verdicts_and_lets_the_alive_count_fall()" in SKTEST, "")


# ---- item 2: the alive count comes back ------------------------------------

class Item2AliveCount(unittest.TestCase):
    def test_the_session_holds_an_alive_count_apart_from_the_lists(self):
        self.assertTrue("@Volatile var aliveCount: Int = 0" in SESSION, "")
        head = SESSION[SESSION.index("@Volatile var aliveCount: Int = 0"):]
        self.assertTrue("private set" in head[:head.index("\n\n")], "")
        self.assertTrue("@Volatile var tracksAlive: Boolean = false" in SESSION, "")

    def test_only_a_slipnet_scan_tracks_it(self):
        # The probe answers with an alive count; the engine's does not — so the
        # session is told once, when it begins, and both surfaces read it.
        self.assertTrue("fun begin(list: List<String>, tracksAlive: Boolean = false)" in SESSION, "")
        self.assertTrue("this.tracksAlive = tracksAlive" in SESSION_BEGIN, "")
        self.assertTrue("s.begin(tokensFor(config.engine, resolversText), tracksAlive = isSlipNet)" in SERVICE, "")

    def test_the_alive_figure_is_written_on_every_report_and_may_fall(self):
        self.assertTrue("if (aliveNow >= 0) aliveCount = aliveNow" in SESSION_PROGRESS, "")
        self.assertTrue(SESSION_PROGRESS.index("if (aliveNow >= 0) aliveCount = aliveNow")
                        < SESSION_PROGRESS.index("return false"), "")

    def test_the_status_line_shows_three_numbers_for_slipnet_and_two_for_the_engine(self):
        self.assertTrue("fun progressLine(done: Int, total: Int, alive: Int, healthy: Int, withAlive: Boolean): String"
                        in PLINE, "")
        self.assertTrue('Strings.tf("Scanning… %s · %s alive · %s healthy", "$done / $total", alive, healthy)' in PLINE, "")
        self.assertTrue('Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)' in PLINE, "")

    def test_the_page_paints_the_session_alive_count(self):
        self.assertTrue("scanStatusLine(progressLine(s.done, s.total, s.aliveCount, s.healthyCount, s.tracksAlive))"
                        in RENDER_STATE, "")

    def test_the_first_line_of_a_slipnet_scan_has_the_three_number_shape(self):
        self.assertTrue("progressLine(0, startedTotal, 0, 0, MasterDnsConfigs.isSlipNet(masterDnsEngineValue))"
                        in START_SCAN, "")

    def test_the_notification_uses_the_same_two_shapes(self):
        self.assertTrue('Strings.tf("Scanning… %s · %s alive · %s healthy", "$done / $total", alive, healthy)' in NOTICE, "")
        self.assertTrue('Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)' in NOTICE, "")
        self.assertTrue("if (withAlive) {" in NOTICE, "")
        self.assertTrue("buildNotification(shownDone, total, shownHealthy, shownAlive, s.tracksAlive)"
                        in POST_PROGRESS, "")

    def test_the_alive_key_exists_in_every_locale(self):
        self.assertTrue('"Scanning… %s · %s alive · %s healthy" to Triple(' in STRINGS, "")
        self.assertTrue('"Scanning… %s · %s alive · %s healthy" to "' in RUSSIAN, "")

    def test_the_rule_is_pinned_by_a_unit_test(self):
        self.assertTrue("fun a_slipnet_scan_tracks_its_alive_count_and_that_count_may_fall()" in KTEST, "")
        self.assertTrue("fun an_engine_scan_reports_no_alive_count_at_all()" in KTEST, "")


# ---- item 3: Save stores the scan's healthy list, nothing else -------------

class Item3SaveOnlyScanned(unittest.TestCase):
    def test_the_save_list_is_the_scans_healthy_list(self):
        helper = line_of(UI, "fun healthyForSave()")
        self.assertTrue("currentSession()?.healthy.orEmpty()" in helper, helper)

    def test_the_box_is_never_a_fallback(self):
        # The fallback is what turned an unscanned box into a "scanned" list.
        self.assertTrue("engineLines(resolverEdit" not in UI, "")
        self.assertTrue('ResolverScanState.engineLines(resolverEdit?.text?.toString().orEmpty())' not in UI, "")

    def test_the_button_is_on_only_with_at_least_one_scanned_healthy(self):
        render = body_of(UI, "fun renderSaveButton()")
        self.assertTrue("val has = healthyForSave().isNotEmpty()" in render, "")
        self.assertTrue("saveScannedView?.isEnabled = has" in render, "")

    def test_what_is_saved_is_that_same_list(self):
        self.assertTrue("val healthy = healthyForSave()" in SAVE_PROMPT, "")
        self.assertTrue("SavedResolverLists.saveNamed(this, name, healthy.joinToString(\"\\n\"))" in SAVE_PROMPT, "")
        # Nothing is stored when the scan found none.
        self.assertTrue("if (healthy.isEmpty()) {" in SAVE_PROMPT, "")

    def test_the_end_of_a_run_repaints_the_button_from_the_stored_list(self):
        # A finished or stopped scan folds its healthy resolvers into the
        # session, and the repaint is what turns the button on.
        self.assertTrue("writeHealthyIntoBox(s.healthy)" in RENDER_END, "")
        self.assertTrue("renderScanState()" in RENDER_END, "")

    def test_last_scan_still_holds_an_earlier_result(self):
        self.assertTrue("SavedResolverLists.saveLastScan(this@MainActivity, s.healthy.joinToString(\"\\n\"))"
                        in RENDER_END, "")

    def test_the_rule_is_pinned_by_a_unit_test(self):
        # The button's own rule lives in a local function with no JVM seam, so
        # the pure half — "the list is the run's healthy list, and nothing
        # before a run finishes one" — is what the unit test covers.
        self.assertTrue("fun the_save_list_is_the_runs_healthy_and_nothing_before_one()" in KTEST, "")


class Version(unittest.TestCase):
    def test_version(self):
        self.assertTrue("versionCode = 595" in GRADLE, "")
        self.assertTrue('versionName = "3.4.87"' in GRADLE, "")


if __name__ == "__main__":
    unittest.main()
