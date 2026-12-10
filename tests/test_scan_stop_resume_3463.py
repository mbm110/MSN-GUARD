"""3.4.64: the scan no longer dies at 90 s, and Stop / keep / Resume are the
same for both probes.

One test per clause of the change, pinned on the source that owns it:

  item 0  — the stall budget is renewed by every engine line (silence, not
            elapsed time), the scan logs start / progress / the exact reason
            it stopped, and the background refresh gets the same fix;
  item 1  — Stop on the engine's probe; a stopped scan keeps what it found,
            for both probes; Resume continues from the first unscanned
            resolver and merges without a duplicate; a change to the source or
            the list drops Resume; the progress line carries the healthy count
            for both probes; both probes log.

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
SCANNER = (APP / "EngineScanner.kt").read_text(encoding="utf-8")
WATCH = (APP / "StallWatch.kt").read_text(encoding="utf-8")
STATE = (APP / "ResolverScanState.kt").read_text(encoding="utf-8")
SLIPNET = (APP / "SlipNetResolverScan.kt").read_text(encoding="utf-8")
SVC = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
SCAN_SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
SESSION = (APP / "ResolverScanSession.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST_STATE = (TEST / "ResolverScanStateTest.kt").read_text(encoding="utf-8")
KTEST_SLIPNET = (TEST / "SlipNetResolverScanTest.kt").read_text(encoding="utf-8")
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


def code_only(text):
    """Source without comments, so a pin reads CODE, not prose."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))


EDIT = body_of(UI, "private fun editMasterDnsConfig(")
SCAN_FUN = body_of(SCANNER, "fun scan(")
REFRESH_FUN = body_of(SCANNER, "fun refreshCache(")
# 3.4.64: the service runs the probes and folds each result into the session;
# the editor starts a scan and paints the page from the session.
SERVICE_START = body_of(SCAN_SERVICE, "private fun startScan(intent: Intent)")
SESSION_BEGIN = body_of(SESSION, "fun begin(")
SESSION_FINISH = body_of(SESSION, "fun finish(")
START_SCAN = body_of(UI, "fun startScan(resume: Boolean)")
RENDER_END = body_of(UI, "fun renderScanEnd(")
RENDER_STATE = body_of(UI, "fun renderScanState(")
WRITE_BOX = body_of(UI, "fun writeHealthyIntoBox(")
PROGRESS = body_of(UI, "fun progressLine(")
SLIPNET_SCAN = body_of(SLIPNET, "fun scan(")
CLICK = EDIT[EDIT.index('createSettingsButton(Strings.t("Scan resolvers"))'):]

NEW_KEYS = (
    "Stop",
    "Scan stopped — %d healthy resolvers kept",
    "stalled",
    "cancelled",
    "engine exited early",
    "Scanning… %s · %s healthy",
)


# ---- item 0: the stall budget ------------------------------------------

class Item0StallBudget(unittest.TestCase):
    def test_the_budget_is_renewed_by_every_engine_line(self):
        # Not computed once before the loop: every line that arrives starts
        # the silence budget over, whatever kind of line it is.
        self.assertIn("StallWatch(STALL_TIMEOUT_MS)", code_only(SCAN_FUN))
        self.assertIn("stall.lineArrived(System.currentTimeMillis())", code_only(SCAN_FUN))
        self.assertNotIn("val deadline = System.currentTimeMillis() + STALL_TIMEOUT_MS", code_only(SCANNER))

    def test_the_renewal_happens_before_the_line_is_parsed(self):
        # So chatter renews the budget exactly as a WD_SCAN line does.
        loop = code_only(SCAN_FUN)
        self.assertLess(loop.index("stall.lineArrived("), loop.index("val parsed = parseLine(line)"))

    def test_the_stall_guard_itself_is_kept(self):
        self.assertIn("private const val STALL_TIMEOUT_MS = 90_000L", SCANNER)
        self.assertIn("stall.isStalled(System.currentTimeMillis())", code_only(SCAN_FUN))
        self.assertIn("StopReason.STALLED", code_only(SCAN_FUN))

    def test_the_watch_is_silence_not_elapsed_time(self):
        self.assertIn("fun lineArrived(nowMs: Long)", WATCH)
        self.assertIn("deadline = nowMs + budgetMs", WATCH)
        self.assertIn("fun isStalled(nowMs: Long): Boolean = running && nowMs > deadline", WATCH)

    def test_a_stalled_scan_reports_it(self):
        self.assertIn("stalled, no engine output for", SCAN_FUN)
        self.assertIn("StopReason.STALLED -> ConnectionLog.record(", SCAN_FUN)

    def test_the_scan_logs_its_start_with_engine_domain_and_total(self):
        self.assertIn(
            '"$logLabel: started — engine ${config.engine}, domain ${config.domain}, $total resolvers"',
            SCAN_FUN,
        )

    def test_the_scan_logs_its_progress_periodically(self):
        self.assertIn("internal const val PROGRESS_LOG_EVERY = 500", SCANNER)
        self.assertIn("processed % PROGRESS_LOG_EVERY == 0", code_only(SCAN_FUN))
        self.assertIn(
            '"$logLabel: $processed / $total scanned, ${healthy.size} healthy so far"',
            SCAN_FUN,
        )

    def test_every_ending_names_its_reason(self):
        for reason in ("StopReason.COMPLETE", "StopReason.STALLED", "StopReason.CANCELLED", "StopReason.ENGINE_EXITED"):
            self.assertIn(f"{reason} -> ConnectionLog.record(", SCAN_FUN)
        # An engine that exits early is not misreported as a stall or a cancel.
        self.assertIn("the engine exited without its complete line", SCAN_FUN)

    def test_a_cancelled_scan_is_still_killed_promptly(self):
        self.assertIn("if (cancelled()) {\n                    stopReason = StopReason.CANCELLED\n                    break\n                }", SCAN_FUN)
        self.assertIn("process.destroy()", SCAN_FUN)
        self.assertIn("process.destroyForcibly()", SCAN_FUN)

    def test_the_outcome_says_why_it_stopped_and_what_it_reached(self):
        outcome = body_of(SCANNER, "data class Outcome(")
        self.assertIn("val stopReason: StopReason", outcome)
        self.assertIn("val scanned: List<String>", outcome)

    def test_the_background_refresh_gets_the_same_fix(self):
        # Same scan(): the refresh cannot drift from the button's behaviour.
        self.assertIn("val outcome = scan(", REFRESH_FUN)
        self.assertIn("logLabel = REFRESH_LOG_LABEL", REFRESH_FUN)
        self.assertNotIn("STALL_TIMEOUT_MS", REFRESH_FUN)

    def test_the_refresh_does_not_double_the_progress_lines(self):
        # The scan logs progress itself under its own label; the refresh must
        # not add a second line for the same 500 verdicts. 3.4.75 removed the
        # service's refresh wrapper entirely, so the check runs on what is left.
        self.assertNotIn("startResolverCacheRefresh", SVC)
        self.assertNotIn("p.processed % 500 == 0", code_only(REFRESH_FUN))
        self.assertIn("logLabel = REFRESH_LOG_LABEL", REFRESH_FUN)


class Item0UnitTests(unittest.TestCase):
    def test_the_budget_is_pinned_by_a_unit_test(self):
        for case in (
            "a_scan_longer_than_the_budget_completes_while_the_engine_keeps_talking",
            "the_budget_is_renewed_by_every_line_whatever_its_kind",
            "an_engine_silent_for_the_whole_budget_is_stalled",
            "a_scan_that_never_hears_anything_is_stalled_after_one_budget",
        ):
            self.assertIn(f"fun {case}()", KTEST_STATE, case)


# ---- item 1.1: Stop -----------------------------------------------------
# 3.4.64: the scan runs in ResolverScanService; the editor's button only asks
# it to stop, and the service's worker polls the session's stop flag.

class Item1Stop(unittest.TestCase):
    def test_the_button_says_stop_while_a_scan_runs(self):
        state = code_only(RENDER_STATE)
        self.assertIn('s.running -> {', state)
        self.assertIn('setScanButton(Strings.t("Stop"))', state)
        # Back to Scan resolvers when the scan ended and nothing is left.
        self.assertIn('else -> setScanButton(Strings.t("Scan resolvers"))', state)

    def test_a_press_on_stop_stops_the_scan_for_either_probe(self):
        click = code_only(CLICK)
        self.assertIn("s != null && s.running -> stopScan()", click)
        # No probe-specific condition guards the stop.
        self.assertNotIn("isSlipNet", click[:click.index("startScan(")])

    def test_stop_reaches_the_session_flag_the_worker_polls(self):
        self.assertIn("ResolverScanService.stop(this)", body_of(UI, "fun stopScan("))
        self.assertIn("session?.stopFlag?.set(true)", body_of(SCAN_SERVICE, "fun stop(context: Context)"))
        # Told through the service as well, for a process that was recreated.
        self.assertIn("apply { action = ACTION_STOP }", SCAN_SERVICE)

    def test_the_stop_flag_is_atomic(self):
        # Written by whichever thread handles Stop, read by the worker.
        self.assertIn("val stopFlag = AtomicBoolean(false)", SESSION)

    def test_the_engine_worker_polls_the_flag_and_kills_the_process(self):
        self.assertIn("cancelled = { s.stopFlag.get() }", SERVICE_START)
        self.assertIn("if (cancelled()) {", SCAN_FUN)

    def test_the_slipnet_worker_polls_the_same_flag(self):
        # Both probes are started by the one worker with the one flag.
        self.assertEqual(code_only(SERVICE_START).count("cancelled = { s.stopFlag.get() }"), 2)

    def test_leaving_the_page_does_not_stop_the_scan(self):
        # The 3.4.63 cancel-on-page-change is gone from every path.
        for source in (SCAN_SERVICE, START_SCAN, code_only(UI)):
            self.assertNotIn("masterDnsEditorPage !== mp", source)

    def test_the_stop_string_exists_in_every_locale(self):
        self.assertIn('"Stop" to Triple("Stop", "توقف", "停止")', STRINGS)
        self.assertIn('"Stop" to "Стоп"', RUSSIAN)

# ---- item 1.2: keeping a partial result --------------------------------
# 3.4.64: the service folds each run's result into the session; the editor
# paints the box and the status line from the session when a run ends.

class Item2KeepPartial(unittest.TestCase):
    def test_both_probes_fold_their_outcome_into_the_one_session(self):
        # The engine's run and the SlipNet run both end in session.finish.
        self.assertEqual(code_only(SERVICE_START).count("s.finish(outcome.healthy, outcome.scanned)"), 2)
        # The editor writes the box; the service never touches a view.
        self.assertNotIn("resolverEdit", SCAN_SERVICE)

    def test_a_stopped_scan_keeps_its_healthy_resolvers(self):
        self.assertIn("writeHealthyIntoBox(s.healthy)", RENDER_END)

    def test_kept_resolvers_are_merged_never_replaced(self):
        self.assertIn("healthy = ResolverScanState.mergeHealthy(healthy, healthyFound, list)", SESSION_FINISH)
        self.assertIn("scanned = ResolverScanState.mergeReached(scanned, scannedNow)", SESSION_FINISH)

    def test_zero_healthy_leaves_the_box_alone(self):
        self.assertIn("if (healthy.isEmpty()) return", WRITE_BOX)
        self.assertIn("resolverGuard = true", WRITE_BOX)

    def test_the_box_becomes_custom_exactly_as_typing_does(self):
        for step in ("resolverEdit?.setText(", "masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM",
                     "syncResolverLabel()", "applyResolverHint()", "rebuildCottenSection?.invoke()"):
            self.assertIn(step, WRITE_BOX, step)

    def test_the_status_says_how_many_were_kept(self):
        self.assertIn('Strings.tf("Scan stopped — %d healthy resolvers kept", s.healthy.size)', RENDER_END)

    def test_the_status_separates_stalled_from_cancelled(self):
        words = body_of(UI, "fun stopWord(")
        self.assertIn('EngineScanner.StopReason.STALLED -> Strings.t("stalled")', words)
        self.assertIn('else -> Strings.t("cancelled")', words)
        self.assertIn('" · " + stopWord(end.reason)', RENDER_END)

    def test_the_reason_is_carried_not_inferred(self):
        self.assertIn("val reason: EngineScanner.StopReason?", SCAN_SERVICE)
        self.assertIn("end = End(outcome.completed, outcome.stopReason)", SERVICE_START)
        self.assertIn("End(false, EngineScanner.StopReason.NOT_STARTED)", SERVICE_START)

    def test_save_is_still_the_users(self):
        # Nothing in the scan path writes a config.
        for forbidden in ("MasterDnsConfigs.upsert(", "saveMasterDnsConfig(", "saveLockedProfileEdits("):
            self.assertNotIn(forbidden, START_SCAN + RENDER_END + WRITE_BOX + SCAN_SERVICE, forbidden)

    def test_the_kept_string_exists_in_every_locale(self):
        self.assertIn('"Scan stopped — %d healthy resolvers kept" to Triple(', STRINGS)
        self.assertIn('"Scan stopped — %d healthy resolvers kept" to "', RUSSIAN)

    def test_the_old_stopped_message_is_gone(self):
        self.assertNotIn('Strings.t("Scan stopped before finishing")', UI)
        self.assertNotIn("Scan stopped before finishing", START_SCAN + RENDER_END + SCAN_SERVICE)

# ---- item 1.3: Resume ---------------------------------------------------
# 3.4.64: the position lives in the session the service owns, so it survives
# the editor page closing and the screen going off.

class Item3Resume(unittest.TestCase):
    def test_the_button_offers_resume_while_something_is_left(self):
        state = code_only(RENDER_STATE)
        self.assertIn("s.canResume() -> setScanButton(Strings.t(\"Resume\"))", state)

    def test_a_finished_or_exhausted_scan_offers_scan_resolvers_again(self):
        self.assertIn('else -> setScanButton(Strings.t("Scan resolvers"))', code_only(RENDER_STATE))

    def test_resume_continues_from_the_first_unscanned_resolver(self):
        self.assertIn("s != null && s.canResume() -> startScan(resume = true)", code_only(CLICK))
        self.assertIn("runList = s.remaining()", SERVICE_START)

    def test_a_fresh_start_adopts_the_whole_list(self):
        # 3.4.66: the session is also told whether this probe has an alive count.
        self.assertIn("s.begin(tokensFor(config.engine, resolversText), tracksAlive = isSlipNet)", SERVICE_START)
        self.assertIn("runList = s.list", SERVICE_START)

    def test_the_engine_is_rerun_on_only_the_unscanned_subset(self):
        # The same client_resolvers.txt write, fed the remaining list.
        self.assertIn("this, config, key, resolversText,", SERVICE_START)
        self.assertIn("MasterDnsEngine.writeScanTree(", body_of(SCANNER, "fun scan("))

    def test_slipnet_is_rerun_on_only_the_unscanned_subset(self):
        # SlipNet is handed runList, which is the remaining list on a Resume.
        slip = SERVICE_START[SERVICE_START.index("SlipNetResolverScan.scan("):]
        self.assertIn("runList, domain = config.domain,", slip)

    def test_a_resumed_progress_line_counts_from_where_it_stopped(self):
        self.assertIn("val scannedBefore = s.scanned.size", SERVICE_START)
        self.assertIn("postProgress(s, scannedBefore + p.processed, s.total, healthyBefore + p.healthy)", SERVICE_START)

    def test_a_finished_resume_reports_the_total_of_kept_and_fresh(self):
        self.assertIn('Strings.tf("%d healthy resolvers found", s.healthy.size)', RENDER_END)

    def test_the_position_outlives_the_page(self):
        # The session is the service's, never a local of the editor page.
        for name in ("scanList", "scanScanned", "scanHealthy"):
            self.assertNotIn(f"var {name}: List<String>", EDIT)
        self.assertIn("@Volatile var session: ResolverScanSession?", SCAN_SERVICE)
        self.assertIn("fun remaining(): List<String>", SESSION)

    def test_the_editor_reattaches_to_a_running_scan(self):
        self.assertIn("if (currentSession()?.running == true) renderScanState()", EDIT)
        self.assertIn("val scanReceiver = object : BroadcastReceiver()", EDIT)
        self.assertIn("IntentFilter(ResolverScanService.ACTION_EVENT)", EDIT)

    def test_the_resume_string_exists_in_every_locale(self):
        self.assertIn('"Resume" to Triple("Resume", "ادامه", "继续")', STRINGS)
        self.assertIn('"Resume" to "', RUSSIAN)

class Item3StateLogic(unittest.TestCase):
    def test_remaining_is_the_list_minus_what_was_scanned(self):
        self.assertIn("fun remaining(list: List<String>, scanned: List<String>): List<String>", STATE)
        self.assertIn("list.filter { it.isNotBlank() && key(it) !in done }", STATE)

    def test_a_resolver_is_matched_by_identity_not_spelling(self):
        # The engine answers `8.8.8.8:53` for the list's `8.8.8.8`.
        self.assertIn("fun identity(token: String): String?", STATE)
        self.assertIn("private fun key(token: String): String = identity(token) ?: token.trim().lowercase(Locale.ROOT)", STATE)

    def test_merging_has_no_duplicate_and_keeps_the_lists_order(self):
        self.assertIn("if (seen.add(key(token))) all.add(token)", STATE)
        self.assertIn("known.sortedBy { order.getValue(key(it)) } + unknown", STATE)

    def test_the_engine_list_is_read_line_by_line_like_the_scan_counts_it(self):
        self.assertIn("fun engineLines(listText: String): List<String>", STATE)
        self.assertIn('listText.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }', STATE)

    def test_the_logic_is_pinned_by_a_unit_test(self):
        for case in (
            "a_scan_longer_than_the_budget_completes_while_the_engine_keeps_talking",
            "the_engine_scanning_ip_port_marks_the_bare_ip_in_the_list_as_scanned",
            "a_rejected_resolver_is_scanned_too_so_a_resume_does_not_retry_it",
            "a_resolver_healthy_in_both_runs_appears_once",
            "the_merged_list_follows_the_scanned_lists_order_not_the_order_runs_finished_in",
            "a_line_the_engine_rejects_as_malformed_is_still_scanned",
            "the_resume_text_hands_the_engine_only_what_it_never_reached",
        ):
            self.assertIn(f"fun {case}()", KTEST_STATE, case)
        self.assertIn("fun a_stopped_scan_reports_only_what_got_a_final_verdict()", KTEST_SLIPNET)


# ---- item 1.4: one look for both probes ---------------------------------

class Item4SameForBoth(unittest.TestCase):
    def test_the_progress_line_carries_the_healthy_count_for_both(self):
        self.assertIn(
            'Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)', PROGRESS)
        # 3.4.64: both probes report through the service, which posts the same
        # line to the notification and the editor.
        self.assertIn("postProgress(s, scannedBefore + p.settled, s.total, healthyBefore + p.healthy, p.alive)", SERVICE_START)
        self.assertIn("postProgress(s, scannedBefore + p.processed, s.total, healthyBefore + p.healthy)", SERVICE_START)
        self.assertIn('Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)', SCAN_SERVICE)
        self.assertNotIn('Strings.tf("Scanning… %s",', EDIT)

    def test_the_button_has_the_same_three_states_for_both(self):
        for label in ("Scan resolvers", "Stop", "Resume"):
            self.assertIn(f"setScanButton(Strings.t(\"{label}\"))", EDIT, label)

    def test_the_new_strings_exist_in_every_locale(self):
        for key in NEW_KEYS:
            self.assertIn(f'"{key}" to Triple(', STRINGS, key)
            self.assertIn(f'"{key}" to "', RUSSIAN, key)

    def test_slipnet_logs_start_progress_and_reason(self):
        self.assertIn('"$logLabel: started — SlipNet two-phase scan, domain $domain, $total resolvers"', SLIPNET_SCAN)
        # 3.4.84: the log line reads the same snapshot the progress did.
        self.assertIn("snapshot.probed % PROGRESS_LOG_EVERY == 0", code_only(SLIPNET_SCAN))
        self.assertIn('const val LOG_LABEL = "SlipNet resolver scan"', SLIPNET)
        self.assertIn('"$logLabel: complete — $total probed, ${aliveCount.get()} alive, ${healthy.size} healthy"', SLIPNET_SCAN)
        self.assertIn('"$logLabel: stopped — cancelled (', SLIPNET_SCAN)

    def test_both_probes_report_scanned_resolvers(self):
        self.assertIn("val scanned: List<String>", body_of(SCANNER, "data class Outcome("))
        self.assertIn("val scanned: List<String>", body_of(SLIPNET, "data class Outcome("))

    def test_the_slipnet_scan_marks_a_candidate_scanned_only_with_a_final_verdict(self):
        # Dead in phase 1, or run through phase 2 — never merely alive.
        self.assertIn("if (!live) scanned.add(target.token)", code_only(SLIPNET_SCAN))
        # 3.4.84: the verdict and the counters share one lock, so the sequence
        # is now inside synchronized(progressLock) — same rule, one indent deeper.
        self.assertIn("synchronized(progressLock) {", code_only(SLIPNET_SCAN))
        self.assertIn("scanned.add(target.token)", code_only(SLIPNET_SCAN))
        self.assertIn("if (checks.isCompatible) {", code_only(SLIPNET_SCAN))


class Version(unittest.TestCase):
    def test_version(self):
        self.assertIn("versionCode = 595", GRADLE)
        self.assertIn('versionName = "3.4.87"', GRADLE)


if __name__ == "__main__":
    unittest.main()
