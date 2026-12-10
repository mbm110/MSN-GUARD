"""3.4.65: the status line counts while the scan runs, the Advance tab's
switch row is built like every other row, the DNS notification names the
method, and the save button is plural.

One test per clause, pinned on the source that owns it:

  item 1 — the session holds a live count; the service writes it on every
            probe report and reports at most four times a second; the editor
            paints from those counts and tells a progress event from the end;
  item 2 — the Advance BOOL row: the key as the caption outside the box, the
            switch alone at the end of the one bare box, no padding of its own;
  item 3 — a DNS connection's notification shows its own method's name, read
            from the active config, not the marker all of them share;
  item 4 — the save button's key is plural in both catalogues and at both
            call sites.

Structural checks only: they prove the code says this, not that a phone
behaves this way.

3.4.66 re-pinned four of these shapes where the signature/call grew (a SlipNet
report now also carries its alive count, and `done` counts final verdicts):
`progress(…, aliveNow = -1)`, `postProgress(…, alive = -1)`, the notification
call and the status-line call. The rules they assert are unchanged.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
SVC = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
SESSION = (APP / "ResolverScanSession.kt").read_text(encoding="utf-8")
NAMES = (APP / "DnsMethodName.kt").read_text(encoding="utf-8")
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST = (TEST / "DnsMethodNameTest.kt").read_text(encoding="utf-8")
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
RENDER_STATE = body_of(UI, "fun renderScanState(")
RENDER_END = body_of(UI, "fun renderScanEnd(")
START_SCAN = body_of(UI, "fun startScan(resume: Boolean)")
RECEIVER = body_of(UI, "val scanReceiver = object : BroadcastReceiver()")
SERVICE_START = body_of(SERVICE, "private fun startScan(intent: Intent)")
POST_PROGRESS = body_of(SERVICE, "private fun postProgress(")
PRETTY = body_of(SVC, "private fun prettyProtocol(")
# masterDnsAdvanceRow is a class-level function, not a local one.
ADVANCE_ROW = body_of(UI, "private fun masterDnsAdvanceRow(")
# Code only: the row's own comment names the old padding on purpose.
BOOL_ROW = code_only(ADVANCE_ROW[ADVANCE_ROW.index("MasterDnsTuning.Kind.BOOL -> {"):ADVANCE_ROW.index("MasterDnsTuning.Kind.BALANCING")])


# ---- item 1: the status line counts while the scan runs -------------------

class Item1LiveProgress(unittest.TestCase):
    def test_the_session_holds_a_live_count_apart_from_the_lists(self):
        # The lists are only folded in when a run ends; these are the numbers a
        # reader sees mid-scan.
        self.assertIn("@Volatile var done: Int = 0", SESSION)
        self.assertIn("@Volatile var healthyCount: Int = 0", SESSION)
        for name in ("done", "healthyCount"):
            head = SESSION[SESSION.index(f"@Volatile var {name}: Int = 0"):]
            self.assertIn("private set", head[:head.index("\n\n")], name)

    def test_the_count_is_written_on_every_report_and_reported_at_most_four_a_second(self):
        progress = body_of(SESSION, "fun progress(")
        # Written before the rate limit is consulted, so a reader between two
        # reports still sees the newest number.
        self.assertLess(progress.index("if (doneNow > done) done = doneNow"),
                        progress.index("return false"))
        self.assertIn("const val PROGRESS_INTERVAL_MS = 250L", SESSION)
        self.assertIn("nowMs - lastReportAt < PROGRESS_INTERVAL_MS) return false", progress)

    def test_the_rate_limit_is_injected_so_a_unit_test_owns_it(self):
        # 3.4.66: the signature grew the SlipNet alive figure, defaulted so the
        # engine's report is unchanged.
        self.assertIn("fun progress(doneNow: Int, healthyNow: Int, nowMs: Long, aliveNow: Int = -1): Boolean", SESSION)
        self.assertIn("fun a_probe_that_answers_faster_than_the_interval_still_reports_four_a_second()", KTEST)

    def test_a_new_run_and_a_cleared_session_start_from_zero(self):
        begin = body_of(SESSION, "fun begin(")
        self.assertIn("done = 0", begin)
        self.assertIn("healthyCount = 0", begin)
        clear = body_of(SESSION, "fun clear()")
        self.assertIn("done = 0", clear)
        self.assertIn("healthyCount = 0", clear)
        # A Resume keeps the count and only restarts the limiter.
        resume = body_of(SESSION, "fun resume()")
        self.assertIn("lastReportAt = Long.MIN_VALUE", resume)
        self.assertNotIn("done = 0", resume)

    def test_every_probe_report_goes_through_the_session(self):
        # 3.4.66: the report carries the alive count as a fifth defaulted
        # argument.
        self.assertIn("private fun postProgress(", SERVICE)
        self.assertIn("alive: Int = -1,", POST_PROGRESS)
        self.assertIn(
            "if (!s.progress(done, healthy, android.os.SystemClock.elapsedRealtime(), alive)) return",
            POST_PROGRESS)
        # Both probes hand their session in.
        self.assertEqual(code_only(SERVICE_START).count("postProgress(s, "), 2)
        for pinned in ("postProgress(s, scannedBefore + p.settled, s.total, healthyBefore + p.healthy, p.alive)",
                       "postProgress(s, scannedBefore + p.processed, s.total, healthyBefore + p.healthy)"):
            self.assertIn(pinned, SERVICE_START, pinned)

    def test_the_notification_and_the_editor_read_the_same_numbers(self):
        # Both are told the session's own counts, never the raw probe values.
        self.assertIn("val shownDone = s.done", POST_PROGRESS)
        self.assertIn("val shownHealthy = s.healthyCount", POST_PROGRESS)
        self.assertIn("buildNotification(shownDone, total, shownHealthy, shownAlive, s.tracksAlive)", POST_PROGRESS)
        self.assertIn(".putExtra(EXTRA_PROGRESS, true)", POST_PROGRESS)

    def test_the_editor_paints_the_live_count_not_the_finished_lists(self):
        self.assertIn(
            "scanStatusLine(progressLine(s.done, s.total, s.aliveCount, s.healthyCount, s.tracksAlive))",
            RENDER_STATE)
        self.assertNotIn("progressLine(s.scanned.size, s.total, s.healthy.size)", UI)

    def test_a_progress_event_repaints_and_the_end_event_finishes(self):
        self.assertIn("if (intent?.action != ResolverScanService.ACTION_EVENT) return", RECEIVER)
        self.assertIn("if (intent?.getBooleanExtra(ResolverScanService.EXTRA_PROGRESS, false) == true) renderScanState()",
                      RECEIVER)
        self.assertIn("else renderScanEnd()", RECEIVER)
        # The end event carries no progress extra.
        self.assertIn("sendBroadcast(Intent(ACTION_EVENT).setPackage(packageName))", SERVICE)

    def test_the_first_line_never_starts_at_zero_of_zero(self):
        self.assertNotIn('scanStatusLine(progressLine(0, 0,', UI)
        self.assertIn("val startedTotal = if (resume) {", START_SCAN)
        self.assertIn(
            "progressLine(0, startedTotal, 0, 0, MasterDnsConfigs.isSlipNet(masterDnsEngineValue))",
            START_SCAN)

    def test_the_started_total_is_counted_the_way_the_service_counts_it(self):
        self.assertIn("SlipNetSettings.resolverTokens(listText).count { SlipNetEngine.resolverAddress(it) != null }",
                      START_SCAN)
        self.assertIn("ResolverScanState.engineLines(listText).size", START_SCAN)
        # And the service builds its list the same two ways.
        self.assertIn("SlipNetSettings.resolverTokens(resolversText).mapNotNull { SlipNetEngine.resolverAddress(it) }",
                      SERVICE)
        self.assertIn("ResolverScanState.engineLines(resolversText)", SERVICE)


# ---- item 2: the Advance tab's switch row --------------------------------

class Item2SwitchRow(unittest.TestCase):
    def test_the_key_is_a_caption_outside_the_box(self):
        self.assertIn("addView(caption)", BOOL_ROW)
        self.assertIn("addView(box, belowCaption())", BOOL_ROW)
        # No label inside the box any more.
        self.assertNotIn("addView(label(title, 14f, INK, TypefaceStyle.REGULAR)", BOOL_ROW)

    def test_the_row_carries_no_padding_of_its_own(self):
        # The other rows' box is the bare outline(); a padding here is what
        # pushed this row's text out of line with the numeric fields beside it.
        self.assertNotIn("setPadding(", BOOL_ROW)
        # Every box in this row is the same bare outline as the numeric fields':
        # one boxBackgroundMode, one stroke, no padding between them.
        boxes = ADVANCE_ROW
        # 3.4.86: the stroke name changed — the two boxes are DNS input boxes, so
        # they ask dnsBoxStroke (black in Light, the same divider in Dark). Still
        # one stroke per box, and still no padding.
        self.assertEqual(
            boxes.count("boxStrokeColor = frameStroke(DIVIDER)")
            + boxes.count("boxStrokeColor = dnsBoxStroke(DIVIDER)"),
            boxes.count("boxBackgroundMode = "),
        )

    def test_the_switch_sits_alone_at_the_end_of_the_box(self):
        self.assertIn("gravity = Gravity.CENTER_VERTICAL or Gravity.END", BOOL_ROW)
        self.assertIn("addView(sw)", BOOL_ROW)
        # Exactly one child in that inner row: the switch.
        inner = BOOL_ROW[BOOL_ROW.index("box.addView(LinearLayout(this@MainActivity).apply {"):]
        inner = inner[:inner.index("})\n                LinearLayout(this).apply {")]
        # Drop the row's own opening line before counting its children.
        children = inner.split("\n", 1)[1]
        self.assertEqual(len(re.findall(r"\baddView\(", children)), 1, children)

    def test_the_switch_keeps_the_apps_scale(self):
        # Unscaled would be a different control from the one every other page uses.
        self.assertIn("val sw = dnsSwitch(shown.equals(\"true\", ignoreCase = true))", BOOL_ROW)
        self.assertNotIn("scaleX = 1f", BOOL_ROW)

    def test_the_change_still_lands_in_the_advance_values(self):
        self.assertIn('masterDnsAdvanceValues[f.key] = if (on) "true" else "false"', BOOL_ROW)
        self.assertIn("masterDnsProfileRefresh?.invoke()", BOOL_ROW)


# ---- item 3: the DNS notification names the method -----------------------

class Item3DnsMethodName(unittest.TestCase):
    def test_a_dns_connection_is_recognised_by_the_one_marker(self):
        self.assertIn('const val PROTOCOL_MARKER = "MASTERDNS"', NAMES)
        self.assertIn("fun isDns(protocol: String): Boolean = protocol.contains(PROTOCOL_MARKER)", NAMES)

    def test_the_name_comes_from_the_active_configs_engine(self):
        branch = PRETTY[PRETTY.index("DnsMethodName.isDns(currentProtocol) -> {"):]
        self.assertIn("val configId = runCatching { profiled().getString(MASTERDNS_ACTIVE_CONFIG, \"\") }", branch)
        self.assertIn("val engine = MasterDnsConfigs.byId(this, configId)?.engine", branch)
        self.assertIn("DnsMethodName.displayName(engine, Strings.t(\"MasterDNS\"))", branch)

    def test_the_marker_is_no_longer_titled_cased_into_a_name(self):
        # The generic last resort must no longer be what a DNS connect shows.
        self.assertIn("else -> currentProtocol.lowercase().replaceFirstChar { it.uppercase() }", PRETTY)
        dns_at = PRETTY.index("DnsMethodName.isDns(currentProtocol)")
        self.assertLess(dns_at, PRETTY.index("else -> currentProtocol.lowercase()"))

    def test_the_shared_helper_never_translates_twice(self):
        # engineLabelFor already returns the translated name.
        self.assertIn("if (engine.isNullOrBlank()) fallback else MasterDnsConfigs.engineLabelFor(engine)", NAMES)
        self.assertNotIn("Strings.t(MasterDnsConfigs.engineLabelFor(", NAMES)

    def test_every_method_the_dns_page_offers_is_named(self):
        # The engine ids the app defines, and the name each must produce.
        for key in ("engineLabelFor", "SLIPNET_LABELS"):
            self.assertIn(key, CONFIGS, key)
        for engine in ("ENGINE_STORM", "ENGINE_COTTEN", "ENGINE_MASTERDNS", "ENGINE_DNSTT", "ENGINE_DNSTT_SSH",
                       "ENGINE_SAYEDNS", "ENGINE_SAYEDNS_SSH", "ENGINE_VAYDNS", "ENGINE_VAYDNS_SSH",
                       "ENGINE_SOAR", "ENGINE_SOAR_SSH"):
            self.assertIn(f"const val {engine} = ", CONFIGS, engine)

    def test_the_mapping_is_pinned_by_a_unit_test(self):
        for case in ("the_name_is_the_active_configs_method",
                     "only_a_dns_connection_carries_the_marker",
                     "no_config_falls_back_instead_of_printing_nothing"):
            self.assertIn(f"fun {case}()", KTEST, case)


# ---- item 4: the save button is plural -----------------------------------

class Item4Plural(unittest.TestCase):
    def test_the_key_is_plural_in_both_catalogues(self):
        self.assertIn('"Save Scanned Resolvers" to Triple("Save Scanned Resolvers", ', STRINGS)
        self.assertIn('"Save Scanned Resolvers" to "', RUSSIAN)
        self.assertNotIn('"Save Scanned Resolver" to ', STRINGS)
        self.assertNotIn('"Save Scanned Resolver" to ', RUSSIAN)

    def test_both_call_sites_use_the_plural(self):
        self.assertIn('Strings.t("Save Scanned Resolvers")', EDIT)
        self.assertIn('.setTitle(Strings.t("Save Scanned Resolvers"))', EDIT)
        self.assertNotIn('Strings.t("Save Scanned Resolver")', UI)

    def test_the_translations_themselves_are_untouched(self):
        # 3.4.64's wording was right; only the English key and label changed.
        self.assertIn('"Save Scanned Resolvers" to Triple("Save Scanned Resolvers", "ذخیره ریزالورهای اسکن‌شده", ',
                      STRINGS)
        self.assertIn('"Save Scanned Resolvers" to "Сохранить проверенные резолверы"', RUSSIAN)

    def test_the_catalogue_size_did_not_change(self):
        # A rename, not an addition.
        self.assertEqual(STRINGS.count(" to Triple("), 1165)


class Version(unittest.TestCase):
    def test_version(self):
        self.assertIn("versionCode = 597", GRADLE)
        self.assertIn('versionName = "3.4.89"', GRADLE)


if __name__ == "__main__":
    unittest.main()
