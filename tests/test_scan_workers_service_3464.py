"""3.4.64: Workers, the scan's own verdict limits, Save Scanned Resolver, the
scan as a foreground service, and the locked page's two duplicate buttons.

One test per clause of the change, pinned on the source that owns it:

  item 1  — Workers: a 1..50 setting with a default of 50, kept across
            restarts, and the same number for both probes' parallelism;
  item 2  — the editor's scan judges at the reference scanner's limits
            (2.5 / 40 / 300); a connect and the background refresh do not;
  item 3  — saved lists: "Save Scanned Resolver", the "Last scan" source,
            saved lists in the Resolver source menu and on the connect path;
  item 4  — the scan is a foreground service with a notification and Stop, and
            leaving the editor no longer cancels it;
  item 5  — the locked profile page has no bottom Unlock / Delete buttons.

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
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SCANNER = (APP / "EngineScanner.kt").read_text(encoding="utf-8")
TUNING = (APP / "ResolverScanTuning.kt").read_text(encoding="utf-8")
SESSION = (APP / "ResolverScanSession.kt").read_text(encoding="utf-8")
SAVED = (APP / "SavedResolverLists.kt").read_text(encoding="utf-8")
RESOLVERS = (APP / "MasterDnsResolvers.kt").read_text(encoding="utf-8")
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
SLIPNET = (APP / "SlipNetResolverScan.kt").read_text(encoding="utf-8")
SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
SVC = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
MANIFEST = (ROOT / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST = (TEST / "ResolverScanTuningTest.kt").read_text(encoding="utf-8")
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
SERVICE_START = body_of(SERVICE, "private fun startScan(intent: Intent)")
SERVICE_RUN = SERVICE_START[SERVICE_START.index("Thread({"):]
BUILD = body_of(ENGINE, "internal fun buildConfigToml(")
WRITE_TREE = body_of(ENGINE, "internal fun writeScanTree(")
SLIPNET_SCAN = body_of(SLIPNET, "fun scan(")
ENGINE_SCAN = body_of(SCANNER, "fun scan(")
REFRESH = body_of(SCANNER, "fun refreshCache(")
# 3.4.75 removed the service's automatic refresh wrapper; the scanner's
# refreshCache is the only refresh code left, and nothing calls it on connect.
NO_REFRESH_WRAPPER = "startResolverCacheRefresh" not in SVC
START_SCAN = body_of(UI, "fun startScan(resume: Boolean)")
SAVE_PROMPT = body_of(UI, "fun promptSaveScannedList(")
RENDER_END = body_of(UI, "fun renderScanEnd(")
REBUILD_MENU = body_of(UI, "fun rebuildSourceDropdown(")
TOML_BUILDER_CALL = body_of(ENGINE, "internal fun start(") if "internal fun start(" in ENGINE else ""


NEW_KEYS = ("Workers", "Save Scanned Resolvers", "Resolver scan", "Last scan", "Saved %d resolvers as %s")


# ---- item 1: Workers ------------------------------------------------------

class Item1Workers(unittest.TestCase):
    def test_the_setting_is_one_number_from_1_to_50_defaulting_to_50(self):
        self.assertIn("const val MIN_WORKERS = 1", TUNING)
        self.assertIn("const val MAX_WORKERS = 50", TUNING)
        self.assertIn("const val DEFAULT_WORKERS = MAX_WORKERS", TUNING)

    def test_it_is_a_slider_in_the_resolver_group(self):
        self.assertIn("android.widget.SeekBar(this).apply {", EDIT)
        self.assertIn("max = ResolverScanTuning.MAX_WORKERS - ResolverScanTuning.MIN_WORKERS", EDIT)
        # The slider sits in the resolver group, above the Scan button, in both
        # the ordinary and the locked layout.
        self.assertEqual(EDIT.count("reparent(resolverHost, scanWorkersRow)"), 2)
        for layout in (EDIT[EDIT.index("applyLockedRows: () -> Unit = {"):EDIT.index("applyBasicRows = rows@{")],
                       EDIT[EDIT.index("applyBasicRows = rows@{"):]):
            self.assertLess(layout.index("scanWorkersRow"), layout.index("scanResolversRow"), "slider must precede Scan")

    def test_the_shown_number_follows_the_slider(self):
        listener = body_of(EDIT, "override fun onProgressChanged(")
        self.assertIn("ResolverScanTuning.clampWorkers(progress + ResolverScanTuning.MIN_WORKERS)", listener)
        self.assertIn("scanWorkersValueLabel.text = workers.toString()", listener)

    def test_the_value_is_kept_across_restarts(self):
        self.assertIn('const val PREFS = "resolver_scan_settings"', TUNING)
        self.assertIn('const val WORKERS_KEY = "workers"', TUNING)
        self.assertIn('getSharedPreferences(ResolverScanTuning.PREFS, Context.MODE_PRIVATE)', EDIT)
        stop = body_of(EDIT, "override fun onStopTrackingTouch(")
        self.assertIn(".putString(ResolverScanTuning.WORKERS_KEY, workers.toString())", stop)
        # Read back when the page is built.
        self.assertIn("ResolverScanTuning.parseWorkers(\n                scanWorkersPrefs.getString(ResolverScanTuning.WORKERS_KEY, null)", EDIT)

    def test_workers_reach_the_engine_as_its_scan_parallelism(self):
        self.assertIn('const val PARALLELISM_KEY = MasterDnsTuning.MTU_PARALLELISM_KEY', TUNING)
        self.assertIn("put(PARALLELISM_KEY, parallelismFor(workers))", TUNING)
        # The engine's probe gets it in its TOML, from the service.
        self.assertIn("val overrides = ResolverScanTuning.scanOverrides(workers)", SERVICE_RUN)
        self.assertIn("scanOverrides = overrides,", SERVICE_RUN)

    def test_workers_reach_slipnet_as_its_phase_one_concurrency(self):
        self.assertIn("phase1Workers = ResolverScanTuning.slipnetPhase1For(workers)", SERVICE_RUN)
        self.assertIn("phase1Workers: Int = PHASE1_CONCURRENCY", body_of(SLIPNET, "fun scan("))
        self.assertIn("runPool(phase1) { pool ->", code_only(SLIPNET_SCAN))

    def test_phase_two_keeps_its_own_smaller_figure(self):
        self.assertIn("runPool(PHASE2_CONCURRENCY) { pool ->", code_only(SLIPNET_SCAN))

    def test_a_connect_keeps_its_own_parallelism_setting(self):
        # "Parallel MTU tests" is the connect's field; the scan's Workers never
        # touches the config that is saved.
        save = UI[UI.index("resolverSource = masterDnsResolverSource"):]
        self.assertNotIn("scanWorkers", save[:save.index("MasterDnsConfigs.upsert(")])

    def test_the_app_does_not_cap_workers_again(self):
        # The engine caps it at the list it is given (scan.go at the pinned
        # 74385bc: min(max(1, parallelism), total)); the app only sends the value.
        self.assertNotIn("coerceAtMost(s.list.size)", TUNING + SERVICE)
        self.assertNotIn("coerceAtMost(s.total)", TUNING + SERVICE)


# ---- item 2: the scan's verdict limits -------------------------------------

class Item2VerdictLimits(unittest.TestCase):
    def test_the_scan_uses_the_reference_scanners_three_limits(self):
        self.assertIn('"MTU_TEST_TIMEOUT_RESOLVERS" to "2.5"', TUNING)
        self.assertIn('"MIN_UPLOAD_MTU" to "40"', TUNING)
        self.assertIn('"MIN_DOWNLOAD_MTU" to "300"', TUNING)
        self.assertEqual(TUNING.count(' to "'), 3, "exactly three limits, nothing else")

    def test_nothing_else_is_overridden(self):
        for untouched in ("MTU_TEST_RETRIES_RESOLVERS", "MAX_UPLOAD_MTU", "MAX_DOWNLOAD_MTU",
                          "UPLOAD_PACKET_DUPLICATION_COUNT", "DOWNLOAD_PACKET_DUPLICATION_COUNT",
                          "UPLOAD_COMPRESSION_TYPE", "DOWNLOAD_COMPRESSION_TYPE"):
            self.assertNotIn(f'"{untouched}" to', TUNING, untouched)

    def test_the_overrides_are_written_once_and_last_in_the_scan_toml(self):
        self.assertIn("dropKeys(text, scanOverrides.keys)", BUILD)
        # 3.4.75: one merged pass strips the base of every key the app writes.
        self.assertIn("listOf(advanced, cottenBlock, scanBlock, logOverride).joinToString(", BUILD)
        self.assertIn("if (scanBlock.isNotEmpty()) {", BUILD)
        build = BUILD
        self.assertLess(build.index("append(advanced)"), build.index("append(scanBlock)"))
        self.assertLess(build.index("append(cottenBlock)"), build.index("append(scanBlock)"))

    def test_the_scan_override_keys_win_over_the_users_own_values(self):
        # The same key in the Advance block must not be defined a second time.
        self.assertIn("private fun dropKeys(text: String, keys: Set<String>): String", ENGINE)
        self.assertIn("name !in keys", body_of(ENGINE, "private fun dropKeys("))

    def test_only_the_editors_scan_passes_overrides(self):
        self.assertIn("scanOverrides = overrides,", SERVICE_RUN)
        # The refresh (still callable, never wired automatically since 3.4.75)
        # passes none.
        self.assertTrue(NO_REFRESH_WRAPPER, "the service grew an automatic refresh wrapper again")
        refresh_call = REFRESH[REFRESH.index("val outcome = scan("):REFRESH.index("val fresh = outcome.cacheLog")]
        self.assertNotIn("scanOverrides", refresh_call)
        # The connect's own call — the first one, in the function that starts
        # the engine — passes none.
        # 3.4.81: the config file is written inside attempt(), so the connect's
        # TOML is that function's buildConfigToml call.
        start_at = ENGINE.index('val configFile = File(runDir, "client_config.toml")')
        connect_call = ENGINE[start_at:start_at + 1200]
        connect_call = connect_call[:connect_call.index("logDir = ")]
        self.assertIn("startupMode = mode,", connect_call)
        self.assertNotIn("scanOverrides", connect_call, "a connect passes scanOverrides")

    def test_a_connect_toml_is_unchanged_when_no_overrides_are_passed(self):
        self.assertIn("scanOverrides: Map<String, String> = emptyMap(),", BUILD)
        self.assertIn("val scanBlock = if (scanOverrides.isEmpty()) \"\" else", BUILD)
        self.assertIn("if (keys.isEmpty()) return text", body_of(ENGINE, "private fun dropKeys("))

    def test_the_worker_value_travels_in_the_start_intent(self):
        self.assertIn("putExtra(EXTRA_WORKERS, workers)", SERVICE)
        self.assertIn("intent.getIntExtra(EXTRA_WORKERS, ResolverScanTuning.DEFAULT_WORKERS)", SERVICE_START)

    def test_the_kdoc_explains_why_the_scan_and_a_connect_differ(self):
        doc = ENGINE[ENGINE.index("internal fun buildConfigToml(") - 2600:ENGINE.index("internal fun buildConfigToml(")]
        self.assertIn("They no longer get the same *verdict limits*, and that is deliberate", doc)
        self.assertIn("A connect keeps the stricter limits, and so does the background cache", doc)
        self.assertNotIn("One builder, one behavior.", ENGINE)

    def test_the_limits_are_pinned_by_a_unit_test(self):
        for case in ("the_scan_overrides_carry_the_three_thresholds_and_the_workers_value",
                     "the_overrides_never_touch_retries_maximums_duplication_or_compression"):
            self.assertIn(f"fun {case}()", KTEST, case)


# ---- item 3: Save Scanned Resolver -----------------------------------------

class Item3SavedLists(unittest.TestCase):
    def test_the_button_is_not_the_pages_save(self):
        self.assertIn('createSettingsButton(Strings.t("Save Scanned Resolvers"))', EDIT)
        self.assertEqual(EDIT.count("reparent(resolverHost, saveScannedRow)"), 2)
        # It never stores the config.
        self.assertNotIn("MasterDnsConfigs.upsert(", SAVE_PROMPT)

    def test_it_saves_the_healthy_resolvers_under_a_name(self):
        self.assertIn("SavedResolverLists.saveNamed(this, name, healthy.joinToString(\"\\n\"))", SAVE_PROMPT)
        self.assertIn("val healthy = healthyForSave()", SAVE_PROMPT)
        self.assertIn("fun healthyForSave(): List<String>", EDIT)

    def test_an_empty_result_is_never_saved(self):
        self.assertIn("if (SlipNetSettings.resolverTokens(resolvers).isEmpty()) return null", body_of(SAVED, "fun saveNamed("))
        self.assertIn("if (healthy.isEmpty()) {", SAVE_PROMPT)

    def test_a_finished_scan_is_kept_as_the_one_last_scan(self):
        self.assertIn("SavedResolverLists.saveLastScan(this@MainActivity, s.healthy.joinToString(\"\\n\"))", RENDER_END)
        last = body_of(SAVED, "fun saveLastScan(")
        self.assertIn("all(context).filter { it.id != LAST_SCAN_ID }.toMutableList()", last)
        self.assertIn('const val LAST_SCAN_ID = "last-scan"', SAVED)

    def test_a_list_is_named_by_its_id_never_by_its_name(self):
        self.assertIn('const val SOURCE_PREFIX = "saved:"', SAVED)
        self.assertIn("val source: String get() = SOURCE_PREFIX + id", SAVED)
        self.assertIn("private fun newId(): String = java.util.UUID.randomUUID()", SAVED)

    def test_the_store_is_bounded(self):
        self.assertIn("const val MAX_NAMED = 50", SAVED)
        named = body_of(SAVED, "fun saveNamed(")
        self.assertIn("if (named.size >= MAX_NAMED) {", named)
        # The last scan is not counted and is never the one dropped.
        self.assertIn("entries.filter { it.id != LAST_SCAN_ID }", named)

    def test_saved_lists_appear_in_the_source_menu(self):
        self.assertIn("resolverSourceOrder = MasterDnsResolvers.sources(saved)", REBUILD_MENU)
        self.assertIn("builtInSources + saved.map { it.source }", RESOLVERS)
        # The built-ins stay first, in their order.
        self.assertIn("val builtInSources: List<String> = listOf(SOURCE_7629, SOURCE_4785, SOURCE_CUSTOM)", RESOLVERS)

    def test_a_saved_lists_own_name_is_its_label(self):
        self.assertIn("fun label(source: String, saved: List<SavedResolverLists.Entry> = emptyList()): String", RESOLVERS)

    def test_picking_a_saved_list_fills_the_box_with_it(self):
        self.assertIn("SavedResolverLists.find(this, masterDnsResolverSource) != null -> {", EDIT)
        self.assertIn("resolverEdit?.setText(MasterDnsResolvers.read(this, masterDnsResolverSource))", EDIT)

    def test_every_reader_on_the_connect_path_gets_a_saved_list(self):
        # Two readers: the engine (every DNS connect) and SlipNet's own start.
        # 3.4.75 removed the service's cache-refresh wrapper, and it was the
        # third caller — the service now hands the config to the engine and
        # reads no list of its own.
        self.assertIn("SavedResolverLists.resolversOf(context, source) ?: readBuiltIn(context, source)", RESOLVERS)
        readers = SVC + ENGINE + (APP / "SlipNetEngine.kt").read_text(encoding="utf-8")
        self.assertEqual(readers.count("MasterDnsResolvers.read("), 2)
        self.assertNotIn("MasterDnsResolvers.read(", SVC)

    def test_a_config_keeps_naming_its_saved_list_when_it_is_loaded_again(self):
        self.assertIn("SavedResolverLists.all(context),", body_of(CONFIGS, "fun list(context: Context)"))

    def test_a_deleted_list_leaves_the_config_its_own_text(self):
        self.assertIn("!source.isNullOrBlank() && isKnown(source, saved) -> source", RESOLVERS)
        # A saved list that no longer exists is not a known source.
        self.assertIn("saved.any { it.source == source }", body_of(RESOLVERS, "fun isKnown("))
        # So the config reads as Custom and keeps its own text.
        self.assertIn("!resolvers.isBlank() -> SOURCE_CUSTOM", body_of(RESOLVERS, "fun normalize("))


# ---- item 4: the scan as a foreground service -------------------------------

class Item4ForegroundService(unittest.TestCase):
    def test_the_service_is_declared_with_the_special_use_type(self):
        self.assertIn('android:name=".ResolverScanService"', MANIFEST)
        block = MANIFEST[MANIFEST.index('android:name=".ResolverScanService"'):MANIFEST.index('android:name=".MsnGuardTileService"')]
        self.assertIn('android:foregroundServiceType="specialUse"', block)
        self.assertIn('android:value="resolver_scan"', block)
        self.assertIn('android:exported="false"', block)

    def test_it_is_a_foreground_service_with_its_own_notification(self):
        self.assertIn("class ResolverScanService : Service()", SERVICE)
        self.assertIn("startForeground(", SERVICE)
        self.assertIn('private const val CHANNEL_ID = "resolver_scan"', SERVICE)
        self.assertIn('private const val NOTIFICATION_ID = 4102', SERVICE)
        # Not the VPN service's channel or id.
        self.assertNotIn('CHANNEL_ID = "vpn_service"', SERVICE)

    def test_the_notification_shows_progress_and_offers_stop(self):
        notice = body_of(SERVICE, "private fun buildNotification(")
        self.assertIn('Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)', notice)
        self.assertIn("setProgress(total.coerceAtLeast(1), done.coerceIn(0, total.coerceAtLeast(1)), false)", notice)
        self.assertIn('.addAction(', notice)
        self.assertIn('Strings.t("Stop")', notice)
        self.assertIn('.setOngoing(true)', notice)

    def test_stop_from_the_notification_reaches_the_worker(self):
        self.assertIn("ACTION_STOP -> session?.stopFlag?.set(true)", body_of(SERVICE, "override fun onStartCommand("))
        self.assertIn("apply { action = ACTION_STOP }", SERVICE)

    def test_the_scan_state_lives_in_the_service_not_the_page(self):
        self.assertIn("@Volatile var session: ResolverScanSession?", SERVICE)
        self.assertIn("class ResolverScanSession", SESSION)
        for name in ("list", "scanned", "healthy"):
            self.assertIn(f"@Volatile var {name}: List<String> = emptyList()", SESSION)
            head = SESSION[SESSION.index(f"@Volatile var {name}: List<String>"):]
            self.assertIn("private set", head[:head.index("\n\n")])
        for name in ("scanList", "scanScanned", "scanHealthy"):
            self.assertNotIn(f"var {name}: List<String>", EDIT)

    def test_leaving_the_page_does_not_stop_the_scan(self):
        for source in (SERVICE, START_SCAN, code_only(UI)):
            self.assertNotIn("masterDnsEditorPage !== mp", source)
        self.assertNotIn("page !== masterDnsEditorPage", SERVICE)

    def test_the_editor_reattaches_to_a_running_scan(self):
        self.assertIn("if (currentSession()?.running == true) renderScanState()", EDIT)
        self.assertIn("val scanReceiver = object : BroadcastReceiver()", EDIT)
        self.assertIn("IntentFilter(ResolverScanService.ACTION_EVENT)", EDIT)
        self.assertIn('sendBroadcast(Intent(ACTION_EVENT).setPackage(packageName))', SERVICE_RUN)

    def test_the_pages_receiver_is_released_with_the_page(self):
        self.assertIn("masterDnsEditorCleanup?.invoke()", UI)
        self.assertIn("masterDnsEditorCleanup = { unregisterReceiver(scanReceiver) }", EDIT)

    def test_the_service_is_not_restarted_after_a_process_death(self):
        self.assertIn("return START_NOT_STICKY", SERVICE)

    def test_one_scan_at_a_time(self):
        self.assertIn("session?.takeIf { it.running }?.stopFlag?.set(true)", SERVICE_START)

    def test_the_result_is_never_written_into_a_config_by_the_scan(self):
        for forbidden in ("MasterDnsConfigs.upsert(", "saveLockedProfileEdits("):
            self.assertNotIn(forbidden, SERVICE + START_SCAN + RENDER_END + SAVE_PROMPT, forbidden)


# ---- item 5: the locked page's duplicate buttons ----------------------------

class Item5LockedPageButtons(unittest.TestCase):
    def test_the_bottom_unlock_and_delete_buttons_are_gone(self):
        self.assertNotIn('lockedActionsHost.addView(createSettingsButton(Strings.t("Unlock"))', UI)
        self.assertNotIn('lockedActionsHost.addView(createSettingsButton(Strings.t("Delete"))', UI)
        self.assertNotIn("lockedActionsHost", UI)

    def test_unlock_is_still_on_the_page(self):
        row = UI[UI.index("val lockedIdentityRow = LinearLayout(this).apply {"):]
        row = row[:row.index("addView(label(\n                Strings.t(\"Its settings are hidden")]
        self.assertIn('label(Strings.t("Unlock"), 15f, primary, TypefaceStyle.MEDIUM)', row)
        self.assertIn("setOnClickListener { existing?.let { unlockSlipNetProfile(it) } }", row)

    def test_delete_is_still_on_the_dns_list_card_for_every_profile(self):
        # Built without a locked/unlocked condition, behind the same confirm.
        self.assertIn('masterDnsIconAction(R.drawable.ic_delete_24dp, Strings.t("Delete")) { confirmDeleteMasterDnsConfig(config) }', UI)


class Item6StringsAndVersion(unittest.TestCase):
    def test_the_new_strings_exist_in_every_locale(self):
        for key in NEW_KEYS:
            self.assertIn(f'"{key}" to Triple(', STRINGS, key)
            self.assertIn(f'"{key}" to "', RUSSIAN, key)

    def test_the_string_catalogues_are_the_same_size(self):
        # 3.4.64 added five keys to each catalogue (1145 -> 1150); 3.4.67 added
        # the seven MASQUE SNI keys (1150 -> 1157), and 3.4.70 the third SNI
        # verdict's words (1159 -> 1162).
        self.assertEqual(STRINGS.count(" to Triple("), 1165)
        russian_rows = [l for l in RUSSIAN.splitlines() if re.match(r'^        ".*" to "', l)]
        self.assertEqual(len(russian_rows), 1165)

    def test_version(self):
        self.assertIn("versionCode = 597", GRADLE)
        self.assertIn('versionName = "3.4.89"', GRADLE)


if __name__ == "__main__":
    unittest.main()
