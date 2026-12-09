"""3.4.61: locked-profile editing, Device ID, the Scan button, and the two
resolver-list guarantees (first connect keeps scanning; Fast connect refreshes).

Each requirement is pinned on the source it lives in, so a later change that
quietly re-hides a row, drops the scan, or leaves the cache to rot fails here
before it reaches CI.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
SVC = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
# 3.4.64: the resolver scan runs in its own foreground service.
SCAN_SERVICE = (APP / "ResolverScanService.kt").read_text(encoding="utf-8")
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
SCANNER = (APP / "EngineScanner.kt").read_text(encoding="utf-8")
LOCK = (APP / "SlipNetLock.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
TUNING = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text(encoding="utf-8")


def code_only(text):
    """Source without comments, so a pin reads CODE, not prose."""
    import re
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))


def body_of(text, signature):
    """Brace-balanced body of the function starting at [signature].

    The parameter list may itself contain braces (default lambdas such as
    `cancelled: () -> Boolean = { false }`), so the opening brace is found after
    the matching close paren, not after the signature.
    """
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


EDIT = body_of(UI, "private fun editMasterDnsConfig(")
LOCKED_SAVE = body_of(UI, "private fun saveLockedProfileEdits(")


class Item1LockedView(unittest.TestCase):
    def setUp(self):
        self.locked = EDIT[EDIT.index("val applyLockedRows: () -> Unit = {"):EDIT.index("applyBasicRows = rows@{")]

    def test_the_five_identity_rows_are_not_on_the_locked_page(self):
        for row in ('rowViews["remark"]', 'rowViews["domain"]', 'rowViews["key"]',
                    "engineRow", "legacyHost", 'rowViews["mtuParallel"]'):
            if row == 'rowViews["mtuParallel"]':
                # Parallel MTU is explicitly editable — it must be present.
                self.assertIn("reparent(basicBody, rowViews[\"mtuParallel\"])", self.locked)
                continue
            self.assertNotIn(f"reparent(basicBody, {row})", self.locked, row)
        self.assertNotIn('reparent(basicBody, rowViews["remark"])', self.locked)
        self.assertNotIn('reparent(basicBody, rowViews["domain"])', self.locked)
        self.assertNotIn("reparent(basicBody, engineRow)", self.locked)
        self.assertNotIn("reparent(basicBody, legacyHost)", self.locked)

    def test_one_locked_row_replaces_them_and_carries_its_own_unlock(self):
        self.assertIn("val lockedIdentityRow", EDIT)
        row = EDIT[EDIT.index("val lockedIdentityRow"):EDIT.index("val hiddenResolversRow")]
        self.assertIn('Strings.t("Locked Profile")', row)
        self.assertIn('Strings.t("Unlock")', row)
        self.assertIn("unlockSlipNetProfile(it)", row)
        self.assertIn("basicBody.addView(lockedIdentityRow)", self.locked)

    def test_fast_parallel_mtu_and_advance_are_editable_while_locked(self):
        self.assertIn('reparent(basicBody, rowViews["mtuParallel"])', self.locked)
        self.assertIn("reparent(basicBody, mtuCaptionRow)", self.locked)
        self.assertIn("reparent(basicBody, fastRow)", self.locked)
        # Advance tab: always built, never skipped for a locked page.
        self.assertIn("addView(basicTab", EDIT)
        self.assertNotIn("A locked profile has one body and no tabs", EDIT)
        chunk = EDIT[EDIT.index("fun buildAdvanceChunk()"):EDIT.index("ensureAdvanceBuilt = {")]
        self.assertNotIn("if (lockedView) return", chunk)

    def test_the_resolver_group_follows_resolversHidden(self):
        self.assertIn("if (existing?.resolversHidden == true)", self.locked)
        self.assertIn("basicBody.addView(hiddenResolversRow)", self.locked)
        for row in ("resolverSourceRow", 'rowViews["resolvers"]', "importResolversRow", "scanResolversRow"):
            self.assertIn(f"reparent(resolverHost, {row})", self.locked, row)

    def test_save_exists_and_takes_what_the_page_can_change(self):
        self.assertIn("if (lockedView)", EDIT)  # header Save
        self.assertIn("if (lockedView) saveLockedProfileEdits(existing) else saveMasterDnsConfig(existing)", UI)
        for written in ("fastMode = masterDnsFastValue", "advanced = MasterDnsEngine.filterReserved(advanced)",
                        "resolvers = if (keepHidden) existing.resolvers else boxResolvers",
                        "resolverSource = masterDnsResolverSource",
                        "resolversHidden = existing.resolversHidden && boxResolvers.isBlank()"):
            self.assertIn(written, LOCKED_SAVE, written)

    def test_save_never_writes_the_hidden_identity_or_the_lock(self):
        # A copy() that named any of these would let the page rewrite identity.
        for forbidden in ("remark =", "domain =", "method =", "engine =", "key =",
                          "isLocked =", "lockPasswordHash =", "expirationDate =",
                          "boundDeviceId =", "allowSharing =", "hiddenResolvers ="):
            self.assertNotIn(forbidden, LOCKED_SAVE, forbidden)
        self.assertIn("existing.copy(", LOCKED_SAVE)
        self.assertNotIn("MasterDnsConfigs.putKey(", LOCKED_SAVE)

    def test_the_header_facts_stay(self):
        header = EDIT[EDIT.index("if (lockedView && existing != null) {"):EDIT.index("var applyBasicRows")]
        for fact in ("engineLabel(existing)", "Re-sharing", "Expires %s", "locked to another device"):
            self.assertTrue(any(fact in header for _ in [0]), fact)


class Item2DeviceId(unittest.TestCase):
    def setUp(self):
        self.settings = body_of(UI, "private fun openSettingsScreen(")

    def test_the_row_shows_the_same_value_the_device_lock_checks(self):
        self.assertIn('navRow(Strings.t("Device ID"), deviceId', self.settings)
        self.assertIn("val deviceId = SlipNetLock.deviceId(this)", self.settings)
        # No second source: the raw ANDROID_ID must not be read in the UI.
        self.assertNotIn("Settings.Secure.ANDROID_ID", UI)
        self.assertIn("fun deviceId(context: Context): String", LOCK)

    def test_tapping_copies_it(self):
        self.assertIn("setPrimaryClip(ClipData.newPlainText(\"Device ID\", deviceId))", self.settings)
        self.assertIn('Strings.t("Copied to clipboard")', self.settings)
        self.assertIn('"Copied to clipboard" to Triple(', STRINGS)
        self.assertIn('"Copied to clipboard" to "', RUSSIAN)


class Item3ScanButton(unittest.TestCase):
    def test_the_button_sits_in_the_resolver_group(self):
        self.assertIn('createSettingsButton(Strings.t("Scan resolvers"))', EDIT)
        self.assertIn("reparent(resolverHost, scanResolversRow)", EDIT)

    def test_it_scans_the_selected_source_not_a_new_list(self):
        self.assertIn("masterDnsResolverSource == MasterDnsResolvers.SOURCE_CUSTOM", EDIT)
        self.assertIn("MasterDnsResolvers.read(this, masterDnsResolverSource)", EDIT)

    def test_the_progress_line_is_on_the_page(self):
        # A status label nobody parented reports nothing.
        self.assertEqual(EDIT.count("reparent(resolverHost, scanStatus)"), 2)

    def test_progress_and_result_are_reported(self):
        # 3.4.64: both probes print the one progress line, with the healthy
        # count, and announce through the one ending.
        # 3.4.64: the one progress line takes (done, total, healthy); the
        # ending paints from the scan service's session.
        progress = body_of(UI, "fun progressLine(")
        self.assertIn('Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)', progress)
        ended = body_of(UI, "fun renderScanEnd(")
        self.assertIn('Strings.tf("%d healthy resolvers found", s.healthy.size)', ended)

    def test_healthy_resolvers_land_in_the_box_as_custom(self):
        writer = body_of(UI, "fun writeHealthyIntoBox(")
        self.assertIn('resolverEdit?.setText(healthy.joinToString("\\n"))', writer)
        self.assertIn("masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM", writer)

    def test_off_the_ui_thread_and_cancellable(self):
        # 3.4.64: the scan runs on the scan service's own worker thread and
        # is cancelled only through the session's stop flag — leaving the
        # page no longer cancels it.
        self.assertIn('}, "resolver-scan").start()', SCAN_SERVICE)
        self.assertIn("cancelled = { s.stopFlag.get() }", SCAN_SERVICE)
        self.assertNotIn("masterDnsEditorPage !== mp", SCAN_SERVICE)

    def test_one_prober_the_engines_own(self):
        # The probe is --scan-only, not a hand-rolled UDP query.
        self.assertIn('"--scan-only"', SCANNER)
        self.assertIn("MasterDnsEngine.writeScanTree(", SCANNER)
        self.assertIn("fun buildConfigToml(", ENGINE)
        for bogus in ("DatagramSocket", "DatagramPacket", "8.8.8.8"):
            self.assertNotIn(bogus, SCANNER, bogus)
        # Its meaning is the tuning base's: 1.5s, 3 tries. The parallelism
        # comes from the Workers setting, so the base's own figure (32 since
        # 3.4.73, WhiteDNS parity) is what a scan overrides.
        self.assertIn("MTU_TEST_TIMEOUT_RESOLVERS = 1.5", TUNING)
        self.assertIn("MTU_TEST_RETRIES_RESOLVERS = 3", TUNING)

    def test_slipnet_gets_slipnets_own_scan_never_the_mtu_probe(self):
        # 3.4.64 reversed 3.4.61's hide: the button now works for the eight
        # SlipNet modes, with SlipNet's own two-phase scan. What must NEVER
        # happen is that path reaching the engine's --scan-only / MTU probe:
        # its verdict answers a different question than a DNS tunnel asks.
        self.assertNotIn(
            "if (MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) return@createSettingsButton", EDIT)
        # 3.4.64: the engine probe lives in the scan service, behind the
        # engine lock; the SlipNet branch is taken before it.
        self.assertIn("val isSlipNet = MasterDnsConfigs.isSlipNet(config.engine)", SCAN_SERVICE)
        self.assertIn("if (isSlipNet) {", SCAN_SERVICE)
        service_scan = body_of(SCAN_SERVICE, "private fun startScan(intent: Intent)")
        self.assertLess(service_scan.index("SlipNetResolverScan.scan("), service_scan.index("EngineScanner.tryAcquire()"))
        self.assertIn("if (!EngineScanner.tryAcquire())", service_scan)
        # The editor itself runs neither probe: it only starts the service.
        self.assertNotIn("EngineScanner.scan(", code_only(UI))
        self.assertNotIn("SlipNetResolverScan.scan(", code_only(UI))


class Item4FirstConnect(unittest.TestCase):
    def test_the_whole_list_reaches_the_engine(self):
        self.assertIn('val resolversFile = File(runDir, "client_resolvers.txt").apply { writeText(resolvers) }', ENGINE)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENGINE)
        self.assertIn("config.resolvers.takeIf { it.isNotBlank() }", ENGINE)

    def test_the_app_never_stops_the_session_to_scan(self):
        # 3.4.75 removed the automatic cache refresh, so nothing can stop a live
        # session to scan: the only scan left is the editor's button, and that
        # one runs in its own process under its own runtime tree.
        self.assertNotIn("startResolverCacheRefresh", SVC)
        self.assertIn('scratch = File(root, "scan-refresh")', SCANNER)

    def test_scan_completion_is_read_from_the_engine_not_assumed(self):
        self.assertIn('"complete" -> ScanLine(', SCANNER)
        self.assertIn('fields["total"]', SCANNER)
        self.assertIn('event=complete total=', SCANNER)  # documented contract
        # Every engine line (including that complete line) reaches the app log.
        # 3.4.81: the reader moved into attempt(), one indent deeper.
        self.assertIn("forEachLine { line ->\n                        record(line)", ENGINE)


class Item5FastBoot(unittest.TestCase):
    """3.4.76: the boot mode is chosen from the cache again (3.4.75 pinned it to
    a full scan). There is no background refresh any more; [EngineScanner.refreshCache]
    survives as callable code and must still replace the cache, not append to it."""

    def test_no_automatic_refresh_is_wired(self):
        self.assertNotIn("startResolverCacheRefresh", SVC)

    def test_the_boot_mode_reads_the_cache_freshness(self):
        # 3.4.81: the freshness no longer picks the FIRST mode — the roster does —
        # but it still decides whether a stalled sweep may fall back to the log,
        # so the check and its window stay pinned.
        self.assertIn("val freshCache = hasFreshResolverCache(root)", ENGINE)
        self.assertIn("if (!freshCache) {", ENGINE)
        self.assertIn("internal fun hasFreshResolverCache(configRoot: File): Boolean", ENGINE)
        self.assertIn("RESOLVER_CACHE_FRESH_MS", ENGINE)

    def test_it_replaces_the_cache_with_the_scans_own_file(self):
        fn = body_of(SCANNER, "fun refreshCache(")
        self.assertIn("val fresh = outcome.cacheLog", fn)
        self.assertIn("if (!outcome.completed || fresh == null || fresh.length() == 0L)", fn)
        self.assertIn("resolver_cache_${System.currentTimeMillis() / 1000}.log", fn)
        self.assertIn("startsWith(\"resolver_cache_\") && name.endsWith(\".log\")", fn)
        self.assertIn("runCatching { it.delete() }", fn)

    def test_a_failed_or_cancelled_scan_keeps_the_old_cache(self):
        fn = body_of(SCANNER, "fun refreshCache(")
        # The bail-out comes before anything touches the logs directory.
        self.assertLess(fn.index("if (!outcome.completed"), fn.index("val logs = MasterDnsEngine.logsDir"))
        self.assertIn("return false", fn)

    def test_refresh_is_not_a_second_prober(self):
        # Same scan() entry point as the button; only the log label differs.
        fn = body_of(SCANNER, "fun refreshCache(")
        self.assertIn("logLabel = REFRESH_LOG_LABEL", fn)
        self.assertLess(fn.index("val outcome = scan("), fn.index("logLabel = REFRESH_LOG_LABEL"))


class Version(unittest.TestCase):
    def test_version(self):
        self.assertIn("versionCode = 589", GRADLE)
        self.assertIn('versionName = "3.4.81"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
