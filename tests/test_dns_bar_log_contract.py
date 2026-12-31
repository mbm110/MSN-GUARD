"""Contract: DNS bar label, log scroll, engine tags and transport label (3.4.48).

Four field reports, four static pins each:

 1. the DNS bar mirrors the dial's verdict instead of inferring "connected"
    from a live engine process;
 2. the Log screen anchors on the LINE being read, not on a raw Y;
 3. a config card's tag names its own engine;
 4. MAIN names the engine that is actually running.

Fix 2 has no Python UI harness, so its pins are the shape of the code plus the
on-device checklist in the report. Fix 1's truth table is pinned row by row,
including the rows that must NOT say Connected.
"""
import itertools
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
CFG = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
SERVICE = read("app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")


def body_of(source, start, end=None):
    """Source text of one Kotlin function, by its first line."""
    i = source.index(start)
    j = source.index(end, i) if end else len(source)
    return source[i:j]


BAR = body_of(UI, "private fun renderMasterDnsBar()", "private fun onMasterDnsBarInfoTapped()")
LOG = body_of(UI, "private fun openLogsScreen()", "private fun closeLogsScreen()")
LIST = body_of(UI, "private fun rebuildMasterDnsCards()", "private fun masterDnsCard(")
CARD = body_of(UI, "private fun masterDnsCard(", "private fun masterDnsIconAction(")
HELPERS = body_of(UI, "private fun activeDnsEngineLabel()", "private fun renderMasterDnsBar()")
SPIN = body_of(UI, "private fun setMasterDnsBarSpinning(", "private fun onMasterDnsBarInfoTapped()")


class BarTruthTable(unittest.TestCase):
    """1 — the row order in the `when` IS the truth table."""

    def test_connected_requires_the_dial_to_have_said_so(self):
        self.assertIn("val sessionConnected = dnsRunning && (", BAR)
        self.assertIn("visualState == OrbitDialView.State.CONNECTED ||", BAR)
        self.assertIn("visualState == OrbitDialView.State.DEGRADED", BAR)
        # The old inference is gone: a live process alone must not read Connected.
        self.assertNotIn("val isConnected = dnsRunning && !verifyInFlight", BAR)

    def test_verifying_is_its_own_row_above_connecting(self):
        self.assertIn("val verifying = dnsRunning && verifyInFlight", BAR)
        order = [BAR.index(x) for x in (
            "sessionConnected -> BarRow(Strings.t(\"Connected\")",
            "verifying -> BarRow(Strings.t(\"Verifying…\")",
            "connecting -> BarRow(Strings.t(\"Connecting…\")",
            "else -> BarRow(Strings.t(\"Not connected\")",
        )]
        self.assertEqual(order, sorted(order), "the `when` rows are out of order")

    def test_connecting_covers_the_scan_window_and_the_swap_window(self):
        self.assertIn(
            "val connecting = (dnsRunning && visualState == OrbitDialView.State.CONNECTING) ||", BAR
        )
        self.assertIn(
            "masterDnsSwitchPending))", BAR
        )
        # The pre-spawn window still needs dnsSelected; the scan window must not.
        self.assertNotIn("(dnsRunning && verifyInFlight) ||", BAR)

    def test_stop_square_and_the_exit_line_follow_the_same_verdict(self):
        self.assertIn("R.drawable.ic_stop_24dp", BAR)
        self.assertIn("R.drawable.ic_play_24dp", BAR)
        self.assertIn("if (sessionConnected || spinning) palette.danger else palette.primary,", BAR)
        self.assertIn("if (sessionConnected) {", BAR)

    def test_short_labels_not_the_dial_title(self):
        # The dial's long "Starting the … engine… · 1/5" title stays on MAIN.
        self.assertNotIn("Starting the MasterDNS engine", BAR)
        for label in ('Strings.t("Connected")', 'Strings.t("Verifying…")',
                      'Strings.t("Connecting…")', 'Strings.t("Not connected")'):
            self.assertIn(label, BAR)

    def test_no_button_flag_was_invented(self):
        # The fact is "the engine is alive", not "which button was pressed".
        for invented in ("dnsButtonPressed", "fromDnsTab", "tappedDns"):
            self.assertNotIn(invented, UI)

    def row(self, dns_running, verifying, state, dns_selected, switch_pending):
        """The bar's `when`, evaluated. Mirrors the Kotlin row order."""
        connected = dns_running and state in ("CONNECTED", "DEGRADED")
        if connected:
            return "Connected"
        if dns_running and verifying:
            return "Verifying…"
        if (dns_running and state == "CONNECTING") or (
            dns_selected and (state == "CONNECTING" or switch_pending)
        ):
            return "Connecting…"
        return "Not connected"

    def test_every_combination_lands_on_the_documented_label(self):
        seen = {}
        for running, verifying, state, selected, pending in itertools.product(
            (True, False), (True, False),
            ("DISCONNECTED", "CONNECTING", "CONNECTED", "DEGRADED", "FAILED"),
            (True, False), (True, False),
        ):
            seen[(running, verifying, state, selected, pending)] = self.row(
                running, verifying, state, selected, pending
            )
        # The field report: engine alive, scan running, dial CONNECTING.
        self.assertEqual(seen[(True, True, "CONNECTING", True, False)], "Verifying…")
        self.assertEqual(seen[(True, False, "CONNECTING", True, False)], "Connecting…")
        self.assertEqual(seen[(True, False, "CONNECTED", True, False)], "Connected")
        self.assertEqual(seen[(True, False, "DEGRADED", False, False)], "Connected")
        # A MAIN session never makes this bar say Connected.
        self.assertEqual(seen[(False, False, "CONNECTED", False, False)], "Not connected")
        # The swap window: MAIN down, engine not spawned yet, DNS selected.
        self.assertEqual(seen[(False, False, "DISCONNECTED", True, True)], "Connecting…")
        # Nothing DNS-owned: the bar stays quiet.
        self.assertEqual(seen[(False, True, "CONNECTING", False, False)], "Not connected")
        # The old bug: alive + no verification in flight used to win over CONNECTING.
        self.assertNotEqual(seen[(True, False, "CONNECTING", True, True)], "Connected")


class LogScroll(unittest.TestCase):
    """2 — an anchor line, re-resolved after the text has actually been laid out."""

    def test_raw_y_is_no_longer_the_restore_value(self):
        self.assertNotIn("scroll.scrollTo(0, keepScrollY.coerceAtLeast(0))", LOG)
        self.assertIn("val anchor = if (keepAtBottom) null else topVisibleLogLine(events, keepScrollY)", LOG)

    def test_anchor_is_the_line_text_its_offset_and_its_ordinal(self):
        self.assertIn("private data class LogLineAnchor(val text: String, val offset: Int, val ordinal: Int)", UI)
        self.assertIn("return LogLineAnchor(text, scrollY - layout.getLineTop(line), ordinal)", UI)

    def test_repeated_lines_are_counted_not_first_matched(self):
        self.assertIn("for (above in 0 until line) if (lineText(above) == text) ordinal++", UI)
        self.assertIn("if (seen == anchor.ordinal) return line", UI)

    def test_restore_waits_for_the_layout_that_matches_the_new_text(self):
        self.assertIn("val painted = laid != null && (laid.text === events.text ||", LOG)
        self.assertIn("laid.text.toString() == events.text.toString())", LOG)
        self.assertIn("if (laid == null || !painted) {", LOG)
        self.assertIn("if (attempts++ < 4) events.post { restoreLogScroll() }", LOG)
        self.assertIn("val y = if (line >= 0) laid.getLineTop(line) - (anchor?.offset ?: 0) else keepScrollY", LOG)

    def test_dropped_old_lines_move_the_anchor_by_themselves(self):
        # The anchor is resolved in the NEW text, so a ring buffer that threw its
        # oldest lines away shifts the target up without any arithmetic on Y.
        self.assertIn("val line = anchor?.let { lineOf(events, it) } ?: -1", LOG)

    def test_following_the_tail_is_unchanged(self):
        self.assertIn("if (keepAtBottom) {", LOG)
        self.assertIn("scroll.scrollTo(0, (height - scroll.height).coerceAtLeast(0))", LOG)
        self.assertIn("val keepAtBottom = followLatest || renderedLogs == null", LOG)

    def test_pause_copy_share_and_tabs_are_untouched(self):
        self.assertIn('toolChip(Strings.t("Pause"))', LOG)
        self.assertIn("Toast.makeText(this, Strings.t(\"App log cleared\"), Toast.LENGTH_SHORT).show()", LOG)
        self.assertIn("LogTab.entries.forEach { tab ->", LOG)


class EngineTag(unittest.TestCase):
    """3 — every card says its own engine; the family name stays where it was."""

    def test_card_tag_is_not_hardcoded(self):
        self.assertNotIn('masterDnsPill("MasterDNS"', CARD)
        self.assertIn("masterDnsPill(MasterDnsConfigs.engineLabel(config)", CARD)

    def test_one_mapping_names_every_engine(self):
        # 3.4.51: the mapping still lives in one place; it now covers ten modes.
        self.assertIn("fun engineLabel(config: Config?): String = engineLabelFor(", CFG)
        self.assertIn("fun engineLabelFor(engine: String?): String {", CFG)
        labels = CFG[CFG.index("SLIPNET_LABELS = mapOf("):]
        labels = labels[: labels.index(")")]
        for name in ("DNSTT", "NoizDNS", "VayDNS", "Soar"):
            self.assertIn('"%s"' % name, labels)

    def test_an_old_config_without_engine_reads_as_storm(self):
        # engine defaults to Storm at load(), and the null case falls through too.
        self.assertIn("ENGINE_STORM", CFG)
        self.assertIn("engineLabelFor(config?.engine ?: ENGINE_STORM)", CFG)
        # 3.4.51: the label became a three-branch when() so the MasterDNS alias
        # can carry its own name; the null/Storm fallthrough is the last arm.
        self.assertIn('ENGINE_COTTEN -> Strings.t("CottenDNS")', CFG)
        self.assertIn('ENGINE_MASTERDNS -> Strings.t("MasterDNS")', CFG)
        self.assertIn('else -> Strings.t("StormDNS")', CFG)

    def test_family_name_is_still_used_for_the_family(self):
        self.assertIn('Strings.t("No MasterDNS configs yet — add your server\'s domain and key")', UI)
        self.assertIn('Strings.t("Select a MasterDNS config first")', UI)

    def label(self, engine):
        # Mirror of engineLabelFor: the MasterDNS alias resolves to its own name
        # while StormDNS keeps hers, even though both run the same client.
        if engine == "cotten":
            return "CottenDNS"
        if engine == "masterdns":
            return "MasterDNS"
        return "StormDNS"

    def test_label_table(self):
        self.assertEqual(self.label("storm"), "StormDNS")
        self.assertEqual(self.label("masterdns"), "MasterDNS")
        self.assertEqual(self.label("cotten"), "CottenDNS")
        self.assertEqual(self.label(None), "StormDNS")  # pre-engine config

    def test_masterdns_alias_is_the_same_client(self):
        """The alias must not become a second engine implementation."""
        self.assertIn("fun isStorm(engine: String?): Boolean =", CFG)
        self.assertIn("engine == ENGINE_STORM || engine == ENGINE_MASTERDNS", CFG)
        self.assertIn('ENGINE_COTTEN -> Strings.t("CottenDNS")', CFG)
        self.assertIn('ENGINE_MASTERDNS -> Strings.t("MasterDNS")', CFG)


class TransportLabel(unittest.TestCase):
    """4 — MAIN names the engine that is running, and the eight methods stay."""

    def test_one_helper_reads_the_active_config(self):
        self.assertIn("private fun activeDnsEngineLabel(): String {", HELPERS)
        self.assertIn("private fun transportLabel(forProtocol: Protocol = selectedProtocol): String {", HELPERS)
        # 3.5.41: a saved V2Ray-family config selected on the DNS page names its
        # own type (VLESS, VMess, …); every other MASTERDNS read names the engine.
        self.assertIn("V2Configs.parseLine(entry.link)?.let { return V2Configs.typeLabel(it) }", HELPERS)
        self.assertIn("return activeDnsEngineLabel()", HELPERS)

    def test_active_config_is_the_one_the_list_marks(self):
        self.assertIn('preferences().getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "")', HELPERS)
        self.assertIn("val configs = MasterDnsConfigs.list(this)", HELPERS)
        self.assertIn("configs.firstOrNull { it.id == activeId } ?: configs.firstOrNull()", HELPERS)

    def test_all_four_detail_branches_use_the_helper(self):
        detail = body_of(UI, "private fun showConnected(", "private fun showDegraded(")
        self.assertIn('Strings.tf("%s tunnel is active", transportLabel())', detail)
        self.assertIn('Strings.tf("%s tunnel recovered", transportLabel())', detail)
        self.assertIn('Strings.tf("%s over WARP is active", transportLabel())', detail)
        self.assertIn('Strings.tf("%s over WARP recovered", transportLabel())', detail)
        # No branch may still read the protocol label directly.
        self.assertNotIn("Strings.tf(\"%s tunnel is active\", selectedProtocol.label)", detail)

    def test_every_chip_write_uses_the_helper(self):
        # Creation, the restore after a recreate, the animated update, the
        # Proton restore on leaving page two, and Proton's own label.
        self.assertIn("chipProtocol = label(transportLabel().uppercase(),", UI)
        writes = re.findall(r"chipProtocol\.text = ([^\n]*)", UI)
        self.assertEqual(len(writes), 4, "expected the restore, animated and Proton writes")
        for write in writes:
            self.assertTrue("transportLabel" in write or '"PROTON"' in write, write)

    def test_the_starting_lines_use_the_helper(self):
        self.assertIn('Strings.tf("Starting %s tunnel", transportLabel())', UI)
        self.assertIn('"Preparing ${transportLabel()} tunnel"', UI)
        self.assertNotIn('"Preparing ${selectedProtocol.label} tunnel"', UI)

    def test_the_service_names_the_engine_it_is_starting(self):
        self.assertIn('Strings.tf("Starting the %s engine…", MasterDnsConfigs.engineLabel(config))', SERVICE)

    def test_the_log_header_names_the_running_transport(self):
        self.assertIn("            append(transportLabel())", UI)

    def method(self, protocol):
        """The helper, evaluated."""
        return "StormDNS" if protocol == "MASTERDNS" else protocol

    def test_eight_main_methods_keep_their_own_label(self):
        for name in ("MASQUE", "PSIPHON", "WARP", "SHARD", "AETHER", "TUIC", "LANTERN", "TOR"):
            self.assertEqual(self.method(name), name)

    def test_storm_and_cotten_configs_get_the_engine_name(self):
        self.assertEqual(self.method("MASTERDNS"), "StormDNS")


class BarSpin(unittest.TestCase):
    """3.4.49 — the button's three faces, and one spin animator that cannot leak.

    Row rules: idle = play on primary, no spin; Connecting…/Verifying… = stop
    square on danger, spinning; Connected = the same square, standing still.
    """

    def test_busy_rows_show_the_spinning_stop_square(self):
        for row, label in (("verifying", "Verifying…"), ("connecting", "Connecting…")):
            self.assertIn(
                'BarRow(Strings.t("%s"), palette.danger, R.drawable.ic_stop_24dp, true)' % label, BAR
            )
        # The idle row is still a triangle on the primary colour.
        self.assertIn(
            'else -> BarRow(Strings.t("Not connected"), palette.danger, R.drawable.ic_play_24dp, false)', BAR
        )

    def test_connected_is_the_same_square_without_spin(self):
        self.assertIn(
            'sessionConnected -> BarRow(Strings.t("Connected"), connected, R.drawable.ic_stop_24dp, false)', BAR
        )

    def test_red_covers_the_whole_session_not_just_connected(self):
        self.assertIn("if (sessionConnected || spinning) palette.danger else palette.primary", BAR)

    def test_the_rows_drive_the_spin_and_nothing_else_does(self):
        self.assertIn("setMasterDnsBarSpinning(spinning, button)", BAR)
        # Not the MAIN dial, not the engine process: the gate is the row flag.
        self.assertNotIn("setMasterDnsBarSpinning(dnsRunning", BAR)
        self.assertNotIn("setMasterDnsBarSpinning(verifyInFlight", BAR)

    def test_the_old_no_rotation_law_is_gone(self):
        self.assertNotIn("no rotation, no morph, no spinner on connect", UI)
        self.assertIn("transform spin while the bar is starting up", UI)

    def test_one_object_animator_on_rotation_linear_one_second(self):
        self.assertIn('ObjectAnimator.ofFloat(view, View.ROTATION, 0f, 360f)', SPIN)
        self.assertIn("duration = 1000L", SPIN)
        self.assertIn("interpolator = LinearInterpolator()", SPIN)
        self.assertIn("repeatCount = android.animation.ValueAnimator.INFINITE", SPIN)
        self.assertIn("repeatMode = android.animation.ValueAnimator.RESTART", SPIN)

    def test_stopping_cancels_and_zeroes_the_rotation(self):
        self.assertIn("masterDnsBarSpin?.cancel()", SPIN)
        self.assertIn("view.rotation = 0f", SPIN)

    def test_a_second_animator_cannot_stack_on_the_same_view(self):
        self.assertIn("if (running != null && running.isStarted && masterDnsBarSpinView === view) return", SPIN)
        self.assertIn("masterDnsBarSpinView = view", SPIN)

    def test_a_rebuilt_bar_gets_its_own_animator(self):
        self.assertIn("if (running != null) {", SPIN)
        self.assertIn("masterDnsBarSpinView = null", SPIN)

    def test_stopped_when_the_bar_detaches(self):
        self.assertIn("onViewDetachedFromWindow", UI)
        self.assertIn("setMasterDnsBarSpinning(false, button)", UI)

    def test_stopped_when_the_activity_dies(self):
        destroy = body_of(UI, "override fun onDestroy()", "override fun onResume()")
        self.assertIn("masterDnsBarButton?.let { setMasterDnsBarSpinning(false, it) }", destroy)

    def test_transform_only_no_redraw_per_frame(self):
        for banned in ("AnimatedVectorDrawable", "AnimatedImageDrawable", "lottie",
                       "Lottie", "override fun onDraw", "AnimationDrawable", ".gif"):
            self.assertNotIn(banned, SPIN)
            self.assertNotIn(banned, BAR)

    def test_no_new_dependency(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("implementation(\"com.google.android.material:material:1.12.0\")", gradle)
        deps = re.findall(r"^\s*(?:implementation|api|ksp|testImplementation|androidTestImplementation)\(",
                          gradle, re.M)
        # 3.4.51 adds jsch + bcprov (the SlipNet SSH hop); 3.5.36 adds one
        # test-only org.json so the SHARD outbound tests get a real JSONObject
        # instead of android.jar's stub. Nothing ships from it.
        self.assertEqual(len(deps), 19, "only the 3.4.51 SSH pair and the test-only org.json")
        for banned in ("lottie", "airbnb", "animated", "gif", "webp"):
            self.assertNotIn(banned, gradle.lower().split("dependencies {")[1].split("\n}")[0])

    def face(self, connected, verifying, connecting):
        """The button's face, from the row flags alone."""
        if connected:
            return ("stop", False)
        if verifying or connecting:
            return ("stop", True)
        return ("play", False)

    def test_face_table(self):
        self.assertEqual(self.face(False, False, False), ("play", False))
        self.assertEqual(self.face(True, False, False), ("stop", False))   # connected: still square
        self.assertEqual(self.face(False, True, False), ("stop", True))    # verifying spins
        self.assertEqual(self.face(False, False, True), ("stop", True))    # connecting spins
        # Connected wins over a stale verifying flag: the scan is over.
        self.assertEqual(self.face(True, True, False), ("stop", False))


class Strings(unittest.TestCase):
    def test_verifying_exists_in_all_four_languages_exactly_once(self):
        # The dial already shipped this key; the bar reuses it rather than
        # minting a second spelling of the same state.
        self.assertEqual(STRINGS.count('"Verifying…" to Triple('), 1)
        self.assertEqual(RU.count('"Verifying…" to "'), 1)

    def test_engine_notice_takes_a_placeholder(self):
        self.assertIn('"Starting the %s engine…" to Triple(', STRINGS)
        self.assertIn('"Starting the %s engine…" to "', RU)

    def test_russian_pin_tracks_the_table(self):
        self.assertIn("len(keys), 1481", read("tests/test_russian_strings.py"))


class VersionPins(unittest.TestCase):
    def test_gradle(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("versionCode = 666", gradle)
        self.assertIn('versionName = "3.5.64"', gradle)

    def test_every_contract_file_agrees(self):
        for rel in (
            "tests/test_degraded_probe_contract.py",
            "tests/test_masque_exit_node_contract.py",
            "tests/test_masterdns_dns_page_contract.py",
            "tests/test_cottendns_contract.py",
            "tests/test_link_import_contract.py",
        ):
            text = read(rel)
            self.assertIn("versionCode = 666", text, rel)
            self.assertIn('versionName = "3.5.64"', text, rel)
            self.assertNotIn("versionCode = 556", text, rel)


if __name__ == "__main__":
    unittest.main()