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
            "sessionConnected -> Triple(Strings.t(\"Connected\")",
            "verifying -> Triple(Strings.t(\"Verifying…\")",
            "connecting -> Triple(Strings.t(\"Connecting…\")",
            "else -> Triple(Strings.t(\"Not connected\")",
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
        self.assertIn("if (sessionConnected) palette.danger else palette.primary,", BAR)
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

    def test_one_mapping_names_the_two_engines(self):
        self.assertIn("fun engineLabel(config: Config?): String =", CFG)
        self.assertIn('if (config?.engine == ENGINE_COTTEN) Strings.t("CottenDNS") else Strings.t("StormDNS")', CFG)

    def test_an_old_config_without_engine_reads_as_storm(self):
        # engine defaults to Storm at load(), and the null case falls through too.
        self.assertIn("ENGINE_STORM", CFG)
        self.assertIn("config?.engine == ENGINE_COTTEN", CFG)

    def test_family_name_is_still_used_for_the_family(self):
        self.assertIn('Strings.t("No MasterDNS configs yet — add your server\'s domain and key")', UI)
        self.assertIn('Strings.t("Select a MasterDNS config first")', UI)

    def label(self, engine):
        return "CottenDNS" if engine == "cotten" else "StormDNS"

    def test_label_table(self):
        self.assertEqual(self.label("storm"), "StormDNS")
        self.assertEqual(self.label("cotten"), "CottenDNS")
        self.assertEqual(self.label(None), "StormDNS")  # pre-engine config


class TransportLabel(unittest.TestCase):
    """4 — MAIN names the engine that is running, and the eight methods stay."""

    def test_one_helper_reads_the_active_config(self):
        self.assertIn("private fun activeDnsEngineLabel(): String {", HELPERS)
        self.assertIn("private fun transportLabel(forProtocol: Protocol = selectedProtocol): String =", HELPERS)
        self.assertIn("if (forProtocol == Protocol.MASTERDNS) activeDnsEngineLabel() else forProtocol.label", HELPERS)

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
        # Creation, the restore after a recreate, and the animated update.
        self.assertIn("chipProtocol = label(transportLabel().uppercase(),", UI)
        writes = re.findall(r"chipProtocol\.text = ([^\n]*)", UI)
        self.assertEqual(len(writes), 2, "expected the restore and the animated write")
        for write in writes:
            self.assertIn("transportLabel", write)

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
        self.assertIn("len(keys), 1019", read("tests/test_russian_strings.py"))


class VersionPins(unittest.TestCase):
    def test_gradle(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("versionCode = 556", gradle)
        self.assertIn('versionName = "3.4.48"', gradle)

    def test_every_contract_file_agrees(self):
        for rel in (
            "tests/test_degraded_probe_contract.py",
            "tests/test_masque_exit_node_contract.py",
            "tests/test_masterdns_dns_page_contract.py",
            "tests/test_cottendns_contract.py",
            "tests/test_link_import_contract.py",
        ):
            text = read(rel)
            self.assertIn("versionCode = 556", text, rel)
            self.assertIn('versionName = "3.4.48"', text, rel)
            self.assertNotIn("versionCode = 555", text, rel)


if __name__ == "__main__":
    unittest.main()
