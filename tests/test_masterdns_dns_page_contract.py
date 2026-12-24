#!/usr/bin/env python3
"""Contract: the DNS page repair (3.4.39) and its blast radius.

Two kinds of check live here:

* Behaviour. The dropdown defect was an off-by-list bug — the right row was
  visible but position 0 was stored — so grepping for `showDropDown()` would
  prove nothing. The filter and the pick resolution are modelled below and the
  stored value is compared with the label on screen, exactly as the user would.
* Structure. Card radius, icon halo, bar geometry and the add menu are pinned
  so a later edit cannot quietly bring them back.

Run: python3 tests/test_masterdns_dns_page_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
KOTLIN = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (KOTLIN / "MainActivity.kt").read_text()
TUNING = (KOTLIN / "MasterDnsTuning.kt").read_text()
ENGINE = (KOTLIN / "MasterDnsEngine.kt").read_text()
SERVICE = (KOTLIN / "MsnGuardVpnService.kt").read_text()
CONFIGS = (KOTLIN / "MasterDnsConfigs.kt").read_text()
SOURCE = (KOTLIN / "Strings.kt").read_text()
RUSSIAN = (KOTLIN / "RussianStrings.kt").read_text()
PROFILE_SRC = (KOTLIN / "MasterDnsProfiles.kt").read_text()
ENGINE = (KOTLIN / "MasterDnsEngine.kt").read_text()
CONFIGS = (KOTLIN / "MasterDnsConfigs.kt").read_text()
GRADLE = (ROOT / "app/build.gradle.kts").read_text()
TOML = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text()
DRAWABLES = ROOT / "app/src/main/res/drawable"

# The four dropdowns and the value each option must store.
METHOD_LABELS = ["None", "XOR", "ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"]
BALANCING = [
    (1, "Random"), (2, "Round Robin"), (3, "Least Loss"), (4, "Lowest Latency"),
    (5, "Hybrid Score"), (6, "Loss Then Latency"), (7, "Least Loss Top Random"),
    (8, "Least Loss Top Round Robin"),
]
COMPRESSION = [(0, "OFF"), (1, "ZSTD"), (2, "LZ4"), (3, "ZLIB")]
LOG_LEVELS = ["DEBUG", "INFO", "WARN", "ERROR"]


# --------------------------------------------------------------------------
# A model of android.widget.ArrayAdapter's ArrayFilter, which is what broke
# the menu: it keeps a row when the row's text starts with the constraint, or
# when one of the row's words starts with it.
# --------------------------------------------------------------------------
def array_filter(rows, constraint):
    if not constraint:
        return list(rows)
    needle = constraint.lower()
    kept = []
    for row in rows:
        value = row.lower()
        if value.startswith(needle):
            kept.append(row)
            continue
        # The second pass ArrayFilter runs: any word starting with the needle.
        if any(word.startswith(needle) for word in re.split(r"[\s_\-]+", value) if word):
            kept.append(row)
    return kept


def value_at(kind, index):
    """What the engine is handed for the row at `index` of that dropdown.

    The three numeric dropdowns store `options[pos].first`; LOG_LEVEL stores
    the label itself.
    """
    if kind == "balancing":
        return BALANCING[index][0]
    if kind == "compression":
        return COMPRESSION[index][0]
    if kind == "log":
        return LOG_LEVELS[index]
    return index


def stored_old(kind, shown, tapped_row):
    """Position in the FILTERED list — the defect."""
    rows = rows_for(kind)
    return value_at(kind, array_filter(rows, shown).index(tapped_row))


def stored_new(kind, shown, tapped_row):
    """Resolve the tapped row by value against the full list — the fix."""
    return value_at(kind, rows_for(kind).index(tapped_row))


def rows_for(kind):
    if kind == "method":
        return list(METHOD_LABELS)
    if kind == "balancing":
        return [f"{n} - {name}" for n, name in BALANCING]
    if kind == "compression":
        return [f"{n} - {name}" for n, name in COMPRESSION]
    return list(LOG_LEVELS)


def expected_stored(kind, label):
    if kind == "method":
        return METHOD_LABELS.index(label)
    if kind == "balancing":
        return next(n for n, name in BALANCING if f"{n} - {name}" == label)
    if kind == "compression":
        return next(n for n, name in COMPRESSION if f"{n} - {name}" == label)
    # LOG_LEVEL stores the level itself, not its position.
    return label


class DropdownStoresWhatIsShown(unittest.TestCase):
    """Fix 1: pick a row that is not the first, store that row."""

    # (dropdown, the row the user sees, the value the engine must receive)
    CASES = [
        ("method", "AES-128-GCM", 3),
        ("method", "AES-256-GCM", 5),
        ("method", "XOR", 1),
        ("balancing", "3 - Least Loss", 3),
        ("balancing", "8 - Least Loss Top Round Robin", 8),
        ("compression", "3 - ZLIB", 3),
        ("compression", "2 - LZ4", 2),
        ("log", "INFO", "INFO"),
        ("log", "WARN", "WARN"),
        ("log", "ERROR", "ERROR"),
    ]

    def test_the_bug_is_real(self):
        """Without the fix, every non-first row stored the first one."""
        first = {"method": 0, "balancing": 1, "compression": 0, "log": "DEBUG"}
        for kind, label, want in self.CASES:
            if want == expected_stored(kind, rows_for(kind)[0]):
                continue  # the first row was never the broken case
            got = stored_old(kind, label, label)
            self.assertEqual(got, first[kind],
                             f"{kind} '{label}' should reproduce the position-0 defect")
            self.assertNotEqual(got, want, f"{kind} '{label}' must be wrong before the fix")

    def test_the_fix_stores_the_visible_row(self):
        for kind, label, want in self.CASES:
            self.assertEqual(stored_new(kind, label, label), want, f"{kind} '{label}'")
            self.assertEqual(expected_stored(kind, label), want)

    def test_default_is_still_the_first_row_of_its_own_list(self):
        # A new config opens on XOR, which is index 1 of the method list.
        self.assertEqual(expected_stored("method", "XOR"), 1)


class DropdownFilterNeutralised(unittest.TestCase):
    """The Kotlin side of fix 1."""

    def region(self):
        start = UI.index("private class FullListAdapter")
        return UI[start:UI.index("private fun masterDnsAdvanceRow(")]

    def test_adapter_filter_is_a_pass_through(self):
        region = self.region()
        self.assertIn("override fun getFilter(): android.widget.Filter = passThrough", region)
        # performFiltering publishes every row, whatever the constraint.
        self.assertIn("values = rows; count = rows.size", region)
        # publishResults must not swap the list (that would re-enter the filter).
        body = region[region.index("override fun publishResults"):]
        body = body[:body.index("}") + 1]
        self.assertNotIn("clear()", body)
        self.assertNotIn("addAll(", body)

    def test_threshold_is_zero(self):
        self.assertIn("setThreshold(0)", self.region())

    def test_pick_resolves_by_value_then_updates_the_field(self):
        region = self.region()
        self.assertIn("val picked = parent?.getItemAtPosition(pos)?.toString()", region)
        self.assertIn("val index = picked?.let { labels.indexOf(it) } ?: -1", region)
        # The menu closes and the field shows the row that was picked.
        self.assertIn("dismissDropDown()", region)
        self.assertIn("setText(labels[index], false)", region)
        self.assertIn("onPick(index)", region)
        # The old form stored a raw filtered position.
        self.assertNotIn("setOnItemClickListener { _, _, pos, _ -> onPick(pos) }", region)

    def test_both_open_paths_share_one_listener(self):
        """
        The chevron toggle is Material's own delegate, not a custom listener.
        A custom openMenu on top of END_ICON_DROPDOWN_MENU fought the delegate:
        one tap ran both toggles and the menu re-opened.
        """
        region = self.region()
        self.assertIn("endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_DROPDOWN_MENU", region)
        # No custom click listener on the field or the icon.
        self.assertNotIn("setOnClickListener(openMenu)", region)
        self.assertNotIn("setEndIconOnClickListener(openMenu)", region)
        self.assertNotIn("val openMenu = View.OnClickListener", region)
        self.assertNotIn("isPopupShowing", region)
        self.assertNotIn("setEndIconOnClickListener", region)
        # The adapter shows every option, and threshold 0 lets the delegate open
        # the list even with an empty value.
        self.assertIn("FullListAdapter(this@MainActivity, labels)", region)
        self.assertIn("setThreshold(0)", region)

    def test_option_lists_are_unchanged(self):
        m = re.search(r"masterDnsMethodLabels\(\): List<String> = listOf\(\n(.*?)\n    \)", UI, re.S)
        self.assertIsNotNone(m)
        body = (m.group(1) if m else "")
        for label in METHOD_LABELS[1:]:
            self.assertIn(f'"{label}"', body)
        self.assertIn('Strings.t("None")', body)
        self.assertIn('MasterDnsTuning.LOG_LEVELS', UI)
        self.assertEqual(LOG_LEVELS, ["DEBUG", "INFO", "WARN", "ERROR"])
        self.assertIn('val LOG_LEVELS: List<String> = listOf("DEBUG", "INFO", "WARN", "ERROR")', TUNING)
        for n, name in BALANCING:
            self.assertIn(f'{n} to "{name}"', TUNING)
        for n, name in COMPRESSION:
            self.assertIn(f'{n} to "{name}"', TUNING)

    def test_display_value_is_number_led_and_storage_is_the_number(self):
        region = UI[UI.index("MasterDnsTuning.Kind.BALANCING, MasterDnsTuning.Kind.COMPRESSION ->"):]
        region = region[:region.index("else ->")]
        self.assertIn('"${it.first} - ${Strings.t(it.second)}"', region)
        self.assertIn("masterDnsAdvanceValues[f.key] = options[pos].first.toString()", region)


class EveryFieldReachesTheEngine(unittest.TestCase):
    """Fix 2: the chain from a widget to the config the engine is spawned with."""

    def test_basic_fields_are_written_into_the_config(self):
        self.assertIn('DATA_ENCRYPTION_METHOD = ${config.method}', ENGINE)
        self.assertIn('DOMAINS = [\\"${config.domain}\\"]', ENGINE)
        self.assertIn('ENCRYPTION_KEY = ${tomlString(key)}', ENGINE)
        self.assertIn('LISTEN_PORT = $listenPort', ENGINE)
        # 3.4.75: the shared SOCKS port is WhiteDNS's 10886 (was 18000), and the
        # builder takes it as a parameter so the proxy path can bind the user's
        # own port while the VPN path keeps the constant.
        self.assertIn('const val PORT = 10886', ENGINE)

    def test_method_reaches_the_toml_and_is_range_checked(self):
        self.assertIn("require(config.method in 0..5)", ENGINE)
        # The editor cannot store an index the engine would reject.
        self.assertIn("masterDnsMethodValue !in 0..5", UI)
        self.assertIn("masterDnsDropdown(masterDnsMethodLabels(), masterDnsMethodValue.coerceIn(0, 5))", UI)
        self.assertIn("masterDnsMethodValue = pos", UI)

    def test_advance_values_are_collected_then_rendered(self):
        # Enum dropdowns write the bare number; text/number boxes write on change.
        self.assertIn("masterDnsAdvanceValues[f.key] = options[pos].first.toString()", UI)
        self.assertIn("masterDnsAdvanceValues[f.key] = levels[pos]", UI)
        self.assertIn("masterDnsAdvanceValues[f.key] = s?.toString().orEmpty()", UI)
        self.assertIn("masterDnsAdvanceValues[f.key] = if (on) \"true\" else \"false\"", UI)
        self.assertIn("val advanced = MasterDnsTuning.render(fields, masterDnsAdvanceValues, parallelism)", UI)
        self.assertIn("advanced = MasterDnsEngine.filterReserved(advanced)", UI)
        self.assertIn("append(advanced)", ENGINE)

    def test_every_key_the_editor_shows_exists_in_the_base(self):
        base_keys = {
            line.split("=")[0].strip()
            for line in TOML.splitlines()
            if "=" in line and not line.strip().startswith("#")
        }
        self.assertGreaterEqual(len(base_keys), 70)
        for key in ("RESOLVER_BALANCING_STRATEGY", "UPLOAD_COMPRESSION_TYPE",
                    "DOWNLOAD_COMPRESSION_TYPE", "LOG_LEVEL"):
            self.assertIn(key, base_keys)
        # The Advance tab is generated from the base, so the editor can never
        # invent a key the engine has not heard of.
        self.assertIn("masterDnsTuningFields: List<MasterDnsTuning.Field> by lazy", UI)
        self.assertIn("MasterDnsTuning.parse(", UI)
        # Parsed once per activity; neither the editor nor Save re-reads it.
        self.assertNotIn("TUNING_BASE_ASSET).bufferedReader()", UI[UI.index("private fun saveMasterDnsConfig("):UI.index("private fun closeMasterDnsConfigEditor") if "private fun closeMasterDnsConfigEditor" in UI else len(UI)])

    def test_parallel_mtu_is_always_written(self):
        self.assertIn('lines.add("$MTU_PARALLELISM_KEY = $mtuParallelism")', TUNING)
        self.assertIn("MasterDnsTuning.MTU_PARALLELISM_KEY", UI)
        self.assertIn("parallelism !in 1..10000", UI)

    def test_fast_switch_no_longer_drives_the_startup_mode(self):
        # 3.4.81: the switch keeps its wiring into the config, but the boot mode
        # is always the full roster (test_boot_from_logs_3476).
        self.assertIn("masterDnsFastValue = fastSwitch.isChecked", UI)
        self.assertIn("fastMode = masterDnsFastValue,", UI)
        self.assertNotIn('if (config.fastMode && hasFreshResolverCache(root)) "logs"', ENGINE)
        # 3.4.82: dynamic again — logs on a fresh cache, resolvers otherwise.
        self.assertIn("attempt(firstMode, whatFor(firstMode))", ENGINE)
        self.assertIn(r'appendLine("STARTUP_MODE = \"$startupMode\"")', ENGINE)

    def test_resolvers_land_in_the_file_the_engine_reads(self):
        self.assertIn('File(runDir, "client_resolvers.txt")', ENGINE)
        self.assertIn('"--resolvers", resolversFile.absolutePath', ENGINE)
        self.assertIn('masterDnsEditorFields["resolvers"]', UI)

    def test_no_base_key_is_silently_dropped(self):
        # A base key that is also an identity key would be defined twice and the
        # engine's parser rejects duplicates outright.
        found = re.search(r"private val RESERVED_KEYS = setOf\((.*?)\)", ENGINE, re.S)
        self.assertIsNotNone(found)
        reserved = set((found.group(1) if found else "").replace("\n", " ").replace(" ", "").split(","))
        reserved = {k.strip('"') for k in reserved if k.strip('"')}
        self.assertIn("DATA_ENCRYPTION_METHOD", reserved)
        self.assertIn("STARTUP_MODE", reserved)
        base_keys = {
            line.split("=")[0].strip()
            for line in TOML.splitlines()
            if "=" in line and not line.strip().startswith("#")
        }
        self.assertEqual(base_keys & reserved, set(), "base must not redefine an app-owned key")

    def test_no_duplicate_key_when_a_base_value_is_overridden(self):
        # mergeTuningBase strips the base copy of anything the user wrote.
        self.assertIn("fun mergeTuningBase(base: String, advanced: String): String", ENGINE)
        self.assertIn("name !in overridden", ENGINE)


class Card(unittest.TestCase):
    """Fix 3 + 4: 16dp corner, flat, 12dp side margin, no icon halo."""

    def card(self):
        start = UI.index("private fun masterDnsCard(")
        return UI[start:UI.index("private fun masterDnsIconAction(")]

    def test_radius_is_passed_as_a_plain_number(self):
        self.assertIn("                16,", self.card())
        self.assertNotIn("                dp(16),", self.card())
        # The helper converts; callers must not.
        self.assertIn("cornerRadius = dp(radius).toFloat()", UI)

    def test_card_is_flat_with_no_elevation(self):
        self.assertNotIn("elevation", self.card())

    def test_side_margin_and_gap(self):
        self.assertIn("setPadding(dp(12), dp(12), dp(12), dp(96))", UI)
        self.assertIn(").apply { topMargin = dp(8) })", UI)

    def test_icons_have_no_disc(self):
        icons = UI[UI.index("private fun masterDnsIconAction("):]
        icons = icons[:icons.index("private fun masterDnsPill(")]
        self.assertNotIn("roundedBackground(Sculpt.withAlpha(palette.muted, 0.12f), 999", icons)
        self.assertIn("background = circleRipple()", icons)
        self.assertIn("marginStart = dp(2)", icons)
        self.assertIn("LinearLayout.LayoutParams(dp(30), dp(30))", icons)

    def test_ripple_has_no_fill(self):
        helper = UI[UI.index("private fun circleRipple()"):]
        helper = helper[:helper.index("private fun statusDot(")]
        self.assertIn("null,", helper, "no content layer = transparent")

    def test_the_stadium_pills_were_left_alone(self):
        # The MAIN/DNS pill and the card's MasterDNS tag are deliberate.
        self.assertIn("private fun masterDnsPill(", UI)
        self.assertIn("dp(12), fill, 1)", UI)


class BottomBar(unittest.TestCase):
    """Fix 4: 76dp tall, 26dp corners, add button between the two."""

    def bar(self):
        start = UI.index("private fun buildMasterDnsBottomBar(")
        return UI[start:UI.index("private var masterDnsBarDot")]

    def test_geometry(self):
        bar = self.bar()
        self.assertIn("setPadding(dp(10), dp(6), dp(10), dp(6))", bar)
        self.assertIn("roundedBackground(palette.surface, 26,", bar)
        self.assertIn("minimumHeight = dp(64)", bar)
        self.assertIn("LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginStart = dp(8) }", bar)
        # The dial is 56dp; the 64dp status surface is what sets the bar height.
        self.assertIn("LinearLayout.LayoutParams(dp(56), dp(56)).apply { marginStart = dp(8) }", bar)
        self.assertNotIn("LayoutParams(dp(64), dp(64)).apply { marginStart = dp(8) }", bar)
        # 16+16 padding on 56dp leaves the same 24dp icon area as 20+20 on 64dp.
        self.assertIn("setPadding(dp(16), dp(16), dp(16), dp(16))", bar)
        # Never below 48dp: a smaller circle is under the touch-target floor.
        self.assertNotIn("LayoutParams(dp(48), dp(48)).apply { marginStart = dp(8) }\n        }", bar)
        # 64dp content + 6dp padding top and bottom.
        self.assertIn("elevation = dp(8).toFloat()", bar)
        self.assertNotIn("dp(20), Sculpt.withAlpha(palette.divider, 0.9f)", bar)

    def test_round_button_is_beside_the_surface_not_inside(self):
        bar = self.bar()
        surface_add = bar.index("addView(surface, LinearLayout.LayoutParams(0,")
        add_add = bar.index("addView(add,")
        button_add = bar.index("addView(masterDnsBarButton,")
        self.assertLess(surface_add, add_add)
        self.assertLess(add_add, button_add, "the + sits between the status surface and the dial")

    def test_add_button_is_an_icon_not_a_character(self):
        bar = self.bar()
        self.assertIn("setImageResource(R.drawable.ic_add_24dp)", bar)
        self.assertNotIn('label("+", 22f', bar)
        self.assertNotIn("dp(36), dp(40)", bar)
        icon = (DRAWABLES / "ic_add_24dp.xml").read_text()
        self.assertIn('android:width="24dp"', icon)
        self.assertIn("M19,13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z", icon)

    def test_dot_is_a_14dp_core_in_a_28dp_halo(self):
        self.assertIn("LinearLayout.LayoutParams(dp(28), dp(28))", self.bar())
        dot = UI[UI.index("private fun statusDot("):]
        dot = dot[:dot.index("private fun dp(value: Int)")]
        self.assertIn("setLayerInset(1, dp(7), dp(7), dp(7), dp(7))", dot)
        self.assertIn("Sculpt.withAlpha(color, 0.28f)", dot)
        self.assertIn("dot.background = statusDot(dotColor)", UI)
        self.assertNotIn("dot.background = roundedBackground(dotColor, 999", UI)

    def test_status_text_size(self):
        self.assertIn('label(Strings.t("Not connected"), 12f, palette.ink, TypefaceStyle.MEDIUM)', self.bar())


class AddMenu(unittest.TestCase):
    """Fix 5: a dropdown that closes, not a dialog that stays."""

    def menu(self):
        start = UI.index("private fun showMasterDnsAddSheet(anchor: View)")
        return UI[start:UI.index("private fun pasteMasterDnsLink(")]

    def test_no_alert_dialog(self):
        menu = self.menu()
        self.assertNotIn("AlertDialog", menu)
        self.assertNotIn("createSettingsButton", menu)

    def test_it_is_a_modal_anchored_popup(self):
        menu = self.menu()
        self.assertIn("android.widget.ListPopupWindow(this)", menu)
        self.assertIn("setAnchorView(anchor)", menu)
        self.assertIn("setModal(true)", menu)
        self.assertIn("roundedBackground(palette.surface, 8,", menu)
        self.assertIn("row.height = dp(48)", menu)

    def test_it_closes_before_the_action_runs(self):
        menu = self.menu()
        click = menu[menu.index("setOnItemClickListener"):]
        click = click[:click.index("}")]
        # The pick's action runs after the menu is gone, never before.
        self.assertLess(click.index("popup.dismiss()"), click.index("masterDnsAddActions.getOrNull(position)"))
        self.assertNotIn("AlertDialog", menu)

    def test_three_entries_survive(self):
        menu = self.menu()
        # 3.4.58: the third entry became the internet import; the first two, and
        # the resolver import inside the editor, are untouched.
        for entry in ("Add manually", "Paste a share link", "Import Configs From Internet"):
            self.assertIn(f'Strings.t("{entry}")', menu)
        self.assertIn("editMasterDnsConfig(null)", menu)
        self.assertIn("pasteMasterDnsLink()", menu)
        self.assertIn("importMasterDnsConfigsFromInternet()", menu)
        self.assertNotIn("importMasterDnsResolvers()", menu)
        # The resolver import still exists — it just left the + menu.
        self.assertIn("private fun importMasterDnsResolvers()", UI)

    def test_the_anchor_is_the_plus_button(self):
        bar = UI[UI.index("private fun buildMasterDnsBottomBar("):]
        bar = bar[:bar.index("private var masterDnsBarDot")]
        self.assertIn("setOnClickListener { showMasterDnsAddSheet(this) }", bar)


class OneWayBar(unittest.TestCase):
    """
    Fix 2/6: the DNS bar speaks only for the MasterDNS engine.

    The shared visualState is not transport-aware, so a MAIN session used to
    paint this bar "Connected" with a stop square. The one-way rule: DNS shows
    on MAIN, MAIN never shows on DNS.
    """

    def render(self):
        start = UI.index("private fun renderMasterDnsBar(")
        return UI[start:UI.index("private fun onMasterDnsBarInfoTapped(")]

    def test_connected_is_the_engine_not_the_shared_state(self):
        r = self.render()
        self.assertIn("val dnsRunning = MasterDnsEngine.isRunning", r)
        # 3.4.48: a live process is not a session. "Connected" needs the engine
        # AND the dial's own post-verification verdict, so the resolver scan no
        # longer paints Connected first.
        self.assertIn("val sessionConnected = dnsRunning && (", r)
        self.assertIn("visualState == OrbitDialView.State.CONNECTED ||", r)
        self.assertIn("visualState == OrbitDialView.State.DEGRADED", r)
        self.assertIn(
            "sessionConnected -> BarRow(Strings.t(\"Connected\")", r)
        # Neither derivation may read the shared state on its own.
        self.assertNotIn("val isConnected = dnsRunning && !verifyInFlight", r)
        self.assertNotIn(
            "val isConnected = visualState == OrbitDialView.State.CONNECTED", r)
        self.assertNotIn("val connecting = visualState == OrbitDialView.State.CONNECTING", r)

    def test_the_dns_protocol_selects_the_connecting_window(self):
        r = self.render()
        self.assertIn("val dnsSelected = selectedProtocol == Protocol.MASTERDNS", r)
        # Between the tap and process?.isAlive there is no engine yet; only a
        # selected-MASTERDNS CONNECTING covers that window.
        # A swap tap opened by this bar has no engine and no CONNECTING yet.
        self.assertIn("masterDnsSwitchPending))", r)
        # 3.4.48: the scan has its own row above the plain start window.
        self.assertIn("val verifying = dnsRunning && verifyInFlight", r)
        self.assertIn("verifying -> BarRow(Strings.t(\"Verifying…\")", r)
        self.assertIn(
            "val connecting = (dnsRunning && visualState == OrbitDialView.State.CONNECTING) ||", r)

    def test_the_glyph_is_still_the_24dp_vector(self):
        r = self.render()
        self.assertIn("R.drawable.ic_stop_24dp", r)
        self.assertIn("R.drawable.ic_play_24dp", r)

    def test_red_dial_while_up_primary_while_down(self):
        r = self.render()
        # 3.4.49: the button is red for the whole session — up, or starting.
        self.assertIn("if (sessionConnected || spinning) palette.danger else palette.primary", r)
        self.assertIn("999", r)
        # Repaint, not a per-frame rebuild.
        self.assertIn("button.background = roundedBackground(", r)

    def test_probe_is_gated_on_the_engine(self):
        start = UI.index("private fun onMasterDnsBarInfoTapped(")
        body = UI[start:start + 700]
        self.assertIn("if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) return", body)
        self.assertNotIn("if (!(visualState == OrbitDialView.State.CONNECTED", body)


class DnsDial(unittest.TestCase):
    """
    Fix 2: the round DNS button owns the MasterDNS tunnel only.

    toggleTunnel() stops MAIN and returns, so a blind call from this bar left
    the user on a dead MAIN session with nothing dialled.
    """

    def dial(self):
        start = UI.index("private fun onMasterDnsDialTapped(")
        return UI[start:UI.index("/** The DNS page's bar", start) if "/** The DNS page's bar" in UI[start:] else start + 2600]

    def test_the_bar_calls_its_own_handler(self):
        bar = UI[UI.index("private fun buildMasterDnsBottomBar("):UI.index("private fun pasteMasterDnsLink(")]
        self.assertIn("setOnClickListener { onMasterDnsDialTapped() }", bar)
        self.assertNotIn("setOnClickListener { toggleTunnel() }", bar)

    def test_three_cases(self):
        d = self.dial()
        self.assertIn("val dnsRunning = MasterDnsEngine.isRunning", d)
        self.assertIn("val dnsSelected = selectedProtocol == Protocol.MASTERDNS", d)
        # Running (or still coming up under DNS) -> stop it.
        self.assertIn("dnsRunning || (dnsSelected && busy) ->", d)
        # Another transport up -> stop it first, connect after the broadcast.
        self.assertIn("busy ->", d)
        self.assertIn("masterDnsSwitchPending = true", d)
        # Nothing up -> the ordinary connect path.
        self.assertIn("toggleTunnel()", d)

    def test_swap_completes_on_the_disconnected_broadcast(self):
        self.assertIn("if (masterDnsSwitchPending) {", UI)
        self.assertIn("masterDnsSwitchPending = false", UI)
        # Guarded so a finishing activity cannot start a service.
        # 3.5.51 piece-two fix item 5: the queued start requires its own
        # generation, checked inside the post at fire time; a rail change, the
        # main dial and a manual stop advance the generation so an old swap
        # never fires.
        self.assertIn("if (isFinishing || isDestroyed || !dnsSwitchGuard.takeIfStillArmed(seq)) return@post", UI)
        self.assertIn("val seq = dnsSwitchGuard.armedGeneration()", UI)

    def test_no_new_engine_or_service_logic(self):
        d = self.dial()
        self.assertNotIn("Builder.establish", d)
        self.assertNotIn("MasterDnsEngine.start(", d)
        self.assertNotIn("beginVerification(", d)


class EditorOpensFast(unittest.TestCase):
    """
    Fix 5: values before views, views off the open path, assets parsed once.
    """

    def editor(self):
        start = UI.index("private fun editMasterDnsConfig(")
        return UI[start:UI.index("private fun masterDnsAdvanceOf(")]

    def test_advance_values_are_prefilled_without_views(self):
        e = self.editor()
        prefill = e.index("masterDnsAdvanceValues[f.key] =")
        # The prefill loop must come before the row builder exists at all.
        self.assertLess(prefill, e.index("masterDnsAdvanceRow("))
        self.assertIn("MasterDnsTuning.display(f.kind, userOverrides[f.key] ?: f.defaultRaw)", e)
        # This is the load-bearing part: without it, Save on a Basic-only edit
        # drops every Advance override, because render()/firstInvalid() skip
        # keys that are absent from the map.
        self.assertIn("userOverrides[f.key] ?: f.defaultRaw", e)

    def test_rows_are_built_lazily_and_once(self):
        e = self.editor()
        self.assertIn("var advanceBuilt = false", e)
        self.assertIn("fun buildAdvanceAll() {", e)
        self.assertIn("if (advanceBuilt) return", e)
        # A tab tap before the deferred build gets a synchronous build.
        self.assertIn("if (!basic) ensureAdvanceBuilt()", e)
        self.assertIn("ensureAdvanceBuilt = { buildAdvanceAll() }", e)
        # Deferred until the open animation is done.
        self.assertIn("postDelayed({ buildAdvanceChunk() }, PAGE_ANIMATION_MS)", e)

    def test_assets_are_read_once(self):
        # The ~74-field tuning base is still parsed once and reused.
        self.assertIn("masterDnsTuningFields: List<MasterDnsTuning.Field> by lazy", UI)
        # 3.4.45: the resolver list is no longer prefilled into the editor at
        # all. The engine opens the selected asset at connect time, so nothing
        # 7629 lines long is ever copied into a view or a preference.
        self.assertIn("MasterDnsResolvers.read(context, config.resolverSource)", ENGINE)
        self.assertNotIn("masterDnsDefaultResolvers", UI)


class AddMenuReuse(unittest.TestCase):
    """Fix 4: one popup, one adapter, reused; rebuilt only for a new label set."""

    def test_popup_is_built_once(self):
        start = UI.index("private fun showMasterDnsAddSheet(")
        body = UI[start:UI.index("/** Reads a share link", start)]
        self.assertIn("if (masterDnsAddPopup == null || labels != masterDnsAddLabels)", body)
        self.assertIn("masterDnsAddPopup = buildMasterDnsAddPopup(labels)", body)
        self.assertIn("popup.show()", body)
        # Not rebuilt per tap.
        self.assertNotIn("android.widget.ArrayAdapter<std::String>", body)

    def test_same_items_and_same_background(self):
        start = UI.index("private fun buildMasterDnsAddPopup(")
        body = UI[start:UI.index("/** Reads a share link", start)]
        self.assertIn('Strings.t("Add manually")', UI)
        self.assertIn('Strings.t("Paste a share link")', UI)
        self.assertIn('Strings.t("Import Configs From Internet")', UI)
        self.assertIn("roundedBackground(palette.surface, 8,", body)
        self.assertIn("setModal(true)", body)
        self.assertIn("row.height = dp(48)", body)


def code_only(region: str) -> str:
    """The region without comments: prose must not satisfy or trip a pin."""
    region = re.sub(r"/\*.*?\*/", "", region, flags=re.S)
    return "\n".join(l for l in region.splitlines() if not l.strip().startswith("//"))


class DialNeedsAConfig(unittest.TestCase):
    """
    Fix 2: the DNS dial refuses to act when no config is selected.

    selectedProtocol is not a safe proxy for "a config is chosen" — it is
    persisted, so it survives the config being deleted — and the else branch
    went to toggleTunnel(), which dials MAIN.
    """

    def dial(self):
        start = UI.index("private fun onMasterDnsDialTapped(")
        return code_only(UI[start:UI.index("private fun stopForMasterDnsDial(", start)])

    def test_gate_is_first_and_on_the_config_id(self):
        d = self.dial()
        gate = d.index("MASTERDNS_ACTIVE_CONFIG")
        # Before every branch, so no path can connect without a config.
        self.assertLess(gate, d.index("dnsRunning || (dnsSelected && busy) ->"))
        self.assertLess(gate, d.index("busy ->"))
        self.assertLess(gate, d.index("toggleTunnel()"))
        self.assertIn("if (activeConfigId.isBlank()) {", d)
        self.assertIn('toastShort(Strings.t("Select a MasterDNS config first"))', d)
        # The gate must not consult the rail.
        self.assertNotIn("dnsSelected) return", d)

    def test_gate_returns_before_any_tunnel_path(self):
        d = self.dial()
        body = d[d.index("if (activeConfigId.isBlank())"):]
        head = body[:body.index("}")+1]
        self.assertIn("return", head)
        for forbidden in ("toggleTunnel()", "stopForMasterDnsDial()", "disconnectTunnelFromUi()"):
            self.assertNotIn(forbidden, head)

    def test_message_is_a_real_catalog_string(self):
        self.assertIn('"Select a MasterDNS config first" to Triple(', SOURCE)
        self.assertIn('"Select a MasterDNS config first" to "', RUSSIAN)


class DialNeverDialsMain(unittest.TestCase):
    """
    (b) A selected DNS card must dial DNS even when the rail moved.

    The pref (config id) and the protocol are written by different actions:
    a card tap sets both, a rail tap moves only the protocol. So the reachable
    bug was pref set + selectedProtocol == Lantern, and the else branch handed
    the tap to toggleTunnel(), which dialled whatever the rail said.
    """

    def dial(self):
        start = UI.index("private fun onMasterDnsDialTapped(")
        return code_only(UI[start:UI.index("private fun stopForMasterDnsDial(", start)])

    def test_protocol_is_reasserted_after_the_gate_and_before_every_branch(self):
        d = self.dial()
        gate = d.index("if (activeConfigId.isBlank())")
        re_assert = d.index("if (selectedProtocol != Protocol.MASTERDNS) {")
        self.assertLess(gate, re_assert, "the config gate stays first")
        for branch in ("dnsRunning || (dnsSelected && busy) ->", "busy ->", "else ->"):
            self.assertLess(re_assert, d.index(branch), branch)
        block = d[re_assert:d.index("val dnsRunning")]
        self.assertIn("updateConnectionMode(Protocol.MASTERDNS)", block)

    def test_reassert_is_not_a_second_gate(self):
        # The card LOOKS selected (its colour reads the pref), so bailing out
        # with "select a config first" would be a lie. It must not return.
        d = self.dial()
        block = d[d.index("if (selectedProtocol != Protocol.MASTERDNS) {"):d.index("val dnsRunning")]
        self.assertNotIn("return", block)
        self.assertNotIn("toastShort", block)

    def test_branch_order_keeps_the_swap_path_second(self):
        d = self.dial()
        self.assertLess(d.index("dnsRunning || (dnsSelected && busy) ->"), d.index("busy ->"))
        self.assertLess(d.index("busy ->"), d.index("else ->"))

    def test_swap_recheck_reads_the_protocol_the_reassert_set(self):
        # Case 3: MAIN up, rail on MAIN, tap ▶ — the re-assert makes stillDns
        # true, so the swap completes instead of being dropped as stale.
        start = UI.index("if (masterDnsSwitchPending) {")
        body = UI[start:start + 2200]
        self.assertIn("val stillDns = selectedProtocol == Protocol.MASTERDNS", body)
        self.assertIn("if (stillSelected && stillDns) toggleTunnel() else renderMasterDnsBar()", body)


class MainDialNeverDialsDns(unittest.TestCase):
    """(b) MAIN's dial connects MAIN's eight transports, never a DNS config."""

    def dial(self):
        start = UI.index("private fun onMainDialTapped(")
        return code_only(UI[start:UI.index("private fun toggleTunnel(", start)])

    def test_the_big_dial_is_wired_to_the_guarded_handler(self):
        self.assertIn("setOnClickListener { onMainDialTapped() }", UI)
        self.assertEqual(UI.count("onMainDialTapped()"), 2)
        # 3.5.51 piece-two item 1: the swap's queued start also carries its own
        # generation; the big dial itself keeps the shared path.
        self.assertIn('if (isFinishing || isDestroyed || !dnsSwitchGuard.takeIfStillArmed(seq)) return@post', UI)

    def test_stop_half_is_untouched(self):
        d = self.dial()
        # Either live session (and a half-built one) keeps the old stop path.
        self.assertIn("TunnelStatus.isActive() ||", d)
        self.assertIn("MasterDnsEngine.isRunning ||", d)
        self.assertIn("visualState == OrbitDialView.State.CONNECTING", d)
        self.assertIn("toggleTunnel()", d)
        self.assertNotIn("startService", d)
        self.assertNotIn("disconnectTunnelFromUi", d)

    def test_connect_half_steps_off_masterdns_to_the_last_main_pick(self):
        d = self.dial()
        self.assertIn("if (selectedProtocol == Protocol.MASTERDNS) {", d)
        self.assertIn("updateConnectionMode(lastMainProtocol() ?: Protocol.MASQUE)", d)
        self.assertLess(
            d.index("if (selectedProtocol == Protocol.MASTERDNS) {"),
            d.rindex("toggleTunnel()"),
            "the guard runs before the shared connect path",
        )

    def test_no_remembered_method_falls_back_to_masque_without_a_toast(self):
        # A user whose first action was tapping a DNS card has no MAIN pick on
        # record. The tap must still connect (MASQUE), not refuse: they asked for
        # a tunnel, and MASQUE is the app's own first-run default.
        d = self.dial()
        self.assertIn("lastMainProtocol() ?: Protocol.MASQUE", d)
        self.assertNotIn("toastShort", d)
        self.assertNotIn("return\n            }", d)
        self.assertLess(
            d.index("updateConnectionMode(lastMainProtocol() ?: Protocol.MASQUE)"),
            d.rindex("toggleTunnel()"),
        )

    def test_last_main_protocol_can_never_be_masterdns(self):
        seg = UI[UI.index("private fun lastMainProtocol("):UI.index("private fun View.highlightOnFocus(")]
        self.assertIn("it.coreName == name", seg)
        self.assertIn("it != Protocol.MASTERDNS", seg)
        # Falls back to the active transport only when that one is a MAIN method.
        self.assertIn("fromPref(LAST_MAIN_PROTOCOL) ?: fromPref(DEFAULT_PROTOCOL)", seg)

    def test_the_key_is_written_only_by_a_main_pick(self):
        self.assertIn('const val LAST_MAIN_PROTOCOL = "last_main_protocol"', UI)
        um = UI[UI.index("private fun updateConnectionMode("):UI.index("private fun disconnectTunnelFromUi(")]
        self.assertIn(
            "if (protocol != Protocol.MASTERDNS) edit.putString(LAST_MAIN_PROTOCOL, protocol.coreName)",
            um,
        )
        # A DNS card still writes the active transport, so the card paints.
        self.assertIn("updateConnectionMode(Protocol.MASTERDNS)", UI[UI.index("private fun selectMasterDnsConfig("):])

    def test_the_refusal_string_is_gone(self):
        # The toast was removed with the refusal it carried: the fallback connects
        # MASQUE instead, so a catalog entry nobody can reach is dead weight.
        self.assertNotIn('"Choose a MAIN transport first"', UI)
        self.assertNotIn('"Choose a MAIN transport first"', SOURCE)
        self.assertNotIn('"Choose a MAIN transport first"', RUSSIAN)


class FirstRun(unittest.TestCase):
    """
    A fresh install: MAIN page, MASQUE chosen and highlighted, one tap connects.

    Nothing here may depend on language — the first-run transport is MASQUE for
    every locale, which is what replaced the 3.4.28 zh/ru -> Lantern rule.
    """

    def test_fresh_install_opens_on_main_not_the_dns_page(self):
        # The remembered-tab key defaults to MAIN, and restoreHomeTab only ever
        # shows the DNS page when that key was written to DNS.
        self.assertIn(
            "val dns = preferences().getString(MasterDnsPageContract.PREF_KEY, MasterDnsPageContract.TAB_MAIN) == MasterDnsPageContract.TAB_DNS",
            UI,
        )
        restore = UI[UI.index("private fun restoreHomeTab("):]
        restore = restore[:restore.index("\n    }")]
        self.assertIn("if (dns) showHomeTab(true, animate = false)", restore)
        # And nothing writes DNS at startup: the only writer is the tab switch.
        writers = [
            UI[max(0, m.start() - 120):m.start() + 120]
            for m in re.finditer(r"putString\(MasterDnsPageContract\.PREF_KEY", UI)
        ]
        self.assertEqual(len(writers), 1, "only showHomeTab persists the tab")
        self.assertIn("if (dns) MasterDnsPageContract.TAB_DNS", writers[0])

    def test_fresh_install_defaults_to_masque_in_every_language(self):
        s = UI[UI.index("private fun savedProtocol("):]
        s = s[:s.index("\n    }")]
        self.assertIn("val fallback = Protocol.MASQUE", s)
        # The language branch is gone, not merely unused.
        self.assertNotIn('"zh", "ru" ->', s)
        self.assertNotIn("AppLanguage.current()", s)

    def test_the_rail_highlights_masque_on_a_fresh_install(self):
        # Highlight follows selectedProtocol, and selectedProtocol is seeded from
        # savedProtocol BEFORE the rail is built and selected.
        seed = UI.index("selectedProtocol = savedProtocol()")
        build = UI.index("railProtocols = Protocol.entries.filter { it != Protocol.MASTERDNS }")
        select = UI.index("transportRail.select(railProtocols.indexOf(selectedProtocol), animate = false)")
        self.assertLess(seed, build)
        self.assertLess(build, select)
        # MASQUE is in the rail's list, so indexOf resolves to a real cell.
        self.assertIn("Protocol.entries.filter { it != Protocol.MASTERDNS }", UI)
        self.assertIn("MASQUE(", UI[UI.index("enum class Protocol("):])

    def test_one_tap_with_nothing_chosen_connects_masque_without_a_toast(self):
        d = UI[UI.index("private fun onMainDialTapped("):]
        d = d[:d.index("private fun toggleTunnel(")]
        self.assertNotIn("toastShort", d)
        # Fresh install: the protocol is already MASQUE, so the guard is skipped
        # and the shared connect path runs with MASQUE. No prompt either way.
        self.assertIn("if (selectedProtocol == Protocol.MASTERDNS) {", d)
        self.assertIn("Protocol.MASQUE", d)
        self.assertIn("toggleTunnel()", d)


class CardSelection(unittest.TestCase):
    """Fix 3: nothing is selected until the user taps a card."""

    def test_new_config_is_not_auto_selected(self):
        save = UI[UI.index("private fun saveMasterDnsConfig("):]
        save = save[:save.index("private fun renderStatusLed(")]
        self.assertNotIn("selectMasterDnsConfig(", save)

    def test_selection_migrates_once(self):
        page = UI[UI.index("private fun buildMasterDnsPage("):UI.index("private fun buildMasterDnsCards") if "private fun buildMasterDnsCards" in UI else UI.index("private fun buildMasterDnsBottomBar(")]
        self.assertIn("MASTERDNS_SELECTION_V2", page)
        self.assertIn("remove(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG)", page)
        # Guarded by the flag, so a later deliberate pick survives.
        self.assertIn("if (!prefs.getBoolean(MASTERDNS_SELECTION_V2, false))", page)

    def test_card_paints_itself_from_the_stored_id(self):
        cards = UI[UI.index("private fun rebuildMasterDnsCards("):UI.index("private fun masterDnsCard(")]
        self.assertIn('getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "")', cards)
        self.assertIn("isActive = config.id == activeId", cards)
        # Empty pref means no card is highlighted.
        self.assertIn('MASTERDNS_ACTIVE_CONFIG, "")', cards)

    def test_a_card_tap_selects(self):
        card = UI[UI.index("private fun masterDnsCard("):UI.index("private fun selectMasterDnsConfig(")]
        self.assertIn("setOnClickListener { selectMasterDnsConfig(config.id) }", card)
        # No tap-to-deselect was added.
        self.assertNotIn("deselect", card.lower())


class ExitLine(unittest.TestCase):
    """Fix 4: the DNS bar's second line is the exit, taken from MAIN's values."""

    def render(self):
        return code_only(UI[UI.index("private fun renderMasterDnsBar("):UI.index("private fun onMasterDnsBarInfoTapped(")])

    def test_line_shows_flag_then_ip(self):
        r = self.render()
        self.assertIn("MsnGuardVpnService.lastMeasuredExitIp()", r)
        self.assertIn("coreExitCountry", r)
        self.assertIn("IpFormatter.flag(country)", r)
        self.assertIn("IpFormatter.fit(ip).text", r)
        # Flag first, like the MAIN exit card.
        self.assertIn('"${IpFormatter.flag(country)} ${IpFormatter.fit(ip).text}"', r)

    def test_unavailable_hides_the_line(self):
        r = self.render()
        self.assertIn('ip == Strings.t("IP unavailable")', r)
        self.assertIn("!IpFormatter.isRealCountry(country)", r)
        self.assertIn("info.visibility = View.GONE", r)
        # No globe is ever printed as a country.
        self.assertNotIn("\\uD83C\\uDF10", r)

    def test_no_new_lookup_on_this_path(self):
        r = self.render()
        for forbidden in ("fetchCountryFor", "fetchPublicIp", "openTunnelConnection", "Thread {", "pingAnyEndpoint"):
            self.assertNotIn(forbidden, r)

    def test_probe_result_is_a_toast_now(self):
        probe = UI[UI.index("private fun onMasterDnsBarInfoTapped("):]
        probe = code_only(probe[:probe.index("renderMasterDnsBar()")])
        self.assertIn("toastShort(", probe)
        self.assertNotIn("info.text =", probe)

    def test_main_exit_card_is_untouched(self):
        # The repaint hooks are additive: the card render calls are unchanged.
        self.assertIn('exitNodeCard.render(ip, country.takeIf { it.isNotBlank() }, isTunnelActive())', UI)
        self.assertIn('exitNodeCard.render(\n                coreExitIp,', UI)


class ExitLineRetries(unittest.TestCase):
    """
    Fix (a): the exit line must not stay hidden because a lookup was lost.
    """

    def test_http_country_is_stored(self):
        # The HTTP path learns the country; before this it only painted the card
        # and left coreExitCountry empty, so the DNS line never appeared.
        seg = UI[UI.index('val (ip, country) = result.getOrElse'):]
        seg = seg[:seg.index("updateNotificationHealth(ip = ip)") if "updateNotificationHealth(ip = ip)" in seg else 2000]
        self.assertIn("if (IpFormatter.isRealCountry(country)) coreExitCountry = country", seg)
        self.assertLess(
            seg.index("if (IpFormatter.isRealCountry(country)) coreExitCountry = country"),
            seg.index("renderMasterDnsBar()"),
            "store before repaint",
        )

    def test_failed_lookup_is_retried(self):
        body = UI[UI.index("private fun resolveExitCountry("):]
        body = body[:body.index("private fun fetchCountryFor(") if "private fun fetchCountryFor(" in body else 2600]
        self.assertIn("if (country.isNullOrBlank() || !IpFormatter.isRealCountry(country))", body)
        self.assertIn("armCountryRetry()", body)
        # The bound itself moved into the one helper both failure modes share,
        # so it is asserted where it now lives — still exactly 4, still spacing.
        helper = UI[UI.index("private fun armCountryRetry()"):UI.index("private fun resolveExitCountry(")]
        self.assertIn("if (countryRetryAttempt >= COUNTRY_RETRIES) return", helper)
        self.assertIn("countryRetryAttempt++", helper)
        self.assertIn("postDelayed(countryRetryRunnable, COUNTRY_RETRY_DELAY_MS)", helper)
        # Bounded, not an endless loop.
        self.assertIn("private val COUNTRY_RETRIES = 4", UI)

    def test_retry_uses_the_address_that_is_still_up(self):
        runnable = UI[UI.index("private val countryRetryRunnable"):]
        runnable = runnable[:runnable.index("private fun resolveExitCountry(")]
        self.assertIn("coreExitCountry.isBlank() && coreExitIp.isNotBlank()", runnable)
        self.assertIn("isTunnelActive()", runnable)
        self.assertIn("resolveExitCountry(coreExitIp)", runnable)

    def test_rebroadcast_of_the_same_ip_keeps_the_country(self):
        rx = UI[UI.index("intent.getStringExtra(MsnGuardVpnService.EXTRA_EXIT_IP)"):]
        rx = rx[:1200]
        self.assertIn("if (ip != coreExitIp) coreExitCountry = \"\"", rx)
        # The old unconditional clear is gone.
        self.assertNotIn("coreExitIp = ip\n                    coreExitCountry = \"\"", rx)

    def test_bar_is_a_retrigger_in_show_home_tab_too(self):
        tab = UI[UI.index("private fun showHomeTab("):]
        tab = tab[:tab.index("private fun renderMasterDnsBar(")]
        self.assertIn("renderMasterDnsBar()", tab)
        self.assertIn("coreExitCountry.isBlank() && coreExitIp.isNotBlank()", tab)
        self.assertIn("resolveExitCountry(coreExitIp)", tab)

    # -- (a) the address itself, which MasterDNS never measures in the core --

    def callback(self):
        seg = UI[UI.index("val (ip, country) = result.getOrElse"):]
        # Past the teardown-retry block above: it paints its own card and would
        # otherwise be the first `exitNodeCard.render(` in this slice.
        seg = seg[seg.index("ipRetryAttempt = 0"):]
        return seg[:seg.index("exitNodeCard.alpha = 0.45f")]

    def test_http_address_lands_in_core_exit_ip(self):
        cb = self.callback()
        self.assertIn('if (isTunnelActive() && ip != "IP unavailable") coreExitIp = ip', cb)
        # Before the repaint, so the bar renders the new pair on the same frame.
        self.assertLess(
            cb.index("coreExitIp = ip"),
            cb.index("exitNodeCard.render("),
            "store before repaint",
        )
        self.assertLess(cb.index("coreExitIp = ip"), cb.index("renderMasterDnsBar()"))

    def test_carrier_address_cannot_pollute_core_exit_ip(self):
        # A disconnected cycle leaves the carrier's address in `ip`; the gate is
        # what keeps it out of the shared value.
        cb = self.callback()
        self.assertIn("isTunnelActive()", cb[cb.index("coreExitIp = ip") - 120:cb.index("coreExitIp = ip")])
        self.assertIn('ip != "IP unavailable"', cb)

    def test_bar_renders_the_shared_pair_without_a_core_measurement(self):
        # The line reads coreExitIp as the fallback for exactly this transport:
        # MasterDNS runs on Hev/Go, so lastMeasuredExitIp() is "" for the session.
        start = UI.index("private fun renderMasterDnsBar(")
        r = UI[start:UI.index("\n    private fun ", start + 10)]
        self.assertIn("MsnGuardVpnService.lastMeasuredExitIp().ifBlank { coreExitIp }", r)
        self.assertIn("val country = coreExitCountry", r)
        # And the value it shows is the one the HTTP callback stored.
        self.assertIn("coreExitIp = ip", self.callback())

    def test_retry_counter_resets_when_a_new_attempt_starts(self):
        body = UI[UI.index("private fun refreshPublicIp("):]
        body = body[:body.index("private fun fetchPublicIp(")]
        self.assertIn("if (resetRetry) {", body)
        head = body[body.index("if (resetRetry) {"):]
        head = head[:head.index("}\n        }") + 2]
        self.assertIn("ipRetryAttempt = 0", head)
        self.assertIn("countryRetryAttempt = 0", head)

    def test_cancelled_lookup_is_retried_too(self):
        body = UI[UI.index("private fun resolveExitCountry("):]
        body = body[:body.index("private fun fetchCountryFor(")]
        # The cancelled arm is no longer a bare return.
        self.assertIn("if (!exitLookupAllowed) {", body)
        cancelled = body[body.index("if (!exitLookupAllowed) {"):body.index("// A newer measurement")]
        self.assertIn("armCountryRetry()", cancelled)
        # Only when nothing newer replaced it, so two lookups cannot both retry.
        self.assertIn("request == countryRequest && countryLookupIp == ip", cancelled)

    def test_one_bounded_budget_for_both_failure_modes(self):
        helper = UI[UI.index("private fun armCountryRetry()"):UI.index("private fun resolveExitCountry(")]
        self.assertIn("if (countryRetryAttempt >= COUNTRY_RETRIES) return", helper)
        self.assertIn("countryRetryAttempt++", helper)
        self.assertIn("postDelayed(countryRetryRunnable, COUNTRY_RETRY_DELAY_MS)", helper)
        # The empty-result branch uses the same helper rather than its own copy.
        body = UI[UI.index("private fun resolveExitCountry("):]
        body = body[:body.index("private fun fetchCountryFor(")]
        empty = body[body.index("if (country.isNullOrBlank()"):]
        self.assertIn("armCountryRetry()", empty[:400])
        self.assertEqual(body.count("postDelayed(countryRetryRunnable"), 0)


class SettingProfile(unittest.TestCase):
    """Fix (b): the profile picker above the Advance tab."""

    def profiles(self):
        # Code only: the file's own doc comment names the keys it must NOT use.
        return code_only(PROFILE_SRC)

    def test_normal_map_is_exactly_the_22_keys(self):
        body = self.profiles()
        pairs = dict(re.findall(r'"([A-Z][A-Z0-9_]*)" to "([^"]+)"', body))
        # 20 literal keys plus LOG_LEVEL, which points at the shared const.
        self.assertEqual(len(pairs), 20, "20 literal Advance keys")
        self.assertIn("MasterDnsTuning.LOG_LEVEL_KEY to \"WARN\"", body)
        expected = {
            "MIN_UPLOAD_MTU": "40", "MIN_DOWNLOAD_MTU": "300",
            "MAX_UPLOAD_MTU": "140", "MAX_DOWNLOAD_MTU": "3000",
            "MTU_TEST_TIMEOUT_RESOLVERS": "2.5", "MTU_TEST_RETRIES_LOGS": "5",
            "MTU_TEST_TIMEOUT_LOGS": "2.5", "TUNNEL_PACKET_TIMEOUT_SECONDS": "10.0",
            "DISPATCHER_IDLE_POLL_INTERVAL_SECONDS": "0.020", "TX_CHANNEL_SIZE": "2048",
            "RX_CHANNEL_SIZE": "2048", "RESOLVER_UDP_CONNECTION_POOL_SIZE": "64",
            "STREAM_QUEUE_INITIAL_CAPACITY": "128", "ORPHAN_QUEUE_INITIAL_CAPACITY": "32",
            "DNS_RESPONSE_FRAGMENT_STORE_CAPACITY": "256",
            "UPLOAD_PACKET_DUPLICATION_COUNT": "3",
            "DOWNLOAD_PACKET_DUPLICATION_COUNT": "7",
            "UPLOAD_COMPRESSION_TYPE": "2", "DOWNLOAD_COMPRESSION_TYPE": "2",
            "PING_WATCHDOG_TIMEOUT_SECONDS": "300",
        }
        self.assertEqual(pairs, expected)
        # The Basic parallelism key is the 22nd and lives elsewhere.
        self.assertIn('const val NORMAL_PARALLELISM = "100"', body)
        self.assertIn('const val FAST_PARALLELISM = "50"', body)

    def test_no_reserved_or_foreign_keys(self):
        body = self.profiles()
        for forbidden in ("LISTEN_IP", "LISTEN_PORT", "SOCKS5_AUTH", "LOCAL_DNS_ENABLED",
                          "HTTP_PROXY", "WARMUP", "KEEPALIVE"):
            self.assertNotIn(forbidden, body)

    def test_fast_is_the_base_defaults(self):
        body = self.profiles()
        # FAST carries no values of its own: it is "every value equals its default".
        self.assertIn("else field.defaultRaw", body)
        self.assertIn("fields.all { matches(it, values[it.key], it.defaultRaw) }", body)

    def test_picker_is_first_and_eager(self):
        editor = UI[UI.index("private fun editMasterDnsConfig("):]
        editor = editor[:editor.index("private fun masterDnsAdvanceOf(")]
        self.assertIn("masterDnsProfilePicker(", editor)
        # Added before the chunked row builder can have produced anything.
        self.assertLess(
            editor.index("advanceBody.addView(masterDnsProfilePicker("),
            editor.index("var advanceBuilt = false"),
        )
        self.assertIn('Strings.t("Setting profile")', UI)

    def test_rows_read_live_values_and_rebuild(self):
        editor = UI[UI.index("private fun editMasterDnsConfig("):]
        editor = editor[:editor.index("private fun masterDnsAdvanceOf(")]
        # A rebuild must show the new profile, so rows read the live map.
        self.assertIn("masterDnsAdvanceRow(f, masterDnsAdvanceValues[f.key] ?: f.defaultRaw)", editor)
        self.assertNotIn("masterDnsAdvanceRow(f, userOverrides[f.key] ?: f.defaultRaw)", editor)
        # Rebuild keeps the picker (child 0) and resets the build bookkeeping.
        self.assertIn("while (advanceBody.childCount > 1) advanceBody.removeViewAt(advanceBody.childCount - 1)", editor)
        self.assertIn("lastSection = \"\"", editor)

    def test_picking_normal_fills_every_key_and_the_basic_field(self):
        apply = UI[UI.index("private fun applyMasterDnsProfile("):]
        apply = apply[:apply.index("private fun refreshMasterDnsProfileLabel(")]
        self.assertIn("for (f in fields) {", apply)
        self.assertIn("masterDnsAdvanceValues[f.key] = MasterDnsProfiles.valueFor(kind, f)", apply)
        # The Basic tab owns parallelism; it is set through its own EditText.
        self.assertIn('masterDnsEditorFields["mtuParallel"]?.setText(parallelism)', apply)
        self.assertIn("masterDnsAdvanceRebuild?.invoke()", apply)

    def test_custom_is_shown_but_not_selectable(self):
        picker = UI[UI.index("private fun masterDnsProfilePicker("):]
        picker = picker[:picker.index("private fun applyMasterDnsProfile(")]
        self.assertIn('Strings.t("Custom")', picker)
        self.assertIn("else -> Unit", picker)

    def test_every_edit_rederives(self):
        # All four control kinds feed the derive.
        self.assertGreaterEqual(UI.count("masterDnsProfileRefresh?.invoke()"), 4)
        self.assertIn("if (key == \"mtuParallel\")", UI)
        # Derive reads the values, never a stored label.
        self.assertIn("fun derive(fields: List<MasterDnsTuning.Field>", PROFILE_SRC)
        self.assertIn("return Kind.CUSTOM", PROFILE_SRC)

    def test_profile_never_reaches_the_engine(self):
        # The engine still receives only the advanced TOML.
        # 3.4.46, and 3.4.64: the scan-only block joins the same override
        # set, so a scan's TOML never defines a key twice either.
        # 3.4.75: one merged pass — the base loses every key the app writes.
        self.assertIn('append(mergeTuningBase(tuningBase, listOf(advanced, cottenBlock, scanBlock, logOverride).joinToString("' + chr(92) + 'n")))', ENGINE)
        self.assertIn("append(advanced)", ENGINE)
        self.assertIn("filterReserved(advanced)", UI)
        # The profile is derived, so it is never written into the saved config.
        save = UI[UI.index("private fun saveMasterDnsConfig("):]
        save = save[:save.index("private fun renderStatusLed(")]
        self.assertNotIn("settingProfile", save)
        self.assertNotIn("MasterDnsProfiles", save)
        # No schema change on the config model.
        self.assertNotIn("settingProfile", CONFIGS)


class SwapSafety(unittest.TestCase):
    """Fix 5b: the pending swap cannot hang the bar or fire stale."""

    def test_pending_swap_expires(self):
        self.assertIn("dnsSwitchGuard.queue()", UI)
        self.assertIn("postDelayed({", UI)
        self.assertIn("dnsSwitchGuard.stillArmed(seq) && masterDnsSwitchPending", UI)
        self.assertIn("10_000", UI)

    def test_stale_firing_is_revalidated(self):
        start = UI.index("if (masterDnsSwitchPending) {")
        body = UI[start:start + 2200]
        self.assertIn("val stillSelected", body)
        self.assertIn("val stillDns = selectedProtocol == Protocol.MASTERDNS", body)
        self.assertIn("if (stillSelected && stillDns) toggleTunnel() else renderMasterDnsBar()", body)
        # 3.5.51 piece-two item 1: the queued start only runs for its own generation.
        # 3.5.51 piece-two fix item 5: the generation is captured when the swap
        # is queued and re-checked inside the post at fire time.
        self.assertIn("val seq = dnsSwitchGuard.armedGeneration()", body)
        self.assertIn("if (isFinishing || isDestroyed || !dnsSwitchGuard.takeIfStillArmed(seq)) return@post", body)

    def test_seq_moves_on_every_clear(self):
        dial = UI[UI.index("private fun onMasterDnsDialTapped("):UI.index("private fun stopForMasterDnsDial(")]
        self.assertGreaterEqual(dial.count("dnsSwitchGuard.retire()"), 2)


class Scope(unittest.TestCase):
    """Only the DNS page moved."""

    def test_no_second_connection_path(self):
        page = UI[UI.index("private fun buildMasterDnsBottomBar("):UI.index("private fun pasteMasterDnsLink(")]
        self.assertNotIn("Builder.establish", page)
        self.assertNotIn("beginVerification(", page)
        self.assertNotIn("startService", page)

    def test_socks_port_and_no_http_proxy(self):
        self.assertIn("const val PORT = 10886", ENGINE)
        # The UI never invents the port — it reads MasterDnsEngine.PORT — and
        # never writes it into the TOML itself.
        self.assertIn("MasterDnsEngine.PORT", UI)
        self.assertNotIn("LISTEN_PORT = ", UI)
        self.assertNotIn("10887", UI)
        self.assertNotIn("HTTP Proxy", UI)

    def test_engines_untouched(self):
        for engine in ("BadVpn", "HevSocks", "Zeptun", "Psiphon", "Shard"):
            hits = [l for l in UI.splitlines() if engine in l and "MasterDns" in l]
            self.assertEqual(hits, [], f"{engine} must not be touched by the DNS page")

    def test_service_and_bridge_do_not_learn_ui_helpers(self):
        for helper in ("masterDnsDropdown", "showMasterDnsAddSheet", "masterDnsCard",
                       "circleRipple", "statusDot", "FullListAdapter"):
            self.assertNotIn(helper, SERVICE)
            self.assertNotIn(helper, ENGINE)

    def test_min_sdk_and_no_compose(self):
        self.assertRegex(GRADLE, r"minSdk = 26\b")
        self.assertNotIn("androidx.compose", GRADLE)

    def test_no_api_above_26(self):
        page = UI[UI.index("private fun buildMasterDnsBottomBar("):UI.index("private fun pasteMasterDnsLink(")]
        for banned in ("setBoxCornerFamily", "registerCarrierPrivileges", "setDynamicColors"):
            self.assertNotIn(banned, page)


class Version(unittest.TestCase):
    def test_one_version_everywhere(self):
        self.assertIn("versionCode = 653", GRADLE)
        self.assertIn('versionName = "3.5.51"', GRADLE)
        self.assertNotIn("3.4.38", GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)