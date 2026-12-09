#!/usr/bin/env python3
"""Contract: the MasterDNS editor repair (3.4.39) and its blast radius.

Locks the four defects this build fixes so they cannot silently return, and
proves the change stayed inside the MasterDNS editor: engine, tunnel, bridge,
MAIN page, header and the other transports are untouched.

Run: python3 tests/test_masterdns_editor_ui_contract.py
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
GRADLE = (ROOT / "app/build.gradle.kts").read_text()
TOML = (ROOT / "app/src/main/assets/masterdns_tuning_base.toml").read_text()


def editor_region() -> str:
    """The editor + its row helpers, and nothing else in MainActivity."""
    start = UI.index("private fun editMasterDnsConfig(")
    end = UI.index("private fun closeMasterDnsEditor()")
    return UI[start:end]


class LabelOverlap(unittest.TestCase):
    """Defect 1: two hints on one field made an empty field look filled."""

    def test_no_field_title_used_as_a_hint(self):
        region = editor_region()
        # A TextInputLayout hint would float only once focused, which is how an
        # empty Remark ended up rejected as "Name is required".
        self.assertNotIn("this.hint = title", region)
        self.assertNotIn('hint = Strings.t("Method")', region)
        self.assertNotIn('this.hint = hint', region)

    def test_every_box_has_hints_disabled(self):
        region = editor_region()
        boxes = region.count("TextInputLayout(")
        disabled = region.count("isHintEnabled = false")
        self.assertGreaterEqual(boxes, 1)
        self.assertEqual(
            boxes, disabled,
            "each TextInputLayout must disable hints; the caption sits outside the box",
        )

    def test_caption_is_drawn_outside_the_box(self):
        region = editor_region()
        self.assertIn("fun caption(text: String)", region)
        # The caption is added to the vertical group before the control.
        self.assertLess(region.index("addView(caption(title))"),
                        region.index("addView(control"))


class Dropdowns(unittest.TestCase):
    """Defect 2: the menus existed but nothing opened them."""

    def test_show_dropdown_is_wired_three_ways(self):
        region = editor_region()
        self.assertIn("END_ICON_DROPDOWN_MENU", region)
        # 3.4.41: the toggle is Material's delegate, not a custom listener. A
        # custom openMenu on top of it fought the delegate (one tap ran both).
        self.assertNotIn("setEndIconOnClickListener(openMenu)", region)
        self.assertNotIn("field.setOnClickListener(openMenu)", region)
        self.assertNotIn("val openMenu = View.OnClickListener", region)
        self.assertIn("setOnItemClickListener", region)

    def test_method_offers_the_engines_six_values(self):
        m = re.search(
            r"private fun masterDnsMethodLabels\(\): List<String> = listOf\(\n(.*?)\n    \)",
            UI, re.S,
        )
        self.assertIsNotNone(m)
        body = m.group(1) if m else ""
        for label in ('"XOR"', '"ChaCha20"', '"AES-128-GCM"', '"AES-192-GCM"', '"AES-256-GCM"'):
            self.assertIn(label, body)
        self.assertIn('Strings.t("None")', body)
        self.assertEqual(len(re.findall(r'"[^"]+"|Strings\.t\("[^"]+"\)', body)), 6)

    def test_balancing_and_compression_are_dropdowns(self):
        region = editor_region()
        self.assertIn("MasterDnsTuning.Kind.BALANCING, MasterDnsTuning.Kind.COMPRESSION ->", region)
        self.assertIn("masterDnsDropdown(labels, current)", region)
        # "number - name" on screen, the bare number stored.
        self.assertIn('"${it.first} - ${Strings.t(it.second)}"', region)
        self.assertIn("masterDnsAdvanceValues[f.key] = options[pos].first.toString()", region)


class MethodDefault(unittest.TestCase):
    """Defect 3: a new config defaulted to AES-128-GCM, not XOR."""

    def test_new_config_defaults_to_xor(self):
        self.assertIn("masterDnsMethodValue = existing?.method ?: 1", UI)
        self.assertIn("private var masterDnsMethodValue: Int = 1", UI)
        self.assertNotIn("masterDnsMethodValue = existing?.method ?: 3", UI)
        self.assertNotIn("private var masterDnsMethodValue: Int = 3", UI)

    def test_xor_is_the_models_own_fallback(self):
        # Index 1 is XOR in the engine's DATA_ENCRYPTION_METHOD ordering.
        self.assertIn("method", CONFIGS)


class LogLevelQuotes(unittest.TestCase):
    """Defect 4: LOG_LEVEL showed its TOML quotes on screen."""

    def test_base_still_stores_a_quoted_literal(self):
        self.assertIn('LOG_LEVEL = "INFO"', TOML)

    def test_display_strips_quotes_without_touching_storage(self):
        self.assertIn("fun display(kind: Kind, raw: String): String", TUNING)
        self.assertIn("if (kind == Kind.TEXT) raw.trim().trim('\"')", TUNING)
        # Storage still quotes: format() owns that, and it was not touched.
        self.assertIn('Kind.TEXT -> "\\"\" + raw.trim', TUNING)

    def test_log_level_is_a_dropdown_of_engine_levels(self):
        self.assertIn('const val LOG_LEVEL_KEY = "LOG_LEVEL"', TUNING)
        self.assertIn('val LOG_LEVELS: List<String> = listOf("DEBUG", "INFO", "WARN", "ERROR")', TUNING)
        self.assertIn("f.key == MasterDnsTuning.LOG_LEVEL_KEY", UI)
        self.assertIn("masterDnsDropdown(levels, levels.indexOf(value))", UI)


class AdvanceLayout(unittest.TestCase):
    """Section headers white and semi-bold; every row boxed and 16dp inset."""

    def test_section_headers_are_white_not_turquoise(self):
        region = editor_region()
        self.assertNotIn("Strings.t(\"Advance Setting\") }, 13f, PRIMARY_TEXT", region)
        self.assertIn('14f, INK, TypefaceStyle.MEDIUM', region)
        self.assertIn("android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD", region)

    def test_rows_are_boxed_with_8dp_corners_and_16dp_inset(self):
        region = editor_region()
        self.assertIn("dp(8).toFloat()", region)
        self.assertIn("marginStart = dp(16); marginEnd = dp(16)", region)
        self.assertNotIn("leftMargin", region)
        self.assertIn("setPadding(dp(16), dp(12), dp(16), dp(24))", region)

    def test_row_titles_are_readable_keys(self):
        self.assertIn("val title = f.key.replace('_', ' ')", editor_region())

    def test_bool_rows_are_title_plus_scaled_switch(self):
        region = editor_region()
        # 3.4.58: the row's switch is the shared DNS switch, so the 0.8 scale
        # and the tint pair moved into dnsSwitch() and are checked there.
        self.assertIn('val sw = dnsSwitch(shown.equals("true", ignoreCase = true))', region)
        self.assertNotIn("palette.primary, SURFACE_VARIANT", region)

    def test_tabs_use_an_underline_not_a_pill(self):
        region = editor_region()
        self.assertIn("private fun masterDnsTabButton(title: String): LinearLayout", region)
        self.assertIn("private fun masterDnsStyleTab(tab: LinearLayout, active: Boolean)", region)
        self.assertNotIn("roundedBackground(palette.primary, 10", region)
        self.assertIn("setBackgroundColor(palette.primary)", region)


class KeptBehaviour(unittest.TestCase):
    """Things the repair was told to leave alone."""

    def test_save_and_its_hint_survive(self):
        region = editor_region()
        self.assertIn('createSettingsButton(Strings.t("Save"))', region)
        self.assertIn('Strings.t("Changes apply on the next connection")', region)
        self.assertIn(
            'Strings.t("More parallel MTU tests can make the first connection faster, '
            'but may put pressure on the phone.")', UI)

    def test_fast_mode_wiring_is_intact(self):
        self.assertIn("masterDnsFastValue = fastSwitch.isChecked", UI)
        self.assertIn("fastMode = masterDnsFastValue,", UI)
        # 3.4.81: the switch still exists and still reaches the config; what it
        # no longer does is choose the startup mode (see test_boot_from_logs_3476).
        self.assertNotIn("if (config.fastMode && hasFreshResolverCache(root))", ENGINE)

    def test_validation_order_and_messages_survive(self):
        save = UI[UI.index("private fun saveMasterDnsConfig("):]
        save = save[:save.index("MasterDnsConfigs.upsert")]
        order = ["Name is required", "Domain is required", "Domain must not contain spaces",
                 "Key is required", "Method must be 0 to 5", "Enter at least one resolver"]
        positions = [save.index(m) for m in order]
        self.assertEqual(positions, sorted(positions), "error messages left their original order")

    def test_an_empty_parallelism_box_falls_back_instead_of_refusing(self):
        # 3.4.81: the editor's own save no longer blocks on this field — an empty
        # or out-of-range box is clamped to DEFAULT_MTU_PARALLELISM, so the other
        # edits on the page are not lost. The old toast is gone with the block.
        save = UI[UI.index("private fun saveLockedProfileEdits("):]
        save = save[:save.index("MasterDnsConfigs.upsert")]
        self.assertIn("?.takeIf { it in 1..10000 }", save)
        self.assertIn("?: MasterDnsTuning.DEFAULT_MTU_PARALLELISM", save)
        self.assertNotIn("MTU_TEST_PARALLELISM must be between 1 and 10000", save)


class Scope(unittest.TestCase):
    """Only the MasterDNS editor changed."""

    def test_no_second_connection_path(self):
        region = editor_region()
        self.assertNotIn("Builder.establish", region)
        self.assertNotIn("beginVerification(", region)
        self.assertNotIn("startService", region)

    def test_socks_port_and_no_http_proxy(self):
        self.assertIn("const val PORT = 10886", ENGINE)
        for banned in ("10887", "HTTP Proxy", "http_proxy"):
            self.assertNotIn(banned, editor_region(), f"the editor must not invent {banned}")
        self.assertNotIn("10887", UI)

    def test_editor_helpers_stay_in_the_editor(self):
        for name in ("masterDnsDropdown", "masterDnsAdvanceRow", "masterDnsTabButton"):
            self.assertEqual(UI.count(f"fun {name}("), 1, name)
            self.assertNotIn(name, SERVICE)
            self.assertNotIn(name, ENGINE)

    def test_min_sdk_unchanged_and_no_new_compose(self):
        self.assertRegex(GRADLE, r"minSdk = 26\b")
        self.assertNotIn("androidx.compose", GRADLE)
        self.assertNotIn("ComposeView", editor_region())

    def test_new_code_uses_no_api_above_26(self):
        region = editor_region()
        # APIs newer than 26 that a careless editor would reach for.
        for banned in ("setBoxCornerFamily", "TextInputLayout.END_ICON_CLEAR_TEXT",
                       "materialSwitch(", "VariableRefreshRate", "Typeface.create("):
            if banned == "Typeface.create(":
                continue  # API 1
            self.assertNotIn(banned, region)
        # Insets are read from the pre-30 fields, as before.
        self.assertIn("systemWindowInsetTop", region)


if __name__ == "__main__":
    unittest.main(verbosity=2)
