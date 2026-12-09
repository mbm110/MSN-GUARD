#!/usr/bin/env python3
"""Contract: the DNS section's buttons and switches look like PingNG's (3.4.58).

PingNG draws a plain Material 3 `Button` for "Find Desync Setting" / "MSP
Setting" — 40dp tall, fully pill-shaped, 24dp/8dp inner padding, `labelLarge`
text that its `Theme.kt` sets to 13sp — and a plain Material 3 `Switch` at
`Modifier.scale(0.8f)`. Its static theme is a light one, so the colours the
device actually draws were measured off the user's own screenshots: button fill
`#84D2E6` with `#003A49` text, switch ON track `#84D2E6` with `#003640` thumb.

Four things are pinned here, and only for the DNS section:

1. `segmented()` — the only builder the DNS rows use — sizes and colours its
   buttons by those numbers, in both the selected and unselected state.
2. The unselected fill/text stay the app's own surface variant and ink
   (`#111A20` / `#EAF6F3`), and the selected text is no longer white.
3. `dnsSwitch()` is scaled to 0.8 and uses the measured pairs, while its outline
   ring survives.
4. Everything outside the two helpers is untouched: the shared
   `createSettingsButton` still sizes the app's other 35 buttons, and no file
   outside the DNS helpers was edited.

Run: python3 tests/test_dns_controls_pingng_contract.py
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
STYLE = (APP / "DnsControlStyle.kt").read_text(encoding="utf-8")
PALETTE = (APP / "AppAppearance.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def slice_between(text, start, end):
    """The text from `start` up to the next `end` (both literals)."""
    i = text.index(start)
    j = text.index(end, i)
    return text[i:j]


def const(name):
    """The literal a `const val` in DnsControlStyle.kt is assigned."""
    m = re.search(r"const val %s\s*=\s*([^\n]+)" % re.escape(name), STYLE)
    assert m, "DnsControlStyle.%s is missing" % name
    return m.group(1).strip()


SEGMENTED = slice_between(UI, "fun segmented(", "fun querySizePicker(")
SWITCH = slice_between(UI, "fun dnsSwitch(", "fun caption(text: String)")
SHARED = slice_between(UI, "private fun createSettingsButton(", "private fun openLink(")


class SegmentedGeometry(unittest.TestCase):
    """40dp pill, 13sp label, 24dp/8dp padding — in both states."""

    def test_height_is_forty_dp(self):
        self.assertEqual("40", const("BUTTON_HEIGHT_DP"))
        self.assertIn("dp(DnsControlStyle.BUTTON_HEIGHT_DP)", SEGMENTED)
        self.assertNotIn("dp(44)", SEGMENTED, "the old 44dp row must be gone")

    def test_corner_is_a_full_pill(self):
        self.assertEqual("20", const("BUTTON_CORNER_DP"))
        self.assertIn("val radius = DnsControlStyle.BUTTON_CORNER_DP", SEGMENTED)
        self.assertIn("roundedBackground(fill, radius, fill)", SEGMENTED)
        self.assertNotIn(", 16,", SEGMENTED, "the old 16dp corner must be gone")

    def test_label_is_thirteen_sp(self):
        self.assertEqual("13f", const("BUTTON_TEXT_SP"))
        self.assertIn("textSize = DnsControlStyle.BUTTON_TEXT_SP", SEGMENTED)

    def test_padding_is_24_by_8(self):
        self.assertEqual("24", const("BUTTON_H_PADDING_DP"))
        self.assertEqual("8", const("BUTTON_V_PADDING_DP"))
        self.assertIn("dp(DnsControlStyle.BUTTON_H_PADDING_DP)", SEGMENTED)
        self.assertIn("dp(DnsControlStyle.BUTTON_V_PADDING_DP)", SEGMENTED)
        self.assertNotIn("dp(18)", SEGMENTED, "the old 18dp side padding must be gone")

    def test_layout_is_still_equal_width_with_the_same_gap(self):
        self.assertEqual("6", const("BUTTON_GAP_DP"))
        self.assertIn("LinearLayout.LayoutParams(0, dp(DnsControlStyle.BUTTON_HEIGHT_DP), 1f)", SEGMENTED)
        self.assertIn("marginStart = dp(DnsControlStyle.BUTTON_GAP_DP)", SEGMENTED)

    def test_focus_ring_follows_the_new_shape(self):
        # The shared helper stamped a 16dp rectangle at creation; paint() must
        # re-register the ring with this row's fill and radius.
        self.assertIn("b.highlightOnFocus(radius, fill, fill)", SEGMENTED)


class SegmentedColors(unittest.TestCase):
    """Selected = measured PingNG pair; unselected = unchanged."""

    def test_selected_pair_is_measured_pingng(self):
        self.assertEqual("0xFF84D2E6.toInt()", const("SELECTED_BACKGROUND"))
        self.assertEqual("0xFF003A49.toInt()", const("SELECTED_TEXT"))
        self.assertIn(
            "val fill = if (active) DnsControlStyle.SELECTED_BACKGROUND else SURFACE_VARIANT",
            SEGMENTED,
        )
        self.assertIn(
            "b.setTextColor(if (active) DnsControlStyle.SELECTED_TEXT else INK)",
            SEGMENTED,
        )

    def test_selected_text_is_not_white(self):
        self.assertNotIn("Color.WHITE", SEGMENTED)
        self.assertNotIn("palette.primary else SURFACE_VARIANT", SEGMENTED)

    def test_unselected_state_keeps_the_app_surface_and_ink(self):
        # Unchanged by design — the dark palette still spells these two out.
        self.assertIn("surfaceVariant = 0xFF111A20.toInt()", PALETTE)
        self.assertIn("ink = 0xFFEAF6F3.toInt()", PALETTE)
        self.assertIn("else SURFACE_VARIANT", SEGMENTED)
        self.assertIn("else INK", SEGMENTED)


class DnsSwitches(unittest.TestCase):
    """Plain Material 3 switch at 0.8 scale with the measured pairs."""

    def test_scale_is_eight_tenths(self):
        self.assertEqual("0.8f", const("SWITCH_SCALE"))
        self.assertIn("scaleX = DnsControlStyle.SWITCH_SCALE", SWITCH)
        self.assertIn("scaleY = DnsControlStyle.SWITCH_SCALE", SWITCH)

    def test_tints_are_the_measured_pairs(self):
        self.assertEqual("0xFF84D2E6.toInt()", const("SWITCH_TRACK_ON"))
        self.assertEqual("0xFF003640.toInt()", const("SWITCH_THUMB_ON"))
        self.assertEqual("0xFF33353D.toInt()", const("SWITCH_TRACK_OFF"))
        self.assertEqual("0xFF938F99.toInt()", const("SWITCH_THUMB_OFF"))
        self.assertIn("DnsControlStyle.SWITCH_TRACK_ON", SWITCH)
        self.assertIn("DnsControlStyle.SWITCH_TRACK_OFF", SWITCH)
        self.assertIn("DnsControlStyle.SWITCH_THUMB_ON", SWITCH)
        self.assertIn("DnsControlStyle.SWITCH_THUMB_OFF", SWITCH)
        self.assertNotIn("palette.primaryContainer", SWITCH)

    def test_ON_track_matches_the_selected_button(self):
        self.assertEqual(const("SELECTED_BACKGROUND"), const("SWITCH_TRACK_ON"))

    def test_outline_ring_survives(self):
        self.assertIn("trackDecorationTintList = dnsStates(", SWITCH)
        self.assertIn("dnsStroke", SWITCH)


class BlastRadius(unittest.TestCase):
    """Only the DNS helpers moved."""

    def test_segmented_has_exactly_two_call_sites(self):
        self.assertEqual(2, len(re.findall(r"= segmented\(", UI)))

    def test_shared_button_helper_is_untouched(self):
        # Its 15sp label and 18dp padding still size every other button.
        self.assertIn("label(text, 15f, textColorOverride ?: INK, TypefaceStyle.MEDIUM)", SHARED)
        self.assertIn("setPadding(dp(18), 0, dp(18), 0)", SHARED)
        # 3.4.85: an explicit fill (START) keeps its own stroke; the default fill
        # is stroked with itself in dark and framed in light — still 16dp, still
        # the one helper.
        self.assertIn("val buttonFill = backgroundOverride ?: SURFACE_VARIANT", SHARED)
        self.assertIn("val buttonStroke = backgroundOverride ?: frameStroke(buttonFill)", SHARED)
        self.assertIn("roundedBackground(buttonFill, 16, buttonStroke)", SHARED)

    def test_switches_still_go_through_the_one_helper(self):
        self.assertIn("dnsSwitch(checked)", UI)
        # Scoped to the DNS toggle builder: other pages legitimately build their
        # own switches, only this one must go through the DNS style.
        toggle = slice_between(
            UI,
            "fun toggle(title: String, checked: Boolean, note: String",
            "val ssh = MasterDnsConfigs.isSshMode(engine)",
        )
        self.assertIn("dnsSwitch(checked)", toggle)
        self.assertNotIn(
            "val sw = com.google.android.material.materialswitch.MaterialSwitch(this)",
            toggle,
            "a raw MaterialSwitch bypasses the DNS style",
        )


class OneSwitchEverywhere(unittest.TestCase):
    """Every DNS page builds its toggle through `dnsSwitch()` — none hand-rolls.

    Before 3.4.58 the Locked Profile page had the PingNG switch while the
    StormDNS editor's Fast mode, the Advanced BOOL rows and all four Export
    Profile switches built their own `MaterialSwitch`. Same section, seven
    different toggles. The helper is a class member now, and this class pins
    that each of those call sites uses it.
    """

    def test_only_one_materialswitch_construction_remains(self):
        self.assertEqual(
            1,
            UI.count("MaterialSwitch(this)"),
            "a second MaterialSwitch construction means a page drifted again",
        )
        helper = slice_between(UI, "private fun dnsSwitch(", "private fun buildSlipNetSection(")
        self.assertIn("MaterialSwitch(this)", helper)

    def test_helper_and_tint_pair_are_class_members(self):
        # Four builders call the helper, so a local definition cannot serve them.
        self.assertEqual(1, len(re.findall(r"\n    private fun dnsSwitch\(", UI)))
        self.assertEqual(1, len(re.findall(r"\n    private fun dnsStates\(", UI)))
        # …and the local copies inside the Locked Profile builder are gone.
        self.assertNotIn("\n        fun dnsSwitch(", UI)
        self.assertNotIn("\n        fun dnsStates(", UI)

    def test_fast_mode_switch_uses_the_helper(self):
        block = slice_between(UI, "val fastSwitch =", "masterDnsFastValue = fastSwitch.isChecked")
        self.assertIn("dnsSwitch(existing?.fastMode ?: true)", block)
        # The value it writes on toggle is the feature; the look is the fix.
        self.assertIn("masterDnsFastValue = on", block)
        # 3.4.80: the profile label reads this switch, so the toggle re-derives it.
        self.assertIn("masterDnsProfileRefresh?.invoke()", block)

    def test_advanced_bool_rows_use_the_helper(self):
        block = slice_between(
            UI,
            "MasterDnsTuning.Kind.BOOL ->",
            "com.google.android.material.textfield.TextInputLayout(this).apply",
        )
        self.assertIn('val sw = dnsSwitch(shown.equals("true", ignoreCase = true))', block)
        self.assertIn('masterDnsAdvanceValues[f.key] = if (on) "true" else "false"', block)
        # The hand-rolled 0.8 scale and green track are gone with it.
        self.assertNotIn("scaleX", block)
        self.assertNotIn("trackTintList", block)

    def test_export_dialog_switches_use_the_helper(self):
        for name, label_key in (
            ("lockSwitch", "Lock for distribution"),
            ("hideResolversSwitch", "Hide DNS resolver"),
            ("expirationSwitch", "Set expiration"),
            ("reshareSwitch", "Allow re-sharing"),
        ):
            self.assertIn('val %s = dnsSwitch(false)' % name, UI)
            # The label is a view of its own now: dnsSwitch() scales the whole
            # view around its centre, so text carried inside it lands in the
            # middle of the row instead of the left edge.
            self.assertIn('switchRow(%s, Strings.t("%s"))' % (name, label_key), UI)
        # The dialog still reads the live state when Export is pressed.
        self.assertIn("hideResolvers = hideResolversSwitch.isChecked", UI)
        self.assertIn("allowResharing = reshareSwitch.isChecked", UI)
        self.assertIn("lockSwitch.setOnCheckedChangeListener", UI)

    def test_export_switch_row_is_label_left_switch_right(self):
        row = slice_between(UI, "fun switchRow(", "val lockSwitch")
        self.assertIn("label(title, 14f, INK, TypefaceStyle.REGULAR)", row)
        self.assertIn(
            "LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)", row
        )
        self.assertIn("row.gravity = Gravity.CENTER_VERTICAL", row)
        self.assertIn("row.addView(sw)", row)
        # Every row is given the dialog's full width: inside a wrap-content
        # parent a weight-1 label with width 0 measures to zero and disappears.
        for name in ("lockSwitch", "hideResolversSwitch", "expirationSwitch", "reshareSwitch"):
            self.assertIsNotNone(
                re.search(
                    r"switchRow\(%s, Strings\.t\([^)]*\)\), LinearLayout\.LayoutParams\(\s*"
                    r"ViewGroup\.LayoutParams\.MATCH_PARENT" % name,
                    UI,
                ),
                "%s's row must be MATCH_PARENT wide" % name,
            )

    def test_no_switch_carries_its_own_label(self):
        # A MaterialSwitch that holds its label is a switch whose 0.8 scale
        # resizes the text and drags both ends toward the row's centre.
        self.assertEqual(0, len(re.findall(r"dnsSwitch\([^)]*\)\.apply \{\s*text =", UI)))
        helper = slice_between(UI, "private fun dnsSwitch(", "private fun buildSlipNetSection(")
        self.assertNotIn("text =", helper)

    def test_no_hand_written_tint_arrays_outside_the_pair(self):
        # dnsStates() is the only place that spells out state_checked now.
        self.assertEqual(1, UI.count("state_checked"))

    def test_no_switch_is_built_outside_the_helper(self):
        # Belt and braces: one construction, and it is the helper's own. A
        # `MaterialSwitch(` anywhere else — however spelled, however indented —
        # fails here, which is what keeps a new DNS page from drifting.
        self.assertEqual(1, len(re.findall(r"MaterialSwitch\(", UI)))
        helper_line = UI.index("private fun dnsSwitch(")
        construction = UI.index("MaterialSwitch(this)")
        self.assertLess(helper_line, construction)
        self.assertGreater(UI.index("private fun buildSlipNetSection("), construction)


class Version(unittest.TestCase):
    def test_single_step_bump(self):
        self.assertIn("versionCode = 593", GRADLE)
        self.assertIn('versionName = "3.4.85"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)