"""3.4.85: the light theme's settings surfaces wear a Foxy frame; the dark one
does not move a pixel.

The light theme was flat: every card, field, pill and row drew the same hairline
`divider`, the input boxes had no outline at all, the pills at the bottom of the
DNS page were outlines-less rectangles, and the shared toggle lit its ON state
with `primary` — the teal — carrying a `primaryContainer` thumb, which on white
is a near-black dot on a teal track: a switch that reads as a dirty black pill.
The DNS page's own switches never had that problem: they take four fixed state
colours from [DnsControlStyle].

So one rule, applied through the shared builders instead of page by page:

  item 1 — the light theme frames a settings surface in a ramp of accents —
            violet, blue, green, amber — cycled surface by surface, the way the
            Foxy page frames its own rows. The dark theme gets its old stroke
            back, because every call site asks `palette.isLight` first.

  item 2 — the shared builders carry it: `navRow`, `createToggleRow`,
            `createSettingsButton`, `settingsField`, the DNS `outline()` boxes
            and `masterDnsDropdown`. A surface that goes through one of these is
            framed; a page cannot be left out by forgetting it.

  item 3 — the light theme's toggle is the DNS page's toggle: the same four
            colours, on and off. The dark theme keeps its neon track, untouched.

  item 4 — the Foxy settings page itself is not touched: its cards keep the
            plain divider, and no frame call may appear in its body.

  item 5 — the GET IDENTITY label stays `primaryContainer`. White on the light
            palette's `primary` (#0E9C82) measures 3.4:1, under the 4.5:1 floor
            for a 15sp label, so it is not made white; the dark label on that
            teal measures 5.1:1 and stays as it is.

The dark-theme half is a structural check by construction: every light decision
sits behind `isLight`, and the dark branch of each helper is the code it had.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = (APP / "MainActivity.kt").read_text(encoding="utf-8")
ORBIT = (APP / "OrbitSettings.kt").read_text(encoding="utf-8")
APPEARANCE = (APP / "AppAppearance.kt").read_text(encoding="utf-8")
STYLE = (APP / "DnsControlStyle.kt").read_text(encoding="utf-8")


def block(src, marker):
    """The balanced {…} block that follows `marker`."""
    at = src.index(marker)
    start = src.index("{", at)
    depth = 0
    i = start
    while i < len(src):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
        i += 1
    raise AssertionError("unbalanced block after " + marker)


class Item1OneRampForTheLightTheme(unittest.TestCase):
    def test_light_is_decided_by_the_lighting_model(self):
        self.assertIn("val AppAppearance.Palette.isLight: Boolean get() = lighting.elevationDp > 0f", APPEARANCE)

    def test_the_ramp_is_violet_blue_green_amber(self):
        at = APPEARANCE.index("val AppAppearance.Palette.frameRamp")
        ramp = APPEARANCE[at : APPEARANCE.find("\n\n", at)]
        self.assertIn("neonViolet, neonBlue, mint, amber", ramp)

    def test_the_dark_theme_gets_its_own_stroke_back(self):
        at = MAIN.index("private fun frameStroke(")
        fn = MAIN[at : MAIN.index("\n\n", at)]
        self.assertIn("frameAccent() ?: fallback", fn)

    def test_the_activity_cycles_one_counter(self):
        fn = MAIN[MAIN.index("private fun frameAccent()") :]
        fn = fn[: fn.index("\n\n")]
        self.assertIn("if (palette.isLight)", fn)
        self.assertIn("palette.frameRamp[", fn)
        self.assertIn("else null", fn)


class Item2TheSharedBuildersCarryIt(unittest.TestCase):
    def test_settings_rows(self):
        at = MAIN.index("private fun navRow(")
        self.assertIn("frameAccent = frameAccent(),", MAIN[at : MAIN.index("\n\n", at)])

    def test_toggle_rows(self):
        self.assertIn("frameAccent = frameAccent(),", MAIN[MAIN.index("private fun createToggleRow(") :].split("\n\n")[0])

    def test_the_other_four_toggles_on_the_page(self):
        for field in ("lanSharingRow = OrbitToggleRow(", "psiphonChainRow = OrbitToggleRow(",
                      "torChainRowRef = OrbitToggleRow(", "smartSplitRow = OrbitToggleRow("):
            at = MAIN.index(field)
            # Up to the callback the construction ends with — not into its body.
            self.assertIn("frameAccent = frameAccent(),", MAIN[at : MAIN.index(") {", at)], field)

    def test_the_pills(self):
        # A pill with an explicit fill (START) keeps its own stroke.
        self.assertIn("val buttonStroke = backgroundOverride ?: frameStroke(buttonFill)", MAIN)
        self.assertIn("highlightOnFocus(16, buttonFill, buttonStroke)", MAIN)

    def test_the_input_boxes(self):
        fn = block(MAIN, "private fun settingsField(")
        self.assertIn("frameStroke(SURFACE_VARIANT)", fn)

    def test_the_dns_outline_boxes_and_dropdowns(self):
        # 3.4.86 work 3 moved every DNS page box off the frame: the editor's
        # `outline()`, Cotten's, SlipNet's, `masterDnsDropdown` and both Advance
        # boxes all ask dnsBoxStroke (black in Light), so the only framed input
        # box left is the export dialog's. The set of sites is pinned by
        # tests/test_dns_black_boxes_3486.py.
        self.assertEqual(MAIN.count("boxStrokeColor = frameStroke("), 1)
        self.assertEqual(MAIN.count("boxStrokeColor = dnsBoxStroke("), 10)  # 3.5.32: + saved-settings editor, SNI row, NAT64 row; 3.5.41: + V2 editor

    def test_the_page_cards(self):
        before, rest = MAIN.split("private fun wowNat64Box()")
        wow, after = rest.split("private fun validWowPrefix(")
        self.assertEqual(wow.count("stroke = frameStroke(DIVIDER)"), 1)
        self.assertEqual((before + after).count("stroke = frameStroke(DIVIDER)"), 7)

    def test_the_masque_sni_box_is_the_shared_field(self):
        self.assertIn("val masqueSniField = settingsField(", MAIN)

    def test_both_orbit_classes_read_the_colour_they_are_given(self):
        self.assertEqual(ORBIT.count("frameAccent ?: palette.divider"), 4)
        self.assertIn("private val frameAccent: Int? = null", ORBIT)

    def test_the_dark_row_states_are_unchanged(self):
        # Pressed and focused still own their stroke in both themes.
        self.assertIn("if (pressed) Sculpt.withAlpha(palette.primary, 0.55f)", ORBIT)
        self.assertIn("if (gainFocus) palette.primary else frameAccent ?: palette.divider", ORBIT)


class Item3TheLightSwitchIsTheDnsSwitch(unittest.TestCase):
    def test_the_four_state_colours_are_the_dns_ones(self):
        self.assertIn("const val SWITCH_TRACK_ON = 0xFF84D2E6.toInt()", STYLE)
        self.assertIn("const val SWITCH_THUMB_ON = 0xFF003640.toInt()", STYLE)
        self.assertIn("const val SWITCH_TRACK_OFF = 0xFF33353D.toInt()", STYLE)
        self.assertIn("const val SWITCH_THUMB_OFF = 0xFF938F99.toInt()", STYLE)

    def test_the_light_branch_uses_them(self):
        fn = block(ORBIT, "private fun renderSwitch()")
        light = fn[: fn.index("return\n        }")]
        for name in ("SWITCH_TRACK_ON", "SWITCH_TRACK_OFF", "SWITCH_THUMB_ON", "SWITCH_THUMB_OFF"):
            self.assertIn("DnsControlStyle." + name, light, name)
        self.assertIn("if (palette.isLight)", fn)

    def test_the_dark_branch_keeps_its_neon_track(self):
        fn = block(ORBIT, "private fun renderSwitch()")
        dark = fn[fn.index("return\n        }") :]
        self.assertIn("if (isOn) palette.primary else Sculpt.withAlpha(palette.canvas, 0.85f)", dark)
        self.assertIn("if (isOn) palette.primaryContainer else", dark)


class Item4TheFoxyPageIsUntouched(unittest.TestCase):
    def test_no_frame_call_reaches_it(self):
        page = block(MAIN, "private fun openFoxySettingScreen()")
        self.assertNotIn("frameStroke", page)
        self.assertNotIn("frameAccent", page)

    def test_its_cards_keep_the_plain_divider(self):
        page = block(MAIN, "private fun openFoxySettingScreen()")
        self.assertEqual(page.count("stroke = DIVIDER"), 2)

    def test_it_still_frames_its_own_rows_its_own_way(self):
        # The model this whole item copies: foxyInfoRow draws its stroke from an
        # accent the caller picks per row.
        at = MAIN.index("private fun foxyInfoRow(")
        sig = MAIN[at : MAIN.index("\n\n", at)]
        self.assertIn("accent: Int", sig)
        self.assertIn("stroke = accent", sig)


class Item5GetIdentityKeepsItsReadableLabel(unittest.TestCase):
    def test_the_label_stays_primary_container(self):
        at = MAIN.index('startBtn = createSettingsButton(Strings.t("START \\u2014 GET IDENTITY")')
        self.assertIn("backgroundOverride = primary, textColorOverride = primaryContainer", MAIN[at : at + 200])

    def test_the_contrast_numbers_behind_that_choice(self):
        # White (#FFFFFF) on the light palette's primary.
        def lum(value):
            c = [(value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF]
            c = [v / 255 for v in c]
            c = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
            return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

        primary = 0x0E9C82
        white = (1.05) / (lum(primary) + 0.05)
        ink = (lum(primary) + 0.05) / (lum(0x111A1F) + 0.05)
        self.assertLess(white, 4.5, "white does not clear the floor, so it is not used")
        self.assertGreater(ink, 4.5, "the label that is used does clear it")


class VersionIdentity(unittest.TestCase):
    """3.4.85 is the only version this tree ships."""

    def test_the_pair(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 654", gradle)
        self.assertIn('versionName = "3.5.52"', gradle)


if __name__ == "__main__":
    unittest.main(verbosity=2)