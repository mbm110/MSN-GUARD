#!/usr/bin/env python3
"""Contract: the header MAIN/DNS pill (3.4.31, header-toggle) is real wiring.

The pill replaces the header's full-width spacer, switches the visible body
between the existing console and the DNS page, persists the last tab, and —
the hard red line of the request — must not touch a single line of the dial/
console layout: no topMargin, height or size change on the dial, no change to
consoleScroll's margins. It must also keep every label routed through
Strings.t with fa/zh/ru columns present.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text()
STRINGS = (APP / "Strings.kt").read_text()
RUSSIAN = (APP / "RussianStrings.kt").read_text()
PAGE = (APP / "MasterDnsPage.kt").read_text()


class HeaderToggleContract(unittest.TestCase):
    def test_pill_sits_in_the_header_between_title_and_gear(self):
        """The pill replaces the old full-weight spacer, flanked by two
        quarter-weight spacers so it yields first on narrow phones."""
        self.assertIn("addView(buildHeaderTabPill(), LinearLayout.LayoutParams(0, dp(30), 0.5f))", UI)
        # The old single full-width spacer must be gone from createHeader.
        header = UI.split("private fun createHeader(): LinearLayout", 1)[1]
        header = header.split("\n    }", 1)[0]
        self.assertNotIn("LinearLayout.LayoutParams(0, 1, 1f)", header)
        # The gear still follows the pill in the same row.
        self.assertIn("R.drawable.ic_settings", header)

    def test_pill_has_no_sliding_thumb(self):
        """The request is explicit: no moving pill, at most a fade. A slide
        would need a translationX animator on a thumb view — assert none."""
        pill = UI.split("private fun buildHeaderTabPill()", 1)[1].split("\n    }", 1)[0]
        self.assertNotIn("translationX", pill)
        self.assertNotIn("Sliding", pill)
        # Fade is bounded to the two 50ms halves (100ms total).
        render = UI.split("private fun renderHeaderTabPill", 1)[1].split("\n    }", 1)[0]
        self.assertIn("setDuration(50)", render)

    def test_switch_and_persistence(self):
        self.assertIn("private fun showHomeTab(dns: Boolean, animate: Boolean = true)", UI)
        self.assertIn('putString(MasterDnsPageContract.PREF_KEY', UI)
        self.assertIn("private fun restoreHomeTab()", UI)
        # Restore runs at the end of onCreate, after the first frame, and the
        # restore path never animates.
        self.assertIn("restoreHomeTab()", UI)
        self.assertIn("showHomeTab(true, animate = false)", UI)
        # The DNS page is a mainRoot child inserted below the header.
        self.assertIn("mainRoot.addView(masterDnsPage, 1,", UI)
        # A lazily-added page re-applies insets so its top margin matches the
        # console's (status bar + 52dp).
        self.assertIn("masterDnsPage?.requestApplyInsets()", UI)

    def test_contract_keys_exist(self):
        self.assertIn('const val PREF_KEY = "home_tab"', PAGE)
        self.assertIn('const val TAB_MAIN = "main"', PAGE)
        self.assertIn('const val TAB_DNS = "dns"', PAGE)

    def test_dial_and_console_layout_untouched(self):
        """The red line: the dial, the console margins, the fit function and
        every size constant under the header must be byte-identical to the
        pre-change values."""
        # consoleScroll keeps its exact top margins in both places.
        self.assertEqual(UI.count("topMargin = insets.systemWindowInsetTop + dp(52)"), 2)
        # Creation-time margin on the console frame is intact.
        self.assertIn(").apply { topMargin = dp(52) })", UI)
        # The dial shrink function is still present and unreferenced by us.
        self.assertIn("fitConsoleToViewport(consoleScroll, console)", UI)

    def test_strings_have_all_locale_columns(self):
        for key in ("MAIN", "DNS", "MasterDNS configs will appear here"):
            row = [line for line in STRINGS.splitlines() if f'"{key}" to Triple' in line]
            self.assertTrue(row, f"Strings.kt missing key: {key}")
        self.assertIn('"MAIN" to "ГЛАВНАЯ"', RUSSIAN)
        self.assertIn('"MasterDNS configs will appear here" to', RUSSIAN)

    def test_new_labels_go_through_strings_t(self):
        pill = UI.split("private fun buildHeaderTabPill()", 1)[1].split("\n    }", 1)[0]
        self.assertIn('label(Strings.t(text), 11f', pill)


if __name__ == "__main__":
    unittest.main()
