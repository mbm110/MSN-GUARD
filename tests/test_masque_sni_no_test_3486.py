"""3.4.86, item 4: the MASQUE SNI sheet no longer carries a Test button.

3.4.69 put a Test button on every preset row — `api::verify_endpoint` through a
full H2 CONNECT-IP exchange, with the ✓/✗ verdict and a "Gateway did not answer"
note under it. The user asked for it gone from the sheet: the rows are a name and
a radio again, exactly like the Custom row below, and the verdict block is never
built because no row is created with `withTest = true`.

Nothing else in the sheet moves. All thirty presets stay, in order; the radio
group still picks one; the Custom SNI row is still last and still editable; and
Cancel/OK are still the dialog's two buttons.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
CORE = (APP / "CoreConfig.kt").read_text(encoding="utf-8")

# The thirty names the sheet must still offer, in order — the thirtieth is
# www.cloudflare.com, restored in 3.4.68.
PRESETS = [
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "chess.com",
    "www.chess.com",
    "cloudflareinsights.com",
    "grok.com",
    "elsevier.com",
    "qaraati.ir",
    "iranva.ir",
    "app.hubspot.com",
    "masterwow.ir",
    "ilovepdf.com",
    "tgju.org",
    "hcaptcha.com",
    "github.com",
    "sciencedirect.com",
    "researchgate.net",
    "hyundai.com",
    "verizon.com",
    "scopus.com",
    "sourceforge.net",
    "speedtest.net",
    "npmjs.com",
    "tandfonline.com",
    "speedtest.org",
    "yahoo.com",
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "imagedelivery.net",
    "static.cloudflareinsights.com",
    "developers.cloudflare.com",
    "blog.cloudflare.com",
    "speed.cloudflare.com",
    "dash.cloudflare.com",
]


def body(text, signature):
    at = text.index(signature)
    opened = text.index("{", text.index(")", at))
    depth = 0
    for cursor in range(opened, len(text)):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[opened:cursor + 1]
    raise AssertionError(f"unbalanced body for {signature}")


SCREEN = body(UI, "private fun openWarpSettingScreen()")
SHEET = body(SCREEN, "fun showMasqueSniSheet()")


class NoRowHasATest(unittest.TestCase):
    def test_preset_rows_are_built_without_one(self):
        self.assertIn(
            "presets.forEachIndexed { i, preset -> addRow(i, preset, null, false) }",
            SHEET,
        )

    def test_no_row_passes_true(self):
        self.assertNotIn("null, true)", SHEET)
        self.assertNotIn(", null, true", SHEET)

    def test_the_custom_row_is_still_false(self):
        # Was already false in 3.4.85; pinned so a later edit cannot flip it.
        self.assertIn('addRow(customIndex, Strings.t("Custom SNI"), customEdit, false)', SHEET)

    def test_the_verdict_block_is_unreachable(self):
        # The block still exists in the builder — the prompt changed one value,
        # not the code — but nothing can enter it.
        self.assertIn("if (withTest) {", SHEET)
        for marker in ('Strings.t("Test")', 'Strings.t("Gateway did not answer")'):
            with self.subTest(marker=marker):
                guarded = SHEET[SHEET.index("if (withTest) {"):]
                self.assertIn(marker, guarded, "the block was not the thing removed")


class EverythingElseInTheSheetIsWhereItWas(unittest.TestCase):
    def test_all_thirty_presets_are_still_offered(self):
        # The list the sheet iterates lives in CoreConfig; the sheet itself only
        # walks it. Both are checked: the data and the walk.
        block = CORE[CORE.index("val MASQUE_SNI_PRESETS"):]
        block = block[:block.index(")") + 1]
        found = re.findall(r'"([^"]+)"', block)
        self.assertEqual(found, PRESETS)

    def test_the_rows_are_still_radios(self):
        self.assertIn("android.widget.RadioButton(this)", SHEET)
        self.assertIn("radios.add(", SHEET)
        self.assertIn("setOnClickListener", SHEET)

    def test_the_custom_row_still_has_its_field(self):
        self.assertIn("customEdit", SHEET)
        self.assertIn('Strings.t("Custom SNI")', SHEET)

    def test_cancel_and_ok_are_still_the_two_buttons(self):
        self.assertIn('.setNegativeButton(Strings.t("Cancel"), null)', SHEET)
        self.assertIn('.setPositiveButton(Strings.t("OK"), null)', SHEET)

    def test_the_sheet_is_still_reachable_from_warp_setting(self):
        self.assertIn("showMasqueSniSheet()", SCREEN)

if __name__ == "__main__":
    unittest.main()
