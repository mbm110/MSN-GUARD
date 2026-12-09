"""3.4.86, item 3: the DNS input boxes get a black frame in Light.

3.4.85 gave every card, row and box the rotating frame. On the DNS screen the
result was a box the user could not see: a text field whose stroke cycles with
the frame reads as part of the card behind it. The two places that build those
input boxes now ask `dnsBoxStroke`, which is pure black in Light and the old
`fallback` in Dark — where no frame is drawn at all, so Dark is untouched.

`frameStroke` and `frameAccent` are not edited: every other surface keeps the
3.4.85 frame, and the three `outline()`s outside the DNS editor (export dialog,
Cotten, SlipNet) still call the frame.

The Advance tab's boxes are a pair on one row in some settings, so both of its
`TextInputLayout`s are checked, not just the first.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")


def body(signature):
    at = UI.index(signature)
    opened = UI.index("{", UI.index(")", at))
    depth = 0
    for cursor in range(opened, len(UI)):
        if UI[cursor] == "{":
            depth += 1
        elif UI[cursor] == "}":
            depth -= 1
            if depth == 0:
                return UI[opened:cursor + 1]
    raise AssertionError(f"unbalanced body for {signature}")


EDIT = body("private fun editMasterDnsConfig(")
ADVANCE = body("private fun masterDnsAdvanceRow(")
OUTLINE = EDIT[EDIT.index("fun outline()"):]
OUTLINE = OUTLINE[:OUTLINE.index("\n            }")]


class TheHelper(unittest.TestCase):
    def test_it_exists_and_is_black_only_in_light(self):
        self.assertIn("private fun dnsBoxStroke(fallback: Int): Int =", UI)
        helper = UI[UI.index("private fun dnsBoxStroke(fallback: Int): Int ="):]
        helper = helper[:helper.index("\n\n")]
        self.assertIn("if (palette.isLight) 0xFF000000.toInt() else fallback", helper)

    def test_it_is_the_only_new_stroke(self):
        self.assertEqual(UI.count("dnsBoxStroke(DIVIDER)"), 3)
        self.assertEqual(UI.count("dnsBoxStroke("), 4)  # three calls + the declaration


class TheBasicTabBox(unittest.TestCase):
    def test_outline_is_black_in_light(self):
        # `field()` builds every Basic-tab input on top of this one.
        self.assertIn("boxStrokeColor = dnsBoxStroke(DIVIDER)", OUTLINE)
        self.assertNotIn("frameStroke", OUTLINE)

    def test_every_basic_field_goes_through_it(self):
        self.assertIn("fun field(", EDIT)
        self.assertGreaterEqual(EDIT.count("field("), 3, "the editor stopped using outline()")


class TheAdvanceTabBoxes(unittest.TestCase):
    def test_both_boxes_are_black_in_light(self):
        # The row builds a pair: a BOOL switch box and a number/text box. If only
        # one were changed the two would sit side by side in different colours.
        self.assertEqual(ADVANCE.count("boxStrokeColor = dnsBoxStroke(DIVIDER)"), 2)
        self.assertEqual(ADVANCE.count("boxStrokeColor = frameStroke("), 0)

    def test_they_are_still_bare_outlines(self):
        self.assertEqual(ADVANCE.count("boxBackgroundMode = "), 2)
        self.assertEqual(ADVANCE.count("setBoxCornerRadii("), 2)
        self.assertEqual(ADVANCE.count("isHintEnabled = false"), 2)


class DarkAndEveryOtherSurfaceAreUntouched(unittest.TestCase):
    def test_the_frame_functions_are_byte_identical(self):
        self.assertIn(
            "private fun frameAccent(): Int? =\n"
            "        if (palette.isLight) palette.frameRamp[frameCursor++ % 4] else null",
            UI,
        )
        self.assertIn("private fun frameStroke(fallback: Int): Int = frameAccent() ?: fallback", UI)

    def test_the_three_other_outlines_keep_the_frame(self):
        self.assertIn("boxStrokeColor = frameStroke(DIVIDER)", body("private fun showExportProfileDialog("))
        self.assertIn("boxStrokeColor = frameStroke(DIVIDER)", body("private fun buildCottenSection("))
        self.assertIn("boxStrokeColor = frameStroke(dnsStroke)", body("private fun buildSlipNetSection("))

    def test_the_resolver_dropdown_keeps_the_frame(self):
        self.assertIn("boxStrokeColor = frameStroke(dnsPageStroke)", body("private fun masterDnsDropdown("))

    def test_the_cards_and_rows_are_untouched(self):
        # 3.4.85's frame is drawn on 7 cards and 7 strokes; still 7 each.
        self.assertEqual(UI.count("stroke = frameStroke(DIVIDER)"), 7)
        self.assertEqual(UI.count("boxStrokeColor = frameStroke("), 4)

    def test_dark_gets_the_old_colour_back(self):
        # Every call hands the helper the same DIVIDER it used to pass straight
        # to frameStroke, so in Dark the value is exactly 3.4.85's.
        self.assertEqual(UI.count("dnsBoxStroke(DIVIDER)"), 3)
