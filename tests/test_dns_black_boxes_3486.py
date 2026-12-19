"""3.4.86, item 3: every DNS input box gets a black frame in Light.

3.4.85 gave every card, row and box the rotating frame. On the DNS screen the
result was a box the user could not see: a text field whose stroke cycles with
the frame reads as part of the card behind it.

The DNS page builds its boxes from six constructors, and all six now ask
`dnsBoxStroke` — pure black in Light, the old `fallback` in Dark (where no frame
is drawn at all, so Dark is untouched):

  * `editMasterDnsConfig`'s `outline()` — every Basic-tab field, including the
    ones inside that editor (Cotten/SlipNet sections have their own outlines)
  * `buildCottenSection`'s `outline()`
  * `buildSlipNetSection`'s `outline()` — and the query-size picker's box, which
    is that same `outline()`
  * `masterDnsDropdown` — the shared dropdown, used by both tabs
  * `masterDnsAdvanceRow` — a pair of boxes on one row

`frameStroke` and `frameAccent` are not edited. The two boxes outside the DNS
page keep the frame: the export dialog and the password prompt.

The test proves the set of sites rather than a count of edits: it walks every
`TextInputLayout(this)` in the file, finds the stroke each one sets, and
classifies it by the function that owns it. A seventh box added later fails
this test until somebody decides which side it belongs to.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
LINES = UI.splitlines()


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


def owner_of(line_index):
    """The nearest `private fun` above a line — the box's constructor."""
    name = None
    for i, line in enumerate(LINES):
        if i > line_index:
            break
        match = re.match(r"    private fun (\w+)\(", line)
        if match:
            name = match.group(1)
    return name


def box_sites():
    """Every TextInputLayout(this) site as (owner, stroke function or None)."""
    found = []
    for i, line in enumerate(LINES):
        if "TextInputLayout(this)" not in line:
            continue
        window = "\n".join(LINES[i:i + 40])
        match = re.search(r"boxStrokeColor = (\w+)\(", window)
        found.append((owner_of(i), match.group(1) if match else None))
    return found


EDIT = body("private fun editMasterDnsConfig(")
COTTEN = body("private fun buildCottenSection(")
SLIPNET = body("private fun buildSlipNetSection(")
ADVANCE = body("private fun masterDnsAdvanceRow(")
DROPDOWN = body("private fun masterDnsDropdown(")
OUTLINE = EDIT[EDIT.index("fun outline()"):]
OUTLINE = OUTLINE[:OUTLINE.index("\n            }")]

DNS_OWNERS = {
    # 3.5.32: the two chevron-inside boxes on Warp Setting (MASQUE SNI and the
    # NAT64 selector) are the DNS dropdown's own shape, stroke included.
    "openWarpSettingScreen",
    "wowNat64Box",
    "editMasterDnsConfig",
    # 3.5.32: the saved-settings editor is the DNS "Edit config" page's shape,
    # boxes included — same helper, same black frame in Light.
    "editSettingsLink",
    # 3.5.41: the saved V2Ray-family editor is the same page shape.
    "editV2Config",
    "buildCottenSection",
    "buildSlipNetSection",
    "masterDnsDropdown",
    "masterDnsAdvanceRow",
}


class TheHelper(unittest.TestCase):
    def test_it_exists_and_is_black_only_in_light(self):
        self.assertIn("private fun dnsBoxStroke(fallback: Int): Int =", UI)
        helper = UI[UI.index("private fun dnsBoxStroke(fallback: Int): Int ="):]
        helper = helper[:helper.index("\n\n")]
        self.assertIn("if (palette.isLight) 0xFF000000.toInt() else fallback", helper)


class EveryDnsBoxIsBlack(unittest.TestCase):
    def test_the_site_set_is_exactly_the_six_dns_constructors(self):
        sites = box_sites()
        owners = [owner for owner, _ in sites]
        # The two outside the DNS page, and the six inside it.
        self.assertEqual(
            sorted(owners),
            sorted([
                "editSettingsLink",          # 3.5.32: saved-settings editor, now the DNS page shape
                "editV2Config",              # 3.5.41: saved V2Ray-family editor, same page shape
                "wowNat64Box",               # 3.5.32: boxed NAT64 selector, chevron inside
                "openWarpSettingScreen",     # 3.5.32: boxed MASQUE SNI row, chevron inside
                "showExportProfileDialog",   # export dialog — frame
                "askPasswordDialog",         # password prompt — no outline
                "editMasterDnsConfig",       # Basic tab
                "buildCottenSection",        # Cotten
                "buildSlipNetSection",       # SlipNet
                "masterDnsDropdown",         # shared dropdown
                "masterDnsAdvanceRow",       # Advance tab, box one
                "masterDnsAdvanceRow",       # Advance tab, box two
            ]),
            "a TextInputLayout was added or removed on the DNS page",
        )

    def test_every_dns_site_asks_the_black_helper(self):
        for owner, stroke in box_sites():
            if owner in DNS_OWNERS:
                self.assertEqual(stroke, "dnsBoxStroke", f"{owner}'s box left the black frame")

    def test_only_the_non_dns_boxes_keep_the_frame(self):
        for owner, stroke in box_sites():
            if owner not in DNS_OWNERS:
                self.assertNotEqual(stroke, "dnsBoxStroke", f"{owner} is not a DNS page box")

    def test_the_helper_is_used_seven_times(self):
        # Seven boxes (3.5.32 added the saved-settings editor); the eighth
        # occurrence is the declaration.
        self.assertEqual(UI.count("boxStrokeColor = dnsBoxStroke("), 10)
        self.assertEqual(UI.count("dnsBoxStroke("), 11)

    def test_each_caller_passes_the_value_it_had_before(self):
        # Dark must be byte-identical to 3.4.85: each site hands the helper the
        # same fallback it used to hand frameStroke.
        self.assertEqual(UI.count("dnsBoxStroke(DIVIDER)"), 6)      # editor + Cotten + Advance x2 + settings editor + V2 editor
        self.assertEqual(UI.count("dnsBoxStroke(dnsStroke)"), 1)    # SlipNet
        self.assertEqual(UI.count("dnsBoxStroke(dnsPageStroke)"), 3)  # dropdown + SNI row + NAT64 row


class EachConstructor(unittest.TestCase):
    def test_the_basic_tab_outline(self):
        self.assertIn("boxStrokeColor = dnsBoxStroke(DIVIDER)", OUTLINE)
        self.assertNotIn("frameStroke", OUTLINE)

    def test_the_cotten_section(self):
        at = COTTEN.index("fun outline()")
        outline = COTTEN[at:COTTEN.index("\n            }", at)]
        self.assertIn("boxStrokeColor = dnsBoxStroke(DIVIDER)", outline)
        self.assertNotIn("frameStroke", outline)

    def test_the_slipnet_section(self):
        at = SLIPNET.index("fun outline()")
        outline = SLIPNET[at:SLIPNET.index("\n            }", at)]
        self.assertIn("boxStrokeColor = dnsBoxStroke(dnsStroke)", outline)
        self.assertNotIn("frameStroke", outline)
        # The query-size picker rides this outline rather than building its own.
        self.assertIn("val box = outline()", SLIPNET)

    def test_the_shared_dropdown(self):
        self.assertIn("boxStrokeColor = dnsBoxStroke(dnsPageStroke)", DROPDOWN)
        self.assertNotIn("boxStrokeColor = frameStroke(", DROPDOWN)
        # Both tabs reach it, so it cannot have been left on the frame.
        self.assertGreaterEqual(UI.count("masterDnsDropdown("), 9)

    def test_both_advance_boxes(self):
        self.assertEqual(ADVANCE.count("boxStrokeColor = dnsBoxStroke(DIVIDER)"), 2)
        self.assertEqual(ADVANCE.count("boxStrokeColor = frameStroke("), 0)

    def test_they_are_still_bare_outlines(self):
        # The frame colour changed; the shape did not.
        for block, expected in ((ADVANCE, 2), (OUTLINE, 1)):
            self.assertEqual(block.count("boxBackgroundMode = "), expected)
            self.assertEqual(block.count("isHintEnabled = false"), expected)


class DarkAndEveryOtherSurfaceAreUntouched(unittest.TestCase):
    def test_the_frame_functions_are_byte_identical(self):
        self.assertIn(
            "private fun frameAccent(): Int? =\n"
            "        if (palette.isLight) palette.frameRamp[frameCursor++ % 4] else null",
            UI,
        )
        self.assertIn("private fun frameStroke(fallback: Int): Int = frameAccent() ?: fallback", UI)

    def test_the_export_dialog_keeps_the_frame(self):
        self.assertIn("boxStrokeColor = frameStroke(DIVIDER)", body("private fun showExportProfileDialog("))

    def test_the_cards_and_rows_are_untouched(self):
        # 3.4.85's frame is still drawn on 7 cards and 7 strokes.
        before, rest = UI.split("private fun wowNat64Box()")
        wow, after = rest.split("private fun validWowPrefix(")
        self.assertEqual(wow.count("stroke = frameStroke(DIVIDER)"), 1)
        self.assertEqual((before + after).count("stroke = frameStroke(DIVIDER)"), 7)
        # One framed input box left in the whole file: the export dialog's.
        self.assertEqual(UI.count("boxStrokeColor = frameStroke("), 1)

if __name__ == "__main__":
    unittest.main()
