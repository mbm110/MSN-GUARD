import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V = ROOT / "app/src/main/java/com/msnguard/vpn"
VIEWS = (V / "OrbitViews.kt").read_text()
ORBIT = (V / "OrbitSettings.kt").read_text()
MAIN = (V / "MainActivity.kt").read_text()


def rail_block(src=VIEWS):
    return src[src.find("class TransportRail("):src.find("override fun setEnabled")]


class TransportRailRtlContract(unittest.TestCase):
    """RTL RAIL RULE (3.4.52) — the on-device report, pinned.

    In Persian the lit thumb sat under the WRONG label: tapping MASQUE lit the
    cell under Lantern. The method really changed; the picture lied. Same root
    as the switch thumb that OrbitSettings.kt already fixed in 3.4.25:
    cells are laid out by LinearLayout, which mirrors their order in RTL, but
    translationX is a PHYSICAL offset from the left edge and does not flip by
    itself. So column 0 computed from the left lands on the rightmost label.
    """

    def test_thumb_offset_mirrors_in_rtl(self):
        block = rail_block()
        self.assertIn("layoutDirection == LAYOUT_DIRECTION_RTL", block,
                      "the rail must consult the layout direction like "
                      "OrbitToggleRow.restingThumbX does")

    def test_both_positioning_paths_share_the_mirrored_column(self):
        # Two writers set the thumb: onSizeChanged (initial/after relayout) and
        # select (every tap). One mirrored and one not is the same bug moved.
        block = rail_block()
        self.assertEqual(block.count("physicalColumnFor("), 3,
                         "mirrored column must be used by onSizeChanged and "
                         "select, and defined once")
        on_size = block[block.find("override fun onSizeChanged"):block.find("override fun onDraw")]
        self.assertIn("physicalColumnFor(selectedIndex) * widthFor(selectedIndex)", on_size)
        select = block[block.find("fun select(index: Int"):block.find("override fun setEnabled")]
        self.assertIn("physicalColumnFor(index) * slotX", select)
        self.assertNotIn("columnFor(index) * slotX", select,
                         "the raw column is physical-left based and wrong in RTL")

    def test_mirror_formula_is_columns_minus_one_minus_column(self):
        block = rail_block()
        body = block[block.find("private fun physicalColumnFor"):]
        body = body[:body.find("\n    }") + 6]
        self.assertIn("columnsFor(rowFor(index))", body)
        self.assertIn("columnFor(index)", body)
        self.assertIn("columnsFor(rowFor(index)) - 1 - column", body)

    def test_thumb_anchor_is_physical_left_not_start(self):
        # FrameLayout resolves a default (START) gravity to the RIGHT edge in
        # RTL, which would shift the thumb a second time on top of the column
        # maths. Pin the anchor to physical left so exactly one thing mirrors.
        block = rail_block()
        self.assertIn("Gravity.TOP or Gravity.LEFT", block)
        self.assertNotIn("addView(thumb, LayoutParams(0, 0))", block)

    def test_cells_and_grid_separators_untouched(self):
        # The 4+4 grid is symmetric, and onPick already receives the right
        # index — the fix must not reach into either.
        block = rail_block()
        on_draw = block[block.find("override fun onDraw"):block.find("fun select(")]
        self.assertNotIn("LAYOUT_DIRECTION", on_draw)
        self.assertIn("onPick(index)", block)

    def test_english_path_is_unchanged(self):
        # LTR must stay pixel-identical: mirror only when RTL.
        block = rail_block()
        body = block[block.find("private fun physicalColumnFor"):]
        body = body[:body.find("\n    }") + 6]
        self.assertIn("else column", body)

    def test_connection_mode_screen_uses_the_same_rail(self):
        # updateConnectionMode must not grow a second, unfixed positioning path.
        self.assertIn("transportRail.select(", MAIN)
        self.assertEqual(MAIN.count("thumb.translationX ="), 0,
                         "no ad-hoc thumb maths outside TransportRail")


if __name__ == "__main__":
    unittest.main()
