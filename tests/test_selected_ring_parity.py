"""The selected cell's frame in the two slot cards, and the six button heights.

Contract, taken from the code that already draws it rather than from a colour
picked by eye:

  * The reference is [TransportRail]'s selected-method frame: the thumb is a
    `Sculpt.sculptedBackground(...)` whose accent is
    `Sculpt.withAlpha(palette.primary, 0.45f)` and which passes no
    `strokeWidth`, so it is drawn at the helper's default thickness.
  * The six cells in MimCard (FOREIGN IP / OFF / MASQUE OVER MASQUE) and
    WowModeCard (NAT64 / OFF / GOOL OVER MASQUE) must, when selected, use that
    same colour and that same thickness — no per-state hue ring, no wider
    stroke.
  * Each of the six cells is exactly 33dp tall, and it is the cell's own height
    — not a share of whatever the slot grows to — so the row carries no weight.

Source-only: no SDK, no device.
"""
import re
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / 'app/src/main/java/com/msnguard/vpn'
ORBIT = (APP / 'OrbitViews.kt').read_text()
SCULPT = (APP / 'Sculpt.kt').read_text()
MIM = (APP / 'MimCard.kt').read_text()
WOW = (APP / 'WowModeCard.kt').read_text()

RING = 'Sculpt.withAlpha(palette.primary, 0.45f)'


def rail_thumb():
    """The selected-method frame: the rail's own thumb drawable."""
    start = ORBIT.index('thumb = View(context).apply {')
    return ORBIT[start:start + 600].split('}')[0]


def lit_block(src):
    """The selected cell's background expression in a slot card."""
    start = src.index('cell.background = if (')
    return src[start:src.index('cell.setTextColor', start)]


class Reference(unittest.TestCase):
    def test_the_rail_thumb_is_the_mint_frame_at_its_default_thickness(self):
        thumb = rail_thumb()
        self.assertIn('palette.primary', thumb)
        self.assertIn('0.45f', thumb)
        # No explicit strokeWidth: the helper's default draws it.
        self.assertNotIn('strokeWidth =', thumb)

    def test_the_default_thickness_is_one_unit_of_the_helper(self):
        head = SCULPT.split('fun sculptedBackground(')[1].split(')')[0]
        self.assertIn('strokeWidth: Int = 1', head)
        # One unit of the helper is 1.1dp, the thickness the drawing uses.
        self.assertIn('strokeWidthDp = strokeWidth * 1.1f', SCULPT)
        glass = SCULPT.split('class GlassDrawable(')[1].split(') : Drawable()')[0]
        self.assertIn('strokeWidthDp: Float = 1.1f', glass)


class Ring(unittest.TestCase):
    def test_masque_card_uses_the_reference_colour_and_thickness(self):
        block = lit_block(MIM)
        self.assertIn(RING, block)
        # No thickness argument: the helper's default is the rail's weight.
        self.assertNotIn('strokeWidth =', block)

    def test_wow_card_uses_the_reference_colour_and_thickness(self):
        block = lit_block(WOW)
        self.assertIn(RING, block)
        self.assertNotIn('strokeWidth =', block)

    def test_no_cell_keeps_a_ring_in_its_own_hue(self):
        for name, src in (('MimCard', MIM), ('WowModeCard', WOW)):
            block = lit_block(src)
            self.assertNotIn('withAlpha(accent', block, name)
            self.assertNotIn('0.78f', block, name)

    def test_the_unlit_but_selected_cell_uses_the_same_frame(self):
        # MimCard dims the frame when the card is locked; the colour must still
        # be the reference's, so a locked card cannot show a second green.
        block = lit_block(MIM)
        self.assertEqual(block.count(RING), 2)
        self.assertNotIn('withAlpha(accent, 0.45f)', block)

    def test_the_card_own_frame_is_untouched(self):
        for name, src in (('MimCard', MIM), ('WowModeCard', WOW)):
            self.assertIn('Sculpt.withAlpha(palette.neonViolet, 0.55f)', src, name)


class SelectedFill(unittest.TestCase):
    def test_the_same_fill_for_all_three_choices_in_each_loop(self):
        for name, src, selected in [('MASQUE', MIM, 'cellMode == selected'),
                                    ('WoW', WOW, 'cell.isSelected')]:
            with self.subTest(card=name):
                self.assertIn(f'val chosen = {selected}', src)
                start = src.index('val fill =')
                fill = src[start:src.index('cell.background =', start)]
                fill = ' '.join(l for l in fill.splitlines() if not l.strip().startswith('//'))
                self.assertEqual(' '.join(fill.split()),
                    'val fill = if (chosen) { '
                    'Sculpt.blend(palette.surface, palette.neonViolet, 0.16f) '
                    '} else { Sculpt.recess(palette.surface, 0.22f) }')

    def test_ink_and_disabled_state_follow_the_original_selection(self):
        self.assertIn('cell.isSelected = selected == mode', WOW)
        for src, condition in [(MIM, 'chosen && lit'), (WOW, 'chosen')]:
            self.assertEqual(src.count('cell.setTextColor('), 1)
            self.assertIn(f'cell.setTextColor(if ({condition}) palette.ink else palette.muted)', src)
            self.assertIn('radius = 14,', lit_block(src))
            self.assertIn('Sculpt.withAlpha(palette.ink, 0.10f)', lit_block(src))
        self.assertIn('val lit = applicable || unavailableReason == null', MIM)
        self.assertIn('alpha = if (enabled) 1f else 0.45f', MIM)
        self.assertIn('alpha = if (reason == null) 1f else 0.45f', WOW)


class Height(unittest.TestCase):
    def test_both_rows_are_exactly_33dp_with_no_weight(self):
        for name, src in (('MimCard', MIM), ('WowModeCard', WOW)):
            self.assertIn(
                'addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(33)))',
                src,
                name,
            )
            self.assertNotIn('px(30)', src, name)

    def test_the_cells_fill_the_row_so_each_one_is_33dp(self):
        # MATCH_PARENT height inside a fixed 33dp row: the cell is the row's
        # height exactly, and the width weight stays what splits it in thirds.
        for name, src in (('MimCard', MIM), ('WowModeCard', WOW)):
            self.assertEqual(
                src.count('LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)'), 1, name
            )
            self.assertIn('row.addView(cell, params)', src, name)

    def test_the_slot_binding_still_sets_the_card_height(self):
        # 33dp is the buttons' own height; the card still follows the IP box.
        main = (APP / 'MainActivity.kt').read_text()
        self.assertIn('private fun bindSlotHeight(vararg slots: View)', main)
        for slot in ('mimCard', 'goolCard'):
            self.assertIn(slot, main)


class Behaviour(unittest.TestCase):
    def test_selection_still_goes_through_the_same_callbacks(self):
        self.assertIn('setOnClickListener { pick(cellMode) }', MIM)
        self.assertIn('onSelect(selected)', MIM)
        self.assertIn('onSelect(mode)', WOW)
        self.assertIn('if (!isEnabled || isSelected) return@setOnClickListener', WOW)

    def test_nothing_was_added_to_the_connect_path(self):
        # A visual change only: no engine, protocol or config call in either file.
        for name, src in (('MimCard', MIM), ('WowModeCard', WOW)):
            for banned in ('CoreBridge', 'startTunnel', 'VpnService', 'putBoolean', 'Http'):
                self.assertNotIn(banned, src, name)


if __name__ == '__main__':
    unittest.main()
