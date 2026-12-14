"""The transport slot is exactly as tall as the IP card, for every occupant.

Measured numbers, never written ones: the IP card wraps three text lines, so its
height follows the locale and the font scale. The slot takes that measured
height, the three-button cards let their row claim the extra, and the dial gives
back exactly the difference so the screen still fits without scrolling.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'
FILES = {key: (APP / name).read_text(encoding='utf-8') for key, name in (
    ('main', 'MainActivity.kt'),
    ('mim', 'MimCard.kt'),
    ('wow', 'WowModeCard.kt'),
    ('chain', 'OrbitCards.kt'),
    ('split', 'SmartSplitCard.kt'),
    ('gool', 'GoolCard.kt'),
)}
FILES['gradle'] = (ROOT / 'app/build.gradle.kts').read_text(encoding='utf-8')

SLOTS = 'bindSlotHeight(chainCard, smartSplitCard, mimCard, goolCard, wgOverMasqueCard)'


class SlotHeight(unittest.TestCase):
    def contract(self, files):
        main = files['main']

        # Every occupant of the slot is bound at once, and only after all five
        # have been added to the column.
        self.assertIn(SLOTS, main)
        bound = main.index(SLOTS)
        for occupant in ('chainCard', 'smartSplitCard', 'mimCard', 'goolCard',
                         'wgOverMasqueCard'):
            self.assertLess(main.index('addView(' + occupant + ', LinearLayout.LayoutParams('), bound)

        # The height is the IP card's measured height, not a constant.
        body = main.split('private fun bindSlotHeight(')[1].split('private fun fitConsoleToViewport(')[0]
        self.assertIn('exitNodeCard.addOnLayoutChangeListener', body)
        self.assertIn('val height = bottom - top', body)
        self.assertIn('params.height = height', body)
        self.assertIn('slot.layoutParams = params', body)
        self.assertIn('if (height <= 0 || before <= 0 || height == before)', body)

        # The dial pays exactly the difference, and never below its hard floor.
        self.assertIn('val growth = height - dp(56)', body)
        self.assertIn('slotExtraHeight = growth.coerceAtLeast(0)', body)
        self.assertIn('val step = height - before', body)
        self.assertIn('orbitDial.sizeScale - step.toFloat() / box', body)
        self.assertIn('.coerceAtLeast(OrbitDialView.MIN_SIZE_SCALE)', body)

        # The fa/zh floor moves by the deliberate share only, so text overflow
        # still gets its own protection.
        self.assertIn(
            '(LOCALIZED_DIAL_FLOOR - slotExtraHeight.toFloat() / dialBox)', main)
        self.assertIn('private var slotExtraHeight = 0', main)

        # The three-button cards give their row its own fixed 36dp height.
        for key in ('mim', 'wow'):
            self.assertIn(
                'addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(36)))',
                files[key])
            self.assertIn('LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)', files[key])

        # The single-line occupants centre what they have, so a taller box does
        # not stretch their text.
        for key in ('chain', 'split', 'gool'):
            self.assertIn('gravity = Gravity.CENTER_VERTICAL', files[key])

    def test_contract(self):
        self.contract(FILES)

    def test_no_height_was_invented(self):
        # Only the historical 56dp start and the measured value may size the slot.
        main = FILES['main']
        for occupant in ('chainCard', 'smartSplitCard', 'mimCard', 'goolCard',
                         'wgOverMasqueCard'):
            block = main.split('addView(' + occupant + ', LinearLayout.LayoutParams(')[1]
            self.assertTrue(block.startswith(
                '\n            ViewGroup.LayoutParams.MATCH_PARENT,\n            dp(56),\n'), occupant)
            self.assertTrue(block.split('})\n', 1)[0].endswith('topMargin = dp(10) '), occupant)

    def test_mutations(self):
        for key, before, after in [
            ('main', SLOTS, 'bindSlotHeight(chainCard, mimCard, goolCard, wgOverMasqueCard)'),
            ('main', 'params.height = height', 'params.height = dp(56)'),
            ('main', 'slotExtraHeight = growth.coerceAtLeast(0)', 'slotExtraHeight = 0'),
            ('main', 'val step = height - before', 'val step = 0'),
            ('main', '(LOCALIZED_DIAL_FLOOR - slotExtraHeight.toFloat() / dialBox)',
             'LOCALIZED_DIAL_FLOOR'),
            ('mim', 'px(36)))', 'px(36), 1f))'),
            ('wow', 'px(36)))', 'px(36), 1f))'),
            ('gool', 'gravity = Gravity.CENTER_VERTICAL', 'gravity = Gravity.TOP'),
        ]:
            with self.subTest(mutation=before):
                self.assertTrue(before in FILES[key], before)
                with self.assertRaises(AssertionError):
                    self.contract({**FILES, key: FILES[key].replace(before, after, 1)})


if __name__ == '__main__':
    unittest.main()