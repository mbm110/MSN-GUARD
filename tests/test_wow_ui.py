"""Source contracts for the WoW-only Views; no SDK or device needed."""
import re
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / 'app/src/main/java/com/msnguard/vpn'
UI = (APP / 'MainActivity.kt').read_text()
CARD = (APP / 'WowModeCard.kt').read_text() if (APP / 'WowModeCard.kt').exists() else ''
SHEET = UI.partition('private fun showWowNat64')[2].partition('private fun ')[0]


class WowUi(unittest.TestCase):
    def test_slot(self):
        self.assertRegex(' '.join(UI.split()), r'addView\(goolCard, LinearLayout.LayoutParams\( ViewGroup.LayoutParams.MATCH_PARENT, dp\(56\), \).apply \{ topMargin = dp\(10\)')
        self.assertIn('setPadding(px(13), px(6), px(14), px(6))', CARD)
        self.assertIn('LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)', CARD)

    def test_order_and_fit(self):
        self.assertEqual(re.findall(r'WowMode\.(\w+) to ', CARD), ['NAT64', 'OFF', 'MASQUE'])
        self.assertIn('layoutDirection = View.LAYOUT_DIRECTION_LTR', CARD)
        self.assertNotIn('setAutoSizeTextType', CARD)
        self.assertIn('Sculpt.blend(palette.surface, palette.neonViolet, 0.16f)', CARD)
        self.assertIn('accent = Sculpt.withAlpha(palette.primary, 0.45f)', CARD)

    def test_home_matches_masque(self):
        reference = (APP / 'MimCard.kt').read_text()
        for token in ('textSize = 8.5f', 'maxLines = 1', 'includeFontPadding = false',
                      'if (index > 0) marginStart = px(2)', 'marginEnd = px(2)',
                      'addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(33)))',
                      'textSize = 9.5f', 'marginStart = px(11)', 'topMargin = px(2)',
                      'background = Sculpt.sculptedRipple(',
                      'Sculpt.withAlpha(palette.neonViolet, 0.55f)'):
            self.assertIn(token, reference)
            self.assertIn(token, CARD)
        self.assertIn('captionView.text = reason ?: caption(selected)', CARD)

    def test_warp_header(self):
        box = UI.split('private fun wowNat64Box()')[1].split('private fun validWowPrefix')[0]
        header = UI.split('sniBox.addView(LinearLayout(this@MainActivity).apply {')[1].split('sniBox.addView(masqueSniRow')[0]
        self.assertIn(header.replace('Strings.t("MASQUE SNI")', '"WoW NAT64"'), box)

    def test_separate_arrow(self):
        box = UI.split('private fun wowNat64Box()')[1].split('private fun validWowPrefix')[0]
        self.assertNotIn('setCompoundDrawables', box)
        # 3.5.32: boxed with the chevron inside (END_ICON_CUSTOM), like the DNS
        # dropdowns; no separate arrow cell any more.
        for token in ('settingsField(', 'END_ICON_CUSTOM',
                      'setEndIconDrawable(R.drawable.ic_chevron_right)',
                      'current.setOnClickListener', 'Strings.t("Current")'):
            self.assertIn(token, box)

    def test_custom_in_radio_column(self):
        for token in ('"Custom NAT64"', 'setPadding(dp(2), dp(7), dp(2), dp(7))',
                      'column.addView(label(name, 14f, INK, TypefaceStyle.REGULAR))',
                      'if (code == "custom") column.addView(custom)',
                      'row.addView(column, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))',
                      'custom.isEnabled = chosen == "custom"', 'rows.addView(row)', 'dp(320)'):
            self.assertIn(token, SHEET)
        self.assertNotIn('rows.addView(custom', SHEET)

    def test_state(self):
        self.assertIn('CoreConfig.wowMode(this)', UI)
        self.assertIn('CoreConfig.setWowMode(this, mode)', UI)
        self.assertNotIn('CoreConfig.GOOL_OVER_MASQUE_PREF', UI)
        self.assertIn('if (!isEnabled || isSelected)', CARD)
        self.assertIn('cell.isEnabled = reason == null', CARD)

    def test_choices(self):
        self.assertIn('content.addView(wowNat64Box()', UI)
        self.assertIn('CoreConfig.wowNat64(this)', UI)
        self.assertIn('"auto" to Strings.t("Auto")', UI)
        for code, flag in zip(('NL', 'GB', 'FI', 'US'), ('🇳🇱', '🇬🇧', '🇫🇮', '🇺🇸')):
            self.assertIn(f'"{code}" to "{flag} ', UI)
        self.assertIn('getDisplayCountry', UI)
        self.assertIn('mirrorDialog(dialog)', SHEET)
        self.assertIn('RadioButton', SHEET)

    def test_commit_only_on_valid_ok(self):
        self.assertEqual(UI.count('CoreConfig.setWowNat64('), 1)
        self.assertIn('.setNegativeButton(Strings.t("Cancel"), null)', SHEET)
        self.assertRegex(' '.join(SHEET.split()), r'BUTTON_POSITIVE.*if .*validWowPrefix.*return@setOnClickListener.*CoreConfig.setWowNat64.*dialog.dismiss')
        for guard in ('endsWith("/96")', 'Os.inet_pton', 'OsConstants.AF_INET6', '12 until 16', 'bytes[it] == 0.toByte()'):
            self.assertIn(guard, UI)


if __name__ == '__main__':
    unittest.main()