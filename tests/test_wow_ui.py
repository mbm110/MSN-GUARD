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
        self.assertIn('LayoutParams(0, LayoutParams.MATCH_PARENT, 1f)', CARD)

    def test_order_and_fit(self):
        self.assertEqual(re.findall(r'WowMode\.(\w+) to ', CARD), ['NAT64', 'OFF', 'MASQUE'])
        self.assertIn('layoutDirection = View.LAYOUT_DIRECTION_LTR', CARD)
        self.assertIn('setAutoSizeTextTypeUniformWithConfiguration', CARD)
        self.assertNotIn('ellipsize', CARD)
        self.assertIn('maxLines = 2', CARD)
        self.assertIn('accent = Sculpt.withAlpha(hue', CARD)
        self.assertIn('WowMode.OFF -> palette.mint', CARD)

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
