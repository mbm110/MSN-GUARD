"""Source contracts for the MASQUE SNI settings picker."""
from pathlib import Path
import unittest


SRC = Path(__file__).resolve().parents[1] / 'app/src/main/java/com/msnguard/vpn'
UI = (SRC / 'MainActivity.kt').read_text(encoding='utf-8')
ROW = UI.split('var masqueSniSelected = ', 1)[1].split('val masqueSniRow =', 1)[0]
SHEET = ROW.split('fun showMasqueSniSheet()', 1)[1]


class Picker(unittest.TestCase):
    def test_auto_first_and_saved_selection_restored(self):
        self.assertTrue(ROW.startswith('CoreConfig.masqueSni(this@MainActivity)'))
        self.assertIn('val presets = listOf(CoreConfig.MASQUE_SNI_AUTO) + CoreConfig.MASQUE_SNI_PRESETS', SHEET)
        self.assertIn('val customIndex = presets.size', SHEET)
        self.assertIn('presets.indexOf(masqueSniSelected).let { if (it < 0) customIndex else it }', SHEET)
        self.assertIn('radio.isChecked = i == chosen', SHEET)
        self.assertIn('if (chosen == customIndex) setText(masqueSniSelected)', SHEET)

    def test_localized_display_only(self):
        self.assertIn('if (name == CoreConfig.MASQUE_SNI_AUTO) Strings.t("Auto") else name', ROW)
        self.assertIn('label(masqueSniLabel(name),', SHEET)
        self.assertIn('masqueSniField.setText(masqueSniSelectedLabel)', ROW)
        self.assertIn('Strings.t("Current") + ": " + masqueSniSelectedLabel', ROW)
        self.assertIn('val masqueSniSelectedLabel = masqueSniLabel(masqueSniSelected)', ROW)

    def test_no_probe_and_custom_last(self):
        rows = [line.strip() for line in SHEET.splitlines() if 'addRow(' in line and 'fun addRow' not in line]
        self.assertEqual(rows, [
            'presets.forEachIndexed { i, preset -> addRow(i, preset, null, false) }',
            'addRow(customIndex, Strings.t("Custom SNI"), customEdit, false)',
        ])
        self.assertEqual(SHEET.count('MasqueSniProbe.check('), 1)
        self.assertLess(SHEET.index('if (withTest)'), SHEET.index('MasqueSniProbe.check('))

    def test_ok_only_stores_raw_value_or_valid_custom(self):
        ok = SHEET.split('BUTTON_POSITIVE', 1)[1].split('BUTTON_NEGATIVE', 1)[0]
        self.assertIn('if (chosen == customIndex)', ok)
        self.assertIn('CoreConfig.masqueSniOf(customEdit.text?.toString().orEmpty())', ok)
        self.assertIn('else presets[chosen]', ok)
        self.assertRegex(ok, r'if \(picked != null\) \{\s*storeMasqueSni\(picked\)')
        self.assertEqual(SHEET.count('storeMasqueSni('), 1)
        self.assertEqual(ROW.count('putString('), 1)
        self.assertIn('putString(CoreConfig.MASQUE_SNI_PREF, name)', ROW)


if __name__ == '__main__':
    unittest.main()
