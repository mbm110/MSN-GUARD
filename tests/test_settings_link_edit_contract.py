"""Structural guards; Android compilation and device interaction remain separate gates."""
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'app/src/main/java/com/msnguard/vpn/MainActivity.kt').read_text()
def body(name):
    start = SRC.find('    private fun ' + name + '(')
    if start < 0: return ''
    end = SRC.find('\n    private fun ', start + 1)
    return SRC[start:end if end >= 0 else None]
class SavedSettings(unittest.TestCase):
    def test_editor_is_real_form_and_only_save_writes(self):
        s = body('editSettingsLink')
        self.assertIn('masterDnsDropdown(', s)
        self.assertIn('TextInputEditText', s)
        self.assertIn('setNegativeButton(Strings.t("Cancel"), null)', s)
        self.assertLess(s.index('BUTTON_POSITIVE'), s.index('AetherLinkStore.update('))
        self.assertNotIn('AetherLinkSettings.write(', s)
    def test_selection_reuses_existing_bar(self):
        self.assertIn('selectSettingsLink(entry.id)', body('settingsLinkRow'))
        self.assertIn('onSettingsLinkDialTapped()', body('onMasterDnsDialTapped'))
        self.assertIn('renderSettingsLinkBar(', body('renderMasterDnsBar'))
    def test_review_regressions(self):
        dial = body('onSettingsLinkDialTapped')
        self.assertIn('MasterDnsEngine.isRunning', dial)
        self.assertIn('SlipNetEngine.isRunning', dial)
        self.assertLess(dial.index('if (settingsLinkSwitchId != null)'), dial.index('TunnelStatus.isActive()'))
        self.assertIn('settingsLinkSwitchGeneration', dial)
        self.assertNotIn('checked.settings != candidate', body('editSettingsLink'))
        self.assertIn('IP unavailable', body('renderSettingsLinkBar'))
        self.assertIn('MsnGuardVpnService.savedSettingsSession', SRC)
        self.assertIn('settingsLinkSwitchGeneration == pendingGeneration', SRC)
    def test_edit_routes_to_editor(self):
        self.assertIn('editSettingsLink(entry)', body('settingsLinkRow'))
    def test_share_resolves_fresh_entry(self):
        self.assertIn('AetherLinkStore.all(this).firstOrNull', body('shareSettingsLink'))
if __name__ == '__main__': unittest.main()
