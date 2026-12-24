from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
UI = (ROOT/'app/src/main/java/com/msnguard/vpn/MainActivity.kt').read_text()
def body(name):
    start=UI.index('    private fun '+name+'(')
    end=UI.find('\n    private fun ',start+1)
    return UI[start:end]
class SharedPaste(unittest.TestCase):
    def test_three_menu_options(self):
        menu=body('showMasterDnsAddSheet')
        self.assertEqual(menu.count('Strings.t('),3)
        self.assertNotIn('importSettingsLink()',menu)
    def test_paste_routes_both_without_writes(self):
        paste=body('pasteMasterDnsLink')
        # 3.5.49 item 29: every family in a mixed clipboard goes to its own
        # destination, so detectAll replaces the single-family detect.
        self.assertIn('DnsClipboardImport.detectAll(text)',paste)
        self.assertIn('importMasterDnsLinks(text, openPage = false)',paste)
        self.assertIn('showSettingsLinkCard(target.link, editing = null)',paste)
        self.assertNotIn('AetherLinkSettings.write',paste)
        self.assertNotIn('AetherLinkStore.save',paste)
    def test_invalid_clipboard_explains_both_formats(self):
        # 3.5.51 piece-two item 3: the lead-in plus the single scheme list, not a hand-typed list.
        self.assertIn('Clipboard has no link this app reads',body('pasteMasterDnsLink'))
        self.assertIn('DnsClipboardImport.allSchemesText()',body('pasteMasterDnsLink'))
if __name__=='__main__': unittest.main()
