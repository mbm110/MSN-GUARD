"""3.5.54 bug 4: the dead importSettingsLink path is gone.

3.5.30 replaced the DNS sheet's file-picker entry with shared clipboard paste,
so importSettingsLink() had no caller left: the picker request code, its
onActivityResult branch and readSettingsLink() were reachable from nowhere.
The user's decision on the dead path: delete it.

RED on 087e576: importSettingsLink() (MainActivity ~6824), readSettingsLink(),
SETTINGS_LINK_IMPORT_REQUEST = 106 and its onActivityResult branch all exist.

The live entry points stay: shared clipboard paste, a shared aether:// intent
and the saved-entry list's export link.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")
MANIFEST = (ROOT / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")


class TheDeadSettingsLinkPathIsGone(unittest.TestCase):

    def test_the_dead_functions_are_gone(self):
        self.assertNotIn("importSettingsLink", MAIN)
        self.assertNotIn("readSettingsLink", MAIN)

    def test_the_dead_request_code_and_branch_are_gone(self):
        self.assertNotIn("SETTINGS_LINK_IMPORT_REQUEST", MAIN)
        self.assertNotIn("= 106", MAIN)

    def test_no_file_picker_remains_for_a_settings_link(self):
        # the settings-link picker was 106; the remaining codes are 100-105
        codes = dict(re.findall(r"const val (\w+_REQUEST) = (\d+)", MAIN))
        self.assertEqual({
            "VPN_REQUEST": "100",
            "NOTIFICATION_PERMISSION_REQUEST": "101",
            "BACKUP_EXPORT_REQUEST": "102",
            "BACKUP_IMPORT_REQUEST": "103",
            "MASTERDNS_IMPORT_REQUEST": "104",
            "MASTERDNS_KEY_IMPORT_REQUEST": "105",
        }, codes)
        self.assertNotIn("106", codes.values())

    def test_the_live_entry_points_stay(self):
        self.assertIn("{ pasteMasterDnsLink() }", MAIN)
        self.assertIn("if (AetherLink.isLink(shared))", MAIN)
        self.assertIn('<data android:scheme="aether" />', MANIFEST)


if __name__ == "__main__":
    unittest.main()
