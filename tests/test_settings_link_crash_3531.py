"""3.5.32: the connect crash after importing a settings link, and the types the
link writer leaves behind.

The crash was a Boolean written to `h2_fragmentation` where every reader reads
text (`"on"`/`"off"`): `CoreConfig.json` then threw ClassCastException on the
next connect. These checks pin the writer, the readers and the on-device repair.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'
SETTINGS = (APP / 'AetherLinkSettings.kt').read_text()
CORE = (APP / 'CoreConfig.kt').read_text()
MAIN = (APP / 'MainActivity.kt').read_text()
APP_KT = (APP / 'MsnGuardApp.kt').read_text()

WRITE = SETTINGS.split('fun write(context: Context, plan: Plan)')[1].split('\n    }')[0]
PREF_KEYS = ('OPENER_PREF', 'SNI_PREF', 'TRANSPORT_PREF', 'SCAN_PREF',
             'FINGERPRINT_PREF', 'FRAGMENT_PREF', 'ENDPOINT_PREF')


class FragmentationType(unittest.TestCase):
    def test_writer_stores_the_switch_as_the_text_readers_expect(self):
        self.assertIn('edit.putString(FRAGMENT_PREF, if (it) "on" else "off")', WRITE)
        self.assertNotIn('putBoolean(FRAGMENT_PREF', WRITE)
        self.assertNotRegex(WRITE, r'putBoolean\(\s*FRAGMENT_PREF')

    def test_writer_uses_no_boolean_anywhere(self):
        # Only the text writer, plus the app's own one-writer pair for the
        # MASQUE flags (CoreConfig.setMasqueMode) — nothing else here.
        self.assertNotIn('putBoolean', WRITE)
        self.assertNotIn('putInt', WRITE)
        for key in PREF_KEYS:
            self.assertIn('edit.putString(' + key, WRITE)
        # 3.5.55: the removed family key is not written by a link any more.
        self.assertNotIn('IP_PREF', WRITE)

    def test_readers_go_through_the_type_tolerant_helper(self):
        self.assertIn('internal fun stringOf(prefs: SharedPreferences, key: String): String?', SETTINGS)
        self.assertIn('is Boolean -> if (raw) "on" else "off"', SETTINGS)
        self.assertIn('internal fun stringOfPref(prefs: android.content.SharedPreferences, key: String, fallback: String): String', CORE)
        self.assertIn('is Boolean -> if (raw) "on" else "off"', CORE)
        self.assertEqual(CORE.count('stringOfPref(prefs, H2_FRAGMENTATION_PREF,'), 2)
        self.assertNotIn('text("h2_fragmentation"', CORE)
        self.assertIn('CoreConfig.stringOfPref(preferences(), H2_FRAGMENTATION,', MAIN)
        self.assertNotIn('.getString(H2_FRAGMENTATION,', MAIN)

    def test_installed_devices_are_repaired_at_process_start(self):
        self.assertIn('fun healPrefTypes(context: Context)', CORE)
        heal = CORE.split('fun healPrefTypes(context: Context)')[1].split('\n    }')[0]
        self.assertIn('if (raw is Boolean)', heal)
        self.assertIn('putString(H2_FRAGMENTATION_PREF, if (raw) "on" else "off")', heal)
        self.assertIn('CoreConfig.healPrefTypes(this)', APP_KT)
        self.assertLess(APP_KT.index('super.onCreate()'), APP_KT.index('CoreConfig.healPrefTypes(this)'))

    def test_export_reads_the_same_text_the_writer_stores(self):
        self.assertIn(
            'fragment = stringOf(prefs, FRAGMENT_PREF)?.trim()?.equals("on", ignoreCase = true) == true',
            SETTINGS,
        )


if __name__ == '__main__':
    unittest.main()
