import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / 'app/src/main/java/com/msnguard/vpn'
CFG = (SRC / 'CoreConfig.kt').read_text()
FETCH = (SRC / 'WarpIdentityFetcher.kt').read_text()
SERVICE = (SRC / 'MsnGuardVpnService.kt').read_text()

class SniConfig(unittest.TestCase):
    def test_single_selection_reader(self):
        self.assertEqual(1, CFG.count('getString(MASQUE_SNI_PREF,'))
        self.assertTrue('sniSelection(context.profiled().getString(MASQUE_SNI_PREF, null))' in CFG)
        # 3.5.32: sniSelection keeps a comma list (the core's List mode) and
        # falls back to Auto only when no name in it is valid.
        self.assertTrue('sniSelection(context.profiled().getString(MASQUE_SNI_PREF, null))' in CFG)
        self.assertTrue('if (names.isEmpty()) MASQUE_SNI_AUTO else names.joinToString(",")' in CFG)
        self.assertTrue('name.equals(MASQUE_SNI_AUTO, ignoreCase = true)' in CFG)

    def test_auto_only_and_profile_isolation(self):
        self.assertTrue('if (isMasqueForEnv) {\n            val selected = masqueSni(context)' in CFG)
        self.assertTrue('if (selected == MASQUE_SNI_AUTO) {' in CFG)
        self.assertTrue('out["AETHER_MASQUE_SNI"] = MASQUE_SNI_PRESETS.joinToString(",")' in CFG)
        self.assertTrue('context.noBackupFilesDir, "sni-${Profiles.active(context)}"' in CFG)
        self.assertTrue('} else {\n                out["AETHER_MASQUE_SNI"] = selected' in CFG)

    def test_no_cache_environment_leak(self):
        self.assertEqual(2, CFG.count('"AETHER_SNI_CACHE"'))
        self.assertTrue('"AETHER_MASQUE_SNI", "AETHER_SNI_CACHE"' in FETCH)

    def test_service_paths(self):
        self.assertEqual(1, SERVICE.count('CoreConfig.env('))
        self.assertEqual(4, SERVICE.count('CoreConfig.envFromEffectiveConfig('))
        self.assertTrue('val base = env(' in CFG.split('fun envFromEffectiveConfig(')[1])
        self.assertNotIn('MASQUE_SNI_PREF', SERVICE)

if __name__ == '__main__':
    unittest.main()
