import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / 'app/src/main/java/com/msnguard/vpn'
CORE = (SRC / 'CoreConfig.kt').read_text()
FETCH = (SRC / 'WarpIdentityFetcher.kt').read_text()


class WowModeTest(unittest.TestCase):
    def test_profile_upgrade(self):
        self.assertTrue('getBoolean(GOOL_OVER_MASQUE_PREF, GOOL_OVER_MASQUE_DEFAULT)' in CORE)
        self.assertTrue('if (prefs.getBoolean(WOW_NAT64_ACTIVE, false)) return WowMode.NAT64' in CORE)
        self.assertTrue('WowMode.MASQUE else WowMode.OFF' in CORE)
        self.assertTrue('putBoolean(WOW_NAT64_ACTIVE, mode == WowMode.NAT64)' in CORE)
        self.assertTrue('putBoolean(GOOL_OVER_MASQUE_PREF, mode == WowMode.MASQUE)' in CORE)
        self.assertTrue('wowMode(context) != WowMode.OFF' in CORE)

    def test_only_explicit_wow(self):
        self.assertTrue('val wow = if (originalProtocol == "gool") wowMode(context) else WowMode.OFF' in CORE)
        self.assertTrue('if (wow == WowMode.NAT64) {\n            out["AETHER_NAT64"] = wowNat64(context)\n            out["AETHER_NAT64_STRICT"] = "1"' in CORE)
        self.assertTrue('getString(WOW_NAT64_SPEC, "auto")' in CORE)
        self.assertTrue('putString(WOW_NAT64_SPEC, spec)' in CORE)

    def test_no_session_carryover(self):
        for key in ['AETHER_NAT64', 'AETHER_NAT64_STRICT']:
            self.assertEqual(CORE.count('out["' + key + '"]'), 1)
            self.assertIn('"' + key + '"', CORE.split('fun applyEnv(')[1].split('NativeCore.clearEnv')[0])
            self.assertIn('"' + key + '"', FETCH.split('TUNNEL_ENV_KEYS = listOf(')[1].split(')')[0])


if __name__ == '__main__':
    unittest.main()
