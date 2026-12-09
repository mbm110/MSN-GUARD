"""3.4.86, item 5: MasterDNS starts at 1500 instead of 1400.

The TUN leg of a MasterDNS session is plain TCP into the engine's own local
SOCKS5 listener. The engine's tunnel runs VpnMtu = 1500 and TunMtu = 1500 on
every method, DNS included, so advertising 1400 made the two ends disagree on
every full-size packet. The default now matches the engine.

Only the DEFAULT moves: a value the user saved still wins, and Automatic Scan
still wins for the connect it measured.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MTU = (ROOT / "app/src/main/java/com/msnguard/vpn/MtuConfig.kt").read_text(encoding="utf-8")


class TheDefault(unittest.TestCase):
    def test_masterdns_is_1500(self):
        self.assertEqual(re.search(r"DEFAULT_MASTERDNS\s*=\s*(\d+)", MTU).group(1), "1500")

    def test_no_other_method_moved(self):
        # The request was one method's default, not a global raise. These are the
        # pre-3.4.86 values; the diff on MtuConfig touches only the MasterDNS
        # constant, its comment and nothing else.
        for name, value in (
            ("DEFAULT_MASQUE", "1304"),
            ("DEFAULT_WIREGUARD", "1440"),
            ("DEFAULT_WOW", "1280"),
            ("DEFAULT_PSIPHON", "1500"),
            ("DEFAULT_TOR", "1500"),
            ("DEFAULT_SHARD", "1500"),
            ("DEFAULT_FOXY", "1400"),
        ):
            match = re.search(rf"{name}\s*=\s*(\d+)", MTU)
            self.assertIsNotNone(match, f"{name} is gone")
            self.assertEqual(match.group(1), value, f"{name} changed too")

    def test_the_comment_says_why(self):
        block = MTU[MTU.index("3.4.86: 1400"):MTU.index("const val KEY_MASTERDNS")]
        self.assertIn("WhiteDNS parity", block)
        self.assertIn("1500", block)


class ThePrecedence(unittest.TestCase):
    """Reading order: session auto-scan, then the stored override, then default."""

    def setUp(self):
        at = MTU.index("fun get(context: Context")
        self.get = MTU[at:MTU.index("\n    }", at)]

    def test_the_stored_override_still_wins_over_the_default(self):
        self.assertLess(self.get.index("MtuAutoScan.sessionValue"), self.get.index("getInt("))
        self.assertIn("raw == -1 || raw == 0", self.get)

    def test_an_unset_key_reads_the_new_default(self):
        self.assertIn("method.default", self.get)

    def test_writing_the_default_leaves_the_key_alone(self):
        # A build that stamped the default into prefs would freeze 1500 in place
        # and make a later default change invisible to the user.
        reset = MTU[MTU.index("fun reset("):]
        reset = reset[:reset.index("\n    }")]
        self.assertIn("remove(method.prefKey)", reset)

    def test_the_range_still_accepts_1500(self):
        self.assertIn("MAX_MTU", MTU)
        self.assertRegex(MTU, r"const val MAX_MTU\s*=\s*(\d+)")
        self.assertGreaterEqual(int(re.search(r"const val MAX_MTU\s*=\s*(\d+)", MTU).group(1)), 1500)

if __name__ == "__main__":
    unittest.main()
