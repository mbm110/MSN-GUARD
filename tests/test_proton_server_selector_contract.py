"""Contract tests for the Proton automatic server selector.

The selector is pure Kotlin logic behind an injected probe and clock.
These checks pin its constants, the manual bypass order, and the absence
of socket use. Device behaviour and real probing are not covered here.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonServerSelector.kt"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonServerSelectorTest.kt"
SOCKET_WORDS = ("java.net", "Socket", "InetAddress", "DatagramChannel")


class ProtonServerSelectorContract(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_text(encoding="utf-8") if SOURCE.is_file() else ""

    def test_source_and_test_exist(self):
        self.assertTrue(SOURCE.is_file(), "selector source is missing")
        self.assertTrue(TEST.is_file(), "selector JVM test is missing")

    def test_constants_match_the_agreed_values(self):
        self.assertRegex(self.source, r"CITY_ATTEMPTS\s*=\s*3\b")
        self.assertRegex(self.source, r"FINALISTS\s*=\s*5\b")
        self.assertRegex(self.source, r"RESULT_TTL_MS\s*=\s*30_000L")
        self.assertRegex(self.source, r"PROBE_TIMEOUT_MS\s*=\s*1_000L")

    def test_probe_and_clock_are_injected_interfaces(self):
        self.assertRegex(self.source, r"interface\s+ProtonProbe\b")
        self.assertRegex(self.source, r"interface\s+ProtonClock\b")
        self.assertRegex(self.source, r"class\s+ProtonServerSelector\(\s*private\s+val\s+probe:\s*ProtonProbe")

    def test_no_socket_use_in_selector(self):
        for word in SOCKET_WORDS:
            self.assertNotIn(word, self.source, f"selector must not reference {word}")

    def test_manual_choice_is_checked_before_any_probe(self):
        manual = self.source.find("manualNodeId != null")
        probe_call = self.source.find("probe.roundTripMillis")
        self.assertGreater(manual, -1, "manual bypass branch is missing")
        self.assertGreater(probe_call, -1, "probe call is missing")
        self.assertLess(manual, probe_call, "manual bypass must come before any probe")

    def test_fallback_is_marked_as_not_bypassing_later_admission(self):
        self.assertRegex(self.source, r"(?i)handshake")
        self.assertRegex(self.source, r"(?i)admission")

    def test_no_reference_project_name_in_new_files(self):
        for path in (SOURCE, TEST):
            text = path.read_text(encoding="utf-8") if path.is_file() else ""
            self.assertNotRegex(text.lower(), r"usque", f"reference name found in {path.name}")


if __name__ == "__main__":
    unittest.main()
