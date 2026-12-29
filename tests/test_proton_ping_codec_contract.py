"""Contract tests for the Proton UDP availability ping codec.

The codec is pure Kotlin: it builds and parses the 38-byte ping packet and
the 3-byte reply. These checks pin its constants, the absence of socket use,
and the absence of any caller, so the codec stays unwired until a later chunk.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonPing.kt"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonPingTest.kt"
SELECTOR = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonServerSelector.kt"
MAIN_SOURCES = ROOT / "app/src/main/java"
SOCKET_WORDS = ("java.net", "Socket", "InetAddress", "DatagramChannel", "DatagramSocket")


class ProtonPingCodecContract(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_text(encoding="utf-8") if SOURCE.is_file() else ""

    def test_source_and_test_exist(self):
        self.assertTrue(SOURCE.is_file(), "ping codec source is missing")
        self.assertTrue(TEST.is_file(), "ping codec JVM test is missing")

    def test_packet_size_and_header_constants(self):
        self.assertRegex(self.source, r"PACKET_BYTES\s*=\s*38\b")
        self.assertRegex(self.source, r"MAGIC\s*=\s*0xfe\b")
        self.assertRegex(self.source, r"VERSION\s*=\s*1\b")

    def test_hmac_key_is_the_public_constant_with_thirty_two_bytes(self):
        key = "lci6UYRryo5rcQVpxfJ0fCs6UBY5eGyV"
        self.assertEqual(len(key), 32)
        self.assertIn(key, self.source)
        self.assertRegex(self.source, r"HmacSHA256")

    def test_response_is_the_exact_three_bytes(self):
        self.assertRegex(
            self.source, r"RESPONSE\s*(:\s*ByteArray\s*)?=\s*byteArrayOf\(\s*0xfe\.toByte\(\),\s*1,\s*1\s*\)"
        )

    def test_ping_layer_constants(self):
        self.assertRegex(self.source, r"SEND_SPACING_MILLIS\s*=\s*10L\b")
        self.assertRegex(self.source, r"EXCHANGE_TIMEOUT_MILLIS\s*=\s*1_000L\b")

    def test_timestamp_is_unsigned_thirty_two_bit_seconds(self):
        self.assertRegex(self.source, r"0xFFFF_FFFFL")
        self.assertIn("api_transport_failed", self.source)

    def test_failure_codes_are_the_agreed_ones(self):
        for code in ("invalid_server_directory", "api_transport_failed"):
            self.assertIn(code, self.source)

    def test_no_socket_use_in_codec(self):
        for word in SOCKET_WORDS:
            self.assertNotIn(word, self.source, f"ping codec must not reference {word}")

    def test_no_caller_of_the_codec_exists_yet(self):
        callers = []
        for path in MAIN_SOURCES.rglob("*.kt"):
            if path == SOURCE:
                continue
            if re.search(r"\bProtonPing\b", path.read_text(encoding="utf-8")):
                callers.append(str(path.relative_to(ROOT)))
        self.assertEqual(callers, [], f"codec must have no production caller yet: {callers}")

    def test_selector_is_untouched_by_this_codec(self):
        text = SELECTOR.read_text(encoding="utf-8")
        self.assertNotIn("ProtonPing", text)
        self.assertRegex(text, r"PROBE_TIMEOUT_MS\s*=\s*1_000L")

    def test_no_reference_project_name_in_new_files(self):
        for path in (SOURCE, TEST):
            text = path.read_text(encoding="utf-8") if path.is_file() else ""
            self.assertNotRegex(text.lower(), r"usque", f"reference name found in {path.name}")


if __name__ == "__main__":
    unittest.main()
