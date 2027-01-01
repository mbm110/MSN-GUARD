"""Contract tests for the Proton local-agent codec.

The codec is pure Kotlin: frame encode/decode, status parsing, authorization
features, label rules and the certificate-recovery decision. It owns no socket,
no TLS and no clock. These checks pin the wire constants, reject any network
use, confirm the codec has no production caller yet, and keep the app version
unchanged for this chunk.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonAgentCodec.kt"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonAgentCodecTest.kt"
MAIN_SOURCES = ROOT / "app/src/main/java"
BUILD = ROOT / "app/build.gradle.kts"
NETWORK_WORDS = (
    "java.net",
    "Socket",
    "InetAddress",
    "getByName",
    "getAllByName",
    "DatagramChannel",
    "DatagramSocket",
    "URL(",
    "HttpURLConnection",
    "Dns",
    "SSLContext",
    "TrustManager",
    "System.currentTimeMillis",
    "SystemClock",
)
REFERENCE_NAME = "us" + "que"


def _read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


class ProtonAgentCodecContract(unittest.TestCase):
    def setUp(self):
        self.source = _read(SOURCE)
        self.test = _read(TEST)

    def test_source_and_test_exist(self):
        self.assertTrue(SOURCE.is_file(), "agent codec source is missing")
        self.assertTrue(TEST.is_file(), "agent codec JVM test is missing")

    def test_public_surface(self):
        self.assertRegex(self.source, r"object\s+ProtonAgentCodec\b")
        for name in (
            r"fun\s+encodeFrame\(",
            r"fun\s+frameLength\(",
            r"fun\s+decodeBody\(",
            r"fun\s+requestStatusGet\(",
            r"fun\s+requestFeaturesSet\(",
            r"fun\s+status\(",
            r"fun\s+failureKind\(",
            r"fun\s+authorizationFeatures\(",
            r"fun\s+gateOpens\(",
            r"fun\s+validLabel\(",
            r"fun\s+certificateRecoveryAllowed\(",
        ):
            self.assertRegex(self.source, name)
        self.assertRegex(self.source, r"enum\s+class\s+AgentFailureKind\b")

    def test_wire_constants(self):
        self.assertRegex(self.source, r'CLIENT_ADDRESS\s*=\s*"10\.2\.0\.2"')
        self.assertRegex(self.source, r'SERVER_ADDRESS\s*=\s*"10\.2\.0\.1"')
        self.assertRegex(self.source, r"SERVER_PORT\s*=\s*65432\b")
        self.assertRegex(self.source, r"MAX_FRAME\s*=\s*32\s*\*\s*1024\b")
        self.assertRegex(self.source, r"IO_BUDGET_MILLIS\s*=\s*10_000L\b")
        self.assertRegex(self.source, r"STATUS_INTERVAL_MILLIS\s*=\s*30_000L\b")

    def test_reason_strings_are_ours_and_stable(self):
        self.assertIn('"local_agent_protocol"', self.source)
        self.assertIn('"local_agent_rejected"', self.source)

    def test_no_network_or_tls_in_codec(self):
        for word in NETWORK_WORDS:
            self.assertNotIn(word, self.source, f"network or clock word in codec: {word}")

    def test_no_reference_project_name(self):
        self.assertNotIn(REFERENCE_NAME, self.source.lower())
        self.assertNotIn(REFERENCE_NAME, self.test.lower())
        self.assertNotIn(REFERENCE_NAME, Path(__file__).read_text(encoding="utf-8").lower())

    def test_no_production_caller(self):
        # ProtonAgentSession is the one allowed caller, added by the local-agent session chunk.
        allowed = {"ProtonAgentSession.kt"}
        callers = []
        for path in MAIN_SOURCES.rglob("*.kt"):
            if path == SOURCE or path.name in allowed:
                continue
            if "ProtonAgentCodec" in path.read_text(encoding="utf-8"):
                callers.append(str(path.relative_to(ROOT)))
        self.assertEqual([], callers, "codec may be called only by ProtonAgentSession")

    def test_version_unchanged_for_this_chunk(self):
        build = _read(BUILD)
        self.assertRegex(build, r"versionCode\s*=\s*667\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.65"')


if __name__ == "__main__":
    unittest.main()
