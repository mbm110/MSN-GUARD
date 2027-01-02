"""Pins for the Proton local-agent post-TLS protocol (3.5.69 / 671).

After TLS the client asks for status with status-get, sends features-set only
after the first status, then sends another status-get and keeps reading until
connected with the echoed bouncing label matches. Substeps are logged without
message bodies or secrets.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SESSION = APP / "proton/ProtonAgentSession.kt"
MAIN = APP / "MainActivity.kt"
CODEC = APP / "proton/ProtonAgentCodec.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonAgentSessionTest.kt"
FORBIDDEN = ("us" + "que", "George" + "Xie")


class ProtonAgentProtocolContract(unittest.TestCase):
    def test_version_is_3_5_65_code_668(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*671\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.69"')

    def test_authorize_sends_status_get_before_features_set(self):
        session = SESSION.read_text(encoding="utf-8")
        authorize = session[session.find("override fun authorize()"):session.find("override fun pollStatus()")]
        self.assertIn("requestStatusGet()", authorize)
        self.assertNotIn("requestFeaturesSet(", authorize)
        loop = session[session.find("private fun awaitAuthorization"):session.find("private fun waitingResult")]
        read_at = loop.index("decodeBody(body)")
        features_at = loop.index("requestFeaturesSet(label)")
        second_status_at = loop.index("requestStatusGet()", features_at)
        self.assertLess(read_at, features_at)
        self.assertLess(features_at, second_status_at)

    def test_authorization_waits_for_connected_and_matching_label(self):
        session = SESSION.read_text(encoding="utf-8")
        self.assertIn("ProtonAgentCodec.gateOpens(json, label)", session)
        self.assertIn("while (true)", session)
        self.assertIn("SocketTimeoutException", session)
        self.assertIn("authorizationDeadlineMillis", session)
        self.assertIn("ChainLimits.AUTHORIZATION_DEADLINE_SECONDS", session)

    def test_protocol_substeps_are_logged_without_secrets(self):
        session = SESSION.read_text(encoding="utf-8")
        main = MAIN.read_text(encoding="utf-8")
        for needle in (
            "Proton: agent send status-get",
            "Proton: agent send features-set",
            "Proton: agent status state=",
            "Proton: agent authorized",
            "Proton: agent $currentStep failed - ",
        ):
            self.assertIn(needle, session, needle)
        self.assertIn("log = { line -> ConnectionLog.record(line) }", main)
        for line in session.splitlines():
            if "Proton: agent " in line:
                self.assertNotIn("ed25519Seed", line)
                self.assertNotIn("certificateChain", line)
                self.assertNotIn("netshield-level", line)
                self.assertNotIn("bouncing", line)

    def test_session_failure_mapping_stays_explicit(self):
        session = SESSION.read_text(encoding="utf-8")
        self.assertIn('REASON_IO = "local_agent_io"', session)
        self.assertIn("AgentResult(false, reason = REASON_IO)", session)
        self.assertIn("ProtonFailure(REASON_CLOSED)", session)

    def test_jvm_test_pins_protocol_order_and_waiting(self):
        test = JVM.read_text(encoding="utf-8")
        for name in (
            "authorizationStartsWithStatusGetThenFeaturesSetThenStatusGet",
            "authorizationWaitsThroughJailedThenAuthorizesAfterFeaturesSet",
            "authorizationKeepsWaitingThroughRestrictedStatusUntilMatchingLabel",
            "protocolSubstepsAreLoggedWithoutMessageBodies",
        ):
            self.assertIn(name, test, name)

    def test_no_forbidden_reference_names(self):
        for path in (SESSION, MAIN, CODEC, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
