"""Contract pins for the Proton local-agent session over the carrier door."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SESSION = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonAgentSession.kt"

# Literal numbers the session must never carry: the codec owns them.
FORBIDDEN_LITERALS = re.compile(r"\b(65432|10_?000|30_?000|8610[1-5])\b")


class ProtonAgentSessionContract(unittest.TestCase):
    def text(self):
        return SESSION.read_text(encoding="utf-8")

    def test_the_session_implements_the_chain_agent(self):
        self.assertIn(") : ChainAgent {", self.text())

    def test_the_session_uses_the_codec_gate_and_recovery(self):
        text = self.text()
        for name in (
            "ProtonAgentCodec.gateOpens(",
            "ProtonAgentCodec.certificateRecoveryAllowed(",
            "ProtonAgentCodec.encodeFrame(",
            "ProtonAgentCodec.frameLength(",
            "ProtonAgentCodec.IO_BUDGET_MILLIS",
        ):
            self.assertIn(name, text)

    def test_no_literal_codec_numbers_are_copied(self):
        self.assertIsNone(FORBIDDEN_LITERALS.search(self.text()))

    def test_the_transport_and_tls_are_injected_not_built_here(self):
        text = self.text()
        self.assertIn("private val dial: () -> Socket", text)
        self.assertIn("private val tls: (Socket) -> Socket", text)
        self.assertNotIn("SSLContext", text)
        self.assertNotIn("KeyManager", text)

    def test_the_session_has_no_fallback_path(self):
        text = self.text()
        self.assertNotIn("fallback", text.lower())


if __name__ == "__main__":
    unittest.main()
