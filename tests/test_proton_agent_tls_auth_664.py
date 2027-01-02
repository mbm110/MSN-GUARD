"""Pins for the Proton local-agent TLS client key (3.5.69 / 671).

The agent mTLS client key is the account Ed25519 seed wrapped once as RFC 8410
PKCS#8. The dial and TLS stage logs stay secret-free, and the session keeps
mapping transport and TLS failures to local_agent_io.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TLS = APP / "proton/ProtonTls.kt"
SESSION = APP / "proton/ProtonAgentSession.kt"
MAIN = APP / "MainActivity.kt"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonTlsTest.kt"


class ProtonAgentTlsAuthContract(unittest.TestCase):
    def test_ed25519_key_is_wrapped_once(self):
        text = TLS.read_text(encoding="utf-8")
        self.assertIn("internal fun privateKey(seed: ByteArray)", text)
        self.assertIn("DEROctetString(seed)", text)
        self.assertNotIn("inner.encoded", text)
        self.assertNotIn("DEROctetString(inner", text)

    def test_private_key_builder_is_internal_and_tested(self):
        self.assertIn("internal fun privateKey(seed: ByteArray)", TLS.read_text(encoding="utf-8"))
        self.assertTrue(JVM.is_file())
        jvm = JVM.read_text(encoding="utf-8")
        self.assertIn("privateKeyIsRfc8410SingleOctetString", jvm)
        self.assertIn("ProtonTls.privateKey(seed)", jvm)

    def test_agent_stage_logs_are_secret_free(self):
        main = MAIN.read_text(encoding="utf-8")
        for needle in (
            "Proton: agent dial ok",
            "Proton: agent dial failed",
            "Proton: agent tls ok",
            "Proton: agent tls failed",
        ):
            self.assertIn(needle, main, needle)
        for line in main.splitlines():
            if "Proton: agent " in line:
                self.assertNotIn("ed25519Seed", line)
                self.assertNotIn("certificateChain", line)

    def test_old_android_key_factory_falls_back_to_bundled_provider(self):
        text = TLS.read_text(encoding="utf-8")
        self.assertIn("NoSuchAlgorithmException", text)
        self.assertIn("BouncyCastleProvider", text)
        self.assertIn('KeyFactory.getInstance("Ed25519", BouncyCastleProvider())', text)

    def test_session_io_mapping_unchanged(self):
        session = SESSION.read_text(encoding="utf-8")
        self.assertIn('REASON_IO = "local_agent_io"', session)
        self.assertIn("AgentResult(false, reason = REASON_IO)", session)

    def test_no_version_regression(self):
        build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*671\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.69"')

    def test_no_reference_project_names(self):
        forbidden = ("us" + "que", "George" + "Xie")
        for path in (TLS, SESSION, MAIN, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in forbidden:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
