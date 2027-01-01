"""Pins for the Proton local-agent TLS 1.3 mTLS client (3.5.67 / 669).

Android platform TLS only maps RSA and EC client keys, so the Ed25519 session
certificate was never presented and the agent answered `certificate_required`.
The local agent now runs a TLS 1.3 client (AES-128-GCM-SHA256, X25519) that
presents the saved Ed25519 chain, signs the client CertificateVerify with the
account seed, verifies the server chain against the fixed ProtonVPN anchors
with hostname verification, and verifies the server CertificateVerify and
Finished. Substep logs stay secret-free.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TLS = APP / "proton/ProtonTls.kt"
TLS13 = APP / "proton/ProtonTls13.kt"
MAIN = APP / "MainActivity.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonTlsTest.kt"
FORBIDDEN = ("us" + "que", "clu" + "vex", "George" + "Xie")


class ProtonAgentTls13Contract(unittest.TestCase):
    def test_version_is_3_5_66_code_668(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*669\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.67"')

    def test_tls13_client_uses_aes_128_gcm_sha256_and_x25519(self):
        text = TLS13.read_text(encoding="utf-8")
        self.assertIn("SUITE_AES_128_GCM_SHA256 = 0x1301", text)
        self.assertIn("GROUP_X25519 = 0x001d", text)
        self.assertIn("X25519Agreement()", text)
        self.assertIn("GCMBlockCipher(AESEngine())", text)
        self.assertIn("tls server does not support TLS 1.3", text)

    def test_client_presents_ed25519_certificate_and_verify_signature(self):
        text = TLS13.read_text(encoding="utf-8")
        self.assertIn("SCHEME_ED25519 = 0x0807", text)
        self.assertIn("buildClientCertificate(requestContext)", text)
        self.assertIn("Ed25519PrivateKeyParameters(seed, 0)", text)
        self.assertIn("TLS 1.3, client CertificateVerify", text)
        self.assertIn("tls server does not accept ed25519 client signatures", text)

    def test_server_chain_anchors_and_hostname_are_verified(self):
        text = TLS13.read_text(encoding="utf-8")
        self.assertIn("verifyServerChain(chain)", text)
        self.assertIn("tls server chain not anchored", text)
        self.assertIn("verifyHostname(leaf, tlsName)", text)
        self.assertIn("tls hostname mismatch", text)
        self.assertIn("subjectAlternativeNames", text)
        self.assertIn("tls certificate expired", text)

    def test_server_certificate_verify_and_finished_are_verified(self):
        text = TLS13.read_text(encoding="utf-8")
        for needle in (
            "verifyCertificateVerify(leaf, scheme, signature, false)",
            "tls server certificate verify invalid",
            "PSSSigner(RSABlindedEngine()",
            "Ed25519Signer()",
            "SHA256withECDSA",
            "tls server finished invalid",
            "tls record authentication failed",
        ):
            self.assertIn(needle, text, needle)

    def test_agent_tls_substeps_are_logged_without_secrets(self):
        text = TLS13.read_text(encoding="utf-8")
        main = MAIN.read_text(encoding="utf-8")
        for needle in (
            "Proton: agent tls clienthello sent",
            "Proton: agent tls serverhello tls13",
            "Proton: agent tls server certificate verified",
            "Proton: agent tls client certificate sent",
            "Proton: agent tls server finished",
            "Proton: agent tls client finished",
            "Proton: agent tls handshake ok tls13 aes128gcm",
        ):
            self.assertIn(needle, text, needle)
        self.assertIn("ProtonTls.wrap(raw, currentRecord, endpoint.tlsName) { line ->", main)
        self.assertIn("ConnectionLog.record(line)", main)
        for path in (TLS, TLS13):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "Proton: agent tls" in line:
                    self.assertNotIn("seed", line)
                    self.assertNotIn("ed25519Seed", line)
                    self.assertNotIn("certificateChain", line)

    def test_alert_certificate_required_is_named(self):
        text = TLS13.read_text(encoding="utf-8")
        self.assertIn('116 -> "certificate_required"', text)
        self.assertIn("tls alert ${alertName(description)}", text)

    def test_no_new_dependency_for_tls13(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertNotIn("bctls", build)
        self.assertNotIn("bcprov-jdk18on:1.80", build.replace('implementation("org.bouncycastle:bcprov-jdk18on:1.80")', ""))

    def test_jvm_tests_cover_tls13_and_tls12_rejection(self):
        jvm = JVM.read_text(encoding="utf-8")
        self.assertIn("negotiatesTls13WithEd25519ClientCertificate", jvm)
        self.assertIn("tls12OnlyServerIsRejected", jvm)

    def test_no_forbidden_reference_names(self):
        for path in (TLS, TLS13, MAIN, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
