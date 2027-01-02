"""Pins for Proton agent TLS server chain anchoring (3.5.69 / 671).

The 3.5.67 device log stopped at `tls server chain not anchored` after
`serverhello tls13`: the custom verifier used the platform
X509Certificate.verify(PublicKey), which on Android goes through Conscrypt's
native X509_verify and raw DER issuer/subject equality, and only tried the
first candidate issuer. The verifier now builds every path from the leaf
through the presented intermediates and the bundled ProtonVPN anchors,
compares issuer names canonically, and verifies each certificate signature
with the BouncyCastle lightweight API (RSA PKCS#1, RSA-PSS, ECDSA, Ed25519).
Hostname verification matches SAN entries only, like the reference verifier.
Failures name the exact chain reason without secrets.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TLS13 = APP / "proton/ProtonTls13.kt"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonTlsTest.kt"
BUILD = ROOT / "app/build.gradle.kts"
FORBIDDEN = ("us" + "que", "clu" + "vex", "George" + "Xie")


class ProtonAgentTlsChainAnchoringContract(unittest.TestCase):
    def test_version_is_3_5_69_code_671(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*671\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.69"')

    def test_signature_verification_uses_bouncycastle_not_platform_verify(self):
        text = TLS13.read_text(encoding="utf-8")
        for needle in (
            "PublicKeyFactory.createKey(issuerKey.encoded)",
            "RSADigestSigner(digest)",
            "PSSSigner(",
            "ECDSASigner()",
            "Ed25519Signer()",
            "RSASSAPSSparams.getInstance(params)",
            "verifyCertificateSignature(current, candidate.publicKey)",
        ):
            self.assertIn(needle, text, needle)
        self.assertNotIn("current.verify(", text)
        self.assertNotIn(".verify(candidate.publicKey)", text)

    def test_path_building_tries_all_candidates_and_compares_names_canonically(self):
        text = TLS13.read_text(encoding="utf-8")
        for needle in (
            "buildPath(leaf, presented, now, 0, emptyList())",
            "private fun buildPath(",
            "for (candidate in presented + anchors)",
            "sameName(current.issuerX500Principal, candidate.subjectX500Principal)",
            "X500Name.getInstance(a.encoded) == X500Name.getInstance(b.encoded)",
            "anchors.any { it.encoded.contentEquals(candidate.encoded) }",
        ):
            self.assertIn(needle, text, needle)

    def test_chain_failures_are_named_without_secrets(self):
        text = TLS13.read_text(encoding="utf-8")
        for needle in (
            "tls server chain not anchored: ${result.reason}",
            "no issuer name match",
            "issuer signature invalid",
            "issuer certificate expired",
            "issuer is not a CA",
            "issuer key usage invalid",
            "Proton: agent tls server chain presented=",
            "Proton: agent tls server chain failed - ",
            "tls server certificate is a CA",
            "tls server certificate key usage invalid",
            "tls server certificate extended key usage invalid",
        ):
            self.assertIn(needle, text, needle)
        for line in text.splitlines():
            if "Proton: agent tls" in line:
                self.assertNotIn("seed", line)
                self.assertNotIn("ed25519Seed", line)
                self.assertNotIn("certificateChain", line)

    def test_hostname_uses_san_only_like_the_reference(self):
        text = TLS13.read_text(encoding="utf-8")
        self.assertIn("subjectAlternativeNames", text)
        self.assertIn("dnsNames.none { dnsMatches(it, target) }", text)
        self.assertNotIn("commonName", text)

    def test_jvm_tests_cover_chain_shapes_and_pss(self):
        jvm = JVM.read_text(encoding="utf-8")
        for name in (
            "rsaPssSignedAgentCertificateAnchorsAtBundledIntermediate",
            "issuerNameStringEncodingDifferenceStillAnchors",
            "crossSignedIntermediateBeforeAnchorStillAnchors",
            "commonNameWithoutSubjectAlternativeNameIsRejected",
            "intermediateThatIsNotCaIsRejected",
            "agentSendingOnlyLeafAnchorsAtTheBundledIntermediate",
            "savedIssuerChainIsNeverAServerTrustAnchor",
            "untrustedServerCaIsRejected",
        ):
            self.assertIn(name, jvm, name)

    def test_no_blind_trust_or_reference_names(self):
        text = TLS13.read_text(encoding="utf-8")
        for forbidden in (
            "X509TrustManager",
            "checkServerTrusted",
            "HostnameVerifier",
            "setHostnameVerifier",
            "TrustAll",
        ):
            self.assertNotIn(forbidden, text, forbidden)
        for path in (TLS13, JVM, Path(__file__)):
            lowered = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), lowered, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
