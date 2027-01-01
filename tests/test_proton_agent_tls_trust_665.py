"""Pins for Proton agent server trust and the API send retry (3.5.67 / 669).

The certificate returned by the account certificate endpoint is only the mTLS
client identity. The local agent's server certificate is issued under the
fixed ProtonVPN Root CA and ProtonVPN Intermediate CA 1, so ProtonTls trusts
exactly those bundled anchors, verifies the server hostname against the
endpoint name, and presents the session Ed25519 certificate over TLS 1.3 mTLS.

The first certificate call after a fresh install can lose a send attempt while
the carrier's in-tunnel name resolution warms up. The API client follows the
reference API client's send-error retry policy: five attempts, capped
exponential backoff with jitter.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TLS = APP / "proton/ProtonTls.kt"
TLS13 = APP / "proton/ProtonTls13.kt"
ROOTS = APP / "proton/ProtonAgentRoots.kt"
API = APP / "proton/ProtonApi.kt"
JVM_TLS = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonTlsTest.kt"
JVM_CERT = ROOT / "app/src/test/java/com/msnguard/vpn/ProtonCertificateTest.kt"
FORBIDDEN = ("us" + "que", "clu" + "vex", "George" + "Xie")


class ProtonAgentTlsTrustContract(unittest.TestCase):
    def test_server_trust_anchors_are_the_fixed_bundled_ca_roots(self):
        text = TLS.read_text(encoding="utf-8")
        self.assertIn("internal fun trustAnchors(anchorPem: String)", text)
        self.assertIn("wrap(raw, record, tlsName, ProtonAgentRoots.PEM, {})", text)
        self.assertIn("trustAnchors(anchorPem)", text)
        self.assertIn("ProtonTls13.connect(raw, certificates, seed, tlsName, anchors, log)", text)
        self.assertNotIn("init(managers.keyManagers, null, null)", text)
        self.assertNotIn("certificates.drop(1)", text)
        self.assertNotIn("certificates.toList()", text)
        self.assertNotIn("certificates(certificates)", text)
        tls13 = TLS13.read_text(encoding="utf-8")
        self.assertIn("anchors: List<X509Certificate>", tls13)
        self.assertIn("verifyServerChain(chain)", tls13)
        self.assertIn("tls server chain not anchored", tls13)

    def test_bundled_roots_are_root_and_intermediate_certificates(self):
        roots = ROOTS.read_text(encoding="utf-8")
        self.assertIn("internal object ProtonAgentRoots", roots)
        self.assertIn("const val PEM: String", roots)
        self.assertIn("ProtonVPN Root CA", roots)
        self.assertIn("ProtonVPN Intermediate CA 1", roots)
        self.assertEqual(2, roots.count("-----BEGIN CERTIFICATE-----"))
        self.assertEqual(2, roots.count("-----END CERTIFICATE-----"))

    def test_hostname_verification_and_mtls_are_kept(self):
        text = TLS.read_text(encoding="utf-8")
        tls13 = TLS13.read_text(encoding="utf-8")
        self.assertIn("verifyHostname(leaf, tlsName)", tls13)
        self.assertIn("buildClientCertificate(requestContext)", tls13)
        self.assertIn("buildClientCertificateVerify(", tls13)
        self.assertIn("SCHEME_ED25519", tls13)
        self.assertIn("TLS 1.3, client CertificateVerify", tls13)
        for forbidden in (
            "X509TrustManager",
            "checkServerTrusted",
            "HostnameVerifier",
            "setHostnameVerifier",
            "TrustAll",
        ):
            self.assertNotIn(forbidden, text, forbidden)
            self.assertNotIn(forbidden, tls13, forbidden)

    def test_jvm_handshake_tests_cover_every_chain_shape_hostname_and_mtls(self):
        jvm = JVM_TLS.read_text(encoding="utf-8")
        for name in (
            "bundledProtonRootsAreTheFixedAgentAnchors",
            "singleClientCertificateTrustsAgentFromSeparateRootSource",
            "savedLeafAndClientIntermediateAreIgnoredForServerTrust",
            "agentSendingOnlyLeafAnchorsAtTheBundledIntermediate",
            "savedIssuerChainIsNeverAServerTrustAnchor",
            "untrustedServerCaIsRejected",
            "hostnameMismatchIsRejected",
            "clientCertificateIsPresentedToAgent",
            "clientLeafAndClientIssuerArePresentedToAgentWhenSaved",
            "negotiatesTls13WithEd25519ClientCertificate",
            "tls12OnlyServerIsRejected",
        ):
            self.assertIn(name, jvm, name)


class ProtonApiSendRetryContract(unittest.TestCase):
    def test_retry_policy_matches_the_reference_api_client(self):
        api = API.read_text(encoding="utf-8")
        self.assertIn("const val PROTON_API_ATTEMPTS = 5", api)
        self.assertIn("const val PROTON_API_BACKOFF_BASE_MS = 900L", api)
        self.assertIn("const val PROTON_API_BACKOFF_CAP_MS = 15_000L", api)
        self.assertIn("internal fun protonApiBackoffDelay(attempt: Int): Long", api)
        self.assertIn("val capped = minOf(exponential, PROTON_API_BACKOFF_CAP_MS)", api)
        self.assertIn("capped / 2 + jitter", api)

    def test_send_failure_is_retried_and_cancellation_still_stops(self):
        api = API.read_text(encoding="utf-8")
        self.assertIn("sendAttempts + 1 < PROTON_API_ATTEMPTS", api)
        self.assertIn("waitFor(wait, cancel)", api)
        self.assertIn("Proton: api retry $sendAttempts/${PROTON_API_ATTEMPTS - 1}", api)
        self.assertIn("failure != \"cancelled\"", api)
        self.assertNotIn("while (sendAttempts < PROTON_API_ATTEMPTS)", api)

    def test_jvm_test_retries_a_send_failure(self):
        jvm = JVM_CERT.read_text(encoding="utf-8")
        self.assertIn("aSendFailureIsRetriedLikeTheReferenceApiClient", jvm)
        self.assertIn("ProtonHttpResponse(transportFailure = \"api_transport_failed\")", jvm)

    def test_attempt_timeout_is_still_twenty_seconds(self):
        api = API.read_text(encoding="utf-8")
        self.assertIn("const val PROTON_API_ATTEMPT_TIMEOUT_SECONDS = 20L", api)

    def test_no_reference_project_names(self):
        for path in (TLS, TLS13, ROOTS, API, JVM_TLS, JVM_CERT, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")

    def test_no_version_regression(self):
        build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*669\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.67"')


if __name__ == "__main__":
    unittest.main()
