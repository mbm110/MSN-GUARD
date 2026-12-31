"""Pins for Proton agent server trust and the API send retry (3.5.63 / 665).

The local agent presents a certificate issued by the account service CA, not
by a public root in the platform store. ProtonTls therefore builds its trust
anchors from the issuer certificates saved beside the leaf, keeps HTTPS
hostname verification against the endpoint name, and still presents the
session certificate and Ed25519 key for mTLS.

The first certificate call after a fresh install can lose a send attempt while
the carrier's in-tunnel name resolution warms up. The API client now follows
the reference API client's send-error retry policy: five attempts, capped
exponential backoff with jitter.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TLS = APP / "proton/ProtonTls.kt"
API = APP / "proton/ProtonApi.kt"
JVM_TLS = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonTlsTest.kt"
JVM_CERT = ROOT / "app/src/test/java/com/msnguard/vpn/ProtonCertificateTest.kt"
FORBIDDEN = ("us" + "que", "clu" + "vex", "George" + "Xie")


class ProtonAgentTlsTrustContract(unittest.TestCase):
    def test_server_trust_anchors_come_from_the_saved_issuer_chain(self):
        text = TLS.read_text(encoding="utf-8")
        self.assertIn("TrustManagerFactory", text)
        self.assertIn("private fun trustManagers(certificates: Array<Certificate>)", text)
        self.assertIn("if (certificates.size > 1) certificates.drop(1) else certificates.toList()", text)
        self.assertIn("setCertificateEntry(\"proton-agent-anchor-$index\", certificate)", text)
        self.assertIn("init(managers.keyManagers, trustManagers, null)", text)
        self.assertNotIn("init(managers.keyManagers, null, null)", text)

    def test_hostname_verification_and_mtls_are_kept(self):
        text = TLS.read_text(encoding="utf-8")
        self.assertIn('parameters.endpointIdentificationAlgorithm = "HTTPS"', text)
        self.assertIn("createSocket(raw, tlsName, raw.port, true)", text)
        self.assertIn("KeyManagerFactory", text)
        self.assertIn("setKeyEntry(\"proton-agent\", privateKey, CharArray(0), certificates)", text)
        self.assertIn("socket.startHandshake()", text)
        for forbidden in (
            "X509TrustManager",
            "checkServerTrusted",
            "HostnameVerifier",
            "setHostnameVerifier",
            "TrustAll",
        ):
            self.assertNotIn(forbidden, text, forbidden)

    def test_jvm_handshake_tests_cover_trust_chain_hostname_and_mtls(self):
        jvm = JVM_TLS.read_text(encoding="utf-8")
        for name in (
            "caSignedServerIsTrustedFromSavedIssuerChain",
            "untrustedServerCaIsRejected",
            "hostnameMismatchIsRejected",
            "clientCertificateIsPresentedToAgent",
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
        for path in (TLS, API, JVM_TLS, JVM_CERT, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")

    def test_no_version_regression(self):
        build = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*665\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.63"')


if __name__ == "__main__":
    unittest.main()
