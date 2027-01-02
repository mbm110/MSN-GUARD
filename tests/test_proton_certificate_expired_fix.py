"""Proton certificate validation and detailed connect logging.

The reference certificate validator checks the leaf against the device wall
clock (notBefore <= now < notAfter), binds the API times to the leaf, and
reports every rejection as one cryptographic failure reason. A cached
certificate past its refresh time is accepted until it actually expires. A
still-usable certificate is kept on a transient refresh failure. Logging must
cover guest registration, location count, selection, carrier readiness,
certificate state and every chain stage without any secret material.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
PROTON = APP / "proton"
CERT = PROTON / "ProtonCertificate.kt"
WORKFLOW = PROTON / "ProtonWorkflow.kt"
ENGINE = PROTON / "ProtonEngine.kt"
CONNECT = PROTON / "ProtonConnect.kt"
MAIN = APP / "MainActivity.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/ProtonCertificateTest.kt"
FORBIDDEN = ("us" + "que", "George" + "Xie")

SECRET_TOKENS = (
    "accessToken",
    "refreshToken",
    "ed25519Seed",
    "certificateChain",
    "PrivateKey",
    "BEGIN CERTIFICATE",
    "Bearer ",
)


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    at = text.find(signature)
    assert at >= 0, f"missing {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end for {signature!r}"
    return text[at:stop + len("\n    }\n")]


class ProtonCertificateExpiredFix(unittest.TestCase):
    def test_version_is_not_bumped_in_this_piece(self):
        build = src(BUILD)
        self.assertIn('versionName = "3.5.70"', build)
        self.assertIn("versionCode = 672", build)

    def test_validator_uses_wall_clock_and_reference_failure_reason(self):
        c = src(CERT)
        self.assertIn("notBefore > now || notAfter <= now", c)
        self.assertIn("refreshAt <= now", c)
        self.assertIn("throw Rejected(\"proton_certificate_refresh_due\")", c)
        self.assertIn("throw ProtonFailure(ProtonCrypto.FAILURE_REASON)", c)
        self.assertNotIn("expiresAt <= now", c)
        self.assertNotIn("notAfter - notBefore", c)
        self.assertNotIn("now + lifetime", c)
        self.assertIn("validateCached(", c)
        self.assertIn("\"proton_certificate_refresh_due\"", c)

    def test_workflow_refreshes_expired_or_expiring_certificate_before_connect(self):
        cert = fn(src(WORKFLOW), "    fun certificate(")
        for pin in (
            "record.expiresAt - now > ProtonCertificate.REFRESH_LEAD",
            "Proton: certificate cached",
            "Proton: certificate refreshed",
            "Proton: certificate refresh failed",
            "keepsOldCertificate(",
            "ProtonCertificate.validate(",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, cert)
        self.assertLess(cert.index("Proton: certificate cached"),
                        cert.index("access.certificate("),
                        "a fresh cached certificate returns before any network request")
        self.assertIn("fun keepsOldCertificate(", src(WORKFLOW))
        self.assertIn("record.expiresAt > now", src(WORKFLOW),
                      "an old certificate is kept only while it is still usable")

    def test_logs_cover_guest_locations_certificate_stages_and_error(self):
        w = src(WORKFLOW)
        self.assertIn('"Proton: guest session created"', w)
        self.assertIn('"Proton: locations received - ${nodes.size}"', w)
        main = src(MAIN)
        start = main[main.find("private fun startProtonConnect()"):main.find("private fun startProtonWatchdog(")]
        self.assertIn('"Proton: stage ${step.name}"', start)
        self.assertIn('"Proton: location Automatic"', start)
        self.assertIn("Proton: location ", start)
        self.assertIn("CARRIER ready", main)
        self.assertIn("${failedStep.name} failed - $failure", src(CONNECT))

    def test_logs_interpolate_no_secret_material(self):
        texts = [src(CERT), src(WORKFLOW), src(ENGINE), src(CONNECT), src(MAIN)]
        logs = []
        for text in texts:
            for line in text.splitlines():
                if '"Proton:' in line and ("ConnectionLog.record(" in line or "log(" in line):
                    logs.append(line)
        self.assertTrue(any("guest session created" in line for line in logs))
        self.assertTrue(any("locations received" in line for line in logs))
        self.assertTrue(any("certificate refreshed" in line for line in logs))
        self.assertTrue(any("stage " in line for line in logs))
        for line in logs:
            for secret in SECRET_TOKENS:
                with self.subTest(secret=secret, line=line.strip()):
                    self.assertNotIn(secret, line)

    def test_jvm_tests_pin_the_expiry_refresh_cases(self):
        test = src(JVM)
        for name in (
            "freshCertificateWithFutureNotBeforeIsRejectedByWallClock",
            "expiredCertificateIsRejectedAndNeverAnchored",
            "transientRefreshFailureKeepsAStillValidCertificateAndProceeds",
            "certificateLogsStateAndRefreshWithoutSecrets",
            "aSendFailureIsNotRetriedByTheApiClient",
        ):
            self.assertIn(f"fun {name}()", test, name)

    def test_no_forbidden_reference_names(self):
        for path in (CERT, WORKFLOW, ENGINE, CONNECT, MAIN, JVM, Path(__file__)):
            text = src(path).lower()
            for name in FORBIDDEN:
                with self.subTest(path=path.name, name=name):
                    self.assertNotIn(name.lower(), text)


if __name__ == "__main__":
    unittest.main()
