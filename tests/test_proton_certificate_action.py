"""3.5.60 — the Proton certificate action reaches the engine and the workflow.

The "certificate" action is wired through protonCommand, validated by the
engine, runs on the worker with the record's own session, and on failure
never revokes the live session. Every pin names a real source line.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
GRADLE = ROOT / "app/build.gradle.kts"

MAIN = APP / "MainActivity.kt"
ENGINE = APP / "proton/ProtonEngine.kt"
WORKFLOW = APP / "proton/ProtonWorkflow.kt"
CERT = APP / "proton/ProtonCertificate.kt"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/ProtonCertificateTest.kt"

FORBIDDEN = ("us" + "que", "George" + "Xie")


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    at = text.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return text[at:stop + len("\n    }\n")]


def sites(text):
    counts = {}
    for action in re.findall(r'protonCommand\(\s*"(\w+)"', text):
        counts[action] = counts.get(action, 0) + 1
    return counts


class CertificateActionIsWiredAndSafe(unittest.TestCase):

    def test_version_is_not_bumped_in_this_piece(self):
        g = src(GRADLE)
        self.assertIn('versionName = "3.5.64"', g)
        self.assertIn("versionCode = 666", g)

    def test_the_certificate_action_is_in_the_wired_set(self):
        m = src(MAIN)
        wired = re.search(r"protonWiredActions = setOf\(([^)]*)\)", m)
        self.assertIsNotNull = None
        self.assertIsNotNone(wired, "the wired action list is missing")
        actions = set(re.findall(r'"(\w+)"', wired.group(1)))
        self.assertIn("certificate", actions)

    def test_no_page_control_calls_the_certificate_action_in_this_piece(self):
        # Clause 7 forbids display-only UI. The action has no page call site here.
        self.assertNotIn("certificate", sites(src(MAIN)))

    def test_the_engine_validates_and_dispatches_the_certificate_action(self):
        e = src(ENGINE)
        validate = fn(e, "    private fun validate(")
        self.assertIn('"certificate"', validate)
        self.assertIn('action == "certificate"', validate)
        command = fn(e, "    fun command(")
        self.assertIn('"guest", "login", "refresh", "logout", "certificate" -> {', command)

    def test_the_certificate_run_uses_the_record_session_and_never_revokes(self):
        e = src(ENGINE)
        run = fn(e, "    private fun run(")
        self.assertIn('"certificate" -> result = ProtonWorkflow.certificate(', run)
        cleanup = run[run.index("if (error != null && client != null)"):]
        self.assertIn('request.action == "certificate"', cleanup)
        self.assertLess(cleanup.index('request.action == "certificate"'), cleanup.index("revokeAll"))

    def test_the_workflow_posts_the_pinned_request_to_the_certificate_path(self):
        w = src(WORKFLOW)
        cert = fn(w, "    fun certificate(")
        self.assertIn('"/vpn/v1/certificate"', cert)
        for pin in (
            '.put("ClientPublicKeyMode", "EC")',
            '.put("DeviceName", "MSN-GUARD")',
            '.put("Mode", "session")',
            "ProtonCertificate.validate(",
            "store.save(",
        ):
            with self.subTest(pin=pin):
                self.assertIn(pin, cert)

    def test_the_validator_limits_and_reuse_window_have_no_other_numbers(self):
        c = src(CERT)
        self.assertIn("const val MAX_CHAIN_BYTES = 49152", c)
        self.assertIn("const val MAX_CHAIN_CERTIFICATES = 8", c)
        self.assertIn("const val REFRESH_LEAD = 180L", c)

    def test_the_new_source_files_do_not_name_the_reference(self):
        for path in (ENGINE, WORKFLOW, CERT, JVM):
            text = src(path)
            for token in FORBIDDEN:
                with self.subTest(path=path.name, token=token):
                    self.assertNotIn(token, text)


if __name__ == "__main__":
    unittest.main()
