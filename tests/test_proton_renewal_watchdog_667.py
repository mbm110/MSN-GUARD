"""Renewal, watchdog and status-timer wiring for the real Proton chain.

Renewal closes the gate and the old agent socket, re-dials and reopens the
agent, then logs Connected. The watchdog polls status every 30 seconds with
the existing 10 second IO budget, requests Reconnect on a key or name change,
allows one recovery for the certificate codes and reports explicit errors.
No version bump and no reference project names are allowed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
PROTON = APP / "proton"
CONNECT = PROTON / "ProtonConnect.kt"
SEQUENCE = PROTON / "ProtonChainSequence.kt"
SESSION = PROTON / "ProtonAgentSession.kt"
CODEC = PROTON / "ProtonAgentCodec.kt"
CERTIFICATE = PROTON / "ProtonCertificate.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonConnectTest.kt"
FORBIDDEN = ("us" + "que", "George" + "Xie")


class ProtonRenewalWatchdogContract(unittest.TestCase):
    def test_files_exist(self):
        for path in (CONNECT, SEQUENCE, SESSION, CODEC, CERTIFICATE, JVM):
            self.assertTrue(path.is_file(), path.name)

    def test_version_is_unchanged(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*666\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.64"')

    def test_chain_agent_exposes_the_existing_status_poll(self):
        sequence = SEQUENCE.read_text(encoding="utf-8")
        session = SESSION.read_text(encoding="utf-8")
        self.assertRegex(sequence, r"fun\s+pollStatus\(\):\s*AgentResult")
        self.assertRegex(session, r"override\s+fun\s+pollStatus\(\):\s*AgentResult")

    def test_status_poll_uses_the_existing_io_budget_and_interval(self):
        codec = CODEC.read_text(encoding="utf-8")
        session = SESSION.read_text(encoding="utf-8")
        sequence = SEQUENCE.read_text(encoding="utf-8")
        connect = CONNECT.read_text(encoding="utf-8")
        self.assertRegex(codec, r"IO_BUDGET_MILLIS\s*=\s*10_000L\b")
        self.assertRegex(codec, r"STATUS_INTERVAL_MILLIS\s*=\s*30_000L\b")
        self.assertRegex(sequence, r"STATUS_INTERVAL_SECONDS\s*=\s*30L\b")
        self.assertIn("ProtonAgentCodec.IO_BUDGET_MILLIS", session)
        self.assertIn("pollStatus()", connect)

    def test_renewal_runs_close_redial_reopen_then_connected(self):
        connect = CONNECT.read_text(encoding="utf-8")
        for needle in (
            "fun watchdogTick(): ProtonWatchResult",
            "seq.deauthorize()",
            "agent.close()",
            "ensureCertificateFn()",
            "agent.authorize()",
            "seq.reauthorize()",
            'log("Proton: Connected")',
            "ProtonCertificate.REFRESH_LEAD",
        ):
            self.assertIn(needle, connect, needle)
        renewal = connect[connect.find("fun renewCertificate"):connect.find("fun watchdogTick")]
        order = [
            renewal.index("seq.deauthorize()"),
            renewal.index("agent.close()"),
            renewal.index("ensureCertificateFn()"),
            renewal.index("agent.authorize()"),
            renewal.index("seq.reauthorize()"),
            renewal.index('log("Proton: Connected")'),
        ]
        self.assertEqual(order, sorted(order))

    def test_watchdog_requests_reconnect_on_key_or_name_change(self):
        connect = CONNECT.read_text(encoding="utf-8")
        self.assertIn('log("Proton: Reconnect")', connect)
        self.assertIn("liveRecord()", connect)
        self.assertRegex(connect, r"reconnect\s*=\s*true")

    def test_one_recovery_for_the_certificate_codes(self):
        connect = CONNECT.read_text(encoding="utf-8")
        sequence = SEQUENCE.read_text(encoding="utf-8")
        self.assertIn("ChainLimits.RECOVERY_CODES", connect)
        self.assertIn("ChainLimits.AGENT_RECOVERY_ATTEMPTS", connect)
        self.assertIn("RECOVERY_CODES = setOf(86101, 86102, 86105)", sequence)
        self.assertIn("agent.recover(code)", connect)

    def test_main_activity_drives_the_30s_watchdog_timer(self):
        main = MAIN.read_text(encoding="utf-8")
        self.assertIn("protonWatchdogThread", main)
        self.assertIn("private fun startProtonWatchdog(", main)
        self.assertIn("TimeUnit.SECONDS.toMillis(ChainLimits.STATUS_INTERVAL_SECONDS)", main)
        self.assertIn("watchdogTick()", main)
        self.assertIn("protonWatchdogThread?.interrupt()", main)
        at = main.find("private fun startProtonConnect()")
        self.assertGreaterEqual(at, 0)
        block = main[at:main.find("private fun disconnectProton()", at)]
        self.assertIn("startProtonWatchdog(finished)", block)

    def test_no_invented_timer_numbers_in_the_chain(self):
        connect = CONNECT.read_text(encoding="utf-8")
        for literal in ("30_000", "10_000", "86101", "86102", "86105", "180L"):
            self.assertNotIn(literal, connect, literal)

    def test_jvm_test_pins_the_required_cases(self):
        test = JVM.read_text(encoding="utf-8")
        for name in (
            "certificateRenewalClosesRedialsReopensGateAndLogsConnected",
            "statusPollUsesTheOpenAgentAndReportsExplicitFailureWithoutRetry",
            "keyOrNameChangeRequestsReconnectWithoutPollingTheAgent",
            "certificatePollCodeGetsOneRecoveryThenFailsExplicitly",
            "renewalCertificateFailureIsExplicitAndDisconnectsInOrder",
        ):
            self.assertIn(name, test, name)

    def test_no_forbidden_reference_names(self):
        for path in (MAIN, CONNECT, SEQUENCE, SESSION, CODEC, CERTIFICATE, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
