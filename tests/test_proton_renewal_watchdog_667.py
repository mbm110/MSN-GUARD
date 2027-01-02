"""Renewal, watchdog and status-timer wiring for the real Proton chain.

Renewal rotates the certificate first while the old agent and gate stay up,
then closes the gate and the old agent socket, re-dials and reopens the agent,
then logs Connected. A transient rotation failure keeps the old certificate and
only schedules the retry backoff. The watchdog polls status every 30 seconds
with the existing 10 second IO budget, fails with reauthentication_required
when the persisted record diverges, requests Reconnect on a tier change or a
key-changing recovery, allows one recovery for the certificate codes and
reports explicit errors. No version bump and no reference project names are
allowed.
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
        for path in (
            CONNECT,
            SEQUENCE,
            SESSION,
            CODEC,
            CERTIFICATE,
            PROTON / "ProtonConnectionSelection.kt",
            PROTON / "ProtonAgentSession.kt",
            JVM,
        ):
            self.assertTrue(path.is_file(), path.name)

    def test_version_is_unchanged(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*672\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.70"')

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
            "rotateCertificateFn",
            "agent.authorize()",
            "seq.reauthorize()",
            'log("Proton: Connected")',
            "ProtonCertificate.REFRESH_LEAD",
            "canKeepOldCertificate(",
            "keepOldCertificate(",
            '"credential_expired"',
            "live.rotationPending",
            "ProtonWorkflow.transient(",
            "ProtonWorkflow.unchanged(",
            '"reauthentication_required"',
        ):
            self.assertIn(needle, connect, needle)
        self.assertNotIn("reauthorizeKeptCertificate(", connect)
        renewal = connect[connect.find("fun renewCertificate"):connect.find("fun recoverAfterGateClosed")]
        order = [
            renewal.index("rotateCertificateFn"),
            renewal.index("ensureCertificateFn()"),
            renewal.index("seq.deauthorize()"),
            renewal.index("agent.close()"),
            renewal.index("agent.authorize()"),
            renewal.index("seq.reauthorize()"),
            renewal.index('log("Proton: Connected")'),
        ]
        self.assertEqual(order, sorted(order))
        kept = connect[connect.find("fun keepOldCertificate"):connect.find("fun watchdogTick")]
        for needle in ("renewalRetryAt", "renewalRetryDelay", "ChainLimits.RETRY_MAX_SECONDS", "ProtonWatchResult(connected = true)"):
            self.assertIn(needle, kept, needle)
        self.assertNotIn("deauthorize", kept.split("ProtonWatchResult(connected = true)")[0])
        self.assertNotIn("agent.close", kept)

    def test_renewal_retry_backoff_uses_the_shared_limits(self):
        connect = CONNECT.read_text(encoding="utf-8")
        self.assertIn("ChainLimits.RENEWAL_RETRY_SECONDS", connect)
        self.assertIn("ChainLimits.METADATA_RETRY_SECONDS", connect)
        self.assertIn("ChainLimits.RETRY_MAX_SECONDS", connect)
        self.assertIn("renewalRetryAt", connect)
        self.assertIn("metadataRetryAt", connect)
        self.assertIn("metadataRefreshRunsWhenCacheStaleAndBacksOffOnTransientFailure", JVM.read_text(encoding="utf-8"))

    def test_connected_metadata_refresh_and_cache_rules(self):
        workflow = (PROTON / "ProtonWorkflow.kt").read_text(encoding="utf-8")
        engine = (PROTON / "ProtonEngine.kt").read_text(encoding="utf-8")
        directory = (PROTON / "ProtonDirectory.kt").read_text(encoding="utf-8")
        store = (PROTON / "ProtonStore.kt").read_text(encoding="utf-8")
        self.assertIn("fun refreshMetadata(", workflow)
        self.assertIn("cache.peers.any { !it.stateKnown }", workflow)
        self.assertIn('throw ProtonFailure("account_tier_changed")', workflow)
        self.assertIn("access.record = access.record.copy(connectionCache = null)", workflow)
        self.assertIn("fun rotateConnection(", engine)
        self.assertIn("fun refreshConnection(", engine)
        self.assertIn("val stateKnown: Boolean = true", directory)
        self.assertIn("if (stateKnown) value.put(\"state\", state)", directory)
        self.assertIn("val stateKnown = value.has(\"state\") && !value.isNull(\"state\")", store)
        accounts = (ROOT / "app/src/test/java/com/msnguard/vpn/ProtonAccountsTest.kt").read_text(encoding="utf-8")
        for name in (
            "prepareConnectionInvalidatesAStateLessDirectoryCacheForAutomaticSelection",
            "prepareConnectionKeepsAFreshKnownStateDirectoryCache",
            "refreshConnectionClearsTheCacheOnANonTransientFailure",
            "refreshConnectionKeepsTheCacheOnATransientFailure",
        ):
            self.assertIn(name, accounts, name)

    def test_connect_time_interaction_is_no_interaction(self):
        main = MAIN.read_text(encoding="utf-8")
        at = main.find("val interaction = object : ProtonInteraction {")
        self.assertGreaterEqual(at, 0)
        block = main[at:main.find("var carrierStarted = false", at)]
        self.assertIn("override fun phase(name: String) = Unit", block)
        self.assertEqual(block.count('throw ProtonFailure("reauthentication_required")'), 2)
        self.assertNotIn("verification_unavailable", block)
        self.assertIn("engine.rotateConnection(", main)
        self.assertIn("engine.refreshConnection(", main)

    def test_watchdog_requests_reconnect_on_tier_change_or_key_changing_recovery(self):
        connect = CONNECT.read_text(encoding="utf-8")
        self.assertIn('log("Proton: Reconnect")', connect)
        self.assertIn("liveRecord()", connect)
        self.assertRegex(connect, r"reconnect\s*=\s*true")
        self.assertIn("ProtonWorkflow.unchanged(record, live)", connect)
        self.assertIn('failWatch(null, "reauthentication_required")', connect)
        self.assertIn('if (e.reason == "account_tier_changed") return reconnectWatch()', connect)
        self.assertEqual(connect.count('if (e.reason == "account_tier_changed") return reconnectWatch()'), 2)
        self.assertIn("if (keyRecovered) return reconnectWatch()", connect)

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
            "recordDivergenceFailsReauthenticationAndNameChangeIsIgnored",
            "accountTierChangeOnRenewalOrMetadataRequestsReconnect",
            "keyChangingRecoveryRequestsReconnectWithoutAuthorizingTheOldTunnel",
            "certificatePollCodeGetsOneRecoveryThenFailsExplicitly",
            "renewalCertificateFailureIsExplicitAndDisconnectsInOrder",
            "expiredCertificateFailsExplicitlyBeforeRenewal",
            "transientRenewalFailureKeepsConnectionAndRetriesWithBackoff",
            "metadataRefreshRunsWhenCacheStaleAndBacksOffOnTransientFailure",
        ):
            self.assertIn(name, test, name)

    def test_no_forbidden_reference_names(self):
        for path in (MAIN, CONNECT, SEQUENCE, SESSION, CODEC, CERTIFICATE, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
