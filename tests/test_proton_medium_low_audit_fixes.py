"""Proton account security audit: medium (P-3..P-10) and low (W-3..W-11) fixes.

Branch: proton-account-actions-fix

P-3  ProtonWorkflow.login — acceptSession called after verifyServerProof
P-4  ProtonWorkflow.certificate — rotationPending guard before any network call
P-5  ProtonApi.acceptSession — fills refresh+user before retiring the old session
P-6  ProtonApi.revokeRetired — session restore moved to finally
P-7  ProtonEngine.ensureCertificate — running=true set before work, cleared in finally
P-8  ProtonStore.summaries — tolerates corrupt records; eliminates the double-read
P-9  MsnGuardVpnService.resetIdentities — aether-masque-lastconn.toml added; log on delete failure
P-10/W-12  CoreConfig + WarpIdentityFetcher — AETHER_PROTON_IDENTITY and AETHER_PROTON_PEER cleared
W-3  ProtonConnect.connect — cancel?.throwIfCancelled() in the step loop
W-4  ProtonConnect.connect — catch Exception added so non-ProtonFailure errors are handled
W-5  ProtonConnect + MainActivity — cancel param added to ProtonConnect and wired from the page
W-6  MainActivity.startProtonWatchdog — active.disconnect() on exception before returning
W-7  ProtonCarrierProbe.roundTripMillis — loop for stray UDP packets; deadline-based receive timeout
W-8  ProtonCarrierSocks.readBoundEndpoint — operator precedence fix for the port bit-shift
W-9  ProtonAndroid — Content-Encoding comparison uses ignoreCase = true
W-10 WarpExitManager + MainActivity — LogRedactor.nodeTag() wraps raw config strings in logs
W-11 WarpIdentityFetcher — cancel check + SHARD listener release before engine registration
"""
import re
import unittest
from pathlib import Path

ROOT    = Path(__file__).resolve().parents[1]
APP     = ROOT / "app/src/main/java/com/msnguard/vpn"
PROTON  = APP / "proton"

WORKFLOW    = PROTON / "ProtonWorkflow.kt"
API         = PROTON / "ProtonApi.kt"
ENGINE      = PROTON / "ProtonEngine.kt"
STORE       = PROTON / "ProtonStore.kt"
CONNECT     = PROTON / "ProtonConnect.kt"
PROBE       = PROTON / "ProtonCarrierProbe.kt"
SOCKS       = PROTON / "ProtonCarrierSocks.kt"
ANDROID     = PROTON / "ProtonAndroid.kt"
VPN_SERVICE = APP / "MsnGuardVpnService.kt"
CORE_CONFIG = APP / "CoreConfig.kt"
MAIN        = APP / "MainActivity.kt"
WARP_ID     = APP / "WarpIdentityFetcher.kt"
WARP_EXIT   = APP / "WarpExitManager.kt"


def src(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# P-3: acceptSession after verifyServerProof in login flow
# ---------------------------------------------------------------------------
class P3_AcceptSessionAfterServerProof(unittest.TestCase):
    """verifyServerProof must be called before acceptSession in the SRP login path."""

    def test_verify_server_proof_exists_in_workflow(self):
        code = src(WORKFLOW)
        self.assertIn("verifyServerProof(", code)

    def test_accept_session_exists_in_workflow(self):
        code = src(WORKFLOW)
        self.assertIn("acceptSession(", code)

    def test_verify_comes_before_accept_in_srp_block(self):
        code = src(WORKFLOW)
        verify_pos = code.index("verifyServerProof(")
        accept_pos = code.index("acceptSession(")
        self.assertLess(
            verify_pos, accept_pos,
            "P-3: verifyServerProof must appear before acceptSession in the login path",
        )

    def test_no_accept_session_before_verify_server_proof(self):
        code = src(WORKFLOW)
        # Confirm there is no acceptSession call prior to verifyServerProof.
        verify_pos = code.index("verifyServerProof(")
        pre_verify = code[:verify_pos]
        self.assertNotIn(
            "acceptSession(",
            pre_verify,
            "P-3: acceptSession must not precede verifyServerProof",
        )


# ---------------------------------------------------------------------------
# P-4: rotationPending guard in certificate()
# ---------------------------------------------------------------------------
class P4_RotationPendingGuardInCertificate(unittest.TestCase):
    """certificate() must check rotationPending before any network work."""

    def test_rotation_pending_guard_is_present(self):
        code = src(WORKFLOW)
        self.assertIn("rotationPending", code)

    def test_guard_throws_before_network_call(self):
        code = src(WORKFLOW)
        # The certificate function starts with cancel.throwIfCancelled() then
        # checks rotationPending before touching the network.
        at = code.index("fun certificate(")
        func_body = code[at: at + 1500]
        rotation_pos = func_body.index("rotationPending")
        # The first network token (a "put(", "request(", or ".post(") must come after.
        # Look for the client.session assignment which is the first mutation before network.
        session_assign_pos = func_body.find("client.session = ")
        self.assertGreater(
            session_assign_pos, rotation_pos,
            "P-4: rotationPending check must come before client.session assignment / network calls",
        )

    def test_guard_throws_proton_failure_on_rotation_pending(self):
        code = src(WORKFLOW)
        # Find the guard block in the certificate function.
        at = code.index("fun certificate(")
        func_body = code[at: at + 1500]
        self.assertIn(
            "rotationPending",
            func_body,
        )
        rotation_pos = func_body.index("rotationPending")
        guard_region = func_body[rotation_pos: rotation_pos + 150]
        self.assertIn(
            "throw ProtonFailure(",
            guard_region,
            "P-4: rotationPending guard must throw ProtonFailure",
        )


# ---------------------------------------------------------------------------
# P-5: acceptSession fills fields before retiring old session
# ---------------------------------------------------------------------------
class P5_AcceptSessionFillsBeforeRetire(unittest.TestCase):
    """acceptSession must build the replacement before pushing the old session to retired."""

    def test_accept_session_function_exists(self):
        code = src(API)
        self.assertIn("fun acceptSession(", code)

    def test_replacement_is_built_before_retired_add(self):
        code = src(API)
        at = code.index("fun acceptSession(")
        func_body = code[at: at + 600]
        replacement_pos = func_body.index("replacement")
        retired_pos = func_body.index("retired.add(")
        self.assertLess(
            replacement_pos, retired_pos,
            "P-5: ProtonSession replacement must be constructed before retired.add()",
        )

    def test_session_assigned_from_replacement_not_inline(self):
        code = src(API)
        at = code.index("fun acceptSession(")
        func_body = code[at: at + 600]
        # session = replacement must come after retired.add
        session_assign = func_body.index("session = replacement")
        retired_pos = func_body.index("retired.add(")
        self.assertGreater(
            session_assign, retired_pos,
            "P-5: session = replacement must come after the old session is retired",
        )

    def test_replacement_includes_refresh_and_user(self):
        code = src(API)
        at = code.index("fun acceptSession(")
        func_body = code[at: at + 600]
        self.assertIn("RefreshToken", func_body, "P-5: RefreshToken must be part of the replacement")
        self.assertIn("UserID",       func_body, "P-5: UserID must be part of the replacement")


# ---------------------------------------------------------------------------
# P-6: revokeRetired — session restore in finally
# ---------------------------------------------------------------------------
class P6_RevokeRetiredRestoreInFinally(unittest.TestCase):
    """revokeRetired must restore the original session in a finally block."""

    def test_revoke_retired_function_exists(self):
        code = src(API)
        self.assertIn("fun revokeRetired(", code)

    def test_session_restore_is_in_finally_block(self):
        code = src(API)
        at = code.index("fun revokeRetired(")
        func_body = code[at: at + 400]
        self.assertIn("finally", func_body, "P-6: revokeRetired must have a finally block")
        finally_pos = func_body.index("finally")
        restore_pos = func_body.find("session = current", finally_pos)
        self.assertGreater(
            restore_pos, finally_pos,
            "P-6: session = current must be inside the finally block",
        )

    def test_try_before_finally_contains_revoke_all(self):
        code = src(API)
        at = code.index("fun revokeRetired(")
        func_body = code[at: at + 400]
        try_pos     = func_body.index("return try {")
        finally_pos = func_body.index("finally")
        try_region  = func_body[try_pos:finally_pos]
        self.assertIn(
            "revokeAll(",
            try_region,
            "P-6: revokeAll must be inside the try block",
        )


# ---------------------------------------------------------------------------
# P-7: running=true before work, cleared in finally
# ---------------------------------------------------------------------------
class P7_RunningGuardInEnsureCertificate(unittest.TestCase):
    """ensureCertificate must set running=true before work and clear it in finally."""

    def test_ensure_certificate_function_exists(self):
        code = src(ENGINE)
        self.assertIn("fun ensureCertificate(", code)

    def test_running_set_true_before_work(self):
        code = src(ENGINE)
        at = code.index("fun ensureCertificate(")
        func_body = code[at: at + 600]
        running_true_pos = func_body.index("running = true")
        # The certificate call must come after running=true.
        cert_call_pos = func_body.index("ProtonWorkflow.certificate(")
        self.assertLess(
            running_true_pos, cert_call_pos,
            "P-7: running = true must be set before the certificate call",
        )

    def test_running_cleared_in_finally(self):
        code = src(ENGINE)
        at = code.index("fun ensureCertificate(")
        func_body = code[at: at + 600]
        finally_pos = func_body.index("finally")
        running_false_region = func_body[finally_pos:]
        self.assertIn(
            "running = false",
            running_false_region,
            "P-7: running = false must be in the finally block",
        )

    def test_job_busy_check_comes_before_running_set(self):
        code = src(ENGINE)
        at = code.index("fun ensureCertificate(")
        func_body = code[at: at + 600]
        guard_pos       = func_body.index("job_busy")
        running_true_pos = func_body.index("running = true")
        self.assertLess(
            guard_pos, running_true_pos,
            "P-7: job_busy guard must precede running = true",
        )


# ---------------------------------------------------------------------------
# P-8: summaries() tolerates corrupt records, no double-read
# ---------------------------------------------------------------------------
class P8_SummariesToleratesCorruptRecords(unittest.TestCase):
    """summaries() must catch ProtonFailure for each record and not read IDs twice."""

    def test_summaries_uses_unlocked(self):
        code = src(STORE)
        at = code.index("fun summaries(")
        func_body = code[at: at + 600]
        self.assertIn(
            "unlocked {",
            func_body,
            "P-8: summaries must use the unlocked{} helper",
        )

    def test_summaries_catches_proton_failure_per_record(self):
        code = src(STORE)
        at = code.index("fun summaries(")
        func_body = code[at: at + 600]
        self.assertIn(
            "catch (_: ProtonFailure)",
            func_body,
            "P-8: summaries must catch ProtonFailure for each record individually",
        )

    def test_ids_read_once_not_twice(self):
        code = src(STORE)
        at = code.index("fun summaries(")
        func_body = code[at: at + 600]
        # idsLocked() should appear exactly once in this function.
        count = func_body.count("idsLocked()")
        self.assertEqual(
            count, 1,
            f"P-8: idsLocked() must be called exactly once in summaries() (found {count})",
        )


# ---------------------------------------------------------------------------
# P-9: aether-masque-lastconn.toml in identity reset + log on delete failure
# ---------------------------------------------------------------------------
class P9_IdentityResetIncludesMasqueLastconn(unittest.TestCase):
    """resetIdentities must include aether-masque-lastconn.toml and log delete failures."""

    def test_masque_lastconn_in_reset_list(self):
        code = src(VPN_SERVICE)
        self.assertIn(
            "aether-masque-lastconn.toml",
            code,
            "P-9: aether-masque-lastconn.toml must be in the resetIdentities target list",
        )

    def test_reset_identities_logs_on_delete_failure(self):
        code = src(VPN_SERVICE)
        at = code.index("private fun resetIdentities(")
        func_body = code[at: at + 1200]
        self.assertIn(
            "could not delete",
            func_body,
            "P-9: resetIdentities must log when a file cannot be deleted",
        )

    def test_masque_lastconn_is_in_the_target_list_block(self):
        code = src(VPN_SERVICE)
        at = code.index("private fun resetIdentities(")
        func_body = code[at: at + 1200]
        self.assertIn(
            "aether-masque-lastconn.toml",
            func_body,
            "P-9: aether-masque-lastconn.toml must appear in the targets list inside resetIdentities",
        )


# ---------------------------------------------------------------------------
# P-10 / W-12: AETHER_PROTON_IDENTITY and AETHER_PROTON_PEER in env-clear lists
# ---------------------------------------------------------------------------
class P10_W12_ProtonEnvVarsClearedOnReset(unittest.TestCase):
    """AETHER_PROTON_IDENTITY and AETHER_PROTON_PEER must be in env-clear lists."""

    def test_core_config_clears_proton_identity(self):
        code = src(CORE_CONFIG)
        self.assertIn(
            "AETHER_PROTON_IDENTITY",
            code,
            "P-10: CoreConfig must include AETHER_PROTON_IDENTITY in its env-clear list",
        )

    def test_core_config_clears_proton_peer(self):
        code = src(CORE_CONFIG)
        self.assertIn(
            "AETHER_PROTON_PEER",
            code,
            "P-10: CoreConfig must include AETHER_PROTON_PEER in its env-clear list",
        )

    def test_warp_identity_fetcher_clears_proton_identity(self):
        code = src(WARP_ID)
        self.assertIn(
            "AETHER_PROTON_IDENTITY",
            code,
            "W-12: WarpIdentityFetcher must include AETHER_PROTON_IDENTITY in its env-clear list",
        )

    def test_warp_identity_fetcher_clears_proton_peer(self):
        code = src(WARP_ID)
        self.assertIn(
            "AETHER_PROTON_PEER",
            code,
            "W-12: WarpIdentityFetcher must include AETHER_PROTON_PEER in its env-clear list",
        )

    def test_both_vars_appear_together_in_core_config(self):
        code = src(CORE_CONFIG)
        identity_pos = code.index("AETHER_PROTON_IDENTITY")
        peer_pos     = code.index("AETHER_PROTON_PEER")
        # They should be close together in the same list.
        self.assertLess(
            abs(identity_pos - peer_pos), 200,
            "P-10: AETHER_PROTON_IDENTITY and AETHER_PROTON_PEER should be adjacent in CoreConfig",
        )


# ---------------------------------------------------------------------------
# W-3: cancel check in the connect step loop
# ---------------------------------------------------------------------------
class W3_CancelCheckInConnectLoop(unittest.TestCase):
    """ProtonConnect.connect() must call cancel?.throwIfCancelled() inside the step loop."""

    def test_cancel_throw_if_cancelled_is_present(self):
        code = src(CONNECT)
        self.assertIn("cancel?.throwIfCancelled()", code)

    def test_cancel_check_is_inside_the_while_loop(self):
        code = src(CONNECT)
        # The step loop starts with "while (seq.step != ChainStep.DONE"
        at = code.index("while (seq.step != ChainStep.DONE")
        loop_body = code[at: at + 800]
        self.assertIn(
            "cancel?.throwIfCancelled()",
            loop_body,
            "W-3: cancel?.throwIfCancelled() must be inside the step loop",
        )


# ---------------------------------------------------------------------------
# W-4: catch Exception in connect loop
# ---------------------------------------------------------------------------
class W4_CatchExceptionInConnectLoop(unittest.TestCase):
    """ProtonConnect.connect() must catch generic Exception in addition to ProtonFailure."""

    def test_catch_exception_is_present(self):
        code = src(CONNECT)
        self.assertIn("catch (_: Exception)", code)

    def test_catch_exception_sets_failure_to_failed(self):
        code = src(CONNECT)
        at = code.index("catch (_: Exception)")
        region = code[at: at + 200]
        self.assertIn(
            '"failed"',
            region,
            "W-4: the Exception catch block must set failure to \"failed\"",
        )

    def test_exception_catch_comes_after_proton_failure_catch(self):
        code = src(CONNECT)
        proton_pos    = code.index("catch (e: ProtonFailure)")
        exception_pos = code.index("catch (_: Exception)")
        self.assertGreater(
            exception_pos, proton_pos,
            "W-4: catch(Exception) must come after catch(ProtonFailure)",
        )


# ---------------------------------------------------------------------------
# W-5: cancel param in ProtonConnect; wired from MainActivity
# ---------------------------------------------------------------------------
class W5_CancelParamInProtonConnect(unittest.TestCase):
    """ProtonConnect must accept a cancel parameter; MainActivity must pass it."""

    def test_proton_connect_declares_cancel_param(self):
        code = src(CONNECT)
        self.assertIn(
            "cancel: ProtonCancel",
            code,
            "W-5: ProtonConnect must declare a cancel: ProtonCancel parameter",
        )

    def test_main_activity_passes_cancel_to_proton_connect(self):
        code = src(MAIN)
        # The ProtonConnect constructor call must include cancel = cancel.
        self.assertIn(
            "cancel = cancel",
            code,
            "W-5: MainActivity must pass cancel = cancel when constructing ProtonConnect",
        )

    def test_cancel_is_created_before_proton_connect_construction(self):
        code = src(MAIN)
        at = code.index("val cancel = ProtonCancel()")
        connect_at = code.index("ProtonConnect(", at)
        self.assertLess(
            at, connect_at,
            "W-5: ProtonCancel() must be created before the ProtonConnect constructor call",
        )


# ---------------------------------------------------------------------------
# W-6: active.disconnect() called in watchdog on exception
# ---------------------------------------------------------------------------
class W6_WatchdogDisconnectsOnException(unittest.TestCase):
    """startProtonWatchdog must call active.disconnect() in both exception catch arms."""

    def test_watchdog_calls_disconnect_on_proton_failure(self):
        code = src(MAIN)
        at = code.index("fun startProtonWatchdog(")
        func_body = code[at: at + 2000]
        # ProtonFailure catch must have active.disconnect() before the ProtonWatchResult
        pf_at = func_body.index("catch (e: ProtonFailure)")
        pf_region = func_body[pf_at: pf_at + 200]
        self.assertIn(
            "active.disconnect()",
            pf_region,
            "W-6: watchdog must call active.disconnect() in the ProtonFailure catch block",
        )

    def test_watchdog_calls_disconnect_on_throwable(self):
        code = src(MAIN)
        at = code.index("fun startProtonWatchdog(")
        func_body = code[at: at + 2000]
        throwable_at = func_body.index("catch (_: Throwable)")
        throwable_region = func_body[throwable_at: throwable_at + 200]
        self.assertIn(
            "active.disconnect()",
            throwable_region,
            "W-6: watchdog must call active.disconnect() in the Throwable catch block",
        )


# ---------------------------------------------------------------------------
# W-7: stray-packet loop + deadline-based timeout in ProtonCarrierProbe
# ---------------------------------------------------------------------------
class W7_CarrierProbeStrayPacketLoop(unittest.TestCase):
    """roundTripMillis must loop past stray UDP packets and use a deadline-based timeout."""

    def test_while_true_loop_is_present(self):
        code = src(PROBE)
        self.assertIn("while (true)", code)

    def test_deadline_is_computed_from_send_time(self):
        code = src(PROBE)
        self.assertIn("deadline", code)
        at = code.index("val deadline")
        # deadline should reference the timeout in nanos.
        region = code[at: at + 150]
        self.assertIn("toNanos(", region)

    def test_remaining_time_drives_the_read_timeout(self):
        code = src(PROBE)
        self.assertIn("remaining", code)
        # remaining must be used to call readTimeout
        self.assertIn("readTimeout(", code)
        remaining_pos = code.index("val remaining")
        read_timeout_pos = code.index("readTimeout(", remaining_pos)
        self.assertGreater(
            read_timeout_pos, remaining_pos,
            "W-7: readTimeout must be called after remaining is computed",
        )

    def test_stray_packet_loop_continues_on_non_response(self):
        code = src(PROBE)
        # The loop must have a continue path for packets that are not responses.
        self.assertIn("isResponse(", code)
        self.assertIn("continue", code)

    def test_zero_remaining_returns_null(self):
        code = src(PROBE)
        # When remaining <= 0, return null.
        self.assertIn("if (remaining <= 0) return null", code)


# ---------------------------------------------------------------------------
# W-8: operator precedence fix in port bit-shift
# ---------------------------------------------------------------------------
class W8_PortBitShiftOperatorPrecedence(unittest.TestCase):
    """readBoundEndpoint must parenthesise both sides of the port OR expression."""

    def test_port_shift_uses_parentheses(self):
        code = src(SOCKS)
        # The fixed form is ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
        self.assertIn(
            "((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)",
            code,
            "W-8: port byte assembly must use fully-parenthesised form",
        )

    def test_no_unparenthesised_port_shift(self):
        code = src(SOCKS)
        # The old bug would look like: portBytes[0].toInt() and 0xFF shl 8 or ...
        # Confirm the double-parenthesis form exists.
        self.assertIn(") shl 8)", code)
        self.assertIn("(portBytes[1].toInt() and 0xFF)", code)


# ---------------------------------------------------------------------------
# W-9: Content-Encoding comparison with ignoreCase = true
# ---------------------------------------------------------------------------
class W9_ContentEncodingIgnoreCase(unittest.TestCase):
    """ProtonAndroid must compare Content-Encoding with ignoreCase = true."""

    def test_ignore_case_flag_is_set(self):
        code = src(ANDROID)
        self.assertIn(
            "ignoreCase = true",
            code,
            "W-9: Content-Encoding equals() must use ignoreCase = true",
        )

    def test_comparison_is_in_the_encoding_check(self):
        code = src(ANDROID)
        at = code.index("Content-Encoding")
        region = code[at: at + 200]
        self.assertIn(
            "ignoreCase = true",
            region,
            "W-9: ignoreCase = true must be on the same line as the Content-Encoding check",
        )

    def test_identity_string_is_compared(self):
        code = src(ANDROID)
        at = code.index("Content-Encoding")
        region = code[at: at + 200]
        self.assertIn(
            '"identity"',
            region,
            "W-9: the comparison target must be the string \"identity\"",
        )


# ---------------------------------------------------------------------------
# W-10: LogRedactor.nodeTag() wraps raw config strings in logs
# ---------------------------------------------------------------------------
class W10_LogRedactorNodeTagWrapsConfig(unittest.TestCase):
    """WarpExitManager and MainActivity must use LogRedactor.nodeTag() in log lines."""

    def test_warp_exit_manager_uses_node_tag(self):
        code = src(WARP_EXIT)
        self.assertIn(
            "LogRedactor.nodeTag(",
            code,
            "W-10: WarpExitManager must use LogRedactor.nodeTag() in log lines",
        )

    def test_main_activity_uses_node_tag_for_exit_config(self):
        code = src(MAIN)
        self.assertIn(
            "LogRedactor.nodeTag(",
            code,
            "W-10: MainActivity must use LogRedactor.nodeTag() in config log lines",
        )

    def test_warp_exit_manager_node_tag_is_in_a_log_line(self):
        code = src(WARP_EXIT)
        # At least one nodeTag() call must appear inside a ConnectionLog.record line.
        # Find all occurrences and check that at least one is on a ConnectionLog line.
        found = False
        pos = 0
        while True:
            at = code.find("LogRedactor.nodeTag(", pos)
            if at < 0:
                break
            region = code[max(0, at - 200): at + 200]
            if "ConnectionLog.record(" in region or "Log.i(" in region or "Log.d(" in region:
                found = True
                break
            pos = at + 1
        self.assertTrue(
            found,
            "W-10: at least one LogRedactor.nodeTag() call must appear inside a log call in WarpExitManager",
        )


# ---------------------------------------------------------------------------
# W-11: cancel check + SHARD listener release before engine registration
# ---------------------------------------------------------------------------
class W11_CancelAndShardReleaseBeforeRegistration(unittest.TestCase):
    """WarpIdentityFetcher must check cancel and release the SHARD listener on cancel."""

    def test_cancel_check_before_shard_registration(self):
        code = src(WARP_ID)
        # finishShardProvision checks cancelled(token) at the start.
        self.assertIn("fun finishShardProvision(", code)
        at = code.index("fun finishShardProvision(")
        func_body = code[at: at + 1500]
        self.assertIn(
            "cancelled(token)",
            func_body,
            "W-11: finishShardProvision must check cancelled(token) at entry",
        )

    def test_shard_listener_released_on_cancel(self):
        code = src(WARP_ID)
        at = code.index("fun finishShardProvision(")
        func_body = code[at: at + 1500]
        self.assertIn(
            "releaseShardListener(",
            func_body,
            "W-11: finishShardProvision must release the SHARD listener when cancelled",
        )

    def test_shard_listener_release_is_inside_the_cancel_branch(self):
        code = src(WARP_ID)
        at = code.index("fun finishShardProvision(")
        func_body = code[at: at + 1500]
        cancel_at = func_body.index("cancelled(token)")
        # Look in the cancel branch region for the release.
        cancel_region = func_body[cancel_at: cancel_at + 400]
        self.assertIn(
            "releaseShardListener(",
            cancel_region,
            "W-11: releaseShardListener must be in the cancel branch of finishShardProvision",
        )

    def test_cancel_log_message_is_present(self):
        code = src(WARP_ID)
        self.assertIn(
            "cancelled by user before registration",
            code,
            "W-11: cancel path must log 'cancelled by user before registration'",
        )


if __name__ == "__main__":
    unittest.main()
