package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 16: the reconnect target is the link the session was started
 * with, an edit to that card cannot move it, and a stop or a delete during the
 * wait drops the pending swap instead of letting the current selection win.
 */
class V2SessionPinTest {

    private fun source(path: String): String =
        listOf(File(path), File("app/$path")).first { it.isFile }.readText()

    private fun activity(): String = source("src/main/java/com/msnguard/vpn/MainActivity.kt")

    private fun service(): String = source("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt")

    private val start = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#start"
    private val edited = "vless://11111111-2222-3333-4444-555555555555@192.0.2.9:443?type=ws&security=tls#edited"

    @Test fun aReconnectDialsTheLinkPinnedAtStartNotTheEditedCard() {
        val pinned = V2Session.key("v1", start)
        assertEquals(
            "the reconnect must dial the link the session started with",
            start,
            V2Session.reconnectLink(pinned, edited),
        )
    }

    @Test fun aReconnectWithABarePinnedLinkStillDialsIt() {
        assertEquals(start, V2Session.reconnectLink(start, edited))
    }

    @Test fun anotherCardSelectedDuringTheWaitIsStillNotTheTarget() {
        val pinned = V2Session.key("v1", start)
        assertEquals(start, V2Session.reconnectLink(pinned, "v2"))
    }

    @Test fun theServicePinsTheSessionKeyNotOnlyTheId() {
        val svc = service()
        val fn = svc.substringAfter("private fun startV2Tunnel")
        assertTrue(
            "a fresh session must pin its id and its link",
            fn.contains("V2Session.key("),
        )
        assertTrue(
            "the reconnect must resolve the pinned key, not look the card up again",
            fn.contains("V2Session.reconnectLink("),
        )
    }

    @Test fun aStopDuringTheSwapWaitDropsThePendingSwap() {
        val act = activity()
        val fn = act.substringAfter("private fun disconnectTunnelFromUi()")
            .substringBefore("private fun onMainDialTapped")
        assertTrue(
            "a user stop must bump the swap generation so the old pending swap cannot win",
            fn.contains("v2ConfigSwitchGeneration++"),
        )
        assertTrue("a user stop must clear the pending swap", fn.contains("v2ConfigSwitchId = null"))
    }

    @Test fun deletingTheCardTheSwapWaitsForCancelsTheSwap() {
        val act = activity()
        val fn = act.substringAfter("private fun confirmDeleteV2Config")
            .substringBefore("private fun onV2DialTapped")
        assertTrue("deleting the pending card must cancel the pending swap", fn.contains("v2ConfigSwitchId"))
        assertTrue("the delete must still send the disconnect", fn.contains("disconnectTunnelFromUi()"))
        assertFalse(
            "deleting must not leave a pending session key behind",
            fn.contains("pendingV2Session = v2SessionKey"),
        )
    }
}
