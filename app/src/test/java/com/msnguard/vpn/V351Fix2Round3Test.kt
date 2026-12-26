package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * 3.5.51 piece two, fix 2, round 3.
 *
 * 1. The queued DNS swap survives its own stop and dies on any other stop —
 *    including one that never passes through the activity (the tile's, the
 *    notification's), i.e. with the page closed.
 * 2. The pin after a refusal: every caller named, and every refusal path keeps
 *    the same pin.
 */
class V351Fix2Round3Test {

    @Before fun reset() {
        DnsSwitchGuard.retire()
    }

    // ---- the DNS swap: own stop vs any other stop ----

    @Test fun theSwapsOwnStopLetsTheSecondHalfRun() {
        val gen = DnsSwitchGuard.queue()
        assertEquals(gen, DnsSwitchGuard.ownStop())
        assertTrue("the DISCONNECTED of the swap's own stop", DnsSwitchGuard.onDisconnected())
        assertTrue("the waiter is still the armed swap", DnsSwitchGuard.stillArmed(gen))
        assertTrue("the second half runs once", DnsSwitchGuard.takeIfStillArmed(gen))
        assertFalse("and only once", DnsSwitchGuard.takeIfStillArmed(gen))
    }

    @Test fun aStopFromTheTileOrTheNotificationRetiresTheSwapWithThePageClosed() {
        // the page is closed: the activity sees nothing; the service does
        val gen = DnsSwitchGuard.queue()
        assertEquals(gen, DnsSwitchGuard.ownStop())
        // the service's ACTION_DISCONNECT with no swap mark (the tile, line 67 of
        // MsnGuardTileService, and the notification's stop): the service retires
        DnsSwitchGuard.retire()
        // a later DISCONNECTED, whoever it reaches, must not fire the second half
        assertFalse(DnsSwitchGuard.onDisconnected())
        assertFalse(DnsSwitchGuard.stillArmed(gen))
        assertFalse(DnsSwitchGuard.takeIfStillArmed(gen))
        assertEquals(0L, DnsSwitchGuard.armedGeneration())
    }

    @Test fun aNewerUserDecisionRetiresAnOlderSwap() {
        val old = DnsSwitchGuard.queue()
        val new = DnsSwitchGuard.queue()
        assertTrue(DnsSwitchGuard.stillArmed(new))
        assertFalse("the old swap is no longer the waiter", DnsSwitchGuard.stillArmed(old))
        assertEquals(new, DnsSwitchGuard.ownStop())
        assertTrue(DnsSwitchGuard.onDisconnected())
        assertTrue(DnsSwitchGuard.takeIfStillArmed(new))
    }

    @Test fun theServiceReadsTheSwapMarkAndRetiresOnlyForeignStops() {
        val body = java.io.File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()
        val branch = body.substring(body.indexOf("ACTION_DISCONNECT -> {"), body.indexOf("ACTION_DISCONNECT -> {") + 900)
        assertTrue("the stop branch reads the swap mark", branch.contains("getLongExtra(DnsSwitchGuard.EXTRA_SWAP_STOP, -1L)"))
        assertTrue("and retires a stop that is not the swap's own", branch.contains("DnsSwitchGuard.retire()"))
        // the tile's stop and the notification's stop carry no mark
        val tile = java.io.File("src/main/java/com/msnguard/vpn/MsnGuardTileService.kt").readText()
        assertTrue(tile.contains(".setAction(MsnGuardVpnService.ACTION_DISCONNECT))"))
        assertFalse(tile.contains("EXTRA_SWAP_STOP"))
        val notif = body.substring(body.indexOf("val disconnectIntent = Intent(this, MsnGuardVpnService::class.java).apply {"))
        assertFalse(notif.substring(0, 120).contains("EXTRA_SWAP_STOP"))
        // the DNS bar's own stop carries the mark
        val activity = java.io.File("src/main/java/com/msnguard/vpn/MainActivity.kt").readText()
        val own = activity.substring(activity.indexOf("private fun stopForMasterDnsDial()"))
        assertTrue(own.substring(0, 900).contains("putExtra(DnsSwitchGuard.EXTRA_SWAP_STOP, ownStop)"))
    }

    // ---- the pin after a refusal ----

    private val refusedLink = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=none&flow=xtls-rprx-magic#refused"

    @Test fun everyCallerThatWritesThePinIsNamedAndNoPathClearsIt() {
        val body = java.io.File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()
        val writes = Regex("pinnedV2Id\\s*=\\s*[^=]").findAll(body).map { body.substring(it.range.first, it.range.first + 90).lineSequence().first() }.toList()
        assertEquals("the pin has exactly four writers", 4, writes.size)
        assertTrue(writes[0].contains("savedV2Session"))           // ACTION_CONNECT: a saved session
        assertTrue(writes[1].contains("V2Session.pinAfterBack("))  // 3.5.59 item 3: Back from the refusal row drops it
        assertTrue(writes[2].contains("V2Session.pinAfterRefusal(")) // after a refusal
        assertTrue(writes[3].contains("V2Session.key("))            // a successful start
        // no path clears the pin
        assertFalse("no path sets the pin to null", Regex("pinnedV2Id\\s*=\\s*null").containsMatchIn(body))
        assertFalse("no path clears it with a blank", Regex("pinnedV2Id\\s*=\\s*\"\"").containsMatchIn(body))
    }

    @Test fun everyRefusalPathKeepsTheSamePin() {
        val pin = V2Session.key("card-1", refusedLink)
        // the builder refuses the link
        val profile = V2Configs.parseLine(refusedLink)!!
        val why = V2Configs.refusal(profile)
        assertNotNull("the link is refused by the builder", why)
        // the service's decision after that refusal — the real function
        assertEquals("a refusal keeps the pin of the start link", pin, V2Session.pinAfterRefusal(pin, why!!))
        // a second, different refusal of the same session keeps it too
        assertEquals(pin, V2Session.pinAfterRefusal(pin, "echOutbound: the core refuses it: failed to decode config: bad helper"))
        // a start with no pin yet gets none (nothing to keep)
        assertNull("a start with no pin gets none (nothing to keep)", V2Session.pinAfterRefusal(null, why))
    }
}
