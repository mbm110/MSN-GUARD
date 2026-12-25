package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.53: the queued DNS swap survives the teardown it asked for, and nothing else.
 *
 * The swap has two halves: stop the other transport, then connect the DNS config
 * on the DISCONNECTED that stop produces. A teardown can broadcast DISCONNECTED
 * more than once; every one of those after the swap's own stop matched is still
 * the same teardown and must leave the waiter armed (a repeat now retires it,
 * which would kill the second half). Any stop that was never the swap's own —
 * the user's, the tile's, the notification's, another card's — retires it.
 *
 * The reference has no DNS-only transport and no queued swap; this rule is ours.
 */
class DnsSwitchGuardTest {

    @Test
    fun aRepeatDisconnectedFromTheSwapOwnStopKeepsTheWaiterArmed() {
        DnsSwitchGuard.retire()
        val gen = DnsSwitchGuard.queue()
        assertEquals("ownStop marks the swap that is armed", gen, DnsSwitchGuard.ownStop())

        assertTrue("the swap's own stop arrives", DnsSwitchGuard.onDisconnected())
        assertTrue("a second DISCONNECTED from the same teardown arrives", DnsSwitchGuard.onDisconnected())
        assertTrue("the waiter is still the swap", DnsSwitchGuard.stillArmed(gen))

        assertTrue("the second half may run once", DnsSwitchGuard.takeIfStillArmed(gen))
        assertFalse("and never twice", DnsSwitchGuard.takeIfStillArmed(gen))
        assertFalse("the waiter is cleared", DnsSwitchGuard.stillArmed(gen))
    }

    @Test
    fun aDisconnectedThatWasNeverTheSwapOwnRetiresIt() {
        DnsSwitchGuard.retire()
        val gen = DnsSwitchGuard.queue()

        assertFalse("a foreign stop: no swap may dial after it", DnsSwitchGuard.onDisconnected())
        assertFalse("the waiver is retired", DnsSwitchGuard.stillArmed(gen))
        assertFalse("so the second half never runs", DnsSwitchGuard.takeIfStillArmed(gen))
    }

    @Test
    fun theOwnStopIsMatchedOnlyOnceThenAnythingElseRetires() {
        DnsSwitchGuard.retire()
        val gen = DnsSwitchGuard.queue()
        DnsSwitchGuard.ownStop()
        assertTrue(DnsSwitchGuard.onDisconnected())

        // the second half ran; a later foreign stop retires whatever is armed now
        assertTrue(DnsSwitchGuard.takeIfStillArmed(gen))
        val next = DnsSwitchGuard.queue()
        assertFalse(DnsSwitchGuard.onDisconnected())
        assertFalse(DnsSwitchGuard.stillArmed(next))
    }

    @Test
    fun aRepeatFromAnOldTeardownCannotKeepANewerSwapAlive() {
        DnsSwitchGuard.retire()
        val old = DnsSwitchGuard.queue()
        DnsSwitchGuard.ownStop()
        assertTrue(DnsSwitchGuard.onDisconnected())

        // a newer swap, never stopped by itself: an old repeat must not save it
        val newer = DnsSwitchGuard.queue()
        assertFalse(DnsSwitchGuard.onDisconnected())
        assertFalse(DnsSwitchGuard.stillArmed(newer))
        assertFalse(DnsSwitchGuard.stillArmed(old))
    }

    @Test
    fun retireFromTheNotificationOrAnotherCardKillsTheQueuedSwap() {
        DnsSwitchGuard.retire()
        val gen = DnsSwitchGuard.queue()
        DnsSwitchGuard.ownStop()

        // pause / reconnect / cancel-connect / another card call retire()
        DnsSwitchGuard.retire()
        assertFalse(DnsSwitchGuard.stillArmed(gen))
        assertFalse("a DISCONNECTED that lands after a retire dials nothing", DnsSwitchGuard.onDisconnected())
        assertFalse(DnsSwitchGuard.takeIfStillArmed(gen))
    }
}
