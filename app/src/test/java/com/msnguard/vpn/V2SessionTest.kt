package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.49 items 27 and 28, on the real V2Session helpers.
 */
class V2SessionTest {

    // item 27: reconnect keeps the pinned link, even if another card is selected now
    @Test fun reconnectKeepsThePinnedLinkEvenWhenAnotherCardIsSelected() {
        val pinned = "vless://pinned@192.0.2.1:443"
        val selected = "vless://other@192.0.2.2:443"
        assertEquals(pinned, V2Session.reconnectLink(pinned, selected))
    }

    @Test fun reconnectFallsBackToTheSelectionOnlyWhenNothingIsPinned() {
        val selected = "vless://other@192.0.2.2:443"
        assertEquals(selected, V2Session.reconnectLink(null, selected))
        assertEquals(null, V2Session.reconnectLink(null, null))
    }

    // item 28: editing the connected card keeps ownership, so card and bar agree
    @Test fun editingTheConnectedCardKeepsSessionOwnership() {
        val saved = V2Session.key("v1", "vless://old@192.0.2.1:443")
        assertTrue(V2Session.owns(saved, "v1", "vless://new@192.0.2.1:443"))
    }

    @Test fun anotherCardNeverOwnsTheSession() {
        val saved = V2Session.key("v1", "vless://old@192.0.2.1:443")
        assertFalse(V2Session.owns(saved, "v2", "vless://old@192.0.2.1:443"))
        assertFalse(V2Session.owns(null, "v1", "vless://old@192.0.2.1:443"))
    }

    // item 27: a reconnect after the card was deleted must not target it
    @Test fun reconnectWithNothingPinnedAndNoSelectionHasNoTarget() {
        assertEquals(null, V2Session.reconnectLink("", ""))
    }
}
