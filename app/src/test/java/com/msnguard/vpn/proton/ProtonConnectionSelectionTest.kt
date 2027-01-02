package com.msnguard.vpn.proton

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Per-connection node affinity: retries of the same user connection share the
 * pin, a new user connection gets a fresh instance, and a pin saved for another
 * account or another preference is cleared.
 */
class ProtonConnectionSelectionTest {

    @Test
    fun retriesShareAffinityButNewConnectionsAndPreferencesDoNot() {
        val selection = ProtonConnectionSelection()
        assertNull(selection.selected("account-1", null))

        selection.remember("account-1", null, "node-1")
        assertEquals("node-1", selection.selected("account-1", null))
        assertEquals("node-1", selection.selected("account-1", null))

        // Another account or another preference never reuses the pin.
        assertNull(selection.selected("account-2", null))
        assertNull(selection.selected("account-1", "node-9"))

        // The cleared pin is gone for the original preference too.
        assertNull(selection.selected("account-1", null))

        selection.remember("account-1", null, "node-1")
        val retry = selection
        assertEquals("node-1", retry.selected("account-1", null))

        // A new user connection gets a fresh instance and does not see the pin.
        val fresh = ProtonConnectionSelection()
        assertNull(fresh.selected("account-1", null))

        // A late remember from the old connection does not pin the fresh one.
        fresh.remember("account-1", null, "node-2")
        selection.remember("account-1", null, "node-1")
        assertEquals("node-2", fresh.selected("account-1", null))
        assertEquals("node-1", selection.selected("account-1", null))
    }

    @Test
    fun preferenceMismatchClearsThePin() {
        val selection = ProtonConnectionSelection()
        selection.remember("account-1", null, "node-1")
        assertEquals("node-1", selection.selected("account-1", null))
        assertNull(selection.selected("account-1", "node-2"))
        assertNull(selection.selected("account-1", null))

        selection.remember("account-1", "node-2", "node-2")
        assertEquals("node-2", selection.selected("account-1", "node-2"))
        assertNull(selection.selected("account-1", null))
    }
}
