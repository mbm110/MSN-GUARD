package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.69: the automatic outer ladder leads with MASQUE.
 *
 * The order is a decision, not an implementation detail — a carrier that breaks
 * the handshake leaves MASQUE standing and WireGuard broken, so the walk has to
 * start there. Pinned here so a future reorder is a failing test, not a silent
 * change of behaviour on every phone.
 *
 * The fresh-install default (chain armed) is not checked here: its declaration
 * sits in MainActivity's private companion object, so the pair of literals is
 * checked by tests/test_chain_masque_first_3469.py instead.
 */
class ChainLadderTest {

    @Test
    fun the_auto_ladder_leads_with_masque() {
        assertEquals("masque", CoreConfig.CHAIN_OUTER_LADDER.first())
        assertEquals(listOf("masque", "wireguard", "gool"), CoreConfig.CHAIN_OUTER_LADDER)
    }

    @Test
    fun every_rung_is_one_the_chain_knows_how_to_raise() {
        val ladder = CoreConfig.CHAIN_OUTER_LADDER
        assertEquals(ladder.size, ladder.toSet().size)
        // A rung with no label would be printed raw into the log and the status
        // line, which is how a typo here would first be noticed. MASQUE's label
        // is its own uppercase, so the labels are pinned by name, not by shape.
        assertEquals("MASQUE", CoreConfig.chainOuterLabel("masque"))
        assertEquals("WireGuard", CoreConfig.chainOuterLabel("wireguard"))
        assertEquals("WoW", CoreConfig.chainOuterLabel("gool"))
        for (rung in ladder) {
            assertTrue(rung, CoreConfig.chainOuterLabel(rung).isNotEmpty())
            assertEquals(rung, rung.trim(), rung)
        }
    }
}
