package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The MASQUE card's three states, as a total function.
 *
 * The card paints exactly one cell and the engine env follows the same value, so
 * the derivation from the two stored flags is the thing that must never be
 * ambiguous. [CoreConfig.setMasqueMode] is the only writer and keeps the pair
 * mutually exclusive; this pins what the reader does with every input it can be
 * handed — including the pair the writer never produces.
 */
class MasqueModeTest {

    @Test
    fun off_is_the_default_state() {
        assertEquals(CoreConfig.MasqueMode.OFF, CoreConfig.masqueModeOf(foreign = false, chained = false))
    }

    @Test
    fun each_single_flag_selects_its_own_cell() {
        assertEquals(CoreConfig.MasqueMode.CHAINED, CoreConfig.masqueModeOf(foreign = false, chained = true))
        assertEquals(CoreConfig.MasqueMode.FOREIGN, CoreConfig.masqueModeOf(foreign = true, chained = false))
    }

    @Test
    fun a_pair_the_writer_never_makes_still_resolves_to_the_requested_foreign_state() {
        // Both flags set can only come from a hand-edited or half-restored
        // preference file. FOREIGN wins: falling back to double MASQUE would give
        // a local exit the user did not select.
        assertEquals(CoreConfig.MasqueMode.FOREIGN, CoreConfig.masqueModeOf(foreign = true, chained = true))
    }

    @Test
    fun the_three_states_are_distinct_and_the_card_orders_them_foreign_off_chained() {
        val states = CoreConfig.MasqueMode.entries
        assertEquals(3, states.size)
        assertEquals(3, states.toSet().size)
        // The card's own START → END order is pinned in MimCard.kt; this only
        // asserts the enum stays a three-valued thing so the card cannot index
        // past its cells.
        assertEquals(setOf(CoreConfig.MasqueMode.OFF, CoreConfig.MasqueMode.CHAINED, CoreConfig.MasqueMode.FOREIGN), states.toSet())
    }
}
