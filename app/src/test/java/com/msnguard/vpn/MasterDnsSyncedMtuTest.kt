package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * 3.4.80 — the synced-MTU reader, executed rather than read.
 *
 * The engine prints the pair in one of two shapes and this object must accept
 * both, publish nothing from half of one, and keep the pair for the 60 s beat.
 * The strings here are the engine's own literals.
 */
class MasterDnsSyncedMtuTest {

    @Before
    fun fresh() = MasterDnsSyncedMtu.reset()

    @Test
    fun the_state_line_gives_both_numbers() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        assertEquals(140 to 3000, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun the_results_line_gives_both_numbers() {
        MasterDnsSyncedMtu.offer(
            "[MTU RESULTS] Selected Synced Upload MTU: 120 | Selected Synced Download MTU: 4000"
        )
        assertEquals(120 to 4000, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun both_shapes_in_one_session_agree() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=160 DOWN=2800")
        MasterDnsSyncedMtu.offer("[MTU RESULTS] Selected Synced Upload MTU: 160 | Selected Synced Download MTU: 2800")
        assertEquals(160 to 2800, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun half_a_pair_is_never_published() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        MasterDnsSyncedMtu.offer("Selected Synced Upload MTU: 200")
        assertEquals(140 to 3000, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun a_line_without_numbers_changes_nothing() {
        MasterDnsSyncedMtu.offer("WD_RESOLVERS active=a,b standby=c valid=a")
        assertNull(MasterDnsSyncedMtu.pair())
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        MasterDnsSyncedMtu.offer("📊 ↑ 12.34 KB/s (Total: 1.20 MB) | ↓ 3.00 KB/s (Total: 2.50 MB)")
        assertEquals(140 to 3000, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun a_new_pair_replaces_the_old_one() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        MasterDnsSyncedMtu.offer("MTU state applied: UP=120 DOWN=1500")
        assertEquals(120 to 1500, MasterDnsSyncedMtu.pair())
    }

    @Test
    fun the_beat_repeats_the_pair_after_silence() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        assertEquals("Synced MTU — upload 140 / download 3000", MasterDnsSyncedMtu.beat())
        assertEquals("Synced MTU — upload 140 / download 3000", MasterDnsSyncedMtu.beat())
    }

    @Test
    fun silence_is_named_once_then_dropped() {
        assertEquals("Synced MTU — not reported by engine", MasterDnsSyncedMtu.beat())
        assertNull(MasterDnsSyncedMtu.beat())
    }

    @Test
    fun reset_forgets_the_previous_session() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=140 DOWN=3000")
        MasterDnsSyncedMtu.reset()
        assertNull(MasterDnsSyncedMtu.pair())
        assertEquals("Synced MTU — not reported by engine", MasterDnsSyncedMtu.beat())
    }

    @Test
    fun a_zero_is_not_a_measurement() {
        MasterDnsSyncedMtu.offer("MTU state applied: UP=0 DOWN=0")
        assertNull(MasterDnsSyncedMtu.pair())
    }
}
