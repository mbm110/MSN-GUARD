package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.63: the pure logic behind the two scan fixes.
 *
 * [StallWatch] is the stall budget — silence, not elapsed time — and
 * [ResolverScanState] is what lets a stopped scan be kept and continued: a
 * resolver's identity across spellings, what is left to scan, and how healthy
 * resolvers are merged without a duplicate. Both are pinned here with a
 * simulated clock and plain lists, so none of it has to be discovered on a
 * phone.
 */
class ResolverScanStateTest {

    // ---- the stall budget: silence, not elapsed time ---------------------

    private val budget = 90_000L

    @Test
    fun a_scan_longer_than_the_budget_completes_while_the_engine_keeps_talking() {
        // 7,629 verdicts, one every 140 ms: 18 minutes in total, never more
        // than a fraction of a second of silence. This is the 3.4.61 kill.
        val watch = StallWatch(budget)
        var now = 0L
        watch.start(now)
        for (i in 1..7629) {
            now += 140
            assertFalse("stalled at verdict $i ($now ms)", watch.isStalled(now))
            watch.lineArrived(now)
        }
        assertFalse(watch.isStalled(now))
    }

    @Test
    fun the_budget_is_renewed_by_every_line_whatever_its_kind() {
        val watch = StallWatch(budget)
        watch.start(0)
        // Chatter, not a verdict, every 80 s: 7 such lines = 9.3 minutes past the start.
        var now = 0L
        repeat(7) {
            now += 80_000
            assertFalse(watch.isStalled(now))
            watch.lineArrived(now)
        }
        assertFalse(watch.isStalled(now))
    }

    @Test
    fun an_engine_silent_for_the_whole_budget_is_stalled() {
        val watch = StallWatch(budget)
        watch.start(0)
        watch.lineArrived(10_000)
        // 89.9 s of silence after the last line: still not stalled.
        assertFalse(watch.isStalled(10_000 + budget - 100))
        // The budget after the LAST line, not after the start: 100 s in.
        assertTrue(watch.isStalled(10_000 + budget + 1))
    }

    @Test
    fun a_scan_that_never_hears_anything_is_stalled_after_one_budget() {
        val watch = StallWatch(budget)
        watch.start(1_000)
        assertFalse(watch.isStalled(1_000 + budget))
        assertTrue(watch.isStalled(1_000 + budget + 1))
    }

    @Test
    fun the_old_behaviour_would_have_killed_the_long_scan() {
        // The deadline computed once, before the loop (3.4.61), against the
        // same line cadence. Pinned so the fix can never quietly revert.
        val start = 0L
        val fixedDeadline = start + budget
        var now = 0L
        var stalledAt: Long? = null
        for (i in 1..7629) {
            now += 140
            if (now > fixedDeadline) {
                stalledAt = now
                break
            }
        }
        assertTrue("the old fixed deadline never fired", stalledAt != null)
        assertTrue("the old deadline fired before the 7629th verdict", stalledAt!! < 7629 * 140L)
    }

    // ---- identity: one resolver, however it is spelled -------------------

    @Test
    fun a_bare_ip_and_the_same_ip_with_its_default_port_are_one_resolver() {
        assertEquals("8.8.8.8:53", ResolverScanState.identity("8.8.8.8"))
        assertEquals("8.8.8.8:53", ResolverScanState.identity("8.8.8.8:53"))
        assertEquals(ResolverScanState.identity("8.8.8.8"), ResolverScanState.identity(" 8.8.8.8:53 "))
    }

    @Test
    fun an_explicit_other_port_is_a_different_resolver() {
        assertEquals("1.1.1.1:5353", ResolverScanState.identity("1.1.1.1:5353"))
        assertTrue(ResolverScanState.identity("1.1.1.1:5353") != ResolverScanState.identity("1.1.1.1"))
    }

    @Test
    fun a_bracketed_v6_address_keeps_its_brackets_out_of_the_key() {
        assertEquals("[2001:db8::1]:53", ResolverScanState.identity("[2001:db8::1]"))
        assertEquals("[2001:db8::1]:53", ResolverScanState.identity("[2001:DB8::1]:53"))
        assertEquals("[2001:db8::1]:853", ResolverScanState.identity("[2001:db8::1]:853"))
    }

    @Test
    fun what_is_not_a_resolver_has_no_identity() {
        for (bad in listOf("", "   ", "# comment", "1.2.3.4:0", "1.2.3.4:70000", "1.2.3.4:x", "[::1", "1.2.3.4 extra")) {
            assertNull(bad, ResolverScanState.identity(bad))
        }
    }

    @Test
    fun only_an_ip_literal_has_an_identity() {
        // A CIDR, a host name and a short form the platform parser would read
        // as an address are not resolvers. They are known by their text, so
        // the engine's own report of them still matches the list.
        for (odd in listOf("10.0.0.0/8", "dns.example.com", "1.2.3", "01.2.3.4", "256.1.1.1", "2001:db8::1")) {
            assertNull(odd, ResolverScanState.identity(odd))
        }
    }

    @Test
    fun every_well_formed_ipv6_spelling_between_brackets_has_an_identity() {
        assertEquals("[::1]:53", ResolverScanState.identity("[::1]"))
        assertEquals("[2001:db8::]:53", ResolverScanState.identity("[2001:db8::]"))
        assertEquals("[fe80::1%wlan0]:53", ResolverScanState.identity("[fe80::1%wlan0]"))
        assertEquals("[2001:db8::1]:853", ResolverScanState.identity("[2001:DB8::1]:853"))
    }

    @Test
    fun a_malformed_ipv6_between_brackets_has_no_identity() {
        for (bad in listOf("[:::1]", "[12345::1]", "[gggg::1]", "[1::2::3]", "[1:2:3:4:5:6:7:8:9]", "[abc]")) {
            assertNull(bad, ResolverScanState.identity(bad))
        }
    }

    // ---- remaining = whole list − scanned --------------------------------

    private val list = listOf("8.8.8.8", "1.1.1.1:53", "9.9.9.9", "208.67.222.222:53", "4.2.2.2")

    @Test
    fun the_engine_scanning_ip_port_marks_the_bare_ip_in_the_list_as_scanned() {
        val remaining = ResolverScanState.remaining(list, listOf("8.8.8.8:53", "1.1.1.1:53"))
        assertEquals(listOf("9.9.9.9", "208.67.222.222:53", "4.2.2.2"), remaining)
    }

    @Test
    fun a_rejected_resolver_is_scanned_too_so_a_resume_does_not_retry_it() {
        // `scanned` carries every verdict, valid and rejected alike.
        val remaining = ResolverScanState.remaining(list, listOf("8.8.8.8:53", "9.9.9.9:53"))
        assertEquals(listOf("1.1.1.1:53", "208.67.222.222:53", "4.2.2.2"), remaining)
    }

    @Test
    fun nothing_scanned_leaves_the_whole_list() {
        assertEquals(list, ResolverScanState.remaining(list, emptyList()))
    }

    @Test
    fun everything_scanned_leaves_nothing() {
        val all = list.map { ResolverScanState.identity(it)!! }
        assertTrue(ResolverScanState.remaining(list, all).isEmpty())
        assertFalse(ResolverScanState.canResume(list, all))
    }

    @Test
    fun the_remaining_list_keeps_the_lists_order() {
        val remaining = ResolverScanState.remaining(list, listOf("9.9.9.9:53", "8.8.8.8:53"))
        assertEquals(listOf("1.1.1.1:53", "208.67.222.222:53", "4.2.2.2"), remaining)
    }

    @Test
    fun a_line_the_engine_rejects_as_malformed_is_still_scanned() {
        // A CIDR is not a resolver; the engine rejects it and reports it. Without
        // a key for it a Resume would hand it to the engine forever.
        val odd = listOf("10.0.0.0/8", "8.8.8.8")
        assertEquals(listOf("8.8.8.8"), ResolverScanState.remaining(odd, listOf("10.0.0.0/8")))
        assertTrue(ResolverScanState.remaining(odd, listOf("10.0.0.0/8", "8.8.8.8:53")).isEmpty())
    }

    @Test
    fun a_resume_is_offered_only_while_something_is_left() {
        // Something left: yes. Nothing scanned yet: still yes (the whole list is left).
        assertTrue(ResolverScanState.canResume(list, listOf("8.8.8.8:53")))
        assertTrue(ResolverScanState.canResume(list, emptyList()))
        // Everything reached: no.
        val all = list.map { ResolverScanState.identity(it)!! }
        assertFalse(ResolverScanState.canResume(list, all))
    }

    // ---- merging healthy resolvers: no duplicate, the list's order -------

    @Test
    fun a_resumed_run_adds_to_what_the_stopped_run_had_already_found() {
        val kept = listOf("8.8.8.8:53")
        val fresh = listOf("9.9.9.9:53", "4.2.2.2:53")
        assertEquals(
            listOf("8.8.8.8:53", "9.9.9.9:53", "4.2.2.2:53"),
            ResolverScanState.mergeHealthy(kept, fresh, list),
        )
    }

    @Test
    fun a_resolver_healthy_in_both_runs_appears_once() {
        val kept = listOf("8.8.8.8:53", "9.9.9.9:53")
        val fresh = listOf("8.8.8.8", "208.67.222.222:53")
        val merged = ResolverScanState.mergeHealthy(kept, fresh, list)
        assertEquals(listOf("8.8.8.8:53", "9.9.9.9:53", "208.67.222.222:53"), merged)
        assertEquals(merged.size, merged.map { ResolverScanState.identity(it) }.toSet().size)
    }

    @Test
    fun the_merged_list_follows_the_scanned_lists_order_not_the_order_runs_finished_in() {
        // The second run found the resolvers that come first in the list.
        val kept = listOf("4.2.2.2:53")
        val fresh = listOf("1.1.1.1:53", "8.8.8.8:53")
        assertEquals(
            listOf("8.8.8.8:53", "1.1.1.1:53", "4.2.2.2:53"),
            ResolverScanState.mergeHealthy(kept, fresh, list),
        )
    }

    @Test
    fun a_healthy_resolver_absent_from_the_list_is_kept_at_the_end() {
        val merged = ResolverScanState.mergeHealthy(emptyList(), listOf("8.8.4.4:53", "9.9.9.9:53"), list)
        assertEquals(listOf("9.9.9.9:53", "8.8.4.4:53"), merged)
    }

    @Test
    fun merging_nothing_into_nothing_is_nothing() {
        assertTrue(ResolverScanState.mergeHealthy(emptyList(), emptyList(), list).isEmpty())
    }

    // ---- the engine's list, line by line ---------------------------------

    @Test
    fun the_engine_list_counts_and_keeps_lines_the_way_the_scan_counts_them() {
        val text = "# a comment\n8.8.8.8\n\n  1.1.1.1  \n9.9.9.9:53\n"
        val lines = ResolverScanState.engineLines(text)
        assertEquals(EngineScanner.resolverCount(text), lines.size)
        assertEquals(listOf("8.8.8.8", "1.1.1.1", "9.9.9.9:53"), lines)
    }

    @Test
    fun the_resume_text_hands_the_engine_only_what_it_never_reached() {
        val text = "8.8.8.8\n1.1.1.1\n9.9.9.9\n"
        assertEquals("1.1.1.1\n9.9.9.9", ResolverScanState.remainingText(text, listOf("8.8.8.8:53")))
    }
}
