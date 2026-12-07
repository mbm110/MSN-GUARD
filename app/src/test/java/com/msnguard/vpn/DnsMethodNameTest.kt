package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.65: the two pieces of pure logic behind this build's fixes.
 *
 * [ResolverScanSession.progress] is the live count the notification and the
 * editor's status line read while a scan runs, and the rate limit that keeps
 * thousands of probe reports from becoming thousands of notification updates.
 * [DnsMethodName] is the name a DNS connection's notification shows.
 *
 * Both are pinned here because neither can be read off a phone: one is a
 * timing rule, the other a name that comes from a config the test does not
 * have.
 */
class ResolverScanSessionProgressTest {

    private val list = listOf("8.8.8.8", "1.1.1.1", "9.9.9.9", "4.2.2.2")
    private val gap = ResolverScanSession.PROGRESS_INTERVAL_MS

    @Test
    fun a_fresh_scan_reports_the_first_progress_it_sees() {
        val s = ResolverScanSession()
        s.begin(list)
        assertEquals(0, s.done)
        assertEquals(0, s.healthyCount)
        // The first report always goes out, whatever the clock says.
        assertTrue(s.progress(1, 0, nowMs = 5_000))
        assertEquals(1, s.done)
    }

    @Test
    fun the_count_is_written_even_when_the_report_is_held_back() {
        val s = ResolverScanSession()
        s.begin(list)
        assertTrue(s.progress(10, 2, nowMs = 0))
        // Too soon to report again…
        assertFalse(s.progress(11, 2, nowMs = 100))
        // …but the count a reader sees is already the newest one.
        assertEquals(11, s.done)
        assertEquals(2, s.healthyCount)
    }

    @Test
    fun reports_are_at_most_one_per_interval() {
        val s = ResolverScanSession()
        s.begin(list)
        assertTrue(s.progress(1, 0, nowMs = 1_000))
        assertFalse(s.progress(2, 0, nowMs = 1_000 + gap - 1))
        assertTrue(s.progress(3, 0, nowMs = 1_000 + gap))
        assertFalse(s.progress(4, 0, nowMs = 1_000 + gap + 1))
        assertTrue(s.progress(5, 0, nowMs = 1_000 + 2 * gap))
    }

    @Test
    fun a_probe_that_answers_faster_than_the_interval_still_reports_four_a_second() {
        // The built-in lists finish thousands of resolvers; without the limit
        // the notification would be reposted once per resolver (and the system
        // throttles notifications, so most of those updates would be dropped).
        val s = ResolverScanSession()
        s.begin(List(7_629) { "192.0.2.$it" })
        var reported = 0
        val startedAt = 1_000_000L
        var lastReportAt = Long.MIN_VALUE
        for (i in 1..7_629) {
            // A probe averaging 140 ms per resolver: ~17.8 minutes in total.
            val at = startedAt + i * 140L
            if (s.progress(i, 0, nowMs = at)) {
                reported++
                // Every report after the first is at least one interval after
                // the one before it. The first goes out as soon as it is seen.
                if (lastReportAt != Long.MIN_VALUE) {
                    assertTrue("reports only ${at - lastReportAt} ms apart", at - lastReportAt >= gap)
                }
                lastReportAt = at
            }
        }
        // 1,067,000 ms / 250 ms is the ceiling; a 140 ms cadence lands under it.
        assertTrue("reported $reported times", reported in 1..4_300)
        assertTrue("reported only $reported times", reported > 3_000)
        assertEquals(7_629, s.done)
    }

    @Test
    fun a_late_report_from_a_finished_run_does_not_undo_the_count() {
        val s = ResolverScanSession()
        s.begin(list)
        s.progress(50, 10, nowMs = 0)
        s.finish(emptyList(), listOf("8.8.8.8:53"))
        // finish() settles the count on what was stored.
        assertEquals(1, s.done)
        assertEquals(0, s.healthyCount)
        // A stale in-flight report from the run that just ended.
        s.progress(0, 0, nowMs = 10_000)
        assertEquals(1, s.done)
        assertEquals(0, s.healthyCount)
    }

    @Test
    fun a_resume_reports_its_first_progress_at_once() {
        val s = ResolverScanSession()
        s.begin(list)
        s.progress(2, 1, nowMs = 0)
        s.finish(listOf("8.8.8.8:53"), listOf("8.8.8.8:53", "9.9.9.9:53"))
        s.resume()
        // The limiter starts over, so the resumed run's first report goes out
        // even though the earlier run reported a moment ago.
        assertTrue(s.progress(3, 1, nowMs = 10))
        assertEquals(3, s.done)
    }

    @Test
    fun finishing_settles_the_counts_on_the_stored_lists() {
        val s = ResolverScanSession()
        s.begin(list)
        s.progress(1, 0, nowMs = 0)
        // finish() merges by identity, so 8.8.8.8 and 8.8.8.8:53 are one resolver.
        s.finish(listOf("8.8.8.8:53"), listOf("8.8.8.8:53"))
        assertEquals(1, s.done)
        assertEquals(1, s.healthyCount)
        assertFalse(s.running)
    }

    @Test
    fun clearing_forgets_the_counts() {
        val s = ResolverScanSession()
        s.begin(list)
        s.progress(2, 1, nowMs = 0)
        s.clear()
        assertEquals(0, s.done)
        assertEquals(0, s.healthyCount)
    }

    // ---- 3.4.66: the alive count, which only a SlipNet scan has -----------

    @Test
    fun a_slipnet_scan_tracks_its_alive_count_and_that_count_may_fall() {
        // Phase 1 finds survivors; phase 2 takes each one out of the alive set
        // as it runs its checks, so this is the one count that goes down — and
        // it is written on every report, held-back ones included.
        val s = ResolverScanSession()
        s.begin(list, tracksAlive = true)
        assertTrue(s.tracksAlive)
        assertTrue(s.progress(doneNow = 0, healthyNow = 0, nowMs = 0, aliveNow = 4))
        assertEquals(4, s.aliveCount)
        assertFalse(s.progress(doneNow = 1, healthyNow = 0, nowMs = 10, aliveNow = 3))
        assertEquals(3, s.aliveCount)
        assertTrue(s.progress(doneNow = 4, healthyNow = 1, nowMs = 300, aliveNow = 0))
        assertEquals(0, s.aliveCount)
    }

    @Test
    fun an_engine_scan_reports_no_alive_count_at_all() {
        // The engine's probe has no such notion: a report without an alive
        // figure leaves the stored one alone instead of pinning it at zero.
        val s = ResolverScanSession()
        s.begin(list)
        assertFalse(s.tracksAlive)
        assertEquals(0, s.aliveCount)
        assertTrue(s.progress(3, 1, nowMs = 0))
        assertEquals(0, s.aliveCount)
        // A fresh session forgets a previous run's figure.
        s.clear()
        assertEquals(0, s.aliveCount)
        assertFalse(s.tracksAlive)
    }

    @Test
    fun the_save_list_is_the_runs_healthy_and_nothing_before_one() {
        // 3.4.66: the save button reads the session's healthy list and nothing
        // else. A session that has not finished a run holds none, so a box full
        // of typed resolvers can never be stored as a list of "scanned" ones —
        // and when a run does finish, the list is exactly what it called healthy.
        val s = ResolverScanSession()
        s.begin(list)
        assertTrue(s.healthy.isEmpty())
        // A report from mid-run does not make anything saveable either.
        s.progress(doneNow = 2, healthyNow = 2, nowMs = 0)
        assertTrue(s.healthy.isEmpty())
        s.finish(listOf("9.9.9.9"), listOf("9.9.9.9", "1.1.1.1"))
        assertEquals(listOf("9.9.9.9"), s.healthy)
        // The scanned list is the run's record, not the save list.
        assertEquals(2, s.scanned.size)
    }
}

class DnsMethodNameTest {

    @Test
    fun only_a_dns_connection_carries_the_marker() {
        assertTrue(DnsMethodName.isDns("MASTERDNS"))
        assertFalse(DnsMethodName.isDns("TOR"))
        assertFalse(DnsMethodName.isDns("PSIPHON-OVER-WARP"))
        assertFalse(DnsMethodName.isDns("MASQUE"))
        assertFalse(DnsMethodName.isDns(""))
    }

    @Test
    fun the_name_is_the_active_configs_method() {
        // Every engine the DNS page offers, by its id, in the app's own English.
        assertEquals("StormDNS", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_STORM, "MasterDNS"))
        assertEquals("CottenDNS", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_COTTEN, "MasterDNS"))
        assertEquals("MasterDNS", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_MASTERDNS, "MasterDNS"))
        assertEquals("DNSTT", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_DNSTT, "MasterDNS"))
        assertEquals("DNSTT+SSH", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_DNSTT_SSH, "MasterDNS"))
        assertEquals("NoizDNS", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_SAYEDNS, "MasterDNS"))
        assertEquals("NoizDNS+SSH", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_SAYEDNS_SSH, "MasterDNS"))
        assertEquals("VayDNS", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_VAYDNS, "MasterDNS"))
        assertEquals("VayDNS+SSH", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_VAYDNS_SSH, "MasterDNS"))
        assertEquals("Soar", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_SOAR, "MasterDNS"))
        assertEquals("Soar+SSH", DnsMethodName.displayName(MasterDnsConfigs.ENGINE_SOAR_SSH, "MasterDNS"))
    }

    @Test
    fun no_config_falls_back_instead_of_printing_nothing() {
        assertEquals("MasterDNS", DnsMethodName.displayName(null, "MasterDNS"))
        assertEquals("MasterDNS", DnsMethodName.displayName("", "MasterDNS"))
        assertEquals("MasterDNS", DnsMethodName.displayName("   ", "MasterDNS"))
    }
}
