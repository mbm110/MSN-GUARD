package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

/**
 * 3.4.62: the SlipNet resolver scan's pure logic, pinned without a network.
 *
 * Each of the six checks is broken on its own against [FakeResolver], so one
 * class proves every branch of the scan is reachable and that only a 6 of 6
 * resolver is called healthy.
 */
class SlipNetResolverScanTest {

    private val domain = "t.example.com"
    private val random = SecureRandom()

    private fun checks(r: FakeResolver) = SlipNetResolverScan.tunnelChecks(r, domain, 0, random)

    // ---- the score ----

    @Test
    fun six_of_six_is_the_only_compatible_score() {
        for (broken in 0 until 6) {
            val one = SlipNetResolverScan.TunnelChecks(
                nsSupport = broken != 0, txtSupport = broken != 1, randomSubdomain = broken != 2,
                tunnelRealism = broken != 3, edns0Support = broken != 4, nxdomainCorrect = broken != 5,
            )
            assertEquals("broken check $broken", 5, one.score)
            assertFalse("broken check $broken", one.isCompatible)
        }
        val none = SlipNetResolverScan.TunnelChecks()
        assertEquals(0, none.score)
        assertFalse(none.isCompatible)
        val all = SlipNetResolverScan.TunnelChecks(
            nsSupport = true, txtSupport = true, randomSubdomain = true,
            tunnelRealism = true, edns0Support = true, nxdomainCorrect = true,
        )
        assertEquals(6, all.score)
        assertTrue(all.isCompatible)
    }

    // ---- the six checks, each SlipNet's own ----

    @Test
    fun a_good_resolver_passes_all_six() {
        val c = checks(FakeResolver())
        assertEquals(6, c.score)
        assertTrue(c.isCompatible)
        assertEquals(1232, c.ednsMaxPayload)
    }

    @Test
    fun ns_is_the_parent_zones_ns_then_an_a_for_it() {
        val r = FakeResolver()
        assertTrue(checks(r).nsSupport)
        assertTrue(r.queries.any { it == "example.com/2" })
        assertTrue(r.queries.any { it.startsWith("ns1.example.com/1") })
        assertFalse(checks(FakeResolver(ns = false)).nsSupport)
    }

    @Test
    fun txt_is_asked_under_the_parent_zone() {
        val r = FakeResolver()
        assertTrue(checks(r).txtSupport)
        assertTrue(r.queries.any { it.matches(Regex("[a-z0-9]{8}\\.example\\.com/16")) })
        // SlipNet probes EDNS with a TXT query, so a dropped TXT costs EDNS too.
        val c = checks(FakeResolver(txt = false))
        assertFalse(c.txtSupport)
        assertEquals(4, c.score)
    }

    @Test
    fun the_random_subdomain_is_asked_under_the_tunnel_domain() {
        val r = FakeResolver()
        assertTrue(checks(r).randomSubdomain)
        assertTrue(r.queries.any { it.matches(Regex("[a-z0-9]{8}\\.[a-z0-9]{8}\\.t\\.example\\.com/1")) })
        assertFalse(checks(FakeResolver(rnd = false)).randomSubdomain)
    }

    @Test
    fun tunnel_realism_is_a_long_base32_txt_query_in_57_char_labels() {
        val r = FakeResolver()
        assertTrue(checks(r).tunnelRealism)
        val probe = r.queries.first { it.endsWith("/16") && it.length > 120 }
        val name = probe.substringBefore("/16")
        // "t.example.com" is three labels; everything before it is the payload.
        val payload = name.removeSuffix(".$domain").split(".")
        assertEquals(listOf(37, 57, 57, 57), payload.map { it.length })
        assertTrue(payload.all { label -> label.all { ch -> ch in 'A'..'Z' || ch in '2'..'7' } })
        assertFalse(checks(FakeResolver(realism = false)).tunnelRealism)
    }

    @Test
    fun a_query_size_caps_the_realism_payload() {
        // Full capacity: 130 random bytes -> 208 base32 characters.
        val full = FakeResolver()
        SlipNetResolverScan.tunnelChecks(full, domain, 0, random)
        val fullProbe = full.queries.single { it.endsWith("/16") && !it.endsWith("/edns") && it.substringBefore("/16").length > 100 }
        assertEquals(208, fullProbe.substringBefore("/16").replace(".", "").length - "texamplecom".length)
        // A 100-byte budget: available = 100 - 12 - 4 - 15 = 69; 69*5/9 = 38 bytes.
        val small = FakeResolver()
        SlipNetResolverScan.tunnelChecks(small, domain, 100, random)
        val smallProbe = small.queries.single { it.endsWith("/16") && !it.endsWith("/edns") && it.substringBefore("/16").length > 60 }
        val smallChars = smallProbe.substringBefore("/16").replace(".", "").length - "texamplecom".length
        assertEquals(61, smallChars) // ceil(38 * 8 / 5)
        assertTrue(smallChars < 208)
    }

    @Test
    fun edns_is_probed_at_512_900_and_1232() {
        val r = FakeResolver()
        assertEquals(1232, SlipNetResolverScan.ednsMaxPayload(r, domain, random))
        assertTrue(r.queries.any { it.endsWith("/16/edns") })
        // No OPT echoed: nothing worked.
        assertEquals(0, SlipNetResolverScan.ednsMaxPayload(FakeResolver(edns = false), domain, random))
    }

    @Test
    fun nxdomain_is_correct_only_without_hijacking() {
        assertTrue(checks(FakeResolver()).nxdomainCorrect)
        val r = FakeResolver()
        SlipNetResolverScan.nxdomainCorrect(r, random)
        assertTrue(r.queries.any { it.matches(Regex("nxd-[a-z0-9]{8}\\.invalid/1")) })
        assertFalse(checks(FakeResolver(nxd = false)).nxdomainCorrect)
        assertFalse(checks(FakeResolver(hijack = true)).nxdomainCorrect)
    }

    // ---- phase 1 ----

    @Test
    fun a_resolver_that_answers_is_alive_and_one_that_does_not_is_not() {
        assertTrue(SlipNetResolverScan.isAlive(FakeResolver(), domain, random))
        assertFalse(SlipNetResolverScan.isAlive(FakeResolver(alive = false), domain, random))
    }

    @Test
    fun a_servfail_is_a_reply_but_not_a_live_resolver() {
        val servfail = SlipNetProbe.DnsTransport { query ->
            val id = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            byteArrayOf((id ushr 8).toByte(), id.toByte(), 0x81.toByte(), 0x82.toByte()) + ByteArray(8)
        }
        assertFalse(SlipNetResolverScan.isAlive(servfail, domain, random))
    }

    // ---- the two-phase scan ----

    private fun scanOf(vararg resolvers: Pair<String, FakeResolver>): SlipNetResolverScan.Outcome =
        SlipNetResolverScan.scan(
            resolvers.map { it.first }, domain,
            transportOf = { t -> resolvers.first { it.first == t.token }.second },
        )

    @Test
    fun only_the_six_of_six_resolvers_are_reported_healthy() {
        val out = scanOf(
            "192.0.2.1" to FakeResolver(),
            "192.0.2.2" to FakeResolver(ns = false),
            "192.0.2.3" to FakeResolver(edns = false),
            "192.0.2.4" to FakeResolver(),
        )
        assertEquals(listOf("192.0.2.1", "192.0.2.4"), out.healthy)
        assertEquals(4, out.total)
        assertEquals(4, out.alive)
        assertTrue(out.completed)
    }

    @Test
    fun the_healthy_list_keeps_the_input_order_whatever_order_the_threads_finish_in() {
        // Eight healthy resolvers over a 20-thread pool finish in network order;
        // the outcome must still read like the list that was scanned.
        val resolvers = (1..8).map { "192.0.2.$it" to FakeResolver() }
        repeat(5) {
            val out = scanOf(*resolvers.toTypedArray())
            assertEquals((1..8).map { "192.0.2.$it" }, out.healthy)
        }
    }

    @Test
    fun a_dead_resolver_is_never_asked_the_six_checks() {
        val dead = FakeResolver(alive = false)
        val out = scanOf("192.0.2.1" to dead, "192.0.2.2" to FakeResolver())
        assertEquals(listOf("192.0.2.2"), out.healthy)
        assertEquals(1, out.alive)
        assertEquals(1, dead.queries.size) // phase 1 only
    }

    @Test
    fun the_output_keeps_the_callers_spelling_of_the_resolver() {
        val out = scanOf("192.0.2.1:5353" to FakeResolver())
        assertEquals(listOf("192.0.2.1:5353"), out.healthy)
    }

    @Test
    fun progress_reports_probed_alive_and_healthy() {
        val seen = ArrayList<SlipNetResolverScan.Progress>()
        SlipNetResolverScan.scan(
            listOf("192.0.2.1", "192.0.2.2"), domain,
            onProgress = { seen.add(it) },
            transportOf = { FakeResolver() },
        )
        assertTrue(seen.any { it.probed == 2 && it.total == 2 && it.alive == 2 })
        assertTrue(seen.last().healthy == 2)
    }

    /**
     * 3.4.66. Phase 2 must not report "total / total" while it is still
     * working: the number on screen counts FINAL verdicts, so it sits below
     * the total until the last survivor has been checked — and the alive count
     * falls by one for each verdict phase 2 takes.
     *
     * With 50 survivors over a 20-thread pool, the first survivor to finish
     * its six checks cannot have seen the other 49 verdicts, so the assertions
     * below are guaranteed by the pool's shape, not by timing.
     */
    @Test
    fun phase_two_counts_final_verdicts_and_lets_the_alive_count_fall() {
        val total = 50
        val seen = java.util.Collections.synchronizedList(ArrayList<SlipNetResolverScan.Progress>())
        val out = SlipNetResolverScan.scan(
            (1..total).map { "192.0.2.$it" }, domain,
            onProgress = { seen.add(it) },
            transportOf = { FakeResolver() },
        )
        val reports = synchronized(seen) { ArrayList(seen) }
        // Phase-2 reports are the ones that saw every phase-1 candidate.
        val phaseTwo = reports.filter { it.probed == it.total }
        assertTrue("no phase-2 report at all", phaseTwo.isNotEmpty())
        // Mid phase 2 the count is below the total…
        assertTrue(
            "phase 2 never reported below the total: ${phaseTwo.map { it.settled }}",
            phaseTwo.any { it.settled < it.total },
        )
        // … the alive count falls through values between the two ends…
        assertTrue(
            "alive never fell mid phase 2: ${phaseTwo.map { it.alive }}",
            phaseTwo.any { it.alive in 1 until total },
        )
        // … and the total is reached, by the phase-2 verdicts.
        assertEquals(total, reports.maxOf { it.settled })
        assertEquals(total, out.scanned.size)
        // The healthy count still ends on what the run found.
        assertEquals(total, reports.maxOf { it.healthy })
    }

    @Test
    fun a_cancelled_scan_stops_and_says_so() {
        var calls = 0
        val out = SlipNetResolverScan.scan(
            listOf("192.0.2.1", "192.0.2.2", "192.0.2.3"), domain,
            cancelled = { ++calls > 1 },
            transportOf = { FakeResolver() },
        )
        assertFalse(out.completed)
        assertTrue(out.healthy.size < 3)
    }

    @Test
    fun parent_domain_drops_the_first_label_and_keeps_a_two_label_name() {
        // SlipNet's getParentDomain drops exactly ONE label, whatever the depth.
        assertEquals("example.com", SlipNetResolverScan.parentDomain("t.example.com"))
        assertEquals("b.example.com", SlipNetResolverScan.parentDomain("a.b.example.com"))
        assertEquals("example.com", SlipNetResolverScan.parentDomain("example.com"))
    }

    @Test
    fun base32_and_dotify_match_the_dnstt_wire_shape() {
        // RFC 4648 test vector: "foobar" -> MZXW6YTBOI====== (no padding here).
        assertEquals("MZXW6YTBOI", SlipNetResolverScan.base32("foobar".toByteArray()))
        assertEquals("A", SlipNetResolverScan.dotify("A"))
        // 115 characters: the remainder label first, then full 57-char labels.
        assertEquals("A." + "A".repeat(57) + "." + "A".repeat(57), SlipNetResolverScan.dotify("A".repeat(115)))
        assertTrue(SlipNetResolverScan.dotify("A".repeat(300)).split(".").all { it.length <= 57 })
    }

    // ---- 3.4.63: what a Resume continues from -----------------------------

    @Test
    fun a_finished_scan_has_passed_a_verdict_on_every_candidate() {
        val out = SlipNetResolverScan.scan(
            listOf("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"), domain,
            transportOf = { FakeResolver() },
        )
        assertEquals(SlipNetResolverScan.StopReason.COMPLETE, out.stopReason)
        assertEquals(4, out.scanned.size)
        assertEquals(
            ResolverScanState.remaining(listOf("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"), out.scanned),
            emptyList<String>(),
        )
    }

    @Test
    fun a_stopped_scan_reports_only_what_got_a_final_verdict() {
        // Cancel after the first poll: at most the candidates whose probe was
        // already under way get a verdict, and only those are `scanned`.
        var calls = 0
        val list = listOf("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6")
        val out = SlipNetResolverScan.scan(
            list, domain,
            cancelled = { ++calls > 1 },
            transportOf = { FakeResolver() },
        )
        assertFalse(out.completed)
        assertEquals(SlipNetResolverScan.StopReason.CANCELLED, out.stopReason)
        // Whatever is reported as scanned was in the list, and what was not
        // reached is exactly what a Resume would continue with.
        for (token in out.scanned) assertTrue(token, token in list)
        val remaining = ResolverScanState.remaining(list, out.scanned)
        assertEquals(list.size, remaining.size + out.scanned.size)
        for (token in remaining) assertTrue(token, token !in out.scanned)
    }

    @Test
    fun a_resolver_alive_in_phase_one_but_never_checked_is_left_for_a_resume() {
        // Stop the moment phase 1 has probed its last candidate: the alive ones
        // have no final verdict yet, so none of them counts as scanned and the
        // whole list is what a Resume continues with.
        val list = listOf("192.0.2.1", "192.0.2.4")
        var phase1Done = false
        val out = SlipNetResolverScan.scan(
            list, domain,
            onProgress = { if (it.probed == it.total) phase1Done = true },
            cancelled = { phase1Done },
            transportOf = { FakeResolver() },
        )
        assertFalse(out.completed)
        assertEquals(SlipNetResolverScan.StopReason.CANCELLED, out.stopReason)
        assertTrue(out.alive > 0)
        assertEquals(0, out.scanned.size)
        assertEquals(list, ResolverScanState.remaining(list, out.scanned))
    }
}
