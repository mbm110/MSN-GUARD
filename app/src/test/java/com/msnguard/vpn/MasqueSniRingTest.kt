package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.70: the SNI test walks the gateway ring, and a miss is not a block.
 *
 * 3.4.69 dialled the one gateway in `lastconn.peer`. On a device whose gateway
 * had gone silent every name came back blocked — thirty red rows — while the
 * connect itself skipped that gateway and came up on the next one from `recent`.
 * These tests pin the two halves of the fix: what the ring is (same order and
 * the same dropped entries as `lastconn::usable_peers`) and what a verdict means
 * (a block needs a gateway that answers for some other name).
 */
class MasqueSniRingTest {

    private fun record(peer: String, recent: List<String> = emptyList(), carrier: String = ""): String {
        val out = StringBuilder("peer = \"$peer\"\n")
        if (carrier.isNotEmpty()) out.append("carrier = \"$carrier\"\n")
        if (recent.isNotEmpty()) {
            out.append("recent = [\n")
            for (entry in recent) out.append("    \"$entry\",\n")
            out.append("]\n")
        }
        return out.toString()
    }

    // ---- what the ring is ---------------------------------------------------

    @Test
    fun the_record_comes_out_in_the_order_the_core_walks_it() {
        val ring = MasqueSniProbe.ringOf(
            record(
                "1.1.1.1:443",
                listOf("1.0.0.1:443", "188.114.96.1:2053"),
                "masque-h2",
            ),
        )
        assertEquals(
            listOf(
                MasqueSniProbe.Target("1.1.1.1", 443),
                MasqueSniProbe.Target("1.0.0.1", 443),
                MasqueSniProbe.Target("188.114.96.1", 2053),
                MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT),
            ),
            ring,
        )
    }

    @Test
    fun a_gateway_listed_twice_is_dialled_once() {
        val ring = MasqueSniProbe.ringOf(
            record("1.1.1.1:443", listOf("1.1.1.1:443", "1.0.0.1:443"), "masque-h3"),
        )
        assertEquals(
            listOf(
                MasqueSniProbe.Target("1.1.1.1", 443),
                MasqueSniProbe.Target("1.0.0.1", 443),
                MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT),
            ),
            ring,
        )
    }

    @Test
    fun a_record_written_for_wireguard_is_not_a_masque_ring() {
        // Those gateways answer WG, not H2: dialling them would say "blocked"
        // about a name on a gateway the MASQUE connect never uses.
        val ring = MasqueSniProbe.ringOf(record("1.1.1.1:2408", listOf("1.0.0.1:2408"), "wireguard"))
        assertEquals(1, ring.size)
        assertEquals(MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT), ring[0])
    }

    @Test
    fun a_record_without_a_carrier_still_counts() {
        // Files written before the field existed load as before.
        val ring = MasqueSniProbe.ringOf(record("1.1.1.1:443", listOf("1.0.0.1:443")))
        assertEquals(3, ring.size)  // the two entries, then the fallback edge
        assertEquals(MasqueSniProbe.Target("1.1.1.1", 443), ring[0])
        assertEquals(MasqueSniProbe.Target("1.0.0.1", 443), ring[1])
    }

    @Test
    fun the_ring_is_capped_and_the_fallback_edge_closes_it() {
        val recent = (1..8).map { "10.0.0.$it:443" }
        val ring = MasqueSniProbe.ringOf(record("1.1.1.1:443", recent, "masque-h2"))
        // peer + the first four of recent, then the edge.
        assertEquals(MasqueSniProbe.RING_CAP + 1, ring.size)
        assertEquals(MasqueSniProbe.Target("1.1.1.1", 443), ring[0])
        assertEquals(MasqueSniProbe.Target("10.0.0.4", 443), ring[4])
        assertEquals(MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT), ring[5])
    }

    @Test
    fun the_fallback_is_never_dialled_twice() {
        val ring = MasqueSniProbe.ringOf(
            record(
                "${MasqueSniProbe.FALLBACK_EDGE}:${MasqueSniProbe.FALLBACK_PORT}",
                emptyList(),
                "masque-h2",
            ),
        )
        assertEquals(1, ring.size)
        assertEquals(MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT), ring[0])
    }

    @Test
    fun junk_entries_are_dropped_like_the_engines_own_reader_drops_them() {
        // usable_peers parses every entry as a SocketAddr: no port, a nonsense
        // port, a hostname or an empty string never reaches the connect, so the
        // test must not dial them either.
        for (junk in listOf("1.1.1.1", "1.1.1.1:0", "1.1.1.1:70000", "example.com:443", "", "1.1.1.1:abc")) {
            val ring = MasqueSniProbe.ringOf(record(junk, emptyList(), "masque-h2"))
            assertEquals(junk, 1, ring.size)
            assertEquals(
                junk,
                MasqueSniProbe.Target(MasqueSniProbe.FALLBACK_EDGE, MasqueSniProbe.FALLBACK_PORT),
                ring[0],
            )
        }
    }

    @Test
    fun a_bracketed_ipv6_gateway_survives_the_round_trip() {
        val ring = MasqueSniProbe.ringOf(record("[2606:4700::1]:8443", emptyList(), "masque-h2"))
        assertEquals(MasqueSniProbe.Target("2606:4700::1", 8443), ring[0])
        assertEquals("[2606:4700::1]:8443", MasqueSniProbe.peerText(ring[0]))
    }

    // ---- what a verdict means ----------------------------------------------

    private val first = MasqueSniProbe.Target("1.1.1.1", 443)
    private val second = MasqueSniProbe.Target("1.0.0.1", 443)
    private val third = MasqueSniProbe.Target("188.114.96.1", 2053)
    private val ring = listOf(first, second, third)
    private val default = CoreConfig.MASQUE_SNI_DEFAULT

    @Test
    fun a_name_that_answers_on_a_later_gateway_is_healthy() {
        val report = MasqueSniProbe.judge("github.com", ring) { name, target ->
            name == "github.com" && target == second
        }
        assertEquals(MasqueSniProbe.Verdict.HEALTHY, report.verdict)
        assertEquals(second, report.witness)
        assertEquals(2, report.tried)
    }

    @Test
    fun a_name_that_fails_where_the_default_comes_up_is_blocked() {
        val report = MasqueSniProbe.judge("www.cloudflare.com", ring) { name, target ->
            // The name is refused everywhere; the ring itself is alive, and says
            // so with the default name on the last gateway.
            name == default && target == third
        }
        assertEquals(MasqueSniProbe.Verdict.BLOCKED, report.verdict)
        assertEquals(third, report.witness)
        assertEquals(6, report.tried)  // three for the name, three for the control
    }

    @Test
    fun nothing_answering_is_no_gateway_and_not_blocked() {
        val report = MasqueSniProbe.judge("github.com", ring) { _, _ -> false }
        assertEquals(MasqueSniProbe.Verdict.NO_GATEWAY, report.verdict)
        assertNull(report.witness)
        assertEquals(6, report.tried)
    }

    @Test
    fun the_default_name_is_not_tested_twice() {
        // Testing the default against the ring a second time cannot say more
        // than the first pass did, and it doubles the wait.
        val report = MasqueSniProbe.judge(default, ring) { _, _ -> false }
        assertEquals(MasqueSniProbe.Verdict.NO_GATEWAY, report.verdict)
        assertEquals(3, report.tried)
    }

    @Test
    fun a_dead_gateway_before_a_live_one_still_gives_a_verdict() {
        // The 3.4.69 field case: the record's own gateway is dead, the next one
        // answers. A verdict must come from the live one.
        val report = MasqueSniProbe.judge("chatgpt.com", ring) { name, target ->
            name == default && target != first
        }
        assertEquals(MasqueSniProbe.Verdict.HEALTHY, report.verdict)
        assertEquals(second, report.witness)
    }

    @Test
    fun the_log_names_the_gateway_that_answered() {
        val healthy = MasqueSniProbe.detail(
            MasqueSniProbe.Report(MasqueSniProbe.Verdict.HEALTHY, second, 2, 5_000),
        )
        assertTrue(healthy, healthy.startsWith("masque-h2 @ 1.0.0.1:443"))
        val blocked = MasqueSniProbe.detail(
            MasqueSniProbe.Report(MasqueSniProbe.Verdict.BLOCKED, third, 6, 30_000),
        )
        assertTrue(blocked, blocked.contains("chatgpt.com came up on 188.114.96.1:2053"))
        val dead = MasqueSniProbe.detail(
            MasqueSniProbe.Report(MasqueSniProbe.Verdict.NO_GATEWAY, null, 6, 30_000),
        )
        assertTrue(dead, dead.contains("no gateway answered"))
        assertFalse(dead, dead.contains("blocked"))
    }
}
