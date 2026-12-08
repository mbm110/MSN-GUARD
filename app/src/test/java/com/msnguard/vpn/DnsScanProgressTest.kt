package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

/**
 * 3.4.71: the resolver-scan numbers a DNS connect shows while it is still
 * scanning, and the single line both the DNS bar and the MAIN screen print.
 *
 * The engine's real lines are pinned here character for character, taken from
 * the shipped binaries (`strings libstormdns.so`):
 *
 *   ` Accepted (16/7629): <cyan>…</cyan> via <cyan>…</cyan> | upload=<cyan>64</cyan>
 *    | download=<cyan>64</cyan> | totals: valid=<green>8</green>, rejected=<red>2101</red>`
 *   ` Rejected (2102/7629): … | reason=<yellow>SESSION_INIT</yellow> | totals: …`
 *   `WD_SCAN event=complete total=7629 valid=41 rejected=7588`
 *   `WD_PROGRESS phase=scan percent=12`
 *
 * The last one carries no counts at all, which is why a percent-only line must
 * leave the state alone: the row has to stay `Connecting…` rather than print a
 * number nobody measured.
 */
class DnsScanProgressTest {

    private val accepted =
        " Accepted (16/7629): <cyan>5.9.1.2</cyan> via <cyan>STORM</cyan> | " +
            "upload=<cyan>64</cyan> | download=<cyan>64</cyan> | " +
            "totals: valid=<green>8</green>, rejected=<red>2101</red></green><red>"

    private val acceptedAnsi = "\u001B[32m" + accepted + "\u001B[0m"

    private val rejected =
        " Rejected (2102/7629): <cyan>1.2.3.4</cyan> via <cyan>STORM</cyan> | " +
            "reason=<yellow>SESSION_INIT</yellow> | " +
            "totals: valid=<green>8</green>, rejected=<red>2102</red></red><red>"

    private val complete = "WD_SCAN event=complete total=7629 valid=41 rejected=7588"

    @Before
    fun clear() {
        DnsScanProgress.reset()
    }

    @Test
    fun an_accepted_line_carries_all_three_numbers() {
        DnsScanProgress.offer(accepted)
        val s = DnsScanProgress.current()
        assertEquals(16, s?.done)
        assertEquals(7629, s?.total)
        assertEquals(8, s?.healthy)
    }

    @Test
    fun colour_codes_and_tags_do_not_hide_the_numbers() {
        DnsScanProgress.offer(acceptedAnsi)
        assertEquals(DnsScanProgress.State(16, 7629, 8), DnsScanProgress.current())
    }

    @Test
    fun a_rejected_line_moves_done_forward() {
        DnsScanProgress.offer(accepted)
        DnsScanProgress.offer(rejected)
        assertEquals(DnsScanProgress.State(2102, 7629, 8), DnsScanProgress.current())
    }

    @Test
    fun the_complete_line_settles_done_at_total() {
        DnsScanProgress.offer(accepted)
        DnsScanProgress.offer(complete)
        assertEquals(DnsScanProgress.State(7629, 7629, 41), DnsScanProgress.current())
    }

    @Test
    fun the_prompt_shape_is_read_too() {
        // The same three facts under the `WD_PROGRESS … completed= total= valid=`
        // spelling; the parser accepts it so a newer engine that prints this
        // shape needs no client change.
        DnsScanProgress.offer("WD_PROGRESS completed=16 total=7629 valid=8")
        assertEquals(DnsScanProgress.State(16, 7629, 8), DnsScanProgress.current())
    }

    @Test
    fun a_percent_only_line_does_not_invent_numbers() {
        DnsScanProgress.offer("WD_PROGRESS phase=scan percent=12")
        assertNull(DnsScanProgress.current())
    }

    @Test
    fun a_percent_line_never_overwrites_measured_numbers() {
        DnsScanProgress.offer(accepted)
        DnsScanProgress.offer("WD_PROGRESS phase=mtu percent=87")
        assertEquals(DnsScanProgress.State(16, 7629, 8), DnsScanProgress.current())
    }

    @Test
    fun unrelated_engine_noise_is_ignored() {
        DnsScanProgress.offer("MasterDNS: starting session for chatgpt.com")
        DnsScanProgress.offer(" <green>DNS Server 5.9.1.2</green>")
        assertNull(DnsScanProgress.current())
    }

    @Test
    fun an_impossible_count_is_refused() {
        DnsScanProgress.offer(
            " Accepted (9999/7629): <cyan>5.9.1.2</cyan> via <cyan>STORM</cyan> | " +
                "totals: valid=<green>8</green>, rejected=<red>1</red>",
        )
        assertNull(DnsScanProgress.current())
    }

    @Test
    fun reset_clears_the_state() {
        DnsScanProgress.offer(accepted)
        DnsScanProgress.reset()
        assertNull(DnsScanProgress.current())
    }

    @Test
    fun the_line_is_the_one_the_prompt_asks_for() {
        DnsScanProgress.offer(accepted)
        assertEquals(
            "Connecting… · Scanning resolvers 16 / 7629 · 8 healthy",
            DnsScanProgress.line("Connecting…", "Scanning resolvers %s / %s · %s healthy"),
        )
    }

    @Test
    fun with_no_numbers_there_is_no_line() {
        assertNull(DnsScanProgress.line("Connecting…", "Scanning resolvers %s / %s · %s healthy"))
    }
}
