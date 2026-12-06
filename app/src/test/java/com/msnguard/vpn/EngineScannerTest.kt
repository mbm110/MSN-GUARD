package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.61: the parts of this release that are pure logic.
 *
 * The scan's contract is parsed from the engine's own output lines, so it is
 * pinned here instead of being discovered on a phone; and the locked-page Save
 * relies on `copy()` carrying every field it does not name, which is exactly the
 * property that keeps a hidden identity hidden.
 */
class EngineScannerTest {

    @Test
    fun a_valid_resolver_line_names_its_endpoint() {
        val line = EngineScanner.parseLine("WD_SCAN event=valid resolver=8.8.8.8:53")
        assertEquals(EngineScanner.ScanLine.Kind.VALID, line.kind)
        assertEquals("8.8.8.8:53", line.resolver)
    }

    @Test
    fun a_rejected_resolver_line_is_not_counted_as_healthy() {
        val line = EngineScanner.parseLine("WD_SCAN event=rejected resolver=9.9.9.9:53")
        assertEquals(EngineScanner.ScanLine.Kind.REJECTED, line.kind)
        assertEquals("9.9.9.9:53", line.resolver)
    }

    @Test
    fun the_complete_line_carries_the_totals_the_app_reports() {
        val line = EngineScanner.parseLine("WD_SCAN event=complete total=7629 valid=41 rejected=7588")
        assertEquals(EngineScanner.ScanLine.Kind.COMPLETE, line.kind)
        assertEquals(7629, line.total)
        assertEquals(41, line.valid)
        assertEquals(7588, line.rejected)
    }

    @Test
    fun colour_markup_around_the_machine_line_is_ignored() {
        // The engine wraps human lines in ANSI; a machine line that ever picks
        // some up must still parse.
        val line = EngineScanner.parseLine("\u001B[36mWD_SCAN event=valid resolver=1.1.1.1:53\u001B[0m")
        assertEquals(EngineScanner.ScanLine.Kind.VALID, line.kind)
        assertEquals("1.1.1.1:53", line.resolver)
    }

    @Test
    fun ordinary_engine_chatter_is_other() {
        for (raw in listOf(
            "",
            "Starting engine: StormDNS",
            "WD_SCAN",
            "WD_SCAN event=unknown resolver=x",
        )) {
            assertEquals(EngineScanner.ScanLine.Kind.OTHER, EngineScanner.parseLine(raw).kind)
        }
    }

    @Test
    fun the_total_counts_resolver_lines_only() {
        val text = """
            # a comment
            8.8.8.8:53
            1.1.1.1

              9.9.9.9:53
        """.trimIndent()
        assertEquals(3, EngineScanner.resolverCount(text))
        assertEquals(0, EngineScanner.resolverCount(""))
        assertEquals(0, EngineScanner.resolverCount("# only a comment\n\n"))
    }

    @Test
    fun a_locked_save_changes_only_what_the_page_may_change() {
        val original = MasterDnsConfigs.Config(
            id = "abc",
            remark = "my profile",
            domain = "v.example.com",
            method = 2,
            resolvers = "8.8.8.8:53",
            advanced = "OLD = 1",
            fastMode = false,
            engine = MasterDnsConfigs.ENGINE_STORM,
            isLocked = true,
            lockPasswordHash = "salt:hash",
            expirationDate = 1_800_000_000_000L,
            allowSharing = false,
            boundDeviceId = "0123456789abcdef",
            resolversHidden = true,
        )
        val saved = original.copy(
            fastMode = true,
            advanced = MasterDnsEngine.filterReserved("NEW = 2"),
            resolvers = original.resolvers,
            resolverSource = original.resolverSource,
            resolversHidden = true,
        )
        // Identity: never written by a locked page.
        assertEquals(original.remark, saved.remark)
        assertEquals(original.domain, saved.domain)
        assertEquals(original.method, saved.method)
        assertEquals(original.engine, saved.engine)
        assertEquals(original.id, saved.id)
        // The lock itself: unchanged in every part.
        assertTrue(saved.isLocked)
        assertEquals(original.lockPasswordHash, saved.lockPasswordHash)
        assertEquals(original.expirationDate, saved.expirationDate)
        assertEquals(original.boundDeviceId, saved.boundDeviceId)
        assertFalse(saved.allowSharing)
        // What the page may change.
        assertTrue(saved.fastMode)
        assertEquals("NEW = 2", saved.advanced)
        assertEquals("8.8.8.8:53", saved.resolvers)
    }

    @Test
    fun the_upstream_ports_are_the_engines_own() {
        // The scan runs the engine binary against the same TOML the session
        // uses, so these are the numbers that must not drift.
        assertEquals(18000, MasterDnsEngine.PORT)
    }
}
