package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.64: the pure logic of the scan settings, of the saved resolver lists'
 * identity rule, and of the scan session the service keeps.
 */
class ResolverScanTuningTest {

    // ---- Workers: range, default, persistence text -----------------------

    @Test
    fun the_default_is_what_every_scan_used_before_the_setting_existed() {
        assertEquals(50, ResolverScanTuning.DEFAULT_WORKERS)
        assertEquals(1, ResolverScanTuning.MIN_WORKERS)
        assertEquals(50, ResolverScanTuning.MAX_WORKERS)
    }

    @Test
    fun a_value_outside_the_range_is_clamped_not_rejected() {
        assertEquals(1, ResolverScanTuning.clampWorkers(0))
        assertEquals(1, ResolverScanTuning.clampWorkers(-5))
        assertEquals(50, ResolverScanTuning.clampWorkers(51))
        assertEquals(50, ResolverScanTuning.clampWorkers(5000))
        assertEquals(7, ResolverScanTuning.clampWorkers(7))
    }

    @Test
    fun a_stored_value_that_is_not_a_number_is_the_default() {
        assertEquals(50, ResolverScanTuning.parseWorkers(null))
        assertEquals(50, ResolverScanTuning.parseWorkers(""))
        assertEquals(50, ResolverScanTuning.parseWorkers("abc"))
        assertEquals(50, ResolverScanTuning.parseWorkers("1.5"))
        assertEquals(12, ResolverScanTuning.parseWorkers(" 12 "))
    }

    @Test
    fun workers_reach_the_engine_as_its_parallelism_and_slipnet_as_its_phase_one() {
        // The same number both ways: the two probes answer to one setting.
        for (w in listOf(1, 7, 50)) {
            assertEquals(w.toString(), ResolverScanTuning.parallelismFor(w))
            assertEquals(w, ResolverScanTuning.slipnetPhase1For(w))
        }
        assertEquals("1", ResolverScanTuning.parallelismFor(0))
        assertEquals("50", ResolverScanTuning.parallelismFor(99))
    }

    // ---- the scan's own verdict thresholds -------------------------------

    @Test
    fun the_scan_overrides_carry_the_three_thresholds_and_the_workers_value() {
        val overrides = ResolverScanTuning.scanOverrides(12)
        assertEquals("2.5", overrides["MTU_TEST_TIMEOUT_RESOLVERS"])
        assertEquals("40", overrides["MIN_UPLOAD_MTU"])
        assertEquals("300", overrides["MIN_DOWNLOAD_MTU"])
        assertEquals("12", overrides["MTU_TEST_PARALLELISM_RESOLVERS"])
        assertEquals(4, overrides.size)
    }

    @Test
    fun the_overrides_never_touch_retries_maximums_duplication_or_compression() {
        val keys = ResolverScanTuning.scanOverrides(50).keys
        for (untouched in listOf(
            "MTU_TEST_RETRIES_RESOLVERS", "MAX_UPLOAD_MTU", "MAX_DOWNLOAD_MTU",
            "UPLOAD_PACKET_DUPLICATION_COUNT", "DOWNLOAD_PACKET_DUPLICATION_COUNT",
            "UPLOAD_COMPRESSION_TYPE", "DOWNLOAD_COMPRESSION_TYPE",
        )) {
            assertFalse(untouched, untouched in keys)
        }
    }

    @Test
    fun the_scan_block_is_one_toml_line_per_key() {
        assertEquals(
            "MTU_TEST_TIMEOUT_RESOLVERS = 2.5\nMIN_UPLOAD_MTU = 40\nMIN_DOWNLOAD_MTU = 300\n" +
                "MTU_TEST_PARALLELISM_RESOLVERS = 50",
            ResolverScanTuning.scanBlock(50),
        )
        assertEquals(ResolverScanTuning.scanOverrides(3).keys, ResolverScanTuning.scanKeys())
    }
}

/**
 * The session the scan service owns: one object holding what a scan remembers,
 * so a page closing does not lose the position a Resume continues from.
 */
class ResolverScanSessionTest {

    private val list = listOf("8.8.8.8", "1.1.1.1", "9.9.9.9", "4.2.2.2")

    @Test
    fun a_fresh_start_adopts_the_whole_list_and_remembers_nothing() {
        val s = ResolverScanSession()
        s.begin(list)
        assertTrue(s.running)
        assertEquals(4, s.total)
        assertEquals(list, s.remaining())
        assertFalse(s.canResume())
    }

    @Test
    fun a_stopped_scan_keeps_what_it_found_and_offers_resume() {
        val s = ResolverScanSession()
        s.begin(list)
        s.finish(listOf("8.8.8.8:53"), listOf("8.8.8.8:53", "9.9.9.9:53"))
        assertFalse(s.running)
        assertEquals(listOf("8.8.8.8:53"), s.healthy)
        assertEquals(listOf("1.1.1.1", "4.2.2.2"), s.remaining())
        assertTrue(s.canResume())
    }

    @Test
    fun a_resumed_run_adds_to_what_was_kept_without_a_duplicate() {
        val s = ResolverScanSession()
        s.begin(list)
        s.finish(listOf("8.8.8.8:53"), listOf("8.8.8.8:53"))
        s.resume()
        assertTrue(s.running)
        s.finish(listOf("8.8.8.8", "4.2.2.2:53"), listOf("1.1.1.1:53", "9.9.9.9:53", "4.2.2.2:53"))
        assertEquals(listOf("8.8.8.8:53", "4.2.2.2:53"), s.healthy)
        assertTrue(s.remaining().isEmpty())
        assertFalse(s.canResume())
    }

    @Test
    fun the_session_survives_being_handed_over_it_holds_no_page() {
        // The object is plain state: two holders see the same scan.
        val service = ResolverScanSession()
        service.begin(list)
        service.finish(emptyList(), listOf("8.8.8.8:53"))
        val editor = service
        assertTrue(editor.canResume())
        assertEquals(3, editor.remaining().size)
    }

    @Test
    fun clearing_drops_the_position_for_good() {
        val s = ResolverScanSession()
        s.begin(list)
        s.finish(listOf("8.8.8.8:53"), listOf("8.8.8.8:53"))
        s.clear()
        assertTrue(s.list.isEmpty())
        assertTrue(s.healthy.isEmpty())
        assertFalse(s.running)
        assertFalse(s.canResume())
    }

    @Test
    fun the_stop_flag_starts_clear_and_is_reset_by_a_new_run() {
        val s = ResolverScanSession()
        s.begin(list)
        assertFalse(s.stopFlag.get())
        s.stopFlag.set(true)
        s.finish(emptyList(), emptyList())
        s.resume()
        assertFalse("a resumed run must not see the old stop", s.stopFlag.get())
    }

    @Test
    fun mergeReached_never_counts_one_resolver_twice_across_spellings() {
        assertEquals(
            listOf("8.8.8.8:53", "1.1.1.1:53"),
            ResolverScanState.mergeReached(listOf("8.8.8.8:53"), listOf("8.8.8.8", "1.1.1.1:53")),
        )
    }
}

/** The identity rule of a saved list's source string. */
class SavedResolverListsIdentityTest {

    @Test
    fun a_saved_list_is_named_by_its_id_never_by_its_name() {
        val e = SavedResolverLists.Entry("abc123", "کافه", "8.8.8.8\n1.1.1.1")
        assertEquals("saved:abc123", e.source)
        assertTrue(e.source.startsWith(SavedResolverLists.SOURCE_PREFIX))
        // The name is display text and may repeat; two lists may share a name.
        assertEquals("saved:abc123", e.copy(name = "کافه").source)
    }

    @Test
    fun a_built_in_or_custom_source_is_never_a_saved_list() {
        assertFalse(MasterDnsResolvers.SOURCE_7629.startsWith(SavedResolverLists.SOURCE_PREFIX))
        assertFalse(MasterDnsResolvers.SOURCE_4785.startsWith(SavedResolverLists.SOURCE_PREFIX))
        assertFalse(MasterDnsResolvers.SOURCE_CUSTOM.startsWith(SavedResolverLists.SOURCE_PREFIX))
    }

    @Test
    fun the_last_scan_is_one_fixed_entry() {
        assertEquals("last-scan", SavedResolverLists.LAST_SCAN_ID)
        assertEquals("saved:last-scan", SavedResolverLists.Entry(SavedResolverLists.LAST_SCAN_ID, "", "8.8.8.8").source)
    }

    @Test
    fun the_built_in_come_first_and_saved_lists_follow() {
        val saved = listOf(
            SavedResolverLists.Entry("x1", "Home", "8.8.8.8"),
            SavedResolverLists.Entry(SavedResolverLists.LAST_SCAN_ID, "", "1.1.1.1"),
        )
        assertEquals(
            listOf("7629", "4785", "custom", "saved:x1", "saved:last-scan"),
            MasterDnsResolvers.sources(saved),
        )
        assertEquals(listOf("7629", "4785", "custom"), MasterDnsResolvers.sources())
    }

    @Test
    fun a_source_is_known_while_its_list_exists() {
        val saved = listOf(SavedResolverLists.Entry("x1", "Home", "8.8.8.8"))
        assertTrue(MasterDnsResolvers.isKnown("saved:x1", saved))
        assertFalse(MasterDnsResolvers.isKnown("saved:gone", saved))
        assertFalse(MasterDnsResolvers.isKnown("saved:x1", emptyList()))
        // The three built-ins need nothing stored.
        assertTrue(MasterDnsResolvers.isKnown("7629"))
        assertTrue(MasterDnsResolvers.isKnown("4785"))
        assertTrue(MasterDnsResolvers.isKnown("custom"))
    }

    @Test
    fun the_dropdown_shows_a_saved_lists_own_name_and_a_built_ins_translation_key() {
        val saved = listOf(SavedResolverLists.Entry("x1", "Home Wi‑Fi", "8.8.8.8"))
        assertEquals("Home Wi‑Fi", MasterDnsResolvers.label("saved:x1", saved))
        assertEquals("Last scan", MasterDnsResolvers.label("saved:last-scan", listOf(SavedResolverLists.Entry("last-scan", "", "1.1.1.1"))))
        assertEquals("7629 resolvers", MasterDnsResolvers.label("7629", saved))
        assertEquals("Custom", MasterDnsResolvers.labelKey("custom"))
    }

    @Test
    fun a_config_naming_a_deleted_list_reads_as_custom_and_keeps_its_text() {
        assertEquals("custom", MasterDnsResolvers.normalize("saved:gone", "8.8.8.8\n1.1.1.1"))
        assertEquals("custom", MasterDnsResolvers.normalize("saved:gone", "8.8.8.8", emptyList()))
        assertEquals("saved:x1", MasterDnsResolvers.normalize("saved:x1", "", listOf(SavedResolverLists.Entry("x1", "Home", "8.8.8.8"))))
    }

    @Test
    fun a_saved_list_is_not_a_built_in_so_its_text_is_kept_in_the_config() {
        assertFalse(MasterDnsResolvers.isBuiltIn("saved:x1"))
        assertNull(MasterDnsResolvers.hintKey("saved:x1"))
    }
}
