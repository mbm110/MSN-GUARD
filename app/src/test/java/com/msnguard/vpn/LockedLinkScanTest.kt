package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.58: the scanner has to see a locked-profile link.
 *
 * `decodeShareLink` always understood the locked scheme; `importSchemes` never
 * listed it, so neither a pasted blob nor a downloaded sheet could ever reach
 * that decoder. These tests are about the scanner only — the payloads here are
 * filler, and the scheme comes from the constant rather than a literal, so no
 * test file spells a link out.
 */
class LockedLinkScanTest {

    /** A plausible-length locked link; the bytes do not have to decode. */
    private fun locked(payload: Char = 'Q'): String =
        MsnLockLink.SCHEME + payload.toString().repeat(96)

    private val plain = "masterdns://" + "Zm9vYmFy".repeat(12)

    @Test
    fun two_locked_links_on_separate_entries_both_arrive() {
        val text = "first entry\n\n" + locked('A') + "\n\nsecond entry\n\n" + locked('B')
        assertEquals(2, MasterDnsConfigs.extractShareLinks(text).size)
    }

    @Test
    fun mixed_schemes_all_arrive_in_order() {
        val text = locked('C') + "\n\n" + plain + "\n\n" + locked('D')
        val links = MasterDnsConfigs.extractShareLinks(text)
        assertEquals(3, links.size)
        assertTrue(links[0].startsWith(MsnLockLink.SCHEME))
        assertTrue(links[1].startsWith("masterdns://"))
        assertTrue(links[2].startsWith(MsnLockLink.SCHEME))
    }

    @Test
    fun the_scheme_is_in_the_scanner() {
        // Would be empty before 3.4.58 even though the decoder handled it.
        assertEquals(1, MasterDnsConfigs.extractShareLinks("x " + locked()).size)
    }

    @Test
    fun a_locked_link_glued_to_a_word_is_not_a_link() {
        assertEquals(0, MasterDnsConfigs.extractShareLinks("word" + locked()).size)
    }
}
