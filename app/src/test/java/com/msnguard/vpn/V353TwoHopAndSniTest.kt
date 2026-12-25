package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.53: the aether halves — two hops copied from the reference, the refused
 * server name named as a refusal, and text after a link kept as a note.
 *
 * Reference (V2rayNG/app/src/main/java/com/v2ray/ang):
 *  - AetherOption.kt:27 twoHops includes WG_OVER_MASQUE, :30 distinctHops is
 *    GOOL and MIM only;
 *  - AetherFmt.kt:106-115 a two-hop shape reads outer/inner and drops inner
 *    only when the hops must differ; the authority is read only for one hop;
 *  - AetherFmt.kt:429-435 masqueSniOf refuses a value the core would not take
 *    (normalizeMasqueSni, :412, reports INVALID_MASQUE_SNI), a semicolon is not
 *    a list separator.
 */
class V353TwoHopAndSniTest {

    private fun ok(text: String): AetherLink.Outcome.Ok {
        val out = AetherLink.parse(text)
        assertTrue("expected a readable link: $text -> $out", out is AetherLink.Outcome.Ok)
        return out as AetherLink.Outcome.Ok
    }

    @Test
    fun wgOverMasqueIsTwoHopsAndKeepsItsInnerHopOnTheOutersHost() {
        val parsed = ok(
            "aether://162.159.198.1:443?protocol=wg-over-masque" +
                "&outer=162.159.192.1%3A2408&inner=162.159.192.1%3A894#X"
        )
        val s = parsed.settings
        assertEquals(AetherLink.Method.WIREGUARD_IN_MASQUE, s.method)
        assertEquals("wg-over-masque is two hops, like the reference", 2, s.method.hops)
        assertFalse("it is not a distinctHops shape", s.method.distinctHops)
        assertNull("the link's host is not a gateway for a two-hop shape", s.gateway)
        assertEquals("the outer hop is read", "162.159.192.1:2408", s.outer)
        assertEquals("the inner hop stays on the outer's host", "162.159.192.1:894", s.inner)
        assertFalse("nothing was refused or dropped", parsed.notes.contains(AetherLink.Note.GATEWAY_DROPPED))
    }

    @Test
    fun theTwoHopShapeWritesNoAuthorityAndRoundTripsItsHops() {
        val first = ok(
            "aether://162.159.198.1:443?protocol=wg-over-masque" +
                "&outer=162.159.192.1%3A2408&inner=162.159.192.1%3A894#X"
        ).settings
        val link = AetherLink.build(first)
        assertTrue("no authority for a two-hop shape: $link", link.startsWith("aether://?"))
        assertFalse("the host is not written back: $link", link.contains("162.159.198.1"))
        assertTrue("outer is written: $link", link.contains("outer="))
        assertTrue("inner is written: $link", link.contains("inner="))

        val back = ok(link).settings
        assertEquals(first.outer, back.outer)
        assertEquals(first.inner, back.inner)
        assertNull(back.gateway)
    }

    @Test
    fun goolAndMimStillDropAnInnerHopOnTheOutersHost() {
        for (protocol in listOf("gool", "mim")) {
            val s = ok(
                "aether://?protocol=$protocol&outer=162.159.192.1%3A2408&inner=162.159.192.1%3A894#G"
            ).settings
            assertTrue("$protocol is distinctHops", s.method.distinctHops)
            assertEquals("$protocol keeps its outer", "162.159.192.1:2408", s.outer)
            assertNull("$protocol drops an inner on the same host", s.inner)
        }
    }

    @Test
    fun aSemicolonInMasqueSniIsRefusedAsARefusedNameNotADroppedValue() {
        val parsed = ok(
            "aether://162.159.198.1:443?protocol=masque&masque_sni_mode=manual" +
                "&masque_sni=a.example.com;b.example.com#X"
        )
        assertNull("the whole value is refused, never cut at the semicolon", parsed.settings.sni)
        assertTrue("said as a refusal: ${parsed.notes}", parsed.notes.contains(AetherLink.Note.SNI_REFUSED))
        assertFalse("not as a dropped value: ${parsed.notes}", parsed.notes.contains(AetherLink.Note.VALUE_DROPPED))
    }

    @Test
    fun aCommaListOfNamesIsStillAccepted() {
        val parsed = ok(
            "aether://162.159.198.1:443?protocol=masque&masque_sni_mode=list" +
                "&masque_sni=a.example.com,b.example.com#X"
        )
        assertEquals("a.example.com,b.example.com", parsed.settings.sni)
        assertFalse(parsed.notes.contains(AetherLink.Note.SNI_REFUSED))
    }

    @Test
    fun textAfterTheLinkIsANoteAndTheLinkStillParses() {
        val parsed = ok("aether://162.159.198.1:443?protocol=wg#X\nthis part is a note, not the link")
        assertEquals("162.159.198.1:443", parsed.settings.gateway)
        assertTrue("trailing text is said: ${parsed.notes}", parsed.notes.contains(AetherLink.Note.TEXT_AFTER_LINK))
    }

    @Test
    fun aLinkAloneCarriesNoTrailingNote() {
        val parsed = ok("aether://162.159.198.1:443?protocol=wg#X")
        assertFalse(parsed.notes.contains(AetherLink.Note.TEXT_AFTER_LINK))
    }

    @Test
    fun aRefusedNameIsNoServerNameWhileAGoodOneIs() {
        assertNotNull(AetherLink.sniOf("a.example.com"))
        assertNull("a semicolon is not a list separator", AetherLink.sniOf("a.example.com;b.example.com"))
        assertEquals("auto", AetherLink.sniOf("auto"))
    }
}
