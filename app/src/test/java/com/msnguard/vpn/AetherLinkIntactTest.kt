package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 20: the aether:// link stays untouched by any V2Ray-family
 * change — it parses, keeps its settings, builds back to the same link and
 * keeps an unknown key as an extra instead of dropping it. Runs the real
 * AetherLink on the JVM (a healthy item: green before and after this round).
 */
class AetherLinkIntactTest {

    private fun ok(link: String): AetherLink.Settings {
        val out = AetherLink.parse(link)
        assertTrue("must parse: $link -> $out", out is AetherLink.Outcome.Ok)
        return (out as AetherLink.Outcome.Ok).settings
    }

    @Test fun aRichAetherLinkRoundTripsToTheSameLink() {
        val link = "aether://engage.cloudflareclient.com:2408?protocol=masque&transport=h3" +
            "&ip=v6&scan=balanced&noize=on&sni=www.example.com&fragment=1&fragment_size=100" +
            "&dns=1.1.1.1&outer=162.159.192.1%3A2408&psiphon=1"
        val once = ok(link)
        val built = AetherLink.build(once)
        val twice = ok(built)
        assertEquals("the built link must read back to the same settings", AetherLink.build(once), AetherLink.build(twice))
    }

    @Test fun anUnknownAetherKeyIsKeptNotDropped() {
        val s = ok("aether://engage.cloudflareclient.com:2408?protocol=masque&future_key=keep%20me")
        assertTrue("an unknown key must be carried as an extra", s.extras.containsKey("future_key"))
        val again = ok(AetherLink.build(s))
        assertTrue("the extra must survive a rebuild", again.extras.containsKey("future_key"))
    }

    @Test fun theAetherLinkInASentenceIsPickedAsAWholeLine() {
        val text = "header line\naether://engage.cloudflareclient.com:2408?protocol=masque&ip=v4\ntrailer"
        val found = AetherLink.linkIn(text)
        assertNotNull(found)
        assertEquals("aether://engage.cloudflareclient.com:2408?protocol=masque&ip=v4", found)
    }

    @Test fun theAetherSchemeIsNotTakenAsAV2FamilyLink() {
        val aether = "aether://engage.cloudflareclient.com:2408?protocol=masque&ip=v4"
        assertFalse("aether:// must stay outside the V2Ray-family list", V2Configs.linksInText(aether).isNotEmpty())
        assertNull(V2Configs.schemeOf(aether))
    }
}
