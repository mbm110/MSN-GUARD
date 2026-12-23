package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 15: aether:// support is untouched and proven by running it.
 * The link is parsed into the settings it carried, rebuilt to a link, parsed
 * again to the same settings, and a clipboard carrying it still routes to the
 * settings target (not DNS, not V2).
 */
class V351Item15Test {

    private val link = "aether://engage.cloudflareclient.com:2408?protocol=wg#A"
    private val masque = "aether://?protocol=masque&transport=h2&fragment=1"

    @Test fun aetherParsesRebuildsAndParsesBackToTheSameSettings() {
        val first = AetherLink.parse(link)
        assertTrue("the link must parse: $first", first is AetherLink.Outcome.Ok)
        val s = (first as AetherLink.Outcome.Ok).settings
        assertEquals("engage.cloudflareclient.com", s.gateway)
        val rebuilt = AetherLink.build(s)
        assertTrue("the rebuilt link keeps the scheme", rebuilt.startsWith("aether://"))
        val again = AetherLink.parse(rebuilt)
        assertTrue("the rebuilt link must parse: $again", again is AetherLink.Outcome.Ok)
        assertEquals(s, (again as AetherLink.Outcome.Ok).settings)
    }

    @Test fun aetherMasqueLinkKeepsItsTransportAndFragment() {
        val first = AetherLink.parse(masque)
        assertTrue("the link must parse: $first", first is AetherLink.Outcome.Ok)
        val s = (first as AetherLink.Outcome.Ok).settings
        assertTrue("fragment must be kept", s.fragment)
        val again = AetherLink.parse(AetherLink.build(s))
        assertTrue("the rebuilt link must parse: $again", again is AetherLink.Outcome.Ok)
        assertEquals(s, (again as AetherLink.Outcome.Ok).settings)
    }

    @Test fun aetherSingleLinkIsStillOneLink() {
        assertEquals(link, AetherLink.linkIn(link))
    }

    @Test fun aetherClipboardStillRoutesToSettingsOnly() {
        val targets = DnsClipboardImport.detectAll(link)
        assertEquals(1, targets.size)
        assertTrue(
            "aether:// must route to the settings target: $targets",
            targets.first() is DnsClipboardImport.Target.Settings,
        )
    }

    @Test fun aetherPreviewIsStillBuilt() {
        val s = (AetherLink.parse(link) as AetherLink.Outcome.Ok).settings
        assertNotNull("the preview rows must build", AetherLink.preview(s))
        assertTrue("the preview must have rows", AetherLink.preview(s).isNotEmpty())
    }
}
