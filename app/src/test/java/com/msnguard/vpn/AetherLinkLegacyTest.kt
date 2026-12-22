package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.49 item 30: legacy aether:// links keep parsing, and a parsed link
 * builds back to the same settings. Runs the real AetherLink on the JVM.
 */
class AetherLinkLegacyTest {

    private fun ok(link: String): AetherLink.Settings {
        val out = AetherLink.parse(link)
        assertTrue("must parse: $link -> $out", out is AetherLink.Outcome.Ok)
        return (out as AetherLink.Outcome.Ok).settings
    }

    @Test fun legacyMasqueLinkParsesAndBuildsBackToTheSameSettings() {
        val first = ok("aether://?protocol=masque&transport=h2&fragment=1")
        val again = ok(AetherLink.build(first))
        assertEquals(first, again)
    }

    @Test fun legacyWgLinkWithAGatewayParses() {
        val s = ok("aether://engage.cloudflareclient.com:2408?protocol=wg#X")
        assertEquals(AetherLink.build(s), AetherLink.build(ok(AetherLink.build(s))))
    }

    @Test fun legacyGoolLinkWithAnOuterKeyParses() {
        val s = ok("aether://?protocol=gool&outer=162.159.192.1%3A2408")
        assertEquals(s, ok(AetherLink.build(s)))
    }
}
