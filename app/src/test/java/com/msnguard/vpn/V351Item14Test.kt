package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 14: the pinned path is run for real on the JVM — the link the
 * session was pinned to is the link a reconnect starts, an edit to the card or
 * a later selection does not move it, and the pinned link builds an outbound
 * through the real parser + builder. The live tunnel and the WARP attach need
 * the pinned core and are named as not run in the delivery report.
 */
class V351Item14Test {

    private val pinnedLink =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?type=ws&security=tls&sni=a.example&path=%2Fws#start"

    @Test fun aReconnectStartsThePinnedLinkNotTheEditedCard() {
        val pinned = V2Session.key("v7", pinnedLink)
        val edited = "vless://11111111-2222-3333-4444-555555555555@198.51.100.9:443?type=ws&security=tls&sni=b.example#edited"
        assertEquals(pinnedLink, V2Session.reconnectLink(pinned, edited))
        // Ownership is the card id, so editing the card does not drop the bar.
        assertTrue(V2Session.owns(pinned, "v7", edited))
        assertFalse(V2Session.owns(pinned, "v8", edited))
    }

    @Test fun thePinnedLinkSurvivesIntoARealOutbound() {
        val pinned = V2Session.key("v7", pinnedLink)
        val link = V2Session.reconnectLink(
            pinned,
            "vless://22222222-3333-4444-5555-666666666666@198.51.100.9:443?type=ws&security=tls#edited",
        )
        assertNotNull(link)
        val profile = V2Configs.parseLine(link!!)
        assertNotNull("the pinned link must parse", profile)
        assertEquals(null, V2Configs.refusal(profile!!))
        val out = ShardOutboundBuilder.outbound(profile, "proxy").toString()
        assertTrue("the outbound must carry the pinned server: $out", out.contains("192.0.2.1"))
        assertTrue("the outbound must carry the pinned path: $out", out.contains("/ws"))
        assertEquals("the pinned link is a legal start", null, V2Configs.inputProblem(profile))
    }

    @Test fun aFreshStartWithNoPinReadsTheSelection() {
        assertEquals(pinnedLink, V2Session.reconnectLink(null, pinnedLink))
        assertEquals(pinnedLink, V2Session.reconnectLink("  ", pinnedLink))
        assertEquals(null, V2Session.reconnectLink(null, "  "))
    }

    @Test fun aCancelledPinnedSessionIsStillTheSameStartLink() {
        // Cancel clears the running session key, not the pinned link: the next
        // reconnect reads the same link the session began with.
        val pinned = V2Session.key("v7", pinnedLink)
        val afterCancel: String? = null
        assertEquals(pinnedLink, V2Session.reconnectLink(pinned, afterCancel))
    }

    @Test fun aPinnedLinkThatIsRefusedSaysWhyInWords() {
        val bad = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls&flow=xtls-rprx-magic#bad"
        val profile = V2Configs.parseLine(bad)
        assertNotNull(profile)
        val why = V2Configs.refusal(profile!!)
        assertNotNull("a value the core cannot carry must be refused in words", why)
        assertTrue("the reason names the value: $why", why!!.contains("flow") || why.contains("xtls-rprx-magic"))
    }
}
