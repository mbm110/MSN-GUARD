package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.5.49 item 29: a mixed clipboard carries every family, links inside a sentence are seen. */
class DnsClipboardMixedFamilyTest {
    private val v2 = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&security=tls#v"
    private val dns = "masterdns://payload-abcdefghijklmnopqrst"
    private val warp = AetherLink.build(AetherLink.Settings())

    @Test fun aMixedClipboardCarriesEveryFamily() {
        val text = listOf(dns, warp, v2).joinToString("\n")
        val targets = DnsClipboardImport.detectAll(text)
        assertTrue("dns missing: $targets", targets.any { it == DnsClipboardImport.Target.Dns })
        assertTrue("warp missing: $targets", targets.any { it is DnsClipboardImport.Target.Settings })
        assertTrue("v2 missing: $targets", targets.any { it is DnsClipboardImport.Target.V2 })
    }

    @Test fun aLinkInsideASentenceIsFound() {
        val text = "grab this: $v2 thanks"
        assertTrue("sentence link not seen", V2Configs.looksLikeLink(text))
        assertEquals(listOf(v2), V2Configs.linksInText(text))
        assertTrue(
            "sentence link not routed: ${DnsClipboardImport.detectAll(text)}",
            DnsClipboardImport.detectAll(text).any { it is DnsClipboardImport.Target.V2 },
        )
    }

    @Test fun anUnreadClipboardHasNoTarget() {
        assertTrue(DnsClipboardImport.detectAll("just some words").isEmpty())
    }
}
