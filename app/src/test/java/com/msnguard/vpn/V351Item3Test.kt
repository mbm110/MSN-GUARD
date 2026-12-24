package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 3 — the clipboard takes every family:
 *   - pmd:// and PingNG-MasterDNS:// are in the import search list;
 *   - several settings links on one line all come out;
 *   - a base64 subscription body on the clipboard reaches the import;
 *   - the not-recognised message names the real schemes.
 */
class V351Item3Test {

    private fun b64(s: String): String =
        java.util.Base64.getEncoder().encodeToString(s.toByteArray())

    @Test fun pmdIsInTheImportSearchList() {
        val link = "pmd://2/" + b64("setting")
        val found = MasterDnsConfigs.extractShareLinks(link)
        assertTrue("pmd:// must be found by extractShareLinks: $found", found.isNotEmpty())
        assertTrue("pmd:// clipboard must route to the DNS import",
            DnsClipboardImport.detectAll(link).any { it is DnsClipboardImport.Target.Dns })
    }

    @Test fun pingNgMasterDnsIsInTheImportSearchList() {
        val link = "PingNG-MasterDNS://" + b64("setting")
        val found = MasterDnsConfigs.extractShareLinks(link)
        assertTrue("PingNG-MasterDNS:// must be found: $found", found.isNotEmpty())
        assertTrue("PingNG-MasterDNS:// clipboard must route to the DNS import",
            DnsClipboardImport.detectAll(link).any { it is DnsClipboardImport.Target.Dns })
    }

    @Test fun twoSettingsLinksOnOneLineBothComeOut() {
        val a = "aether://gw1.example?k=1#a"
        val b = "aether://gw2.example?k=2#b"
        val settings = DnsClipboardImport.detectAll("$a $b").filterIsInstance<DnsClipboardImport.Target.Settings>()
        assertEquals("both settings links on one line must come out: $settings", 2, settings.size)
        assertEquals(setOf(a, b), settings.map { it.link }.toSet())
        assertNotNull(AetherLink.parse(a))
    }

    @Test fun base64SubscriptionBodyOnClipboardReachesImport() {
        val body = b64(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls&sni=a.example#a\n" +
                "vless://11111111-2222-3333-4444-555555555555@192.0.2.2:443?type=ws&security=tls&sni=b.example#b"
        )
        val targets = DnsClipboardImport.detectAll(body)
        assertTrue("a base64 subscription body must route to the V2 import: $targets",
            targets.any { it is DnsClipboardImport.Target.V2 })
    }

    @Test fun notRecognisedMessageNamesTheRealSchemes() {
        val main = java.io.File("src/main/java/com/msnguard/vpn/MainActivity.kt").let { f ->
            if (f.exists()) f.readText()
            else java.io.File("app/src/main/java/com/msnguard/vpn/MainActivity.kt").readText()
        }
        val msg = main.lines().firstOrNull { it.contains("Clipboard has no link this app reads") }
            ?: throw AssertionError("the not-recognised message is gone")
        // 3.5.51 piece-two item 3: the names come from one list (all parsers'
        // schemes), not hand-typed on this line; the list itself must carry them.
        assertTrue("the message must use the single scheme list: $msg",
            msg.contains("DnsClipboardImport.allSchemesText()"))
        val text = DnsClipboardImport.allSchemesText().lowercase()
        for (s in listOf("pmd://", "pingng-masterdns://", "aether://", "vless://", "hysteria2://", "masque://")) {
            assertTrue("the list must name $s: $text", text.contains(s))
        }
    }
}
