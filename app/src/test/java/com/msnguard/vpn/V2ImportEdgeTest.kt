package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 items 11, 12 and 17 — import edges: keyless WireGuard/MASQUE, an
 * invalid port-hop range, the duplicate identity of SOCKS and the Shadowsocks
 * plugin, and the clipboard shapes (two links on one line, a link in
 * parentheses or quotes, several settings links, a subscription body, and the
 * not-recognised message naming every real scheme).
 */
class V2ImportEdgeTest {

    // ---- item 11 ----

    @Test fun wireguardWithoutAPrivateKeyIsNotImported() {
        val link = "wireguard://@192.0.2.1:51820?publickey=cHVibGljLWtleQ%3D%3D&address=10.0.0.2%2F32#wg-nopriv"
        assertNull("a WireGuard link without its private key must not import", V2Configs.parseLine(link))
    }

    @Test fun wireguardWithoutAPublicKeyIsNotImported() {
        val link = "wireguard://cHJpdmF0ZS1rZXk=@192.0.2.1:51820?address=10.0.0.2%2F32#wg-nopub"
        assertNull("a WireGuard link without its public key must not import", V2Configs.parseLine(link))
    }

    @Test fun masqueWithoutAPrivateKeyIsNotImported() {
        val link = "masque://@192.0.2.1:443?publickey=cHVibGljLWtleQ%3D%3D&address=10.0.0.2%2F32&dns=1.1.1.1#mq-nopriv"
        assertNull("a MASQUE link without its private key must not import", V2Configs.parseLine(link))
    }

    @Test fun masqueWithoutAPublicKeyIsNotImported() {
        val link = "masque://cHJpdmF0ZS1rZXk=@192.0.2.1:443?address=10.0.0.2%2F32&dns=1.1.1.1#mq-nopub"
        assertNull("a MASQUE link without its public key must not import", V2Configs.parseLine(link))
    }

    @Test fun aPortHopPortOverTheRangeIsRefusedWithItsName() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&mport=70000#hop-big"
        val raw = com.msnguard.vpn.shard.Hysteria2Fmt.parse(link)
        assertNotNull("the link itself parses", raw)
        val why = V2Configs.inputProblem(raw!!)
        assertNotNull("an out-of-range hop port must be refused in words", why)
        assertTrue("the refusal must name the port: $why", why!!.second.contains("70000"))
        assertNull("it must not be imported", V2Configs.parseLine(link))
    }

    @Test fun aReversedPortHopRangeIsRefusedWithItsName() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&mport=9000-1000#hop-rev"
        val raw = com.msnguard.vpn.shard.Hysteria2Fmt.parse(link)
        assertNotNull(raw)
        val why = V2Configs.inputProblem(raw!!)
        assertNotNull("a reversed hop range must be refused in words", why)
        assertTrue("the refusal must name the range: $why", why!!.second.contains("9000-1000"))
    }

    @Test fun aGoodPortHopRangeStillImports() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&mport=20000-20010#hop-ok"
        assertNotNull("a sound hop range must still import", V2Configs.parseLine(link))
    }

    // ---- item 12 ----

    @Test fun socks4AndSocks5WithTheSameRestAreNotOneIdentity() {
        val v5 = V2Configs.parseLine("socks://dXNlcjpwYXNz@192.0.2.1:1080#s5")
        val v4 = V2Configs.parseLine("socks4://dXNlcjpwYXNz@192.0.2.1:1080#s4")
        assertNotNull(v5)
        assertNotNull(v4)
        assertNotEquals(
            "a SOCKS4 and a SOCKS5 link are different settings, not a duplicate",
            V2Configs.key(v5!!),
            V2Configs.key(v4!!),
        )
    }

    @Test fun theSameSocksVersionIsStillADuplicate() {
        val a = V2Configs.parseLine("socks://dXNlcjpwYXNz@192.0.2.1:1080#one")
        val b = V2Configs.parseLine("socks://dXNlcjpwYXNz@192.0.2.1:1080#two")
        assertNotNull(a)
        assertNotNull(b)
        assertEquals("the same SOCKS settings under another name are the same identity", V2Configs.key(a!!), V2Configs.key(b!!))
    }

    @Test fun aShadowsocksPluginIsPartOfTheIdentity() {
        val plain = V2Configs.parseLine("ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.1:8388#ss-plain")
        val plugin = V2Configs.parseLine(
            "ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.1:8388?plugin=obfs-local%3Bobfs%3Dhttp#ss-plugin",
        )
        assertNotNull(plain)
        assertNotNull(plugin)
        assertNotEquals(
            "a Shadowsocks link with a plugin is not the same settings as one without",
            V2Configs.key(plain!!),
            V2Configs.key(plugin!!),
        )
    }

    // ---- item 17 ----

    @Test fun twoLinksOnOneLineAreBothTaken() {
        val text = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a " +
            "hysteria2://pw@192.0.2.2:443?security=tls#b"
        val got = V2Configs.linksInText(text)
        assertEquals("both links on the line must be taken: $got", 2, got.size)
    }

    @Test fun aLinkInsideParenthesesIsTakenWithoutTheParen() {
        val text = "config: (vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a)"
        val got = V2Configs.linksInText(text)
        assertEquals("the link in parentheses must be taken: $got", 1, got.size)
        assertEquals(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a",
            got[0],
        )
    }

    @Test fun aLinkInsideQuotesIsTakenWithoutTheQuote() {
        val text = "\"vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a\""
        val got = V2Configs.linksInText(text)
        assertEquals("the quoted link must be taken: $got", 1, got.size)
        assertFalse("no quote may stay on the link: ${got[0]}", got[0].endsWith("\""))
    }

    @Test fun severalSettingsLinksOnOneLineAreAllTaken() {
        val text = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a," +
            "trojan://pw@192.0.2.2:443?type=tcp&security=tls#b;hysteria2://pw@192.0.2.3:443?security=tls#c"
        val got = V2Configs.linksInText(text)
        assertEquals("three settings links on one line must all be taken: $got", 3, got.size)
    }

    @Test fun aSubscriptionBodyIsReadLineByLine() {
        val body = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a\n" +
            "trojan://pw@192.0.2.2:443?type=tcp&security=tls#b\n"
        val got = V2Configs.linksInText(body)
        assertEquals("both lines of the body must be taken: $got", 2, got.size)
    }

    @Test fun theUnknownLinkMessageNamesEveryRealScheme() {
        val schemes = V2Configs.recognisedSchemes()
        for (s in listOf("vless://", "vmess://", "trojan://", "ss://", "socks://", "hysteria2://",
            "wireguard://", "masque://", "pmd://", "PingNG-MasterDNS://", "aether://")) {
            assertTrue("the list must name $s: $schemes", schemes.contains(s))
        }
        val text = V2Configs.recognisedSchemesText()
        for (s in listOf("vless://", "pmd://", "PingNG-MasterDNS://", "aether://")) {
            assertTrue("the message must name $s: $text", text.contains(s))
        }
    }
}
