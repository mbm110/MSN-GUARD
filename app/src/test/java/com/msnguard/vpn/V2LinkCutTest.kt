package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * 3.5.54 bug 2, JVM half: a comma or semicolon inside a V2 link's own value
 * must not cut the link, and the value must reach the parser whole.
 *
 * RED on 087e576: V2Configs.isLinkBreak breaks at ',' and ';' everywhere, so
 * linksInText returns the link cut before the separator and every parameter
 * after it is lost before parseLine even sees the link.
 *
 * Reference: PattNG AngConfigManager.parseBatchConfig reads one line at a time
 * and hands the whole line to the parser (handler/AngConfigManager.kt:253-262).
 */
class V2LinkCutTest {

    private fun staysWhole(link: String) {
        assertEquals("the link must stay whole: $link", listOf(link), V2Configs.linksInText(link))
    }

    @Test fun aCommaInAlpnKeepsTheLinkAndItsValue() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?type=ws&security=tls&alpn=h2,http/1.1#a"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals(ShardType.VLESS, profile!!.configType)
        assertEquals("h2,http/1.1", profile.alpn)
        assertEquals("tls", profile.security)
    }

    @Test fun aCommaInMportKeepsTheLinkAndItsValue() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&mport=443,5000-6000#b"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals(ShardType.HYSTERIA2, profile!!.configType)
        assertEquals("443,5000-6000", profile.portHopping)
    }

    @Test fun aCommaInReservedKeepsTheLinkAndItsValue() {
        val link = "wireguard://PRIV@192.0.2.1:2408?publickey=PUB&reserved=1,2,3#c"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals(ShardType.WIREGUARD, profile!!.configType)
        assertEquals("1,2,3", profile.reserved)
    }

    @Test fun aCommaInAddressKeepsTheLinkAndItsValue() {
        val link = "wireguard://PRIV@192.0.2.1:2408?publickey=PUB&address=10.0.0.2/32,fd00::2/128#d"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals("10.0.0.2/32,fd00::2/128", profile!!.localAddress)
    }

    @Test fun aCommaInDnsKeepsTheLinkAndItsValue() {
        val link = "wireguard://PRIV@192.0.2.1:2408?publickey=PUB&dns=1.1.1.1,8.8.8.8#e"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals("1.1.1.1,8.8.8.8", profile!!.remoteDNS)
    }

    @Test fun aSemicolonInPluginKeepsTheLinkAndItsValue() {
        val link = "ss://YWVzLTI1Ni1nY206cGFzcw==@192.0.2.1:8388?plugin=obfs-local;obfs=http#f"
        staysWhole(link)
        val profile = V2Configs.parseLine(link)
        assertNotNull("the link must still parse", profile)
        assertEquals(ShardType.SHADOWSOCKS, profile!!.configType)
        assertEquals("obfs-local;obfs=http", profile.ssPlugin)
    }

    @Test fun twoLinksGluedBySeparatorAreStillTwo() {
        val a = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?type=ws&security=tls#a"
        val b = "trojan://pw@192.0.2.2:443?type=tcp&security=tls#b"
        assertEquals(listOf(a, b), V2Configs.linksInText(a + ";" + b))
    }
}
