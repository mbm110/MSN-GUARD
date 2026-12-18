package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardImport
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardUtils
import com.msnguard.vpn.shard.toShardNode
import com.msnguard.vpn.shard.toShardProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Real subscription links, through parsing, the pool adapter, and core JSON. */
class ShardIpv6Test {
    private val uuid = "11111111-2222-3333-4444-555555555555"

    private fun checkOutbound(link: String, address: String, port: Int = 443) {
        val batch = ShardImport.parseBatchCounted(link)
        assertEquals(link, 1, batch.counts.parsed)
        val profile = batch.profiles.single()
        assertEquals(address, profile.server)
        val node = profile.toShardNode()
        assertEquals(address, node.address)
        // Exercise the real subscription pool boundary too, not only its adapter.
        val (pool, counts) = ShardConfigs.parseCounted(link)
        assertEquals(1, counts.parsed)
        assertEquals(address, pool.single().address)
        val out = ShardOutboundBuilder.outbound(pool.single().toShardProfile(), "ipv6")
        val settings = out.getJSONObject("settings")
        assertEquals(address, settings.getString("address"))
        assertEquals(port, settings.getInt("port"))
        assertFalse(settings.getString("address").contains("["))
        assertFalse(settings.getString("address").contains("]"))
    }

    @Test
    fun bracketedIpv6LinksReachCoreWithoutUrlBrackets() {
        val address = "2001:db8::1"
        val auth = ShardUtils.encode("aes-128-gcm:secret", removePadding = true)
        listOf(
            "vless://$uuid@[$address]:443?security=tls&sni=edge.example&type=ws&path=%2Fws#v6",
            "trojan://secret@[$address]:443?security=tls&sni=edge.example#v6",
            "ss://$auth@[$address]:443#v6",
            "ss://" + ShardUtils.encode("aes-128-gcm:secret@[$address]:443") + "#legacy-v6",
            "hysteria2://secret@[$address]:443/?sni=edge.example#v6",
            "hy2://secret@[$address]:443,5000-6000/?sni=edge.example#v6",
        ).forEach { checkOutbound(it, address) }
    }

    @Test
    fun vlessWithoutOptionalQueryDoesNotDropIpv6Node() {
        checkOutbound("vless://$uuid@[2001:db8::1]:443#v6", "2001:db8::1")
        // The same valid no-query form must keep working for IPv4 and names.
        checkOutbound("vless://$uuid@192.0.2.1:443#v4", "192.0.2.1")
        checkOutbound("vless://$uuid@edge.example:443#name", "edge.example")
    }

    @Test
    fun ipv4EmbeddedIpv6IsNotMisidentifiedAsTlsServerName() {
        val address = "::ffff:192.0.2.1"
        assertTrue(ShardUtils.isPureIpAddress(address))
        assertTrue(ShardUtils.isPureIpAddress("[$address]"))
        assertFalse(ShardUtils.isDomainName(address))
        listOf(
            "vless://$uuid@[$address]:443?security=tls",
            "trojan://secret@[$address]:443",
            "ss://aes-128-gcm:secret@[$address]:443",
            "hy2://secret@[$address]:443/",
        ).forEach { link ->
            checkOutbound(link, address)
            val p = ShardImport.parseOne(link)
            assertNotNull(p)
            val stream = ShardOutboundBuilder.outbound(p!!, "mapped").getJSONObject("streamSettings")
            val tls = stream.optJSONObject("tlsSettings")
            if (tls != null) assertFalse(link, tls.has("serverName"))
        }
    }

    @Test
    fun explicitTlsNameAndHysteriaIpv6HopPortsSurvive() {
        val p = ShardImport.parseOne(
            "hy2://secret@[2001:db8::1]:443,5000-6000/?sni=edge.example"
        )!!
        assertEquals("443,5000-6000", p.portHopping)
        val stream = ShardOutboundBuilder.outbound(p.toShardNode().toShardProfile(), "hy6")
            .getJSONObject("streamSettings")
        assertEquals("edge.example", stream.getJSONObject("tlsSettings").getString("serverName"))
        assertEquals("443,5000-6000", stream.getJSONObject("finalmask").getJSONArray("udp")
            .getJSONObject(0).getJSONObject("settings").getString("remotePorts"))
        checkOutbound("hy2://secret@2001:db8::1/?sni=edge.example", "2001:db8::1")
    }

    @Test
    fun invalidVlessAuthorityStillDoesNotBecomeANode() {
        assertEquals(null, ShardImport.parseOne("vless://broken"))
        assertEquals(null, ShardImport.parseOne("vless://$uuid@[2001:db8::1]?security=tls"))
        assertEquals(null, ShardImport.parseOne("vless://$uuid@[2001:db8::1]:70000?security=tls"))
    }

    @Test
    fun base64SubscriptionKeepsIpv4AndIpv6Together() {
        val body = "vless://$uuid@[2001:db8::1]:443?encryption=none\n" +
            "trojan://secret@192.0.2.1:8443#v4"
        val batch = ShardImport.parseBatchCounted(ShardUtils.encode(body))
        assertEquals(2, batch.counts.parsed)
        assertEquals(listOf("2001:db8::1", "192.0.2.1"), batch.profiles.map { it.server })
        checkOutbound("trojan://secret@192.0.2.1:8443#v4", "192.0.2.1", 8443)
    }
}
