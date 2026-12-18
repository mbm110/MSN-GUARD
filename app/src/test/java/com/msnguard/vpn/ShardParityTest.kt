package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardImport
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import com.msnguard.vpn.shard.ShardTcpUserTimeout
import com.msnguard.vpn.shard.ShardType
import com.msnguard.vpn.shard.ShardUtils
import com.msnguard.vpn.shard.toShardNode
import com.msnguard.vpn.shard.toShardProfile
import com.msnguard.vpn.shard.TrojanFmt
import com.msnguard.vpn.shard.VlessFmt
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder

/**
 * What the pinned core accepts and what the subscription actually carries.
 *
 * The core refuses a legacy `settings.vnext` / `settings.servers` envelope, and
 * the parser must not lose a parameter the link set — these pin both.
 */
class ShardParityTest {

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8")

    private val fm2 = """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","lengths":["114","1"],"delays":["1"],"maxSplit":"11"}}]}"""

    private fun vlessLink(extra: String = ""): String {
        val q = listOf(
            "encryption=none",
            "security=tls",
            "type=ws",
            "host=example.com",
            "path=%2Fws",
            "sni=example.com",
            "fp=unsafe",
            "cs=TLS_AES_128_GCM_SHA256%3ATLS_CHACHA20_POLY1305_SHA256",
            "alpn=http%2F1.1",
            "fm=" + enc(fm2),
            "dialMode=" + enc("oob.0,32"),
            "tut=30000",
            "cp=" + enc("X25519,P256"),
            "esr=1",
            "vcn=example.com",
        ).joinToString("&")
        return "vless://11111111-2222-3333-4444-555555555555@104.21.70.21:443?$q$extra#node"
    }

    @Test
    fun vlessOutboundIsFlatNotVnext() {
        val p = VlessFmt.parse(vlessLink())!!
        val out = ShardOutboundBuilder.outbound(p, "out-0")
        assertEquals("vless", out.getString("protocol"))
        val s = out.getJSONObject("settings")
        assertEquals("104.21.70.21", s.getString("address"))
        assertEquals(443, s.getInt("port"))
        assertEquals("11111111-2222-3333-4444-555555555555", s.getString("id"))
        assertEquals("none", s.getString("encryption"))
        assertFalse("the pinned core rejects a vnext envelope", s.has("vnext"))
    }

    @Test
    fun twoStageFragmentMaskArrivesVerbatim() {
        val p = VlessFmt.parse(vlessLink())!!
        val out = ShardOutboundBuilder.outbound(p, "out-0")
        val tcp = out.getJSONObject("streamSettings")
            .getJSONObject("finalmask").getJSONArray("tcp")
        assertEquals(2, tcp.length())
        val first = tcp.getJSONObject(0).getJSONObject("settings")
        assertEquals("tlshello", first.getString("packets"))
        assertEquals(3, first.getJSONArray("lengths").length())
        val second = tcp.getJSONObject(1).getJSONObject("settings")
        assertEquals("11", second.getString("maxSplit"))
        assertEquals("1", second.getJSONArray("delays").getString(0))
    }

    @Test
    fun tlsCarriesTheNewFieldsAndNeverAllowInsecure() {
        val p = VlessFmt.parse(vlessLink())!!
        val tls = ShardOutboundBuilder.outbound(p, "out-0")
            .getJSONObject("streamSettings").getJSONObject("tlsSettings")
        val curv = tls.getJSONArray("curvePreferences")
        assertEquals(2, curv.length())
        assertEquals("X25519", curv.getString(0))
        assertEquals("P256", curv.getString(1))
        assertTrue(tls.getBoolean("enableSessionResumption"))
        assertEquals("example.com", tls.getString("verifyPeerCertByName"))
        assertFalse("allowInsecure is a fatal error in the pinned core", tls.has("allowInsecure"))
    }

    @Test
    fun insecureIsNotEmittedAndIsNamedInTheNotes() {
        val p = VlessFmt.parse(vlessLink("&insecure=1"))!!
        val tls = ShardOutboundBuilder.outbound(p, "out-0")
            .getJSONObject("streamSettings").getJSONObject("tlsSettings")
        assertFalse(tls.has("allowInsecure"))
        val notes = ShardOutboundBuilder.notes(p)
        assertTrue(notes.any { it.contains("insecure") })
    }

    @Test
    fun packetEncodingIsNamedInTheNotesAndChangesNoConfig() {
        val plain = VlessFmt.parse(vlessLink())!!
        assertEquals(null, plain.packetEncoding)
        assertTrue(ShardOutboundBuilder.notes(plain).none { it.contains("packetEncoding") })

        val xudp = VlessFmt.parse(vlessLink("&packetEncoding=xudp"))!!
        assertEquals("xudp", xudp.packetEncoding)
        val note = ShardOutboundBuilder.notes(xudp).firstOrNull { it.contains("packetEncoding=xudp") }
        assertNotNull(note)
        assertTrue(note!!.contains("no such field"))

        val none = VlessFmt.parse(vlessLink("&packetEncoding=none"))!!
        assertTrue(ShardOutboundBuilder.notes(none).any { it.contains("packetEncoding=none") })

        // The core has no field for it: the built outbound is byte-identical
        // with and without the parameter, which is what "ineffective" means.
        val base = ShardOutboundBuilder.outbound(plain, "o").toString()
        assertEquals(base, ShardOutboundBuilder.outbound(xudp, "o").toString())
        assertEquals(base, ShardOutboundBuilder.outbound(none, "o").toString())
    }

    @Test
    fun packetEncodingNoteReachesThePoolNode() {
        val (nodes, _) = ShardConfigs.parseCounted(vlessLink("&packetEncoding=xudp"))
        assertEquals(1, nodes.size)
        assertTrue(nodes.single().unsupported.any { it.contains("packetEncoding=xudp") })
    }

    @Test
    fun quicKeysAreNamedWhenTheLinkCarriesThem() {
        val p = VlessFmt.parse(vlessLink("&quicSecurity=none&key=secret"))!!
        assertEquals("none", p.quicSecurity)
        assertEquals("secret", p.quicKey)
        assertTrue(ShardOutboundBuilder.notes(p).any { it.contains("quicSecurity/quicKey") })
        assertFalse(ShardOutboundBuilder.outbound(p, "o").toString().contains("secret"))
    }

    @Test
    fun sockoptCarriesDialModeAndTcpUserTimeout() {
        val p = VlessFmt.parse(vlessLink())!!
        val sock = ShardOutboundBuilder.outbound(p, "out-0")
            .getJSONObject("streamSettings").getJSONObject("sockopt")
        assertEquals("oob.0,32", sock.getString("dialMode"))
        assertEquals(30000, sock.getInt("tcpUserTimeout"))
    }

    @Test
    fun tcpUserTimeoutCountsOnlyWhereTheCoreConnectsOverTcp() {
        assertEquals(30000, ShardTcpUserTimeout.parse("30000"))
        assertNull(ShardTcpUserTimeout.parse("0"))
        assertNull(ShardTcpUserTimeout.parse("abc"))
        assertTrue(ShardTcpUserTimeout.applies(ShardType.VLESS, "ws", "tls", null))
        assertFalse(ShardTcpUserTimeout.applies(ShardType.VLESS, "kcp", null, null))
        assertFalse(ShardTcpUserTimeout.applies(ShardType.VLESS, "xhttp", "tls", "h3"))
        assertTrue(ShardTcpUserTimeout.applies(ShardType.VLESS, "xhttp", "tls", "h2"))
        assertFalse(ShardTcpUserTimeout.applies(ShardType.HYSTERIA2, "hysteria", "tls", null))
        assertTrue(ShardTcpUserTimeout.applies(ShardType.SOCKS, null, null, null))
    }

    @Test
    fun trojanOutboundIsFlatNotServers() {
        val p = TrojanFmt.parse(
            "trojan://secret@104.21.70.21:443?security=tls&type=ws&host=example.com&path=%2Ft&sni=example.com#t"
        )
        val out = ShardOutboundBuilder.outbound(p, "out-1")
        val s = out.getJSONObject("settings")
        assertEquals("secret", s.getString("password"))
        assertEquals("104.21.70.21", s.getString("address"))
        assertFalse("the pinned core rejects a servers envelope", s.has("servers"))
    }

    @Test
    fun multiplexIsWrittenWhereTheCoreReadsIt() {
        val m = ShardOutboundBuilder.multiplex(8, 16, "skip")
        assertEquals(8, m.getInt("maxInnerConns"))
        assertEquals(16, m.getInt("xudpMaxInnerConns"))
        assertEquals("skip", m.getString("xudpProxyUDP443"))
        assertFalse(m.has("enabled"))
    }

    @Test
    fun onlyExactDuplicateLinesAreDropped() {
        val a = vlessLink()
        val near = a.replace("path=%2Fws", "path=%2Fws2")
        val body = listOf(
            "#profile-title: Test",
            "#profile-update-interval: 1",
            "STATUS=active",
            a, a, near,
            "vless://broken",
            "",
        ).joinToString("\n")
        val b = ShardImport.parseBatchCounted(body)
        assertEquals(2, b.counts.parsed)
        assertEquals(1, b.counts.exactDuplicates)
        assertEquals(1, b.counts.invalid)
        // raw = headers + exact duplicates + invalid + parsed
        assertEquals(b.counts.rawLines, b.counts.headers + b.counts.exactDuplicates + b.counts.invalid + b.counts.parsed)
        assertEquals(2, b.profiles.size)
    }

    @Test
    fun base64BodyIsDecodedAndCountedTheSame() {
        val body = listOf("#header", vlessLink()).joinToString("\n")
        val encoded = ShardUtils.encode(body, removePadding = true)
        val b = ShardImport.parseBatchCounted(encoded)
        assertEquals(1, b.counts.parsed)
        assertEquals(1, b.counts.headers)
        assertEquals(1, b.profiles.size)
    }

    @Test
    fun parsedNodeKeepsItsProfileIntact() {
        val p = VlessFmt.parse(vlessLink())!!
        val n = p.toShardNode()
        val back = n.toShardProfile()
        assertEquals("oob.0,32", back.dialMode)
        assertEquals(30000, back.tcpUserTimeout)
        assertEquals("X25519,P256", back.curvePreferences)
        assertEquals(true, back.enableSessionResumption)
        assertEquals(fm2, back.finalMask)
    }

    @Test
    fun swarmBothCountsAgree() {
        val body = listOf(
            "#profile-title: Test",
            "#profile-web-page-url: https://example.com",
            vlessLink(), vlessLink(),
        ).joinToString("\n")
        val (nodes, counts) = ShardConfigs.parseCounted(body)
        assertEquals(1, nodes.size)
        assertEquals(1, counts.parsed)
        assertEquals(1, counts.exactDuplicates)
        assertEquals(2, counts.headers)
    }

    @Test
    fun noUnsupportedParameterIsSilentlyLost() {
        // Every key the live subscription carries must land somewhere in the
        // outbound (or in the notes when the core has no equivalent).
        val p = VlessFmt.parse(vlessLink())!!
        val out = ShardOutboundBuilder.outbound(p, "o")
        val stream = out.getJSONObject("streamSettings")
        assertNotNull(stream.optJSONObject("finalmask"))
        assertNotNull(stream.optJSONObject("sockopt"))
        assertEquals("ws", stream.getString("network"))
        assertEquals("tls", stream.getString("security"))
        val tls = stream.getJSONObject("tlsSettings")
        assertEquals("unsafe", tls.getString("fingerprint"))
        assertEquals("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256", tls.getString("cipherSuites"))
        assertEquals("example.com", tls.getString("serverName"))
    }

    @Test
    fun wireguardIsNotPretendedToWork() {
        assertNull(com.msnguard.vpn.shard.WireguardFmt.parse("wireguard://key@host:51820?address=10.0.0.2"))
        val p = ShardProfile.create(ShardType.HYSTERIA2).apply {
            server = "h.example"; serverPort = "443"; password = "pw"; security = "tls"; network = "hysteria"
        }
        assertEquals("hysteria", ShardOutboundBuilder.outbound(p, "h").getString("protocol"))
    }
}
