package com.msnguard.vpn

import com.msnguard.vpn.shard.Hysteria2Fmt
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
        )!!
        val out = ShardOutboundBuilder.outbound(p, "out-1")
        val s = out.getJSONObject("settings")
        assertEquals("secret", s.getString("password"))
        assertEquals("104.21.70.21", s.getString("address"))
        assertFalse("the pinned core rejects a servers envelope", s.has("servers"))
    }

    @Test
    fun multiplexIsWrittenWhereTheCoreReadsIt() {
        // 3.5.53: the standalone builder had no production caller and is gone;
        // the reference writes the pool only through its own outbound rule
        // (CoreOutboundBuilder.kt:128-178), which multiplexFor copies. A profile
        // that never turned mux on gets no object at all (AppConfig defaults 8/8).
        val off = VlessFmt.parse(vlessLink())!!
        assertNull(ShardOutboundBuilder.multiplexFor(off))

        val on = VlessFmt.parse(vlessLink("&mux=1"))!!
        val m = ShardOutboundBuilder.multiplexFor(on)!!
        assertEquals(8, m.getInt("maxInnerConns"))
        assertEquals(8, m.getInt("xudpMaxInnerConns"))
        assertFalse(m.has("enabled"))

        val out = ShardOutboundBuilder.outbound(on, "o").getJSONObject("settings")
        assertTrue("the pool is written into settings, not the outbound", out.has("multiplex"))
        assertFalse(ShardOutboundBuilder.outbound(off, "o").getJSONObject("settings").has("multiplex"))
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
        // 3.5.41: the reference parses wireguard:// and masque://, so the link is
        // kept as a card the user can read and edit — and the connect is refused
        // in words by V2Configs.refusal, never attempted through an outbound this
        // build cannot write.
        val wg = com.msnguard.vpn.shard.WireguardFmt.parse("wireguard://key@host:51820?address=10.0.0.2")
        assertNotNull(wg)
        assertEquals(ShardType.WIREGUARD, wg!!.configType)
        assertNotNull(com.msnguard.vpn.V2Configs.refusal(wg))
        val mq = com.msnguard.vpn.shard.MasqueFmt.parse("masque://key@host:443?publickey=pk&address=10.0.0.2")
        assertNotNull(mq)
        assertNotNull(com.msnguard.vpn.V2Configs.refusal(mq!!))
        val p = ShardProfile.create(ShardType.HYSTERIA2).apply {
            server = "h.example"; serverPort = "443"; password = "pw"; security = "tls"; network = "hysteria"
        }
        assertEquals("hysteria", ShardOutboundBuilder.outbound(p, "h").getString("protocol"))
    }

    private fun hysteriaLink(extra: String = ""): String =
        "hysteria2://secret@h.example:443/?sni=h.example&obfs=salamander&obfs-password=obfspw$extra#hy"

    private fun udpMasks(out: JSONObject): org.json.JSONArray =
        out.getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("udp")

    @Test
    fun hysteriaObfsObfsPasswordAndMportBecomeTheFinalMask() {
        val p = Hysteria2Fmt.parse(hysteriaLink("&mport=443,5000-6000"))!!
        assertEquals(ShardType.HYSTERIA2, p.configType)
        assertEquals("h.example", p.server)
        assertEquals("443", p.serverPort)
        // getItemFormQuery must not turn a hysteria2 link into tcp
        assertEquals("hysteria", p.network)
        assertEquals("salamander", p.obfs)
        assertEquals("obfspw", p.obfsPassword)
        assertEquals("443,5000-6000", p.portHopping)

        val out = ShardOutboundBuilder.outbound(p, "h")
        assertEquals("hysteria", out.getString("protocol"))
        val stream = out.getJSONObject("streamSettings")
        assertEquals("hysteria", stream.getString("network"))
        assertEquals("secret", stream.getJSONObject("hysteriaSettings").getString("auth"))

        val udp = udpMasks(out)
        assertEquals(2, udp.length())
        val salamander = udp.getJSONObject(0)
        assertEquals("salamander", salamander.getString("type"))
        assertEquals("obfspw", salamander.getJSONObject("settings").getString("password"))
        assertFalse(salamander.getJSONObject("settings").has("packetSize"))
        val hop = udp.getJSONObject(1)
        assertEquals("udphop", hop.getString("type"))
        val hs = hop.getJSONObject("settings")
        assertEquals("intervallocal,intervalremote", hs.getString("mode"))
        assertEquals("30", hs.getString("interval"))
        assertEquals("443,5000-6000", hs.getString("remotePorts"))

        val alpn = stream.getJSONObject("tlsSettings").getJSONArray("alpn")
        assertEquals(1, alpn.length())
        assertEquals("h3", alpn.getString(0))
    }

    @Test
    fun hysteriaGeckoCarriesItsPacketSize() {
        val d = Hysteria2Fmt.parse("hysteria2://s@h.example:443/?obfs=gecko&obfs-password=g#n")!!
        assertEquals("512", d.minPacketSize)
        assertEquals("1200", d.maxPacketSize)
        assertEquals("512-1200", udpMasks(ShardOutboundBuilder.outbound(d, "h"))
            .getJSONObject(0).getJSONObject("settings").getString("packetSize"))

        val c = Hysteria2Fmt.parse("hysteria2://s@h.example:443/?obfs=gecko&obfs-password=g&minPacketSize=600&maxPacketSize=1300#n")!!
        assertEquals("600-1300", udpMasks(ShardOutboundBuilder.outbound(c, "h"))
            .getJSONObject(0).getJSONObject("settings").getString("packetSize"))

        val bad = Hysteria2Fmt.parse("hysteria2://s@h.example:443/?obfs=gecko&obfs-password=g&minPacketSize=0&maxPacketSize=5000#n")!!
        assertTrue(ShardOutboundBuilder.notes(bad).any { it.contains("packetSize=0-5000") })
        assertEquals("1-2048", udpMasks(ShardOutboundBuilder.outbound(bad, "h"))
            .getJSONObject(0).getJSONObject("settings").getString("packetSize"))
    }

    @Test
    fun hy2SchemeAndMultiPortAuthorityAreRead() {
        val p = ShardImport.parseOne("hy2://s@h.example:443,5000-6000/?obfs=salamander&obfs-password=x&hop-interval=10#n")!!
        assertEquals("h.example", p.server)
        assertEquals("443", p.serverPort)
        assertEquals("443,5000-6000", p.portHopping)
        val hs = udpMasks(ShardOutboundBuilder.outbound(p, "h")).getJSONObject(1).getJSONObject("settings")
        assertEquals("10", hs.getString("interval"))
        assertEquals("443,5000-6000", hs.getString("remotePorts"))

        // a range as the only port: dial the first one, hop across the range
        val r = ShardImport.parseOne("hysteria2://s@h.example:5000-6000/?obfs=salamander&obfs-password=x#n")!!
        assertEquals("5000", r.serverPort)
        assertEquals("5000-6000", r.portHopping)

        // no port at all → 443
        val d = ShardImport.parseOne("hysteria2://s@h.example/?sni=h.example#n")!!
        assertEquals("443", d.serverPort)
        assertNull(d.portHopping)
    }

    @Test
    fun hysteria1LinksAreNotTurnedIntoBrokenV2Nodes() {
        assertNull(ShardImport.parseOne("hysteria://h.example:443?auth=x&upmbps=100&downmbps=100"))
    }

    @Test
    fun hysteriaUpDownBecomeBrutalQuicParams() {
        val p = Hysteria2Fmt.parse(
            "hysteria2://s@h.example:443/?obfs=salamander&obfs-password=x&up=100&down=200Mbps&mport=5000-6000&hop-interval=3#n"
        )!!
        assertEquals("100", p.bandwidthUp)
        assertEquals("200Mbps", p.bandwidthDown)
        val fm = ShardOutboundBuilder.outbound(p, "h").getJSONObject("streamSettings").getJSONObject("finalmask")
        val qp = fm.getJSONObject("quicParams")
        assertEquals("100Mbps", qp.getString("brutalUp"))
        assertEquals("200Mbps", qp.getString("brutalDown"))
        assertEquals("brutal", qp.getString("congestion"))
        // an interval under the core's floor falls back to 30, and says so
        assertEquals("30", fm.getJSONArray("udp").getJSONObject(1).getJSONObject("settings").getString("interval"))
        assertTrue(ShardOutboundBuilder.notes(p).any { it.contains("hop-interval=3") })
    }

    @Test
    fun hysteriaObfsWithoutPasswordIsNamedNotDroppedSilently() {
        val p = Hysteria2Fmt.parse("hysteria2://s@h.example:443/?obfs=salamander#n")!!
        assertNull(p.obfsPassword)
        assertTrue(ShardOutboundBuilder.notes(p).any { it.contains("obfs=salamander") && it.contains("obfs-password") })
        val stream = ShardOutboundBuilder.outbound(p, "h").getJSONObject("streamSettings")
        assertNull(stream.optJSONObject("finalmask"))
    }

    @Test
    fun hysteriaFmReplacesTheBuiltMasksAndSaysSo() {
        val fm = """{"udp":[{"type":"salamander","settings":{"password":"z"}}]}"""
        val p = Hysteria2Fmt.parse("hysteria2://s@h.example:443/?obfs=salamander&obfs-password=a&fm=${enc(fm)}#n")!!
        val udp = udpMasks(ShardOutboundBuilder.outbound(p, "h"))
        assertEquals(1, udp.length())
        assertEquals("z", udp.getJSONObject(0).getJSONObject("settings").getString("password"))
        assertTrue(ShardOutboundBuilder.notes(p).any { it.contains("fm: replaces the finalmask") })
    }
}
