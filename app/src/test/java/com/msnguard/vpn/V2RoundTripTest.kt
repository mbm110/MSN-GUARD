package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.util.Base64

/**
 * 3.5.45: the real round trip of a saved V2 config, run on the JVM against the
 * real Kotlin — the link parses to a profile, the editor is seeded from it by
 * V2Configs.editorState, the Save goes through V2Configs.fromEditor and
 * V2Configs.toLink, the link it wrote is parsed again, and the outbound /
 * probe config is built. A field only one of parse / editor / toLink / builder
 * knows about fails here, which a source-text contract test cannot see.
 */
class V2RoundTripTest {
    @get:Rule val files = TemporaryFolder()

    // The generators only read preferences/cache here. No Android runtime or network is needed.
    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as SharedPreferences

    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = files.root
    }

    private val echHelper = """{"tag":"ech","protocol":"freedom","settings":{}}"""
    private val fmMask = """{"tcp":[{"type":"fragment","settings":{"length":"5-10"}}]}"""
    private val echList = "aGVsbG8="

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8").replace("+", "%20")

    private fun b64(v: String): String =
        Base64.getEncoder().encodeToString(v.toByteArray(Charsets.UTF_8))

    private fun profileOf(link: String): ShardProfile =
        V2Configs.parseLine(link) ?: error("link did not parse: $link")

    private fun save(draft: ShardProfile, state: V2Configs.EditorState): ShardProfile =
        V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)

    /** Import, open the editor, Save untouched, reopen the link the Save wrote. */
    private fun settled(link: String): Pair<ShardProfile, ShardProfile> {
        val draft = profileOf(link)
        val saved = save(draft, V2Configs.editorState(draft))
        val reopened = profileOf(V2Configs.toLink(saved))
        return saved to reopened
    }

    /** Save, reopen, and assert the reopen carries the very same tunnel. */
    private fun assertRoundTrip(link: String): ShardProfile {
        val (saved, reopened) = settled(link)
        assertEquals("save/reopen must keep the tunnel", V2Configs.key(saved), V2Configs.key(reopened))
        // A second untouched save must not drift either.
        val again = profileOf(V2Configs.toLink(save(reopened, V2Configs.editorState(reopened))))
        assertEquals("a second save must not drift", V2Configs.key(reopened), V2Configs.key(again))
        return reopened
    }

    // ---- the 3.5.44 feature set, one link per protocol ----

    private fun vlessTlsLink(port: Int = 443) =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:$port" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&alpn=http%2F1.1&fp=chrome&cs=TLS_AES_256_GCM_SHA384&cp=X25519&esr=1&vcn=example.com" +
            "&pcs=${enc("aa:bb")}&ech=${enc(echList)}&echOutbound=${enc(echHelper)}" +
            "&fm=${enc(fmMask)}&dialMode=oob.0&tut=10000&targetStrategy=UseIPv4" +
            "&flow=xtls-rprx-vision#vless-rt"

    @Test fun vlessTlsKeepsEveryFeatureThroughSaveReopenAndOutbound() {
        val reopened = assertRoundTrip(vlessTlsLink())
        assertEquals("xtls-rprx-vision", reopened.flow)
        assertEquals("http/1.1", reopened.alpn)
        assertEquals("chrome", reopened.fingerPrint)
        assertEquals("TLS_AES_256_GCM_SHA384", reopened.cipherSuites)
        assertEquals("X25519", reopened.curvePreferences)
        assertEquals(true, reopened.enableSessionResumption)
        assertEquals("example.com", reopened.verifyPeerCertByName)
        assertEquals("aa:bb", reopened.pinnedCA256)
        assertEquals(echList, reopened.echConfigList)
        assertEquals(echHelper, reopened.echOutbound)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("oob.0", reopened.dialMode)
        assertEquals(10000, reopened.tcpUserTimeout)
        assertEquals("UseIPv4", reopened.targetStrategy)
        assertEquals(false, reopened.insecure)

        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        val stream = out.getJSONObject("streamSettings")
        val tls = stream.getJSONObject("tlsSettings")
        assertEquals("ech", tls.getJSONObject("echSockopt").getString("dialerProxy"))
        assertEquals("xtls-rprx-vision", out.getJSONObject("settings").getString("flow"))
        // the mask written is the one the link carried
        val fm = stream.getJSONObject("finalmask")
        assertEquals(
            JSONObject(fmMask).getJSONArray("tcp").getJSONObject(0)
                .getJSONObject("settings").getString("length"),
            fm.getJSONArray("tcp").getJSONObject(0).getJSONObject("settings").getString("length"),
        )
        assertEquals("example.com", tls.getString("serverName"))
        assertEquals("http/1.1", tls.getJSONArray("alpn").getString(0))
    }

    @Test fun trojanFlowSurvivesAndReachesTheOutbound() {
        val link = "trojan://s3cr3t@192.0.2.1:443?type=ws&security=tls&sni=example.com" +
            "&path=%2Ftr&flow=xtls-rprx-vision&fm=${enc(fmMask)}&dialMode=ttl.10#trojan-rt"
        val reopened = assertRoundTrip(link)
        assertEquals("xtls-rprx-vision", reopened.flow)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        assertEquals("xtls-rprx-vision", out.getJSONObject("settings").getString("flow"))
        assertEquals("ws", out.getJSONObject("streamSettings").getString("network"))
    }

    @Test fun socksPasswordWithoutUserAndSharedQuerySurvive() {
        val link = "socks://${enc(":s3cr3t")}@192.0.2.1:1080" +
            "?fm=${enc(fmMask)}&dialMode=oob.0&tut=5000&targetStrategy=UseIPv4#socks-rt"
        val reopened = assertRoundTrip(link)
        assertEquals("", reopened.username.orEmpty())
        assertEquals("s3cr3t", reopened.password)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("oob.0", reopened.dialMode)
        assertEquals(5000, reopened.tcpUserTimeout)
        assertEquals("UseIPv4", reopened.targetStrategy)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        assertEquals("socks", out.getString("protocol"))
        assertEquals("192.0.2.1", out.getJSONObject("settings").getString("address"))
    }

    @Test fun shadowsocksSharedQuerySurvives() {
        val link = "ss://${b64("aes-256-gcm:pass123")}@192.0.2.1:8388" +
            "?type=ws&security=tls&sni=example.com&path=%2Fss&host=example.com" +
            "&fm=${enc(fmMask)}&dialMode=ttl.10&tut=5000&targetStrategy=UseIPv4#ss-rt"
        val reopened = assertRoundTrip(link)
        assertEquals("aes-256-gcm", reopened.method)
        assertEquals("pass123", reopened.password)
        assertEquals("ws", reopened.network)
        assertEquals("tls", reopened.security)
        assertEquals("example.com", reopened.sni)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("ttl.10", reopened.dialMode)
        assertEquals("UseIPv4", reopened.targetStrategy)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        assertEquals("ws", out.getJSONObject("streamSettings").getString("network"))
    }

    @Test fun hysteria2PinAndHiddenFieldsSurviveSave() {
        val link = "hysteria2://pw@192.0.2.1:443?security=tls&sni=example.com" +
            "&alpn=h3&fp=chrome&cs=TLS_AES_128_GCM_SHA256&cp=X25519&esr=1&vcn=example.com" +
            "&pinSHA256=${enc("aa:bb")}&obfs=salamander&obfs-password=s3cr3t" +
            "&mport=20000-30000&up=100&down=200&fm=${enc(fmMask)}&dialMode=ttl.10" +
            "&tut=5000&targetStrategy=UseIPv4&host=example.com&path=%2Fhy#hy2-rt"
        val reopened = assertRoundTrip(link)
        assertEquals("aa:bb", reopened.pinnedCA256)
        assertEquals("salamander", reopened.obfs)
        assertEquals("s3cr3t", reopened.obfsPassword)
        assertEquals("20000-30000", reopened.portHopping)
        assertEquals("100", reopened.bandwidthUp)
        assertEquals("200", reopened.bandwidthDown)
        assertEquals("tls", reopened.security)
        // 3.5.45: the fields this type's editor has no control for are kept,
        // not zeroed by the save.
        assertEquals("h3", reopened.alpn)
        assertEquals("chrome", reopened.fingerPrint)
        assertEquals("TLS_AES_128_GCM_SHA256", reopened.cipherSuites)
        assertEquals("X25519", reopened.curvePreferences)
        assertEquals(true, reopened.enableSessionResumption)
        assertEquals("example.com", reopened.verifyPeerCertByName)
        assertEquals("example.com", reopened.host)
        assertEquals("/hy", reopened.path)
        assertEquals(5000, reopened.tcpUserTimeout)
    }

    @Test fun wireguardTargetStrategyAndMaskSurvive() {
        val link = "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820" +
            "?publickey=${enc("cHVibGlja2V5")}&address=172.16.0.2%2F32&mtu=1420" +
            "&fm=${enc(fmMask)}&dialMode=ttl.10&targetStrategy=UseIPv4#wg-rt"
        val reopened = assertRoundTrip(link)
        assertEquals("UseIPv4", reopened.targetStrategy)
        assertEquals("ttl.10", reopened.dialMode)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("172.16.0.2/32", reopened.localAddress)
        assertEquals("1420", reopened.mtu)
    }

    @Test fun vmessXhttpRoundTripsWithEchAndMask() {
        val json = JSONObject().apply {
            put("v", "2")
            put("ps", "vmess-rt")
            put("add", "192.0.2.1")
            put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555")
            put("aid", "0")
            put("scy", "auto")
            put("net", "xhttp")
            put("type", "")
            put("host", "example.com")
            put("path", "/x")
            put("tls", "tls")
            put("sni", "example.com")
            put("alpn", "h2")
            put("fp", "chrome")
            put("esr", "1")
            put("insecure", "0")
            put("fm", fmMask)
            put("ech", echList)
            put("echOutbound", echHelper)
            put("mode", "auto")
            put("xhttpMode", "auto")
            put("dialMode", "oob.0")
            put("tut", "10000")
            put("targetStrategy", "UseIPv4")
        }
        val link = "vmess://" + b64(json.toString())
        val reopened = assertRoundTrip(link)
        assertEquals("xhttp", reopened.network)
        assertEquals("auto", reopened.xhttpMode)
        assertEquals(echList, reopened.echConfigList)
        assertEquals(echHelper, reopened.echOutbound)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals(10000, reopened.tcpUserTimeout)
        assertEquals("UseIPv4", reopened.targetStrategy)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        val tls = out.getJSONObject("streamSettings").getJSONObject("tlsSettings")
        assertEquals("ech", tls.getJSONObject("echSockopt").getString("dialerProxy"))
    }

    // ---- 3.5.45 item 2: what the editor never shows is not the save's to clear ----

    @Test fun fieldsTheEditorNeverShowsAreKeptVerbatim() {
        // A VLESS link whose reality-only keys came under security=tls: the
        // editor shows those boxes only for reality, so an untouched save used
        // to null them. The reference keeps a hidden field's value.
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws" +
            "&pbk=${enc("cHVibGlj")}&sid=0a0b&spx=%2Fspider&pqv=${enc("cHF2")}#hidden"
        val draft = profileOf(link)
        val reopened = assertRoundTrip(link)
        assertEquals("cHVibGlj", reopened.publicKey)
        assertEquals("0a0b", reopened.shortId)
        assertEquals("/spider", reopened.spiderX)
        assertEquals("cHF2", reopened.mldsa65Verify)
        assertEquals(draft.publicKey, reopened.publicKey)

        // A SOCKS link carrying keys its editor has no box for: flow, sni, alpn.
        val socks = "socks://${enc("user:pass")}@192.0.2.1:1080" +
            "?flow=xtls-rprx-vision&sni=example.com&alpn=h2&host=example.com#socks-hidden"
        val socksReopened = assertRoundTrip(socks)
        assertEquals("xtls-rprx-vision", socksReopened.flow)
        assertEquals("example.com", socksReopened.sni)
        assertEquals("h2", socksReopened.alpn)
        assertEquals("example.com", socksReopened.host)

        // A VMess link with mode/xdrive values outside the network the editor
        // shows them for: kept, not cleared.
        val vmessJson = JSONObject().apply {
            put("v", "2")
            put("ps", "vmess-hidden")
            put("add", "192.0.2.1")
            put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555")
            put("aid", "0")
            put("scy", "auto")
            put("net", "ws")
            put("host", "example.com")
            put("path", "/v")
            put("tls", "tls")
            put("mode", "packet-up")
            put("xdriveService", "google-drive")
            put("xdriveSecrets", "sec")
            put("pbk", "cHVibGlj")
            put("sid", "0a0b")
        }
        val vmessReopened = assertRoundTrip("vmess://" + b64(vmessJson.toString()))
        assertEquals("packet-up", vmessReopened.mode)
        assertEquals("google-drive", vmessReopened.xdriveService)
        assertEquals("sec", vmessReopened.xdriveSecrets)
        assertEquals("cHVibGlj", vmessReopened.publicKey)
        assertEquals("0a0b", vmessReopened.shortId)
    }

    @Test fun aTypedValueReachesTheSavedLinkAndTheOutbound() {
        val draft = profileOf(vlessTlsLink())
        val state = V2Configs.editorState(draft)
        state.texts["sni"] = "new.example"
        state.picks["network"] = "grpc"
        state.texts["serviceName"] = "svc"
        val saved = save(draft, state)
        val reopened = profileOf(V2Configs.toLink(saved))
        assertEquals("new.example", reopened.sni)
        assertEquals("grpc", reopened.network)
        assertEquals("svc", reopened.serviceName)
        // the untouched fields are still the imported ones
        assertEquals("xtls-rprx-vision", reopened.flow)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("oob.0", reopened.dialMode)
        assertEquals(echHelper, reopened.echOutbound)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        val stream = out.getJSONObject("streamSettings")
        assertEquals("grpc", stream.getString("network"))
        assertEquals("svc", stream.getJSONObject("grpcSettings").getString("serviceName"))
        assertEquals("new.example", stream.getJSONObject("tlsSettings").getString("serverName"))
    }

    // ---- 3.5.45 item 1: the subscription delay test carries the ECH helper ----

    private fun nodesOf(vararg links: String): List<ShardNode> {
        val body = links.joinToString("\n")
        val parsed = ShardConfigs.parseCounted(body).first
        assertNotNull(parsed)
        return parsed
    }

    private fun JSONObject.outbounds(): List<JSONObject> {
        val arr = getJSONArray("outbounds")
        return (0 until arr.length()).map { arr.getJSONObject(it) }
    }

    @Test fun probeBatchBuildsTheEchHelperOutboundEachProxyNames() {
        // Two nodes, one helper tag: the batch must carry a helper for both,
        // with distinct tags, and each proxy's dialerProxy must name its own.
        val nodes = nodesOf(vlessTlsLink(443), vlessTlsLink(8443))
        assertEquals(2, nodes.size)
        val batch = ShardConfigs.probeBatch(context, nodes, 20000)
        assertTrue("no node may be left out: ${batch.buildErrors}", batch.buildErrors.isEmpty())
        assertArrayEquals(intArrayOf(20000, 20001), batch.ports)
        val config = JSONObject(batch.config)
        val outbounds = config.outbounds()
        val tags = outbounds.map { it.getString("tag") }
        assertEquals("batch tags must be unique: $tags", tags.size, tags.toSet().size)
        val proxies = (0..1).map { i -> outbounds.single { it.getString("tag") == "out-$i" } }
        val dialers = proxies.map { p ->
            p.getJSONObject("streamSettings").getJSONObject("tlsSettings")
                .getJSONObject("echSockopt").getString("dialerProxy")
        }
        for ((i, tag) in dialers.withIndex()) {
            assertTrue("node $i: dialerProxy $tag must be an outbound of the batch ($tags)", tags.contains(tag))
            assertNotEquals("node $i must not dial itself", "out-$i", tag)
        }
        assertNotEquals("the two helpers need distinct tags", dialers[0], dialers[1])
        assertEquals("ech", dialers[0])
        // the helper is the outbound the link carried, not a copy of the proxy
        val helper = outbounds.single { it.getString("tag") == dialers[0] }
        assertEquals("freedom", helper.getString("protocol"))
        // and each proxy still carries the ECH config list the link brought
        for (p in proxies) {
            val tls = p.getJSONObject("streamSettings").getJSONObject("tlsSettings")
            assertTrue(tls.has("echConfigList"))
        }
    }

    @Test fun tunnelConfigCarriesTheEchHelperOutbound() {
        val node = nodesOf(vlessTlsLink()).single()
        val config = JSONObject(ShardConfigs.tunnelConfig(context, node, "127.0.0.1", 1080, "warning"))
        val outbounds = config.outbounds()
        val tags = outbounds.map { it.getString("tag") }
        val proxy = outbounds.single { it.getString("tag") == "proxy" }
        val dialer = proxy.getJSONObject("streamSettings").getJSONObject("tlsSettings")
            .getJSONObject("echSockopt").getString("dialerProxy")
        assertEquals("ech", dialer)
        assertTrue("the helper must be in outbounds ($tags)", tags.contains(dialer))
        assertEquals("freedom", outbounds.single { it.getString("tag") == dialer }.getString("protocol"))
        assertEquals(tags.size, tags.toSet().size)
    }

    @Test fun aNodeWithoutEchAddsNoHelperOutbound() {
        val plain = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws#plain"
        val node = nodesOf(plain).single()
        val batch = ShardConfigs.probeBatch(context, listOf(node), 20000)
        val outbounds = JSONObject(batch.config).outbounds()
        assertEquals(listOf("blackhole", "out-0"), outbounds.map { it.getString("tag") })
        assertFalse(outbounds.any { it.optString("protocol") == "freedom" })
    }
}
