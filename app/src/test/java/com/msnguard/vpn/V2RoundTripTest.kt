package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.msnguard.vpn.shard.ShardDialMode
import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
    // A small in-memory store backs it, so an import that writes entries can be read back.
    private val store = HashMap<String, Any?>()

    private val editor: SharedPreferences.Editor = object : SharedPreferences.Editor {
        override fun putString(key: String, value: String?): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor {
            store[key] = values
            return this
        }

        override fun putInt(key: String, value: Int): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putLong(key: String, value: Long): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putFloat(key: String, value: Float): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor {
            store[key] = value
            return this
        }

        override fun remove(key: String): SharedPreferences.Editor {
            store.remove(key)
            return this
        }

        override fun clear(): SharedPreferences.Editor {
            store.clear()
            return this
        }

        override fun commit(): Boolean = true

        override fun apply() {}
    }

    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        val key = args?.getOrNull(0) as? String
        when (method.name) {
            "getString" -> (store[key] as? String) ?: args!![1]
            "getStringSet" -> (store[key] as? Set<*>) ?: args!![1]
            "getInt" -> (store[key] as? Int) ?: args!![1]
            "getLong" -> (store[key] as? Long) ?: args!![1]
            "getFloat" -> (store[key] as? Float) ?: args!![1]
            "getBoolean" -> (store[key] as? Boolean) ?: args!![1]
            "contains" -> store.containsKey(key)
            "getAll" -> HashMap(store)
            "edit" -> editor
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
        val draft = profileOf(link)
        val saved = save(draft, V2Configs.editorState(draft))
        // 3.5.46 (item 8): the FIRST save is compared with the profile the link
        // imported — comparing only saved against reopened let a field the
        // editor defaulted or derived (mtu 1420, port 443, an inferred obfs
        // kind) drift once, unseen, on the way into the saved link.
        assertEquals("the first save must keep the imported profile", V2Configs.key(draft), V2Configs.key(saved))
        val reopened = profileOf(V2Configs.toLink(saved))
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

    // ---- 3.5.46 item 3: the obfs kind is only what the link carried ----

    @Test fun anUntouchedSaveKeepsTheTunnelTheLinkCarried() {
        // fix 2 round 3 (the user's decision, the reference's condition): a
        // password with no mask named IS a salamander mask — the builder builds
        // it and toLink names it, as the reference does (Hysteria2Fmt.kt:72-74).
        // So an untouched save of such a link writes obfs=salamander; the tunnel
        // itself does not change (the same mask, the same password).
        val pwOnly = "hysteria2://pw@192.0.2.1:443?obfs-password=s3cr3t#hy2-pw"
        val draft = profileOf(pwOnly)
        assertEquals("the link names no obfs", null, draft.obfs)
        assertEquals("salamander", V2Configs.editorState(draft).picks["obfs"])
        val saved = save(draft, V2Configs.editorState(draft))
        assertEquals("a save names the mask the password builds", "salamander", saved.obfs)
        val reopened = profileOf(V2Configs.toLink(saved))
        assertEquals("salamander", reopened.obfs)
        assertEquals("s3cr3t", reopened.obfsPassword)

        val sizes = "hysteria2://pw@192.0.2.1:443?minPacketSize=512&maxPacketSize=1200#hy2-sz"
        assertEquals("none", V2Configs.editorState(profileOf(sizes)).picks["obfs"])
        assertEquals("a save must not invent gecko", null, assertRoundTrip(sizes).obfs)

        // what the link DOES name is what the pick shows and the save keeps
        val named = "hysteria2://pw@192.0.2.1:443?obfs=salamander&obfs-password=s3cr3t#hy2-named"
        assertEquals("salamander", V2Configs.editorState(profileOf(named)).picks["obfs"])
        assertEquals("salamander", assertRoundTrip(named).obfs)
    }

    // ---- 3.5.46 item 4: one `mode` key, two networks ----

    @Test fun xhttpAndGrpcModesDoNotOverwriteEachOther() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=xhttp&security=tls&sni=example.com&host=example.com&path=%2Fx" +
            "&mode=packet-up&grpcMode=multi#xhttp-mode"
        val draft = profileOf(link)
        assertEquals("xhttp", draft.network)
        assertEquals("packet-up", draft.xhttpMode)
        assertEquals("multi", draft.mode)
        val reopened = assertRoundTrip(link)
        assertEquals("packet-up", reopened.xhttpMode)
        assertEquals("multi", reopened.mode)

        // switch the network to gRPC: the gRPC mode is its own and XHTTP's moves
        // to xhttpMode, so neither is lost by the save.
        val toGrpc = V2Configs.editorState(reopened)
        toGrpc.picks["network"] = "grpc"
        val grpc = profileOf(V2Configs.toLink(save(reopened, toGrpc)))
        assertEquals("grpc", grpc.network)
        assertEquals("multi", grpc.mode)
        assertEquals("packet-up", grpc.xhttpMode)

        val back = V2Configs.editorState(grpc)
        back.picks["network"] = "xhttp"
        val again = profileOf(V2Configs.toLink(save(grpc, back)))
        assertEquals("packet-up", again.xhttpMode)
        assertEquals("multi", again.mode)
    }

    // ---- 3.5.46 item 5: host and path belong to the network that shows them ----

    @Test fun hostAndPathAreRememberedPerNetwork() {
        val memory = V2Configs.NetworkFieldMemory("ws", "ws.example", "/ws")
        // ws -> h2: h2 starts empty, ws keeps its own pair
        val first = memory.switch("ws", "h2", "ws.example", "/ws")
        assertEquals("", first.first)
        assertEquals("", first.second)
        // h2 gets a host of its own, then back to ws: ws's pair is what it was
        val second = memory.switch("h2", "ws", "h2.example", "/h2")
        assertEquals("ws.example", second.first)
        assertEquals("/ws", second.second)
        // and h2's own pair survived that round trip
        val third = memory.switch("ws", "h2", second.first, second.second)
        assertEquals("h2.example", third.first)
        assertEquals("/h2", third.second)
        // gRPC's box is authority/serviceName: its host slot is its own
        val fourth = memory.switch("h2", "grpc", "h2.example", "/h2")
        assertEquals("", fourth.first)
        // the aliases land on the transport they mean
        assertEquals("xhttp", V2Configs.NetworkFieldMemory.networkKey("splithttp"))
    }

    @Test fun switchingTheNetworkAndBackKeepsHostAndPathOnSave() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#ws-host"
        val draft = profileOf(link)
        val state = V2Configs.editorState(draft)
        val memory = V2Configs.NetworkFieldMemory(state.picks["network"], state.texts["host"], state.texts["path"])
        var shown = "ws"
        state.picks["network"] = "h2"
        var pair = memory.switch(shown, "h2", state.texts["host"].orEmpty(), state.texts["path"].orEmpty())
        state.texts["host"] = pair.first
        state.texts["path"] = pair.second
        shown = "h2"
        state.texts["host"] = "h2.example"
        state.texts["path"] = "/h2"
        state.picks["network"] = "ws"
        pair = memory.switch(shown, "ws", state.texts["host"].orEmpty(), state.texts["path"].orEmpty())
        state.texts["host"] = pair.first
        state.texts["path"] = pair.second
        assertEquals("ws.example", state.texts["host"])
        assertEquals("/ws", state.texts["path"])
        val reopened = profileOf(V2Configs.toLink(save(draft, state)))
        assertEquals("ws.example", reopened.host)
        assertEquals("/ws", reopened.path)
    }

    @Test fun vmessJsonKeepsEachNetworksHostAndPathApart() {
        // gRPC JSON: host is authority, path is serviceName — they must not be
        // copied into the generic host/path the other networks show.
        val grpcJson = JSONObject().apply {
            put("v", "2"); put("ps", "vmess-grpc"); put("add", "192.0.2.1"); put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("scy", "auto")
            put("net", "grpc"); put("type", "multi"); put("host", "grpc.example"); put("path", "svc")
            put("tls", "tls"); put("sni", "grpc.example")
        }
        val grpc = profileOf("vmess://" + b64(grpcJson.toString()))
        assertEquals("grpc", grpc.network)
        assertEquals("grpc.example", grpc.authority)
        assertEquals("svc", grpc.serviceName)
        assertEquals("multi", grpc.mode)
        assertEquals("gRPC host must not land in the generic host", null, grpc.host)
        assertEquals("gRPC path must not land in the generic path", null, grpc.path)
        val grpcReopened = assertRoundTrip("vmess://" + b64(grpcJson.toString()))
        assertEquals("grpc.example", grpcReopened.authority)
        assertEquals("svc", grpcReopened.serviceName)

        // KCP JSON: path is the seed, host stays the host, generic path stays empty
        val kcpJson = JSONObject().apply {
            put("v", "2"); put("ps", "vmess-kcp"); put("add", "192.0.2.1"); put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("scy", "auto")
            put("net", "kcp"); put("type", "dns"); put("host", "kcp.example"); put("path", "seed-value")
            put("tls", "")
        }
        val kcp = profileOf("vmess://" + b64(kcpJson.toString()))
        assertEquals("seed-value", kcp.seed)
        assertEquals("kcp.example", kcp.host)
        assertEquals("KCP's path is its seed, not the generic path", null, kcp.path)
        val kcpReopened = assertRoundTrip("vmess://" + b64(kcpJson.toString()))
        assertEquals("seed-value", kcpReopened.seed)
        assertEquals("kcp.example", kcpReopened.host)
    }

    // ---- 3.5.46 item 6: a cleared box stays cleared ----

    @Test fun aClearedBoxStaysClearedThroughSave() {
        val draft = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws#named",
        )
        val state = V2Configs.editorState(draft)
        state.texts["remarks"] = ""
        val saved = save(draft, state)
        assertEquals("cleared remarks stay empty, not the server name", "", saved.remarks)
        // the label the link writes is the remarks verbatim: an empty fragment
        assertTrue("the saved link must not carry the server name as label", V2Configs.toLink(saved).endsWith("#"))

        // hysteria2: a cleared port stays empty in the profile (not 443)
        val hy = profileOf("hysteria2://pw@192.0.2.1:443?security=tls&sni=example.com#hy")
        val hyState = V2Configs.editorState(hy)
        hyState.texts["serverPort"] = ""
        assertEquals("cleared port is stored empty", "", save(hy, hyState).serverPort)

        // wireguard: a cleared mtu is null in the profile (not 1420) …
        val wg = profileOf(
            "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820" +
                "?publickey=${enc("cHVibGlja2V5")}&address=172.16.0.2%2F32&mtu=1420#wg",
        )
        val wgState = V2Configs.editorState(wg)
        wgState.texts["mtu"] = ""
        val wgSaved = save(wg, wgState)
        assertEquals("cleared mtu is stored empty, not 1420", null, wgSaved.mtu)
        // … and the reference's own WireguardFmt.parse is what fills 1420 again
        assertEquals("1420", profileOf(V2Configs.toLink(wgSaved)).mtu)
    }

    // ---- 3.5.46 item 7: an extra link key is named, not dropped in silence ----

    @Test fun anExtraLinkKeyIsNamedNotDroppedInSilence() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws&fooBar=1#extra"
        assertEquals(listOf("fooBar"), V2Configs.unkeptKeys(link))
        // every key the parser does read is not reported
        assertTrue("no key of this link is unread: ${V2Configs.unkeptKeys(vlessTlsLink())}", V2Configs.unkeptKeys(vlessTlsLink()).isEmpty())
        // the VMess JSON form: top-level keys its parser never reads
        val json = JSONObject().apply {
            put("v", "2"); put("ps", "vmess-extra"); put("add", "192.0.2.1"); put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("scy", "auto")
            put("net", "ws"); put("host", "example.com"); put("path", "/ws"); put("tls", "tls")
            put("unknownKey", "x")
        }
        assertEquals(listOf("unknownKey"), V2Configs.unkeptKeys("vmess://" + b64(json.toString())))
        // a link with no scheme is not a link
        assertTrue(V2Configs.unkeptKeys("not a link").isEmpty())
    }

    // ---- 3.5.46 item 9: the type with neither a round trip nor an outbound test ----

    private fun masqueLink() = "masque://${enc("key")}@192.0.2.1:443" +
        "?publickey=${enc("cHVibGlja2V5")}&address=${enc("10.0.0.2")}&dns=${enc("1.1.1.1")}" +
        "&alpn=h3&sni=example.com&fm=${enc(fmMask)}&dialMode=oob.0&headers=${enc("x-test=1")}#masque-rt"

    @Test fun masqueRoundTripsAndBuildsItsOutbound() {
        val reopened = assertRoundTrip(masqueLink())
        assertEquals("masque", reopened.network)
        assertEquals("tls", reopened.security)
        assertEquals("h3", reopened.alpn)
        assertEquals(false, reopened.insecure)
        assertEquals("cHVibGlja2V5", reopened.publicKey)
        assertEquals("10.0.0.2", reopened.localAddress)
        assertEquals("1.1.1.1", reopened.remoteDNS)
        assertEquals("x-test=1", reopened.headers)
        assertEquals(fmMask, reopened.finalMask)
        assertEquals("oob.0", reopened.dialMode)
        val out = ShardOutboundBuilder.outbound(reopened, "out-0")
        assertEquals("masque", out.getString("protocol"))
        assertEquals("192.0.2.1", out.getJSONObject("settings").getString("address"))
        assertEquals(443, out.getJSONObject("settings").getInt("port"))
        assertEquals("tls", out.getJSONObject("streamSettings").getString("security"))
    }

    // ---- 3.5.49 item 15: a simple link with no query ----

    /**
     * A simple link carries no `?` at all. Its parse leaves the query-only
     * defaults empty, while the saved link writes them out — so the first save
     * changed the profile's identity and an equivalent copy was not seen as a
     * duplicate. Both are asserted here per protocol.
     */
    private val simpleLinks = listOf(
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443#vless-simple",
        "trojan://secret@192.0.2.1:443#trojan-simple",
        "socks://192.0.2.1:1080#socks-simple",
        "socks://${enc("user:pass")}@192.0.2.1:1080#socks-user-simple",
        "ss://${b64("aes-256-gcm:secret")}@192.0.2.1:8388#ss-simple",
        "ss://chacha20-ietf-poly1305:legacysecret@192.0.2.1:8388#ss-legacy-simple",
        "hysteria2://secret@192.0.2.1:443#hy2-simple",
    )

    @Test fun aSimpleLinkWithoutQueryKeepsItsProfileOnFirstSave() {
        for (link in simpleLinks) {
            val draft = profileOf(link)
            val saved = save(draft, V2Configs.editorState(draft))
            assertEquals(
                "the first save changed the profile of $link",
                V2Configs.key(draft),
                V2Configs.key(saved),
            )
            val reopened = profileOf(V2Configs.toLink(saved))
            assertEquals(
                "reopen after save changed the profile of $link",
                V2Configs.key(draft),
                V2Configs.key(reopened),
            )
        }
    }

    @Test fun twoEquivalentSimpleLinksAreDuplicatesAndDifferentOnesDoNotCollide() {
        val pairs = simpleLinks.map { link ->
            val draft = profileOf(link)
            link to V2Configs.toLink(save(draft, V2Configs.editorState(draft)))
        }
        for ((link, savedLink) in pairs) {
            // the simple link and the link its own save wrote are the same tunnel
            assertEquals(
                "an equivalent copy of $link was not recognised",
                V2Configs.keyOfLink(link),
                V2Configs.keyOfLink(savedLink),
            )
        }
        // importing every simple link together with its saved copy: one entry each
        val batch = V2Configs.importText(
            context,
            pairs.joinToString("\n") { it.first + "\n" + it.second },
        )
        assertEquals("each simple link should be added once", pairs.size, batch.added)
        assertEquals("each equivalent copy should be one duplicate", pairs.size, batch.duplicates)
        assertEquals("every simple link should parse", 0, batch.failed)

        // different tunnels stay apart: ports and hosts differ, so no false collision
        store.clear()
        val different = V2Configs.importText(
            context,
            "socks://192.0.2.1:1080#a\nsocks://192.0.2.1:1081#b\nsocks://192.0.2.2:1080#c",
        )
        assertEquals("three different simple socks links collided", 3, different.added)
        assertEquals(0, different.duplicates)
    }

    // ---- 3.5.49 item 16: headerType is remembered per network too ----

    @Test fun headerTypeIsRememberedPerNetwork() {
        val memory = V2Configs.NetworkFieldMemory("tcp", "tcp.example", "", "http")
        // tcp -> kcp: kcp has no header of its own yet, tcp's http is kept
        assertEquals("kcp starts without a header", "", memory.headerOf("kcp"))
        // the user picks kcp's own header
        memory.headerSwitch("tcp", "kcp", "http")
        assertEquals("http", memory.headerOf("tcp"))
        memory.headerSwitch("kcp", "kcp", "srtp")
        assertEquals("kcp keeps its own header", "srtp", memory.headerOf("kcp"))
        // back to tcp: tcp's http is what it was
        val back = memory.headerSwitch("kcp", "tcp", "srtp")
        assertEquals("tcp keeps its own header", "http", back)
        // switching to a network with no header box does not invent one
        assertEquals("ws has no header", "", memory.headerOf("ws"))
        memory.headerSwitch("tcp", "ws", "http")
        assertEquals("ws must not borrow tcp's header", "", memory.headerOf("ws"))
    }

    @Test fun switchingTheNetworkAndBackKeepsHeaderTypeOnSave() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&headerType=http&security=tls&sni=example.com&host=a.example&path=%2F#tcp-http"
        val draft = profileOf(link)
        assertEquals("http", draft.headerType)
        val state = V2Configs.editorState(draft)
        val memory = V2Configs.NetworkFieldMemory(
            state.picks["network"], state.texts["host"], state.texts["path"], state.picks["headerType"],
        )
        var shown = "tcp"
        state.picks["network"] = "kcp"
        var pair = memory.switch(shown, "kcp", state.texts["host"].orEmpty(), state.texts["path"].orEmpty())
        shown = "kcp"
        state.picks["headerType"] = memory.headerSwitch(shown, "kcp", "srtp")
        state.picks["network"] = "tcp"
        pair = memory.switch(shown, "tcp", state.texts["host"].orEmpty(), state.texts["path"].orEmpty())
        state.texts["host"] = pair.first
        state.texts["path"] = pair.second
        state.picks["headerType"] = memory.headerSwitch("kcp", "tcp", "srtp")
        assertEquals("tcp's own header comes back", "http", state.picks["headerType"])
        val reopened = profileOf(V2Configs.toLink(save(draft, state)))
        assertEquals("tcp", reopened.network)
        assertEquals("http", reopened.headerType)
    }

    // ---- 3.5.49 item 17: no key written under the wrong security ----

    @Test fun tlsSettingsNeverCarryRealityKeysAndRealityNeverCarriesTlsOnlyKeys() {
        // A TLS link that still carries Reality's hidden fields (pbk/sid/spx/pqv).
        val tlsLink = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&alpn=h2&fp=chrome" +
            "&pbk=cHVibGlja2V5&sid=abcd&spx=%2F&pqv=verify&path=%2Fws#tls-with-reality-leftovers"
        val tlsStream = ShardOutboundBuilder.outbound(profileOf(tlsLink), "out-0").getJSONObject("streamSettings")
        assertEquals("tls", tlsStream.getString("security"))
        val tls = tlsStream.getJSONObject("tlsSettings")
        for (k in listOf("publicKey", "shortId", "spiderX", "mldsa65Verify")) {
            assertFalse("tlsSettings must not carry Reality's $k", tls.has(k))
        }
        assertEquals("example.com", tls.getString("serverName"))
        assertEquals("chrome", tls.getString("fingerprint"))

        // A Reality link that still carries TLS-only fields.
        val realityLink = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&security=reality&sni=example.com&fp=chrome" +
            "&pbk=cHVibGlja2V5&sid=abcd&spx=%2F&pqv=verify" +
            "&alpn=h2&cs=aes&esr=1&ech=abc&vcn=example.com&pcs=xyz#reality-with-tls-leftovers"
        val rStream = ShardOutboundBuilder.outbound(profileOf(realityLink), "out-0").getJSONObject("streamSettings")
        assertEquals("reality", rStream.getString("security"))
        val r = rStream.getJSONObject("realitySettings")
        for (k in listOf("alpn", "cipherSuites", "curvePreferences", "enableSessionResumption",
            "echConfigList", "verifyPeerCertByName", "pinnedPeerCertSha256")) {
            assertFalse("realitySettings must not carry TLS-only $k", r.has(k))
        }
        assertEquals("cHVibGlja2V5", r.getString("publicKey"))
        assertEquals("abcd", r.getString("shortId"))
    }

    // ---- 3.5.49 item 18: an invalid value is refused with a reason ----

    @Test fun invalidSecurityDialModeAndTargetStrategyAreRefusedWithAReason() {
        val base = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=tcp&security=tls#base"
        )
        assertNull("a complete profile has no problem", V2Configs.inputProblem(base))

        val badSecurity = V2Configs.inputProblem(base.copy(security = "xtls"))
        assertNull("3.5.56: an unknown security must not block the import or the save", badSecurity)
        val refusedSecurity = V2Configs.refusal(base.copy(security = "xtls"))
        assertNotNull("an unknown security must be refused at the connect", refusedSecurity)
        assertTrue("the refusal must name it: $refusedSecurity", refusedSecurity!!.contains("security=xtls"))

        val badDial = V2Configs.inputProblem(base.copy(dialMode = "ttl.700"))
        assertNotNull("a broken dialMode must be refused", badDial)
        assertEquals("dialMode", badDial!!.first)
        assertEquals(ShardDialMode.problem("ttl.700"), badDial.second)

        val badStrategy = V2Configs.inputProblem(base.copy(targetStrategy = "UseTheForce"))
        assertNotNull("a custom targetStrategy must be refused", badStrategy)
        assertEquals("targetStrategy", badStrategy!!.first)
        assertNull("a listed targetStrategy is fine", V2Configs.inputProblem(base.copy(targetStrategy = "UseIPv4")))
    }

    // ---- 3.5.49 item 19: an incomplete link is never imported ----

    @Test fun incompleteInputIsNeverImported() {
        val vmessBadPort = "vmess://" + b64(JSONObject().apply {
            put("v", "2"); put("ps", "x"); put("add", "192.0.2.1"); put("port", "70000")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("net", "tcp")
        }.toString())
        val cases = listOf(
            "vless port 70000" to "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:70000?encryption=none#vless",
            "trojan port 0" to "trojan://pw@192.0.2.1:0?security=tls#trojan",
            "ss port 65536" to "ss://YWVzLTEyOC1nY206cGFzcw@192.0.2.1:65536#ss",
            "socks port 70000" to "socks://192.0.2.1:70000#socks",
            "hysteria2 port 70000" to "hysteria2://pw@192.0.2.1:70000#hy2",
            "vmess port 70000" to vmessBadPort,
            "vless without id" to "vless://@192.0.2.1:443?encryption=none#vless",
            "trojan without password" to "trojan://@192.0.2.1:443?security=tls#trojan",
            "hysteria2 without auth" to "hysteria2://192.0.2.1:443#hy2",
            "shadowsocks without password" to "ss://" + b64("aes-128-gcm:") + "@192.0.2.1:8388#ss",
            "shadowsocks without method" to "ss://" + b64(":cGFzcw==") + "@192.0.2.1:8388#ss",
        )
        val accepted = cases.filter { (_, link) -> V2Configs.parseLine(link) != null }.map { it.first }
        assertTrue("accepted incomplete links: $accepted", accepted.isEmpty())
        // the complete ones still come in
        assertNotNull(V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none#ok"))
        assertNotNull(V2Configs.parseLine("socks://192.0.2.1:1080#socks-no-auth"))
        assertNotNull(V2Configs.parseLine("hysteria2://pw@192.0.2.1#hy2-default-port"))
    }

    // ---- 3.5.49 item 21: what a link carries but the parser overrides or does not read is named ----

    @Test fun aShadowsocksPluginOtherThanObfsHttpIsNamed() {
        val link = "ss://" + b64("aes-256-gcm:pw") + "@192.0.2.1:8388?plugin=" +
            enc("v2ray-plugin;tls") + "#ss-plugin"
        val p = profileOf(link)
        val notes = ShardOutboundBuilder.notes(p)
        assertTrue("plugin not named: $notes", notes.any { it.contains("plugin=") && it.contains("v2ray-plugin") })
        // the reference's obfs=http form is still read and not called dropped
        val obfs = profileOf("ss://" + b64("aes-256-gcm:pw") + "@192.0.2.1:8388?plugin=" +
            enc("obfs-local;obfs=http;obfs-host=a.example;path=/x") + "#ss-obfs")
        assertEquals("http", obfs.headerType)
        assertEquals("a.example", obfs.host)
        assertEquals("/x", obfs.path)
        assertTrue(ShardOutboundBuilder.notes(obfs).none { it.contains("plugin=") })
    }

    @Test fun socksVersionDistinctionIsKeptAndNamed() {
        val four = profileOf("socks4://192.0.2.1:1080#s4")
        assertTrue("socks4 scheme lost: ${V2Configs.toLink(four)}", V2Configs.toLink(four).startsWith("socks4://"))
        assertTrue(ShardOutboundBuilder.notes(four).any { it.contains("socks4") })
        val five = profileOf("socks5://192.0.2.1:1080#s5")
        assertTrue(V2Configs.toLink(five).startsWith("socks://"))
    }

    @Test fun forcedMasqueAndHysteria2ValuesAreNamed() {
        val m = profileOf("masque://pw@192.0.2.1:443?publickey=" + enc("cGVlcg") + "&security=none&insecure=1#m")
        val mn = ShardOutboundBuilder.notes(m).joinToString("\n")
        assertTrue("forced security not named: $mn", mn.contains("masque: security="))
        assertTrue("forced insecure not named: $mn", mn.contains("insecure=1"))

        val hy = profileOf("hysteria2://pw@192.0.2.1:443?alpn=h2#hy2")
        val hyNotes = ShardOutboundBuilder.notes(hy).joinToString("\n")
        assertTrue("forced alpn not named: $hyNotes", hyNotes.contains("alpn=h2") && hyNotes.contains("h3"))
        val alpn = ShardOutboundBuilder.outbound(hy, "out-0").getJSONObject("streamSettings")
            .getJSONObject("tlsSettings").getJSONArray("alpn")
        assertEquals(1, alpn.length())
        assertEquals("h3", alpn.getString(0))
    }

    @Test fun duplicateAndValuelessQueryKeysAreNamed() {
        val p = profileOf("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&security=tls&sni=a.example&sni=b.example&fp#dup")
        val n = ShardOutboundBuilder.notes(p).joinToString("\n")
        assertTrue("duplicate key not named: $n", n.contains("sni") && n.contains("2 times"))
        assertTrue("valueless key not named: $n", n.contains("fp") && n.contains("no value"))
    }

    @Test fun commonBooleanSpellingsAreRead() {
        val t = profileOf("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&security=tls&insecure=true&esr=true#bool")
        assertEquals(true, t.insecure)
        assertEquals(true, t.enableSessionResumption)
        val f = profileOf("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&security=tls&insecure=0&esr=false#bool2")
        assertEquals(false, f.insecure)
        assertEquals(false, f.enableSessionResumption)
        // vmess JSON booleans
        val vm = profileOf("vmess://" + b64(JSONObject().apply {
            put("v", "2"); put("ps", "x"); put("add", "192.0.2.1"); put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("net", "tcp")
            put("tls", "tls"); put("esr", true); put("insecure", true)
        }.toString()))
        assertEquals(true, vm.insecure)
        assertEquals(true, vm.enableSessionResumption)
    }

    // ---- 3.5.49 item 22: a cleared box stays cleared across save and reopen ----

    @Test fun clearedBoxesStayCleared() {
        val wg = profileOf(
            "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820?publickey=${enc("cGVlcg")}" +
                "&address=172.16.0.2%2F32&mtu=1420#wg"
        )
        assertEquals("1420", wg.mtu)
        val wgState = V2Configs.editorState(wg)
        wgState.texts["mtu"] = ""
        val wgSaved = save(wg, wgState)
        assertEquals("cleared MTU was written back", null, wgSaved.mtu)
        // the reference's own default: WireguardFmt.parse fills an absent mtu
        // with WIREGUARD_LOCAL_MTU (1420), so the reopened box shows 1420 again
        assertEquals("1420", profileOf(V2Configs.toLink(wgSaved)).mtu)

        val kcp = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=kcp&mtu=1350&tti=50#kcp"
        )
        assertEquals(1350, kcp.kcpMtu ?: -1)
        val kcpState = V2Configs.editorState(kcp)
        kcpState.texts["kcpMtu"] = ""
        kcpState.texts["kcpTti"] = ""
        val kcpReopened = profileOf(V2Configs.toLink(save(kcp, kcpState)))
        assertEquals("cleared kcp MTU must not come back", null, kcpReopened.kcpMtu)
        assertEquals("cleared kcp TTI must not come back", null, kcpReopened.kcpTti)

        // a cleared host/path/sni on a ws link stay empty
        val ws = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?encryption=none&type=ws&path=%2Fws&host=a.example&security=tls&sni=b.example#ws"
        )
        val wsState = V2Configs.editorState(ws)
        wsState.texts["host"] = ""
        wsState.texts["path"] = ""
        wsState.texts["sni"] = ""
        val wsReopened = profileOf(V2Configs.toLink(save(ws, wsState)))
        assertEquals(null, wsReopened.host)
        assertEquals(null, wsReopened.path)
        assertEquals(null, wsReopened.sni)

        // the reference's own defaults, named in the report: an empty remarks
        // fragment reads back as "none", and a Hysteria2 link with no port is 443
        val r = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none#name"
        )
        val rState = V2Configs.editorState(r)
        rState.texts["remarks"] = ""
        val rSaved = save(r, rState)
        assertEquals("", rSaved.remarks)
        assertEquals("none", profileOf(V2Configs.toLink(rSaved)).remarks)

        val hy = profileOf("hysteria2://pw@192.0.2.1:8443#hy2")
        val hyState = V2Configs.editorState(hy)
        hyState.texts["serverPort"] = ""
        val hySaved = save(hy, hyState)
        assertEquals("", hySaved.serverPort)
        assertEquals("443", profileOf(V2Configs.toLink(hySaved)).serverPort)
    }

    @Test fun pickingAnotherObfsKindDoesNotWipeWhatItHides() {
        val hy = profileOf(
            "hysteria2://pw@192.0.2.1:443?security=tls&obfs=gecko&obfs-password=s3cr3t" +
                "&minPacketSize=600&maxPacketSize=1300#hy"
        )
        val st = V2Configs.editorState(hy)
        assertEquals("s3cr3t", st.texts["obfsPassword"])
        V2Configs.onObfsPicked(st.picks, "none")
        assertEquals("none", st.picks["obfs"])
        assertEquals("picking none must not wipe the password", "s3cr3t", st.texts["obfsPassword"])
        assertEquals("600", st.texts["minPacketSize"])
        assertEquals("1300", st.texts["maxPacketSize"])
        // going back to gecko finds them again, and the save keeps them
        V2Configs.onObfsPicked(st.picks, "gecko")
        val saved = save(hy, st)
        assertEquals("gecko", saved.obfs)
        assertEquals("s3cr3t", saved.obfsPassword)
        assertEquals("600", saved.minPacketSize)
    }

    @Test fun everyProtocolTypeBuildsAnOutbound() {
        val links = listOf(
            vlessTlsLink(),
            "trojan://${enc("pw")}@192.0.2.1:443?security=tls&sni=example.com&type=ws&path=%2Ft#trojan",
            "socks://${enc("user:pass")}@192.0.2.1:1080#socks",
            "ss://${b64("aes-256-gcm:pw")}@192.0.2.1:8388#ss",
            "hysteria2://pw@192.0.2.1:443?security=tls&sni=example.com&obfs=salamander&obfs-password=s3cr3t#hy2",
            "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820?publickey=${enc("cHVibGlja2V5")}&address=172.16.0.2%2F32#wg",
            masqueLink(),
        )
        val protocols = listOf("vless", "trojan", "socks", "shadowsocks", "hysteria", "wireguard", "masque")
        for ((i, link) in links.withIndex()) {
            val p = profileOf(link)
            val out = ShardOutboundBuilder.outbound(p, "out-0")
            assertEquals("out-0", out.getString("tag"))
            assertEquals(protocols[i], out.getString("protocol"))
            assertTrue("${p.configType}: no address", out.getJSONObject("settings").getString("address").isNotEmpty())
        }
    }
}
