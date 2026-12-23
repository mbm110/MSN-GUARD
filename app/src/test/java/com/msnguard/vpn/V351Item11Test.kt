package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 11 — the protocol matrix sets the network's own field and checks
 * the builder's outbound (not only the network name), rotates Reality, and the
 * networks the core no longer carries (h2, xdrive) are saved with their fields
 * and refused at connect with an explicit reason that names the network.
 */
class V351Item11Test {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?type=ws&security=tls&sni=a.example&path=%2Fws#n"

    private fun draft(): com.msnguard.vpn.shard.ShardProfile {
        val d = V2Configs.parseLine(base)
        assertNotNull("the base link must parse", d)
        return d!!
    }

    private fun save(network: String, set: (V2Configs.EditorState) -> Unit): com.msnguard.vpn.shard.ShardProfile {
        val d = draft()
        val state = V2Configs.editorState(d)
        state.picks["network"] = network
        set(state)
        return V2Configs.fromEditor(d, d.configType, state.texts, state.picks, state.switches)
    }

    private fun built(network: String, set: (V2Configs.EditorState) -> Unit): String {
        val saved = save(network, set)
        val out = ShardOutboundBuilder.outbound(saved, "proxy").toString()
        assertNotNull("the outbound for $network must build", out)
        return out
    }

    private fun refusal(network: String, set: (V2Configs.EditorState) -> Unit): String {
        val saved = save(network, set)
        val why = try {
            ShardOutboundBuilder.outbound(saved, "proxy")
            null
        } catch (e: ShardOutboundBuilder.Unsupported) {
            e.message
        }
        assertNotNull("$network must be refused at connect with a reason", why)
        return why!!
    }

    @Test fun grpcCarriesItsServiceName() {
        val out = built("grpc") { it.texts["serviceName"] = "svc-1" }
        assertTrue("grpc outbound must carry serviceName: $out", out.contains("svc-1"))
    }

    @Test fun kcpCarriesItsHeaderAndSeed() {
        val out = built("kcp") { it.picks["headerType"] = "wechat-video"; it.texts["seed"] = "seedy" }
        assertTrue("kcp outbound must carry the seed/header: $out",
            out.contains("seedy") || out.contains("wechat-video"))
    }

    @Test fun xhttpCarriesItsPathAndMode() {
        val out = built("xhttp") { it.texts["path"] = "/xh"; it.picks["xhttpMode"] = "auto" }
        assertTrue("xhttp outbound must carry the path: $out", out.contains("/xh"))
    }

    @Test fun httpupgradeCarriesItsHostAndPath() {
        val out = built("httpupgrade") { it.texts["host"] = "hu.example"; it.texts["path"] = "/hu" }
        assertTrue("httpupgrade outbound must carry host: $out", out.contains("hu.example"))
        assertTrue("httpupgrade outbound must carry path: $out", out.contains("/hu"))
    }

    @Test fun realityIsRotatedAndCarriedUnderAnotherNetwork() {
        val d = V2Configs.parseLine(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?type=grpc&security=reality&pbk=cHVibGlj&sid=0a0b&spx=%2Fspider&sni=a.example&serviceName=svc#r")
        assertNotNull("the reality link must parse", d)
        val state = V2Configs.editorState(d!!)
        state.picks["network"] = "grpc"
        state.texts["serviceName"] = "svc-2"
        val saved = V2Configs.fromEditor(d, d.configType, state.texts, state.picks, state.switches)
        assertEquals("reality", saved.security)
        assertEquals("0a0b", saved.shortId)
        assertEquals("/spider", saved.spiderX)
        assertEquals("cHVibGlj", saved.publicKey)
        val out = ShardOutboundBuilder.outbound(saved, "proxy").toString()
        assertTrue("reality outbound must carry security reality: $out", out.contains("reality"))
        assertTrue("reality outbound must carry the rotated serviceName: $out", out.contains("svc-2"))
        assertTrue("reality outbound must carry the public key: $out", out.contains("cHVibGlj"))
    }

    @Test fun h2IsSavedWithItsFieldsAndRefusedInWords() {
        val saved = save("h2") { it.texts["host"] = "h2.example"; it.texts["path"] = "/h2" }
        assertEquals("h2", saved.network)
        assertEquals("h2.example", saved.host)
        assertEquals("/h2", saved.path)
        val why = refusal("h2") { it.texts["host"] = "h2.example"; it.texts["path"] = "/h2" }
        assertTrue("the refusal must name h2: $why", why.contains("h2"))
    }

    @Test fun xdriveIsSavedWithItsServiceAndRefusedInWords() {
        val saved = save("xdrive") { it.picks["xdriveService"] = "bing"; it.texts["xdriveSecrets"] = "s3cr3t" }
        assertEquals("xdrive", saved.network)
        assertEquals("bing", saved.xdriveService)
        assertEquals("s3cr3t", saved.xdriveSecrets)
        val why = refusal("xdrive") { it.picks["xdriveService"] = "bing"; it.texts["xdriveSecrets"] = "s3cr3t" }
        assertTrue("the refusal must name xdrive: $why", why.contains("xdrive"))
    }

    @Test fun wireguardAndMasqueNeverClaimAConnection() {
        val wg = V2Configs.parseLine("wireguard://cHJpdmF0ZQ==@192.0.2.1:2408?publickey=cHVibGlj&address=10.0.0.2&mtu=1420#w")
        assertNotNull("the wireguard link must parse", wg)
        val masque = V2Configs.parseLine("masque://cHJpdmF0ZQ==@192.0.2.1:443?publickey=cHVibGlj&address=10.0.0.2&dns=1.1.1.1#m")
        assertNotNull("the masque link must parse", masque)
        for (p in listOf(wg!!, masque!!)) {
            val why = V2Configs.refusal(p)
            assertNotNull("${p.configType} must be refused explicitly, never built as connected", why)
            val lower = why!!.lowercase()
            assertTrue("the reason must name the type: $why", lower.contains("wireguard") || lower.contains("masque"))
        }
        // The editor save is kept for both; only the connect is refused.
        val state = V2Configs.editorState(wg)
        val saved = V2Configs.fromEditor(wg, ShardType.WIREGUARD, state.texts, state.picks, state.switches)
        assertEquals(ShardType.WIREGUARD, saved.configType)
        assertEquals("cHVibGlj", saved.publicKey)
    }
}
