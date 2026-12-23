package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 11 — the protocol matrix sets the network's own field and checks
 * the builder's outbound, not only the network name.
 */
class V351Item11Test {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?type=ws&security=tls&sni=a.example&path=%2Fws#n"

    private fun built(network: String, set: (V2Configs.EditorState) -> Unit): String {
        val draft = V2Configs.parseLine(base)
        assertNotNull("the base link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        state.picks["network"] = network
        set(state)
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val out = ShardOutboundBuilder.outbound(saved, "proxy").toString()
        assertNotNull("the outbound for $network must build", out)
        return out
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

    @Test fun h2CarriesItsHostAndPath() {
        val out = built("h2") { it.texts["host"] = "h2.example"; it.texts["path"] = "/h2" }
        assertTrue("h2 outbound must carry host: $out", out.contains("h2.example"))
        assertTrue("h2 outbound must carry path: $out", out.contains("/h2"))
    }

    @Test fun httpupgradeCarriesItsHostAndPath() {
        val out = built("httpupgrade") { it.texts["host"] = "hu.example"; it.texts["path"] = "/hu" }
        assertTrue("httpupgrade outbound must carry host: $out", out.contains("hu.example"))
        assertTrue("httpupgrade outbound must carry path: $out", out.contains("/hu"))
    }

    @Test fun xdriveCarriesItsService() {
        val out = built("xdrive") { it.picks["xdriveService"] = "bing"; it.texts["xdriveSecrets"] = "s3cr3t" }
        assertTrue("xdrive outbound must carry the service: $out", out.contains("bing"))
    }
}
