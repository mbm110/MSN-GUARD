package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 15 — the protocol matrix must also rotate Reality, kcp, grpc,
 * xhttp, httpupgrade, h2 and xdrive through import, editor, save, link,
 * reopen and the outbound builder. WireGuard and MASQUE are refused in words,
 * never claimed to connect.
 */
class V350Item15Test {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#n"

    private fun cycle(network: String) {
        val draft = V2Configs.parseLine(base)
        assertNotNull("the base link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        state.picks["network"] = network
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val reopened = V2Configs.parseLine(V2Configs.toLink(saved))
        assertNotNull("the saved $network link must parse back", reopened)
        assertEquals("save/reopen must keep the $network transport", network, reopened!!.network)
        assertEquals("save/reopen must keep the profile key for $network",
            V2Configs.key(saved), V2Configs.key(reopened))
        val refused = V2Configs.refusal(reopened)
        if (refused == null) {
            ShardOutboundBuilder.outbound(reopened, "proxy")
        } else {
            assertTrue("a refusal for $network must say why in words: $refused", refused.isNotBlank())
        }
    }

    @Test fun tcpRotates() = cycle("tcp")
    @Test fun wsRotates() = cycle("ws")
    @Test fun kcpRotates() = cycle("kcp")
    @Test fun grpcRotates() = cycle("grpc")
    @Test fun xhttpRotates() = cycle("xhttp")
    @Test fun httpupgradeRotates() = cycle("httpupgrade")
    @Test fun h2Rotates() = cycle("h2")
    @Test fun xdriveRotates() = cycle("xdrive")

    @Test fun realityRotates() {
        val draft = V2Configs.parseLine(base)
        assertNotNull("the base link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        state.picks["security"] = "reality"
        state.texts["publicKey"] = "cHVibGlj"
        state.texts["shortId"] = "0a0b"
        state.texts["spiderX"] = "/spider"
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val reopened = V2Configs.parseLine(V2Configs.toLink(saved))
        assertNotNull("the saved reality link must parse back", reopened)
        assertEquals("reality", reopened!!.security)
        assertEquals("cHVibGlj", reopened.publicKey)
        assertEquals("0a0b", reopened.shortId)
        assertEquals("/spider", reopened.spiderX)
    }
}
