package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder
import java.util.Base64

/**
 * 3.5.49 item 31: every protocol, a plain simple link and the boundary values
 * go through the real round trip — import, editor, save, link, reopen, and the
 * outbound the builder writes. A shape that breaks in any step fails here.
 */
class V2ProtocolMatrixTest {

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8").replace("+", "%20")
    private fun b64(v: String): String = Base64.getEncoder().encodeToString(v.toByteArray(Charsets.UTF_8))

    private fun roundTrip(link: String) {
        val draft = V2Configs.parseLine(link)
        assertNotNull("the link must parse: $link", draft)
        val saved = V2Configs.fromEditor(
            draft!!, draft.configType, V2Configs.editorState(draft).texts,
            V2Configs.editorState(draft).picks, V2Configs.editorState(draft).switches,
        )
        val reopened = V2Configs.parseLine(V2Configs.toLink(saved))
        assertNotNull("the saved link must parse back: $link", reopened)
        assertEquals("save/reopen must keep the tunnel: $link", V2Configs.key(saved), V2Configs.key(reopened!!))
        // the outbound must build for the saved profile (the core would refuse otherwise)
        assertEquals("the saved profile must be buildable", null, V2Configs.refusal(reopened))
        ShardOutboundBuilder.outbound(reopened, "proxy")
    }

    @Test fun simpleVlessLinkRoundTrips() =
        roundTrip("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none#v")

    @Test fun vmessLinkRoundTrips() {
        val body = JSONObject()
            .put("v", "2").put("ps", "vm").put("add", "192.0.2.1").put("port", "443")
            .put("id", "11111111-2222-3333-4444-555555555555").put("aid", "0")
            .put("net", "tcp").put("type", "none").put("tls", "")
        roundTrip("vmess://" + b64(body.toString()))
    }

    @Test fun trojanLinkRoundTrips() =
        roundTrip("trojan://pw@192.0.2.1:443?security=tls&sni=example.com#t")

    @Test fun shadowsocksLinkRoundTrips() =
        roundTrip("ss://" + b64("aes-256-gcm:pass123") + "@192.0.2.1:8388#s")

    @Test fun socksLinkRoundTrips() =
        roundTrip("socks://" + enc("user:pass") + "@192.0.2.1:1080#k")

    @Test fun hysteria2LinkRoundTrips() =
        roundTrip("hysteria2://pw@192.0.2.1:443?sni=example.com#h")

    @Test fun boundaryPortsRoundTrip() {
        roundTrip("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:1?encryption=none#lo")
        roundTrip("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:65535?encryption=none#hi")
    }

    // 3.5.49 item 33: WireGuard and MASQUE are refused explicitly on the V2 xray
    // path. The test asserts the refusal, and never claims either one connects.
    @Test fun wireguardAndMasqueAreRefusedExplicitly() {
        val wg = V2Configs.parseLine("wireguard://pk@192.0.2.1:51820?publickey=pub#w")
        assertNotNull("wireguard must parse so its refusal can be checked", wg)
        assertTrue("wireguard must be refused: ${V2Configs.refusal(wg!!)}", V2Configs.refusal(wg) != null)
        val masque = V2Configs.parseLine("masque://key@192.0.2.1:443?publickey=cGVlcg&address=10.0.0.2#m")
        assertNotNull("masque must parse so its refusal can be checked", masque)
        assertTrue("masque must be refused: ${V2Configs.refusal(masque!!)}", V2Configs.refusal(masque) != null)
    }
}
