package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * 3.5.52 mux: the reference's per-profile mux
 * (PattNG CoreOutboundBuilder.updateOutboundWithGlobalSettings,
 * ProfileItem.mux*, BaseServerActivity.CommonMuxFields,
 * AppConfig.DEFAULT_MUX_MAX_INNER_CONNS / DEFAULT_MUX_XUDP_MAX_INNER_CONNS).
 *
 * Mux is OFF unless the config says so; SHARD must not force it on (the old
 * ShardConfigs.muxFor); XHTTP stays off even when enabled; only VLESS and VMess
 * ever get a multiplex object. The reference keeps mux on the profile and
 * writes no link keys; our store is the link, so the keys are `mux` and the
 * five field names.
 */
class V2MuxFieldsTest {

    /** The base VLESS link; [query] is appended BEFORE the fragment, where a
     *  real link carries it — `...#name&mux=1` would sit inside the fragment
     *  and no parser would see it. */
    private fun vless(query: String = ""): String =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?type=tcp&security=tls&sni=example.com" +
            (if (query.isEmpty()) "" else "&" + query) + "#mux-vless"

    private fun b64(v: String): String =
        Base64.getEncoder().encodeToString(v.toByteArray(Charsets.UTF_8))

    private fun vmessLink(extra: JSONObject.() -> Unit = {}): String {
        val json = JSONObject()
            .put("v", "2").put("ps", "mux-vmess").put("add", "192.0.2.1").put("port", "443")
            .put("id", "11111111-2222-3333-4444-555555555555").put("aid", "0")
            .put("scy", "auto").put("net", "tcp").put("tls", "tls").put("sni", "example.com")
        json.extra()
        return "vmess://" + b64(json.toString())
    }

    /** Parse a link, let the editor save it, and return the reopened profile. */
    private fun roundTrip(link: String): ShardProfile {
        val draft = V2Configs.parseLine(link)
        assertNotNull("link must parse: $link", draft)
        val state = V2Configs.editorState(draft!!)
        val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val reopened = V2Configs.parseLine(V2Configs.toLink(edited))
        assertNotNull("saved link must reopen", reopened)
        return reopened!!
    }

    private fun multiplexOf(p: ShardProfile): JSONObject? =
        ShardOutboundBuilder.outbound(p, "proxy").getJSONObject("settings").optJSONObject("multiplex")

    // ---- 1. default off --------------------------------------------------------

    @Test fun vlessWithoutMuxKeysIsOffAndWritesNoMultiplex() {
        val p = V2Configs.parseLine(vless())!!
        assertFalse("mux must default OFF", p.muxEnabled == true)
        assertNull("no multiplex object without an enabled mux", multiplexOf(p))
    }

    // ---- 2. the link's own mux keys reach the model ----------------------------

    @Test fun vlessMuxKeysParseIntoTheModel() {
        val link = vless(
            "mux=1&muxMaxInnerConns=4&muxXudpMaxInnerConns=6&muxMaxReuseTimes=50" +
                "&muxXudpMaxReuseTimes=20&muxXudpProxyUDP443=skip",
        )
        val p = V2Configs.parseLine(link)!!
        assertTrue("mux must be on from the link", p.muxEnabled == true)
        assertEquals(4, p.muxMaxInnerConns ?: 0)
        assertEquals(6, p.muxXudpMaxInnerConns ?: 0)
        assertEquals(50, p.muxMaxReuseTimes ?: 0)
        assertEquals(20, p.muxXudpMaxReuseTimes ?: 0)
        assertEquals("skip", p.muxXudpProxyUDP443)
    }

    // ---- 3. the link's mux survives a save -------------------------------------

    @Test fun vlessMuxSurvivesSaveAndReopen() {
        val link = vless("mux=1&muxMaxInnerConns=4&muxXudpMaxInnerConns=6&muxXudpProxyUDP443=skip")
        val back = roundTrip(link)
        assertTrue("mux on must survive a save", back.muxEnabled == true)
        assertEquals(4, back.muxMaxInnerConns ?: 0)
        assertEquals(6, back.muxXudpMaxInnerConns ?: 0)
        assertEquals("skip", back.muxXudpProxyUDP443)
    }

    // ---- 4. the editor's switch writes mux into the link -----------------------

    @Test fun editorSwitchOnWritesMuxIntoTheSavedLink() {
        val draft = V2Configs.parseLine(vless())!!
        val state = V2Configs.editorState(draft)
        state.switches["muxEnabled"] = true
        state.texts["muxMaxInnerConns"] = "5"
        val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertTrue("the switch must reach the profile", edited.muxEnabled == true)
        assertEquals(5, edited.muxMaxInnerConns ?: 0)
        val reopened = V2Configs.parseLine(V2Configs.toLink(edited))!!
        assertTrue("mux on must be in the saved link", reopened.muxEnabled == true)
        assertEquals(5, reopened.muxMaxInnerConns ?: 0)
    }

    // ---- 4b. the first save of a config without mux keeps its identity -------

    @Test fun firstSaveKeepsTheIdentityForAConfigWithoutMux() {
        val draft = V2Configs.parseLine(vless())!!
        val state = V2Configs.editorState(draft)
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals(
            "a config that never carried mux must not gain one on save",
            V2Configs.key(draft), V2Configs.key(saved),
        )
        assertNull("and no mux key may appear in its link", V2Configs.parseLine(V2Configs.toLink(saved))!!.muxEnabled)
    }

    @Test fun switchingAnEnabledMuxOffWritesFalse() {
        val draft = V2Configs.parseLine(vless("mux=1"))!!
        val state = V2Configs.editorState(draft)
        state.switches["muxEnabled"] = false
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertTrue("an explicit off is kept as false", saved.muxEnabled == false)
        assertNull("and the core gets no multiplex", multiplexOf(saved))
    }

    // ---- 5. the reference defaults (8 / 8) when a box is left empty ------------

    @Test fun referenceDefaultsAreEightAndEight() {
        val draft = V2Configs.parseLine(vless())!!
        val state = V2Configs.editorState(draft)
        state.switches["muxEnabled"] = true
        val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val mux = multiplexOf(edited)
        assertNotNull("an enabled mux must build a multiplex object", mux)
        assertEquals(8, mux!!.getInt("maxInnerConns"))
        assertEquals(8, mux.getInt("xudpMaxInnerConns"))
    }

    // ---- 6. enabled mux writes the profile's own values ------------------------

    @Test fun enabledMuxWritesTheProfilesOwnValuesToTheCore() {
        val link = vless("mux=1&muxMaxInnerConns=4&muxXudpMaxInnerConns=6&muxXudpProxyUDP443=skip")
        val mux = multiplexOf(V2Configs.parseLine(link)!!)
        assertNotNull(mux)
        assertEquals(4, mux!!.getInt("maxInnerConns"))
        assertEquals(6, mux.getInt("xudpMaxInnerConns"))
        assertEquals("skip", mux.getString("xudpProxyUDP443"))
    }

    // ---- 7. XHTTP stays OFF even when enabled ---------------------------------

    @Test fun xhttpNeverGetsMuxEvenWhenEnabled() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?type=xhttp&security=tls&sni=example.com&mux=1#mux-xhttp"
        val p = V2Configs.parseLine(link)!!
        assertTrue("the switch itself is kept", p.muxEnabled == true)
        assertNull("XHTTP must not carry multiplex", multiplexOf(p))
    }

    // ---- 8. other types never get multiplex -----------------------------------

    @Test fun trojanNeverGetsMultiplexEvenWhenMuxIsSet() {
        val link = "trojan://pass@192.0.2.1:443?type=tcp&security=tls&sni=example.com&mux=1#mux-trojan"
        assertNull(multiplexOf(V2Configs.parseLine(link)!!))
    }

    @Test fun vmessMuxEnabledWritesMultiplex() {
        val link = vmessLink {
            put("mux", "1").put("muxMaxInnerConns", "3").put("muxXudpMaxInnerConns", "5")
        }
        val p = V2Configs.parseLine(link)
        assertNotNull("vmess link must parse", p)
        assertTrue("vmess mux on", p!!.muxEnabled == true)
        val mux = multiplexOf(p)
        assertNotNull("vmess mux must be applied", mux)
        assertEquals(3, mux!!.getInt("maxInnerConns"))
        assertEquals(5, mux.getInt("xudpMaxInnerConns"))
    }

    @Test fun vmessMuxSurvivesSaveAndReopen() {
        val back = roundTrip(vmessLink {
            put("mux", "1").put("muxMaxInnerConns", "3")
        })
        assertTrue(back.muxEnabled == true)
        assertEquals(3, back.muxMaxInnerConns ?: 0)
    }

    // ---- 9. XTLS Vision keeps only the XUDP pool ------------------------------

    @Test fun visionFlowLeavesMaxInnerConnsOut() {
        val link = vless("flow=xtls-rprx-vision&mux=1&muxMaxInnerConns=4")
        val mux = multiplexOf(V2Configs.parseLine(link)!!)
        assertNotNull(mux)
        assertFalse("Vision owns the TCP stream", mux!!.has("maxInnerConns"))
        assertTrue(mux.has("xudpMaxInnerConns"))
    }

    // ---- 10. SHARD must not force mux on --------------------------------------

    @Test fun shardDoesNotForceMux() {
        val src = listOf(
            java.io.File("src/main/java/com/msnguard/vpn/ShardConfigs.kt"),
            java.io.File("app/src/main/java/com/msnguard/vpn/ShardConfigs.kt"),
        ).first { it.isFile }.readText()
        assertFalse(
            "SHARD must not force mux on (old muxFor(node) injection)",
            src.contains("muxFor(node)?.let"),
        )
    }
}
