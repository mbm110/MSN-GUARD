package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.60 item 1 — kcp and the xhttp modes, to the reference's own shape.
 *
 * kcp: the pinned core does not read kcpSettings.seed or kcpSettings.header
 * (patterniha/xray-core infra/conf/transport_method.go, KCPConfig.Build consumes
 * Mtu, Tti, UpCap, DownCap, CwndMultiplier and MaxSendingWindow only), so the
 * seed and the header written there were dropped in silence. The reference app
 * carries them as finalmask.udp masks of type "mkcp-legacy"
 * (PattNG CoreOutboundBuilder.kt:747-789), the shape the core reads
 * (patterniha/xray-core infra/conf/transport_finalmask.go:810-843).
 *
 * xhttp: the reference offers four modes and no more (arrays.xml:171-176) and
 * the core reads any other value as its default (splithttp/dialer.go:347-356);
 * a mode the editor never offers must be refused by name at connect, as every
 * other unknown value is.
 */
class V360KcpXhttpTest {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?type=ws&security=tls&sni=a.example&path=%2Fws#n"

    private fun saved(network: String, set: (V2Configs.EditorState) -> Unit): ShardProfile {
        val draft = V2Configs.parseLine(base)
        assertNotNull("the base link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        state.picks["network"] = network
        set(state)
        return V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
    }

    private fun stream(network: String, set: (V2Configs.EditorState) -> Unit): JSONObject =
        JSONObject(ShardOutboundBuilder.outbound(saved(network, set), "proxy").toString())
            .getJSONObject("streamSettings")

    private fun masks(st: JSONObject): List<JSONObject> {
        val udp = st.getJSONObject("finalmask").getJSONArray("udp")
        return (0 until udp.length()).map { udp.getJSONObject(it) }
    }

    @Test fun kcpSeedAndHeaderAreFinalmaskMasksNotKcpSettings() {
        val st = stream("kcp") { it.picks["headerType"] = "wechat-video"; it.texts["seed"] = "seedy" }
        val kcp = st.getJSONObject("kcpSettings")
        assertFalse("the pinned core does not read kcpSettings.seed: $kcp", kcp.has("seed"))
        assertFalse("the pinned core does not read kcpSettings.header: $kcp", kcp.has("header"))
        val udp = masks(st)
        assertEquals("a seed mask and a header mask, as the reference writes: $udp", 2, udp.size)
        assertEquals("the seed must travel as an mkcp-legacy mask", "mkcp-legacy", udp[0].getString("type"))
        assertEquals("seedy", udp[0].getJSONObject("settings").getString("value"))
        assertEquals("mkcp-legacy", udp[1].getString("type"))
        assertEquals("wechat-video is written as wechat, as the reference maps it",
            "wechat", udp[1].getJSONObject("settings").getString("header"))
    }

    @Test fun kcpWithoutASeedStillWritesThePlainLegacyMask() {
        val st = stream("kcp") { }
        val udp = masks(st)
        assertEquals("the reference always writes the legacy mask: $udp", 1, udp.size)
        assertEquals("mkcp-legacy", udp[0].getString("type"))
        assertTrue("a seedless mask carries no settings: $udp", udp[0].optJSONObject("settings") == null)
    }

    @Test fun kcpDnsHeaderCarriesTheHostAsItsValue() {
        val st = stream("kcp") { it.picks["headerType"] = "dns"; it.texts["host"] = "kcp.example" }
        val dns = masks(st).firstOrNull { m ->
            m.optJSONObject("settings")?.optString("header") == "dns"
        }
        assertNotNull("the dns header must be a mask of its own", dns)
        assertEquals("kcp.example", dns!!.getJSONObject("settings").getString("value"))
    }

    @Test fun everyXhttpModeTheEditorOffersIsCarried() {
        for (mode in V2Configs.xhttpModeOptions()) {
            val st = stream("xhttp") { it.picks["xhttpMode"] = mode }
            assertEquals("xhttp must carry the mode the editor offers",
                mode, st.getJSONObject("xhttpSettings").getString("mode"))
        }
        assertEquals("the reference offers exactly these four modes",
            listOf("auto", "packet-up", "stream-up", "stream-one"), V2Configs.xhttpModeOptions())
    }

    @Test fun anXhttpModeTheEditorNeverOffersIsRefusedByName() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=xhttp&security=tls&sni=a.example&path=%2Fxh&mode=stream-two#bad-mode"
        val parsed = V2Configs.parseLine(link)
        assertNotNull("the link stays importable; the connect is where it is refused", parsed)
        val why = try {
            ShardOutboundBuilder.outbound(parsed!!, "proxy")
            null
        } catch (e: ShardOutboundBuilder.Unsupported) {
            e.message
        }
        assertNotNull("an unknown xhttp mode must be refused at connect", why)
        assertTrue("the refusal must name the value: $why", why!!.contains("xhttpMode=stream-two"))
    }
}
