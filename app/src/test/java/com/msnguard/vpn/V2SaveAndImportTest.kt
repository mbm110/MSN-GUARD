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

/**
 * 3.5.50 items 8, 9 and 10: what the save path and the importer must keep.
 */
class V2SaveAndImportTest {

    // ---- item 8: the editor saves WireGuard and MASQUE, only connect refuses ----

    @Test fun wireguardEditsAreSavedNotRejectedAtSave() {
        val link = "wireguard://cHJpdmF0ZS1rZXk=@192.0.2.1:51820" +
            "?publickey=cHVibGljLWtleQ%3D%3D&address=10.0.0.2%2F32&mtu=1420&fm=&dialMode=oob.0#wg-save"
        val draft = V2Configs.parseLine(link)
        assertNotNull("wireguard link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals("the edited WireGuard profile must keep its public key", "cHVibGljLWtleQ==", edited.publicKey)
        val reopened = V2Configs.parseLine(V2Configs.toLink(edited))
        assertNotNull("the saved wireguard link must reopen", reopened)
        assertEquals("cHVibGljLWtleQ==", reopened!!.publicKey)
        // The refusal is a CONNECT refusal, not a save refusal: the profile exists.
        assertNotNull("connect must be refused in words", V2Configs.refusal(reopened))
    }

    @Test fun masqueEditsAreSavedNotRejectedAtSave() {
        val link = "masque://cHJpdmF0ZS1rZXk=@192.0.2.1:443" +
            "?publickey=cHVibGljLWtleQ%3D%3D&address=10.0.0.2%2F32&dns=1.1.1.1#mq-save"
        val draft = V2Configs.parseLine(link)
        assertNotNull("masque link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val reopened = V2Configs.parseLine(V2Configs.toLink(edited))
        assertNotNull("the saved masque link must reopen", reopened)
        assertEquals("cHVibGljLWtleQ==", reopened!!.publicKey)
        assertNotNull(V2Configs.refusal(reopened))
    }

    @Test fun h2AndHttpAndQuicAndXdriveNetworksAreSaved() {
        for (net in listOf("h2", "http", "quic", "xdrive")) {
            val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?encryption=none&type=$net&security=tls&sni=example.com&host=h.example&path=%2Fp#$net-save"
            val draft = V2Configs.parseLine(link)
            assertNotNull("$net link must parse", draft)
            val state = V2Configs.editorState(draft!!)
            val edited = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
            assertEquals("the $net network must survive the save", net, edited.network)
            assertNotNull("the $net refusal belongs to connect", V2Configs.refusal(edited))
        }
    }

    // ---- item 9: the obfuscation negation is honoured in the outbound ----

    @Test fun hysteria2ObfsNoneWritesNoUdpMaskInTheOutbound() {
        // 3.5.51 piece two, fix 2 (the user's decision): the negation and its
        // password are kept in the link — nothing is masked, nothing is sent
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=none&obfs-password=s3cret#hy2-none")
        assertNotNull(p)
        assertEquals("obfs=none keeps the negation as written", "none", p!!.obfs)
        assertEquals("obfs=none keeps the password beside the negation", "s3cret", p.obfsPassword)
        assertTrue(
            "the ignored obfs password must be named: " + ShardOutboundBuilder.notes(p),
            ShardOutboundBuilder.notes(p).any { it.contains("obfs-password") },
        )
        val out = ShardOutboundBuilder.outbound(p, "proxy")
        val stream = out.getJSONObject("streamSettings")
        val fm = stream.optJSONObject("finalmask")
        if (fm != null) {
            val udp = fm.optJSONArray("udp")
            val types = (0 until (udp?.length() ?: 0)).map { udp!!.getJSONObject(it).optString("type") }
            assertFalse("obfs=none must not write a salamander mask: $types", types.contains("salamander"))
        }
    }

    @Test fun obfsNoneStaysNoneThroughSaveAndReopen() {
        val draft = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=none&obfs-password=s3cret#hy2-none")!!
        val st = V2Configs.editorState(draft)
        val saved = V2Configs.fromEditor(draft, draft.configType, st.texts, st.picks, st.switches)
        val link = V2Configs.toLink(saved)
        assertTrue("the link keeps the negation: $link", link.contains("obfs=none"))
        assertTrue("the link keeps the password beside the negation: $link", link.contains("obfs-password=s3cret"))
        val reopened = V2Configs.parseLine(link)!!
        val out = ShardOutboundBuilder.outbound(reopened, "proxy")
        val fm = out.getJSONObject("streamSettings").optJSONObject("finalmask")
        val udp = fm?.optJSONArray("udp")
        val types = (0 until (udp?.length() ?: 0)).map { udp!!.getJSONObject(it).optString("type") }
        assertFalse("the saved and reopened link must still write no mask: $types", types.contains("salamander"))
    }

    @Test fun salamanderWithoutAPasswordWritesNoMask() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=salamander#hy2-nopw")
        assertNotNull(p)
        val out = ShardOutboundBuilder.outbound(p!!, "proxy")
        val fm = out.getJSONObject("streamSettings").optJSONObject("finalmask")
        val udp = fm?.optJSONArray("udp")
        val types = (0 until (udp?.length() ?: 0)).map { udp!!.getJSONObject(it).optString("type") }
        assertFalse("salamander with no password cannot make a mask: $types", types.contains("salamander"))
    }

    @Test fun anExplicitSalamanderWithPasswordStillWritesIt() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=salamander&obfs-password=s3cret#hy2-ok")
        assertNotNull(p)
        val out = ShardOutboundBuilder.outbound(p!!, "proxy")
        val fm = out.getJSONObject("streamSettings").optJSONObject("finalmask")
        val udp = fm!!.getJSONArray("udp")
        val types = (0 until udp.length()).map { udp.getJSONObject(it).optString("type") }
        assertTrue("salamander must be written when it is asked for with a password: $types", types.contains("salamander"))
    }

    // ---- item 10: a bad value is refused with its reason, not blanked or coerced ----

    // ---- 3.5.56: an unknown security value imports and is refused at the connect ----

    @Test fun anUnknownSecurityImportsAndIsRefusedAtConnectWithItsName() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=banana#bad-sec"
        val raw = com.msnguard.vpn.shard.VlessFmt.parse(link)
        assertNotNull("the link must parse so the refusal can name the value", raw)
        assertNull("an unknown security must not block the import", V2Configs.inputProblem(raw!!))
        val kept = V2Configs.parseLine(link)
        assertNotNull("an unknown security must import as written", kept)
        assertEquals("banana", kept!!.security)
        val why = V2Configs.refusal(kept)
        assertNotNull("an unknown security must be refused at the connect", why)
        assertTrue("the refusal must name the value: $why", why!!.contains("banana"))
    }

    @Test fun anUnknownNetworkIsRefusedInWords() {
        val p = V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=carrier-pigeon&security=tls#bad-net")
        assertNotNull(p)
        assertEquals("carrier-pigeon", p!!.network)
        val why = V2Configs.refusal(p)
        assertNotNull("an unknown network must not fall back to tcp silently", why)
        assertTrue("the refusal must name it: $why", why!!.contains("carrier-pigeon"))
    }

    @Test fun anUnknownFlowIsRefusedInWords() {
        val p = V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=tls&flow=xtls-rprx-magic#bad-flow")
        assertNotNull(p)
        val why = V2Configs.refusal(p!!)
        assertNotNull("an unknown flow must not be handed to the core", why)
        assertTrue("the refusal must name it: $why", why!!.contains("xtls-rprx-magic"))
    }

    @Test fun anUnknownObfsMethodIsRefusedNotTurnedIntoSalamander() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=mud&obfs-password=x#bad-obfs")
        assertNotNull(p)
        assertEquals("mud", p!!.obfs)
        val why = V2Configs.refusal(p)
        assertNotNull("an unknown obfs method must be refused", why)
        assertTrue("the refusal must name it: $why", why!!.contains("mud"))
    }

    @Test fun aBrokenPacketSizeTextIsRefusedNotSmoothed() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=gecko&obfs-password=x&minPacketSize=lots&maxPacketSize=1200#bad-size")
        assertNotNull(p)
        val why = V2Configs.refusal(p!!)
        assertNotNull("a non-numeric packet size must be refused, not smoothed to 512", why)
        assertTrue("the refusal must name the box: $why", why!!.contains("minPacketSize", ignoreCase = true))
    }

    @Test fun anUnknownHeaderTypeIsRefusedInWords() {
        val p = V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=tcp&headerType=banana&security=tls#bad-header")
        assertNotNull(p)
        val why = V2Configs.refusal(p!!)
        assertNotNull("an unknown header type must not silently become none", why)
        assertTrue("the refusal must name it: $why", why!!.contains("banana"))
    }

    @Test fun anUnknownModeIsRefusedInWords() {
        val p = V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=grpc&security=tls&mode=banana&serviceName=svc#bad-mode")
        assertNotNull(p)
        val why = V2Configs.refusal(p!!)
        assertNotNull("an unknown gRPC mode must be refused", why)
        assertTrue("the refusal must name it: $why", why!!.contains("banana"))
    }

    @Test fun aGoodLinkHasNoRefusal() {
        val p = V2Configs.parseLine("vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=tls&sni=example.com#ok")
        assertNotNull(p)
        assertNull("a healthy link must not be refused", V2Configs.refusal(p!!))
    }
}
