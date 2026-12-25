package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import com.msnguard.vpn.shard.ShardProfile
import java.net.URLEncoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.55: three editor items, proven through the editor's own entry points
 * (editorState -> fromEditor -> toLink -> parseLine -> outbound notes).
 *
 * 1. picking none for Hysteria2's obfs when only a password is carried:
 *    the reference clears BOTH the mask and the password on that pick
 *    (PattNG ui/mobile/server/ServerHysteria2Activity.kt:77-78:
 *     state.obfs = if (it == "none") "" else it; if (it == "none") state.obfsPassword = ""),
 *    so the saved link and the connection carry no mask and the password's
 *    fate is said out loud.
 * 2. Shadowsocks plugin: the reference reads plugin=obfs=http's obfs-host and
 *    path into host/path (PattNG fmt/ShadowsocksFmt.kt:54-64). Editing those
 *    two in the editor must not be laid over by the old plugin text on the
 *    next read, and two plugins that mean the same obfs=http config must be
 *    one duplicate.
 * 3. hidden fields applied for SOCKS and Hysteria2, and flow on a type whose
 *    editor has no flow field: named at save and at connect, never silent.
 *
 * RED on ab3ee29: the none pick keeps a lone password (toLink then writes
 * obfs=salamander back, so the mask returns), toLink writes the old plugin
 * text, key() compares the raw plugin text, and notes() names none of the
 * hidden fields.
 */
class V2EditorItemsTest {

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8").replace("+", "%20")

    private fun b64(v: String): String = java.util.Base64.getEncoder().encodeToString(v.toByteArray(Charsets.UTF_8))

    private fun profileOf(link: String): ShardProfile =
        V2Configs.parseLine(link) ?: error("link did not parse: $link")

    private fun save(draft: ShardProfile, state: V2Configs.EditorState): ShardProfile =
        V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)

    private fun maskTypesOf(p: ShardProfile): List<String> {
        val out = ShardOutboundBuilder.outbound(p, "proxy")
        val fm = out.getJSONObject("streamSettings").optJSONObject("finalmask")
        val udp = fm?.optJSONArray("udp")
        return (0 until (udp?.length() ?: 0)).map { udp!!.getJSONObject(it).optString("type") }
    }

    private val creds = "YWVzLTI1Ni1nY206cGFzcw==" // aes-256-gcm:pass

    private fun ssLink(plugin: String, name: String): String =
        "ss://$creds@192.0.2.1:8388/?plugin=${enc(plugin)}#$name"

    // ---- item 1: none for obfs when only the password is carried ----

    @Test fun nonePickWithOnlyPasswordRemovesTheMaskAndClearsThePassword() {
        val draft = profileOf("hysteria2://pw@192.0.2.1:443?obfs-password=s3cr3t#hy2-pw")
        val state = V2Configs.editorState(draft)
        assertEquals("the picker shows the mask the lone password builds", "salamander", state.picks["obfs"])
        state.picks["obfs"] = "none"
        // the box is hidden after the pick; the text it held is still in the map
        state.texts["obfsPassword"] = "s3cr3t"
        val saved = save(draft, state)

        assertEquals("none clears the mask", null, saved.obfs)
        assertEquals("none clears the password with it, as the reference's pick does", null, saved.obfsPassword)

        val link = V2Configs.toLink(saved)
        assertFalse("the saved link carries no obfs: $link", link.contains("obfs="))
        assertFalse("the saved link carries no obfs-password: $link", link.contains("obfs-password"))

        val reopened = profileOf(link)
        assertFalse("the connection builds no mask for it", maskTypesOf(reopened).contains("salamander"))
        assertEquals("the reopened pick shows none", "none", V2Configs.editorState(reopened).picks["obfs"])

        val notes = V2Configs.saveNotes(saved)
        assertTrue(
            "the password's fate is said at save: $notes",
            notes.any { it.contains("obfs=none") && it.contains("obfs-password removed") },
        )
    }

    @Test fun nonePickWithMaskAndPasswordClearsBoth() {
        val draft = profileOf("hysteria2://pw@192.0.2.1:443?obfs=salamander&obfs-password=s3cr3t#hy2-named")
        val state = V2Configs.editorState(draft)
        state.picks["obfs"] = "none"
        val saved = save(draft, state)
        assertEquals(null, saved.obfs)
        assertEquals(null, saved.obfsPassword)
        assertFalse(maskTypesOf(saved).contains("salamander"))
        assertTrue(V2Configs.saveNotes(saved).any { it.contains("obfs-password removed") })
    }

    @Test fun nonePickWithNoPasswordOnlySaysTheMaskIsGone() {
        val draft = profileOf("hysteria2://pw@192.0.2.1:443?obfs=salamander#hy2-mask")
        val state = V2Configs.editorState(draft)
        state.picks["obfs"] = "none"
        val saved = save(draft, state)
        assertEquals(null, saved.obfs)
        assertEquals(null, saved.obfsPassword)
        val notes = V2Configs.saveNotes(saved)
        assertTrue(notes.any { it.contains("obfs=none: no mask is built") })
        assertFalse("no password was there to remove: $notes", notes.any { it.contains("obfs-password removed") })
    }

    @Test fun anImportedExplicitNoneIsKeptAsWrittenOnAnUntouchedSave() {
        // 3.5.51: a link that already carries obfs=none keeps the negation and
        // its password as written; the picker shows none and nothing was chosen
        // anew, so the editor save does not clear them.
        val draft = profileOf("hysteria2://pw@192.0.2.1:443?obfs=none&obfs-password=s3cr3t#hy2-explicit")
        assertEquals("none", draft.obfs)
        val saved = save(draft, V2Configs.editorState(draft))
        assertEquals("none", saved.obfs)
        assertEquals("s3cr3t", saved.obfsPassword)
        val link = V2Configs.toLink(saved)
        assertTrue(link.contains("obfs=none"))
        assertTrue(link.contains("obfs-password=s3cr3t"))
        assertFalse(maskTypesOf(saved).contains("salamander"))
    }

    // ---- item 2: the Shadowsocks plugin keeps edited host/path; equivalence ----

    @Test fun editingHostAndPathOnAPluginConfigIsNotLostOnSave() {
        val draft = profileOf(ssLink("obfs-local;obfs=http;obfs-host=old.example;path=/old", "ss-plugin"))
        assertEquals("old.example", draft.host)
        assertEquals("/old", draft.path)
        val state = V2Configs.editorState(draft)
        state.texts["host"] = "new.example"
        state.texts["path"] = "/new"
        val saved = save(draft, state)

        val reopened = profileOf(V2Configs.toLink(saved))
        assertEquals("the edited host survives the save", "new.example", reopened.host)
        assertEquals("the edited path survives the save", "/new", reopened.path)
        assertEquals("http", reopened.headerType)
        assertEquals("tcp", reopened.network)
        val plugin = reopened.ssPlugin.orEmpty()
        assertTrue("the plugin itself is still in the link: $plugin", plugin.contains("obfs=http"))
        assertTrue("the plugin names the edited host: $plugin", plugin.contains("obfs-host=new.example"))
        assertTrue("the plugin names the edited path: $plugin", plugin.contains("path=/new"))
        assertFalse("the plugin no longer names the old host: $plugin", plugin.contains("old.example"))
    }

    @Test fun twoPluginsThatMeanTheSameConfigAreOneDuplicate() {
        val a = profileOf(ssLink("obfs-local;obfs=http;obfs-host=a.example;path=/x", "one"))
        val b = profileOf(ssLink("simple-obfs;obfs=http;path=/x;obfs-host=a.example", "two"))
        val c = profileOf(ssLink("obfs-local;obfs=http;obfs-host=b.example;path=/x", "three"))
        assertEquals("the same obfs=http host/path is the same config whatever the plugin text says",
            V2Configs.key(a), V2Configs.key(b))
        assertNotEquals("a different obfs-host is a different config", V2Configs.key(a), V2Configs.key(c))
    }

    // ---- item 3: hidden applied fields are named, flow included ----

    @Test fun socksHiddenAppliedFieldsAreNamedAtSaveAndConnect() {
        val draft = profileOf(
            "socks://${b64("user:pw")}@192.0.2.1:1080?security=tls&sni=a.example&type=ws" +
                "&host=cdn.example&path=%2Fws&targetStrategy=UseIPv4#socks-hidden",
        )
        assertEquals("tls", draft.security)
        assertEquals("ws", draft.network)
        val state = V2Configs.editorState(draft)
        val saved = save(draft, state)
        assertEquals("the SOCKS editor has no security field: the value is kept", "tls", saved.security)
        assertEquals("the SOCKS editor has no network field: the value is kept", "ws", saved.network)

        val notes = V2Configs.saveNotes(saved)
        assertTrue("security named: $notes", notes.any { it.contains("security=tls") })
        assertTrue("sni named: $notes", notes.any { it.contains("sni=a.example") })
        assertTrue("network named: $notes", notes.any { it.contains("network=ws") })
        assertTrue("host named: $notes", notes.any { it.contains("host=cdn.example") })
        assertTrue("targetStrategy named: $notes", notes.any { it.contains("targetStrategy=UseIPv4") })
        assertTrue("and it is named at connect too",
            ShardOutboundBuilder.notes(saved).any { it.contains("security=tls") })
    }

    @Test fun hysteria2HiddenTlsFieldsAreNamed() {
        val draft = profileOf(
            "hysteria2://pw@192.0.2.1:443?security=tls&sni=h.example&fp=chrome" +
                "&cs=TLS_AES_256_GCM_SHA384&cp=X25519&esr=1&vcn=h.example" +
                "&host=old.example&path=%2Fold#hy2-hidden",
        )
        val saved = save(draft, V2Configs.editorState(draft))
        val notes = V2Configs.saveNotes(saved)
        assertTrue("fp named: $notes", notes.any { it.contains("fp=chrome") })
        assertTrue("cs named: $notes", notes.any { it.contains("cs=TLS_AES_256_GCM_SHA384") })
        assertTrue("cp named: $notes", notes.any { it.contains("cp=X25519") })
        assertTrue("vcn named: $notes", notes.any { it.contains("vcn=h.example") })
        assertTrue("host named as not sent: $notes", notes.any { it.contains("host=old.example") && it.contains("not sent") })
    }

    @Test fun flowOnATypeWithoutAFlowFieldIsNamedAsNotSent() {
        val draft = profileOf("hysteria2://pw@192.0.2.1:443?flow=xtls-rprx-vision#hy2-flow")
        val saved = save(draft, V2Configs.editorState(draft))
        val notes = V2Configs.saveNotes(saved)
        assertTrue(
            "flow is named with its fate: $notes",
            notes.any { it.contains("flow=xtls-rprx-vision") && it.contains("not sent") },
        )
        assertFalse("flow is not put into a hysteria2 outbound",
            ShardOutboundBuilder.outbound(saved, "proxy").getJSONObject("settings").has("flow"))
    }

    @Test fun flowOnVlessIsStillVisibleAndNotCalledHidden() {
        val draft = profileOf(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?encryption=none&type=tcp&security=tls&flow=xtls-rprx-vision#vless-flow",
        )
        assertNotNull(draft.flow)
        val notes = V2Configs.saveNotes(save(draft, V2Configs.editorState(draft)))
        assertFalse("VLESS's flow is an editor field; it is applied, not named hidden: $notes",
            notes.any { it.contains("flow=xtls-rprx-vision") && it.contains("not sent") })
        assertEquals("xtls-rprx-vision",
            ShardOutboundBuilder.outbound(draft, "proxy").getJSONObject("settings").getString("flow"))
    }
}
