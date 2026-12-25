package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardProfile
import java.net.URLEncoder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.58: the editor save and the notes — seven audit items, each driven
 * through the real entry points (parseLine -> editorState -> fromEditor ->
 * toLink -> parseLine -> saveNotes):
 *
 * 1. an edit to the previous network is not lost when Save runs on a newer one
 *    (PattNG keeps one shared host/path state, BaseServerActivity.kt:225-300;
 *    its editor is a ProfileItem store, so it has no per-network memory to
 *    persist — here the memory rides in the link as its own key).
 * 2. the Reality public key is not saved in place of WireGuard's own key, and
 *    the other security choices do not keep it (PattNG ServerUiState.kt:386-390).
 * 3. a mandatory dropdown is not filled with an invented value: targetStrategy
 *    opens blank when the profile stores none (PattNG ServerUiState.kt:338, 576;
 *    the screen shows the default, the state stays empty).
 * 4. an early return for VMess and for a link with no query no longer swallows
 *    the rest of the import notes.
 * 5. forced overwrites, a security leftover and fields outside the network are
 *    all named in saveNotes.
 * 6. editing an unreadable saved card does not turn it into an empty VLESS
 *    profile or rewrite it.
 * 7. clearing mtu / reserved / port does not bring the value back on reopen
 *    unless the reference's own parser default does (PattNG
 *    WireguardFmt.kt:34,36,120-127; Hysteria2Fmt.kt:26).
 *
 * RED on f590d7a: 1 loses the ws edit, 2 keeps pbk on a non-reality save, 3
 * opens with "AsIs", 4 returns no note for vmess or a query-less link, 5 names
 * none of the three, 6 drafts an empty VLESS, 7 refills reserved with 0,0,0.
 */
class V358EditorSaveNotesTest {

    private fun enc(v: String): String = URLEncoder.encode(v, "UTF-8").replace("+", "%20")

    private fun b64(v: String): String =
        java.util.Base64.getEncoder().encodeToString(v.toByteArray(Charsets.UTF_8))

    private fun profileOf(link: String): ShardProfile =
        V2Configs.parseLine(link) ?: error("link did not parse: $link")

    private fun save(draft: ShardProfile, state: V2Configs.EditorState): ShardProfile =
        V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)

    // ---- 1: the previous network's edit survives a save on the new one ----

    @Test fun anEditToThePreviousNetworkSurvivesASaveOnTheNewerOne() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#ws-edit"
        val draft = profileOf(link)
        val state = V2Configs.editorState(draft)
        // the ws boxes are edited, then the picker moves to h2 and Save runs there
        state.texts["host"] = "ws2.example"
        state.texts["path"] = "/ws2"
        val memory = V2Configs.NetworkFieldMemory.of(draft)
        val pair = memory.switch("ws", "h2", state.texts["host"].orEmpty(), state.texts["path"].orEmpty())
        state.texts["host"] = pair.first
        state.texts["path"] = pair.second
        state.texts["host"] = "h2.example"
        state.texts["path"] = "/h2"
        state.picks["network"] = "h2"

        val saved = V2Configs.fromEditor(
            draft, draft.configType, state.texts, state.picks, state.switches, fields = memory,
        )
        val reopened = profileOf(V2Configs.toLink(saved))
        assertEquals("the active network is h2", "h2", reopened.network)
        assertEquals("h2's own host is saved", "h2.example", reopened.host)
        assertEquals("/h2", reopened.path)

        // reopening the card: h2 shows its pair, and switching back to ws shows the edit
        val back = V2Configs.editorState(reopened)
        val mem2 = V2Configs.NetworkFieldMemory.of(reopened)
        val wsPair = mem2.switch("h2", "ws", back.texts["host"].orEmpty(), back.texts["path"].orEmpty(), "")
        assertEquals("the ws host edited before the save is back", "ws2.example", wsPair.first)
        assertEquals("the ws path edited before the save is back", "/ws2", wsPair.second)
    }

    @Test fun anUntouchedSaveAddsNoNetworkMemoryToTheLink() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#ws-kept"
        val draft = profileOf(link)
        val state = V2Configs.editorState(draft)
        val memory = V2Configs.NetworkFieldMemory.of(draft)
        val saved = V2Configs.fromEditor(
            draft, draft.configType, state.texts, state.picks, state.switches, fields = memory,
        )
        val out = V2Configs.toLink(saved)
        assertFalse("an untouched save writes no memory key: $out", out.contains("netMemo="))
        assertEquals("the profile identity is untouched", V2Configs.key(draft), V2Configs.key(saved))
    }

    @Test fun aLinkCarryingAMemoryReadsItBackForEveryNetwork() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#ws-mem"
        val draft = profileOf(link)
        val state = V2Configs.editorState(draft)
        val memory = V2Configs.NetworkFieldMemory.of(draft)
        memory.switch("ws", "h2", "w.edited", "/w-edited")
        state.texts["host"] = "h2.example"
        state.texts["path"] = "/h2"
        state.picks["network"] = "h2"
        val saved = V2Configs.fromEditor(
            draft, draft.configType, state.texts, state.picks, state.switches, fields = memory,
        )
        val savedLink = V2Configs.toLink(saved)
        assertTrue("the memory is in the link: $savedLink", savedLink.contains("netMemo="))
        val reopened = profileOf(savedLink)
        val mem2 = V2Configs.NetworkFieldMemory.of(reopened)
        assertEquals("the ws host remembered across the reopen", "w.edited", mem2.hostOf("ws"))
        assertEquals("the ws path remembered across the reopen", "/w-edited", mem2.pathOf("ws"))
        assertEquals("h2's own host stays the profile's", "h2.example", reopened.host)
    }

    // ---- 2: the Reality public key is not WireGuard's key ----

    @Test fun theRealityPublicKeyIsNeverSavedAsWireguardsKey() {
        val reality = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&security=reality&sni=example.com" +
            "&pbk=${enc("REALITYKEY")}&sid=0a0b&spx=%2F#real"
        val wg = "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820" +
            "?publickey=${enc("WGKEY")}&address=172.16.0.2%2F32&mtu=1420#wg"

        // a WireGuard link that also carries a reality key keeps WireGuard's own
        val wgProfile = profileOf(wg + "&pbk=${enc("REALITYKEY")}")
        assertEquals("the WireGuard key is the link's publickey", "WGKEY", wgProfile.publicKey)
        val wgState = V2Configs.editorState(wgProfile)
        assertEquals("the WireGuard box holds WireGuard's own key", "WGKEY", wgState.texts["publicKey"])
        assertEquals("the reality box stays empty on a WireGuard profile", "", wgState.texts["publicKeyReality"])
        val wgSaved = save(wgProfile, wgState)
        assertEquals("the WireGuard key stays its own after save", "WGKEY", wgSaved.publicKey)
        val wgLink = V2Configs.toLink(wgSaved)
        assertTrue("the saved link names the WireGuard key: $wgLink", wgLink.contains("publickey=WGKEY"))
        assertFalse("the saved link never writes reality's pbk for WireGuard: $wgLink", wgLink.contains("pbk="))

        // a reality profile keeps its key in its own box; the WireGuard box is untouched
        val rp = profileOf(reality)
        assertEquals("the reality key was read", "REALITYKEY", rp.publicKey)
        val state = V2Configs.editorState(rp)
        assertEquals("the WireGuard/MASQUE box is empty for a reality profile", "", state.texts["publicKey"])
        assertEquals("the reality box holds the key", "REALITYKEY", state.texts["publicKeyReality"])
        val saved = save(rp, state)
        assertEquals("an untouched reality save keeps the key", "REALITYKEY", saved.publicKey)
        assertTrue("the reality link keeps pbk", V2Configs.toLink(saved).contains("pbk=REALITYKEY"))

        // turning reality off keeps the hidden key (3.5.45 item 2; V350Item13Test:56)
        state.picks["security"] = "tls"
        val off = save(rp, state)
        assertEquals("the hidden reality key stays on a tls profile", "REALITYKEY", off.publicKey)
    }

    @Test fun aRealityProfileStillSavesItsPublicKey() {
        val reality = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&security=reality&sni=example.com" +
            "&pbk=${enc("REALITYKEY")}&sid=0a0b&spx=%2F#real-kept"
        val rp = profileOf(reality)
        val saved = save(rp, V2Configs.editorState(rp))
        assertEquals("a reality profile keeps the key on an untouched save", "REALITYKEY", saved.publicKey)
        assertTrue(V2Configs.toLink(saved).contains("pbk=REALITYKEY"))
    }

    @Test fun theEditorBoxesForRealityAndWireguardAreSeparate() {
        val reality = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&security=reality&sni=example.com" +
            "&pbk=${enc("REALITYKEY")}&sid=0a0b#real-box"
        val state = V2Configs.editorState(profileOf(reality))
        assertEquals("the reality box holds the key", "REALITYKEY", state.texts["publicKeyReality"])
        assertEquals("the WireGuard/MASQUE box is not seeded with reality's key", "", state.texts["publicKey"])
    }

    // ---- 3: a mandatory dropdown is not filled with an invented value ----

    @Test fun aDropdownWithNothingStoredOpensBlankNotWithAFakeValue() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com#no-ts"
        val state = V2Configs.editorState(profileOf(link))
        assertEquals("targetStrategy opens blank, not AsIs", "", state.picks["targetStrategy"])
        val saved = save(profileOf(link), state)
        assertNull("a blank pick stores nothing (the reference's own default)", saved.targetStrategy)
        assertFalse("the outbound leaves an empty targetStrategy out",
            JSONObject(com.msnguard.vpn.shard.ShardOutboundBuilder.outbound(saved, "t").toString())
                .has("targetStrategy"))
    }

    @Test fun aPickedTargetStrategySurvivesSave() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&targetStrategy=UseIPv4#ts"
        val draft = profileOf(link)
        val state = V2Configs.editorState(draft)
        assertEquals("the stored targetStrategy seeds the pick", "UseIPv4", state.picks["targetStrategy"])
        val saved = save(draft, state)
        assertEquals("UseIPv4", saved.targetStrategy)
    }

    // ---- 4: the early returns no longer swallow the notes ----

    @Test fun aVmessLinkStillGetsTheProfileNotes() {
        val json = JSONObject().apply {
            put("v", "2"); put("ps", "vmess-pbk"); put("add", "192.0.2.1"); put("port", "443")
            put("id", "11111111-2222-3333-4444-555555555555"); put("aid", "0"); put("scy", "auto")
            put("net", "ws"); put("host", "example.com"); put("path", "/ws"); put("tls", "tls")
            put("pbk", "REALITYKEY")
            put("unknownKey", "x")
        }
        val link = "vmess://" + b64(json.toString())
        val draft = profileOf(link)
        val notes = V2Configs.importNotes(draft, link)
        assertTrue("the extra key is named: $notes", notes.any { it.contains("unknownKey") })
        assertTrue("the reality leftover under tls is named: $notes",
            notes.any { it.contains("pbk") || it.contains("shortId") })
    }

    @Test fun aLinkWithNoQueryStillGetsTheForcedSecurityNote() {
        val link = "hysteria2://secret@192.0.2.1:443#hy2-no-query"
        val draft = profileOf(link)
        val notes = V2Configs.importNotes(draft, link)
        assertTrue("the forced security=tls is named without a query: $notes",
            notes.any { it.contains("security") && it.contains("tls") })
    }

    // ---- 5: forced overwrites, a security leftover and outside-network fields are named ----

    @Test fun aSecurityLeftoverIsNamedAtSave() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&pbk=${enc("REALITYKEY")}&sid=0a0b#left"
        val draft = profileOf(link)
        val saved = save(draft, V2Configs.editorState(draft))
        val notes = V2Configs.saveNotes(saved)
        assertTrue("a reality leftover under tls is named at save: $notes",
            notes.any { (it.contains("pbk") || it.contains("publicKey")) && it.contains("not") })
    }

    @Test fun aFieldOutsideTheNetworkIsNamedAtSave() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&serviceName=svc#outside"
        val draft = profileOf(link)
        val saved = save(draft, V2Configs.editorState(draft))
        val notes = V2Configs.saveNotes(saved)
        assertTrue("serviceName outside gRPC is named at save: $notes",
            notes.any { it.contains("serviceName") && it.contains("ws") })
    }

    @Test fun aForcedOverrideIsNamedAtSave() {
        val link = "hysteria2://secret@192.0.2.1:443?alpn=h2#hy2-forced"
        val draft = profileOf(link)
        val saved = save(draft, V2Configs.editorState(draft))
        val notes = V2Configs.saveNotes(saved)
        assertTrue("the forced h3 is named at save: $notes",
            notes.any { it.contains("alpn") && it.contains("h3") })
    }

    // ---- 6: an unreadable saved card is not rewritten ----

    @Test fun anUnreadableSavedCardIsNeverTurnedIntoAnEmptyVless() {
        assertNull("a saved card whose link cannot be read gets no draft",
            V2Configs.draftForEdit("this is not a link", savedCard = true))
        val blank = V2Configs.draftForEdit("", savedCard = false)
        assertNotNull("a new config starts from the empty VLESS draft", blank)
        assertEquals(com.msnguard.vpn.shard.ShardType.VLESS, blank!!.configType)
        assertNull("a new config has no server", blank.server)
    }

    // ---- 7: cleared boxes stay cleared ----

    @Test fun aClearedReservedStaysClearedThroughSaveAndReopen() {
        val wg = "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820" +
            "?publickey=${enc("cHVibGlja2V5")}&address=172.16.0.2%2F32&reserved=1,2,3&mtu=1420#wg-res"
        val draft = profileOf(wg)
        assertEquals("1,2,3", draft.reserved)
        val state = V2Configs.editorState(draft)
        state.texts["reserved"] = ""
        val saved = save(draft, state)
        assertEquals("cleared reserved is stored empty", "", saved.reserved)
        val link = V2Configs.toLink(saved)
        assertTrue("the saved link writes reserved= empty: $link", link.contains("reserved="))
        val reopened = profileOf(link)
        assertEquals("reopening does not bring 0,0,0 back", "", reopened.reserved)
        assertEquals("the box opens empty", "", V2Configs.editorState(reopened).texts["reserved"])
    }

    @Test fun theReferenceDefaultsAreTheOnlyOnesThatComeBack() {
        // mtu: the reference's WireguardFmt.parse fills 1420 when the link has none
        val wg = "wireguard://${enc("c2VjcmV0a2V5")}@192.0.2.1:51820" +
            "?publickey=${enc("cHVibGlja2V5")}&address=172.16.0.2%2F32&mtu=1420#wg-mtu"
        val draft = profileOf(wg)
        val state = V2Configs.editorState(draft)
        state.texts["mtu"] = ""
        val saved = save(draft, state)
        assertNull("cleared mtu is stored empty", saved.mtu)
        assertEquals("the reference's own parse fills 1420 (WireguardFmt.kt:34)", "1420",
            profileOf(V2Configs.toLink(saved)).mtu)

        // port: the reference's own Hysteria2Fmt.parse fills 443 when the link has none
        val hy = "hysteria2://secret@192.0.2.1:443?sni=example.com#hy-port"
        val hyDraft = profileOf(hy)
        val hyState = V2Configs.editorState(hyDraft)
        hyState.texts["serverPort"] = ""
        val hySaved = save(hyDraft, hyState)
        assertEquals("cleared port is stored empty", "", hySaved.serverPort)
        assertEquals("the reference's own parse fills 443 (Hysteria2Fmt.kt:26)", "443",
            profileOf(V2Configs.toLink(hySaved)).serverPort)
    }
}
