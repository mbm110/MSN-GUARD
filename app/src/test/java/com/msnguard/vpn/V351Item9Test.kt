package com.msnguard.vpn

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 9 — the save keeps what the editor shows and drops what does not
 * belong to the chosen type:
 *   - a blank dropdown pick stays blank;
 *   - MASQUE's hidden JSON headers on another type block the save with a clear
 *     reason instead of being dropped silently;
 *   - Reality and xdrive leftovers on WireGuard do not stay in the save.
 */
class V351Item9Test {

    private val ws = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?type=ws&security=tls&sni=a.example&path=%2Fws#n"

    @Test fun aBlankNetworkPickStaysBlank() {
        val draft = V2Configs.parseLine(ws)
        assertNotNull("the link must parse", draft)
        val state = V2Configs.editorState(draft!!)
        state.picks["network"] = ""
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertTrue("a blank network pick must stay blank: ${saved.network}", saved.network.isNullOrBlank())
    }

    @Test fun masqueHiddenJsonHeadersOnAnotherTypeBlockTheSaveWithAReason() {
        val masque = V2Configs.parseLine("masque://192.0.2.1:443?publickey=abc&address=10.0.0.2&dns=1.1.1.1#m")
        assertNotNull("the masque link must parse", masque)
        val origin = masque!!.copy(headers = "{\"User-Agent\":\"x\"}")
        val state = V2Configs.editorState(origin)
        val saved = V2Configs.fromEditor(origin, com.msnguard.vpn.shard.ShardType.VLESS, state.texts, state.picks, state.switches)
        val why = V2Configs.inputProblem(saved)
        assertNotNull("MASQUE headers on vless must block the save", why)
        assertTrue("the reason must name headers: ${why!!.second}", why.second.contains("headers"))
    }

    @Test fun realityAndXdriveLeftoversDoNotStayOnWireGuard() {
        val reality = V2Configs.parseLine(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
                "?type=ws&security=reality&pbk=cHVibGlj&sid=0a0b&spx=%2Fspider&sni=a.example#r")
        assertNotNull("the reality link must parse", reality)
        val draft = reality!!.copy(xdriveService = "google-drive", xdriveSecrets = "sec", xdriveExtra = "{}")
        val state = V2Configs.editorState(draft)
        val saved = V2Configs.fromEditor(draft, com.msnguard.vpn.shard.ShardType.WIREGUARD, state.texts, state.picks, state.switches)
        assertTrue("shortId must not survive on WireGuard: ${saved.shortId}", saved.shortId.isNullOrBlank())
        assertTrue("spiderX must not survive on WireGuard: ${saved.spiderX}", saved.spiderX.isNullOrBlank())
        assertTrue("mldsa65Verify must not survive on WireGuard: ${saved.mldsa65Verify}", saved.mldsa65Verify.isNullOrBlank())
        assertTrue("security must not stay reality on WireGuard: ${saved.security}",
            saved.security.isNullOrBlank() || saved.security == "none")
        assertTrue("xdriveService must not survive on WireGuard: ${saved.xdriveService}", saved.xdriveService.isNullOrBlank())
        assertTrue("xdriveSecrets must not survive on WireGuard: ${saved.xdriveSecrets}", saved.xdriveSecrets.isNullOrBlank())
    }
}
