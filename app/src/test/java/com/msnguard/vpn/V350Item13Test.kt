package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 13 — executable checks.
 *
 *  1. every dropdown gets a row that goes back to blank (withBlankChoice);
 *  2. a hidden invalid JSON field (xhttpExtra / xdriveExtra) blocks the save
 *     with a reason that names JSON instead of being written silently;
 *  3. the Reality fields and xdrive secrets a switch hides stay on the profile
 *     and come back when the switch returns.
 */
class V350Item13Test {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=tls&sni=example.com&host=ws.example&path=%2Fws#n"

    @Test fun everyDropdownHasABlankRow() {
        val m = V2Configs::class.java.methods.firstOrNull { it.name == "withBlankChoice" }
        assertNotNull("V2Configs.withBlankChoice is missing: a dropdown has no way back to blank", m)
        @Suppress("UNCHECKED_CAST")
        val filled = m!!.invoke(V2Configs, listOf("gun", "multi")) as List<String>
        assertEquals("a list without a blank row must get one first", "", filled.first())
        assertEquals(listOf("", "gun", "multi"), filled)
        @Suppress("UNCHECKED_CAST")
        val already = m.invoke(V2Configs, listOf("", "tls", "reality")) as List<String>
        assertEquals("an existing blank row must not be doubled", listOf("", "tls", "reality"), already)
    }

    @Test fun hiddenInvalidJsonBlocksTheSaveWithAReason() {
        for (field in listOf("xhttpExtra", "xdriveExtra")) {
            for (bad in listOf("{not json", "{\"a\":}", "[1,")) {
                val draft = V2Configs.parseLine(base)!!
                val broken = if (field == "xhttpExtra") draft.copy(xhttpExtra = bad)
                else draft.copy(xdriveExtra = bad)
                val why = V2Configs.inputProblem(broken)
                assertNotNull("$field=$bad must block the save", why)
                assertTrue("the reason must name JSON: ${why!!.second}",
                    why.second.lowercase().contains("json"))
            }
        }
    }

    @Test fun realityFieldsSurviveASecuritySwitch() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=tcp&security=reality&pbk=cHVibGlj&sid=0a0b&spx=%2Fspider&sni=example.com#r"
        val draft = V2Configs.parseLine(link)!!
        assertEquals("cHVibGlj", draft.publicKey)
        val state = V2Configs.editorState(draft)
        state.picks["security"] = "tls"
        val out = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals("a hidden Reality publicKey must stay on the profile", "cHVibGlj", out.publicKey)
        assertEquals("a hidden Reality shortId must stay on the profile", "0a0b", out.shortId)
        assertEquals("a hidden Reality spiderX must stay on the profile", "/spider", out.spiderX)
        val back = V2Configs.editorState(out)
        assertEquals("the editor must show the hidden publicKey again: ${back.texts["publicKey"]}",
            "cHVibGlj", back.texts["publicKey"])
        assertEquals("the editor must show the hidden shortId again: ${back.texts["shortId"]}",
            "0a0b", back.texts["shortId"])
        assertEquals("the editor must show the hidden spiderX again: ${back.texts["spiderX"]}",
            "/spider", back.texts["spiderX"])
        back.picks["security"] = "reality"
        val again = V2Configs.fromEditor(out, out.configType, back.texts, back.picks, back.switches)
        assertEquals("cHVibGlj", again.publicKey)
        assertEquals("0a0b", again.shortId)
        assertEquals("/spider", again.spiderX)
    }

    @Test fun xdriveSecretsSurviveANetworkSwitch() {
        val draft = V2Configs.parseLine(base)!!.copy(
            network = "xdrive", xdriveSecrets = "top-secret", xdriveExtra = "{\"a\":1}")
        val state = V2Configs.editorState(draft)
        state.picks["network"] = "ws"
        val out = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals("top-secret", out.xdriveSecrets)
        assertEquals("{\"a\":1}", out.xdriveExtra)
        assertEquals("the switched-to network must be the saved one", "ws", out.network)
    }
}
