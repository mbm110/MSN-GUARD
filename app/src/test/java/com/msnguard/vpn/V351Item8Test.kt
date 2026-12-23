package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 8 — the Shadowsocks plugin is written into the saved link, so one
 * save keeps the identity and a re-import of the same link (or its real
 * equivalent) is recognised as a duplicate.
 */
class V351Item8Test {

    private fun ss(plugin: String): String =
        "ss://" + java.util.Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray()) +
            "@192.0.2.1:8388?plugin=$plugin#n"

    @Test fun thePluginIsWrittenAndTheIdentitySurvivesASave() {
        val link = ss("obfs-local%3Bobfs%3Dhttp")
        val draft = V2Configs.parseLine(link)
        assertNotNull("the ss link with a plugin must parse", draft)
        assertTrue("the parser must read the plugin: ${draft!!.ssPlugin}", !draft.ssPlugin.isNullOrBlank())
        val state = V2Configs.editorState(draft)
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        val out = V2Configs.toLink(saved)
        assertTrue("the saved link must write the plugin back: $out", out.contains("plugin="))
        val reopened = V2Configs.parseLine(out)
        assertNotNull("the saved link must parse back", reopened)
        assertEquals("the identity must not change after one save",
            V2Configs.key(draft), V2Configs.key(reopened!!))
        assertEquals("the re-imported link must be seen as the same identity",
            V2Configs.keyOfLink(link), V2Configs.keyOfLink(out))
    }
}
