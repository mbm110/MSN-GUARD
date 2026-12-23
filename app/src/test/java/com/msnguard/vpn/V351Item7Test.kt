package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 7 — choosing obfs "none" in the editor drops the typed mask
 * password and never writes a salamander mask back into the saved link.
 */
class V351Item7Test {

    private val hy2 = "hysteria2://secret@192.0.2.1:443?obfs=salamander&obfs-password=mask&sni=a.example#n"

    @Test fun noneClearsTheTypedMaskAndTheSavedLinkHasNoMask() {
        val draft = V2Configs.parseLine(hy2)
        assertNotNull("the hysteria2 link must parse", draft)
        assertEquals("salamander", draft!!.obfs)
        val state = V2Configs.editorState(draft)
        state.picks["obfs"] = "none"
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertTrue("choosing none must clear obfs-password too: ${saved.obfsPassword}",
            saved.obfsPassword.isNullOrBlank())
        assertTrue("choosing none must clear obfs: ${saved.obfs}", saved.obfs.isNullOrBlank())
        val link = V2Configs.toLink(saved)
        assertFalse("the saved link must not carry obfs-password: $link", link.contains("obfs-password"))
        assertFalse("the saved link must not carry obfs=salamander: $link", link.contains("obfs=salamander"))
        val reopened = V2Configs.parseLine(link)
        assertNotNull("the saved link must parse back", reopened)
        assertFalse("reopening must not bring salamander back: ${reopened!!.obfs}",
            reopened.obfs.equals("salamander", true))
    }
}
