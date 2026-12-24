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

    @Test fun noneBuildsNoMaskAndTheSavedLinkKeepsTheNegationAndPassword() {
        // the user's decision (3.5.51 piece two, fix 2): the negation and its
        // password stay in the link, so the next connect can say what became of them
        val draft = V2Configs.parseLine(hy2)
        assertNotNull("the hysteria2 link must parse", draft)
        assertEquals("salamander", draft!!.obfs)
        val state = V2Configs.editorState(draft)
        state.picks["obfs"] = "none"
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals("none must be stored", "none", saved.obfs)
        assertFalse("the password is kept, not cleared: ${saved.obfsPassword}", saved.obfsPassword.isNullOrBlank())
        val link = V2Configs.toLink(saved)
        assertTrue("the saved link carries obfs=none: $link", link.contains("obfs=none"))
        assertTrue("the saved link carries obfs-password: $link", link.contains("obfs-password"))
        assertFalse("the saved link must not carry obfs=salamander: $link", link.contains("obfs=salamander"))
        val reopened = V2Configs.parseLine(link)
        assertNotNull("the saved link must parse back", reopened)
        assertEquals("reopening keeps the negation", "none", reopened!!.obfs)
        assertFalse("reopening must not bring salamander back: ${reopened.obfs}", reopened.obfs.equals("salamander", true))
    }
}
