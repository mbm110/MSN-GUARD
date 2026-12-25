package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 7 — choosing obfs "none" in the editor drops the typed mask
 * password and never writes a salamander mask back into the saved link.
 *
 * 3.5.55: the pick now clears the mask AND its password, as the reference's
 * pick does (PattNG ui/mobile/server/ServerHysteria2Activity.kt:77-78), so the
 * saved link carries neither and the note names the removed password.
 */
class V351Item7Test {

    private val hy2 = "hysteria2://secret@192.0.2.1:443?obfs=salamander&obfs-password=mask&sni=a.example#n"

    @Test fun noneBuildsNoMaskAndClearsThePasswordAsTheReference() {
        // 3.5.55: picking none sets obfs "" and obfsPassword "" (PattNG
        // ServerHysteria2Activity.kt:77-78); the saved link shows no mask.
        val draft = V2Configs.parseLine(hy2)
        assertNotNull("the hysteria2 link must parse", draft)
        assertEquals("salamander", draft!!.obfs)
        val state = V2Configs.editorState(draft)
        state.picks["obfs"] = "none"
        val saved = V2Configs.fromEditor(draft, draft.configType, state.texts, state.picks, state.switches)
        assertEquals("none stores no mask", null, saved.obfs)
        assertEquals("the password is cleared with the mask", null, saved.obfsPassword)
        val link = V2Configs.toLink(saved)
        assertFalse("the saved link carries no obfs: $link", link.contains("obfs="))
        assertFalse("the saved link carries no obfs-password: $link", link.contains("obfs-password"))
        val reopened = V2Configs.parseLine(link)
        assertNotNull("the saved link must parse back", reopened)
        assertEquals("reopening shows no mask", null, reopened!!.obfs)
        assertEquals("reopening shows no password", null, reopened.obfsPassword)
        assertTrue(
            "the note says the password was removed: " + V2Configs.saveNotes(saved).toString(),
            V2Configs.saveNotes(saved).any { it.contains("obfs=none") && it.contains("obfs-password removed") },
        )
    }
}
