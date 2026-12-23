package com.msnguard.vpn

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 14 — the notes a link carries are named at import time, in the
 * same moment the link is imported, not only when the profile is saved later:
 * a duplicated key, an empty value and a key the profile has no room for.
 */
class V350Item14Test {

    @Test fun importNamesDuplicateEmptyAndUnknownFieldsAtImportTime() {
        val m = V2Configs::class.java.methods.firstOrNull { it.name == "importNotes" && it.parameterCount == 2 }
        assertNotNull("V2Configs.importNotes is missing: import-time notes are never named", m)
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&sni=dup.example&unknownKey=7&host=&path=%2Fws#n"
        val draft = V2Configs.parseLine(link)
        assertNotNull("the link must parse so its notes can be read", draft)
        @Suppress("UNCHECKED_CAST")
        val notes = m!!.invoke(V2Configs, draft, link) as List<String>
        assertTrue("a duplicated key must be named: $notes", notes.any { it.contains("sni") })
        assertTrue("an unknown key must be named: $notes", notes.any { it.contains("unknownKey") })
        assertTrue("an empty value must be named: $notes", notes.any { it.contains("host") })
    }
}
