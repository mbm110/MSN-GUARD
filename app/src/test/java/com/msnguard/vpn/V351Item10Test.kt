package com.msnguard.vpn

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 10 — the import names at import time the override the parser
 * forces, the plugin, a security leftover and a field outside the network, not
 * only repeated / empty / unread keys.
 */
class V351Item10Test {

    private val base = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443"

    @Test fun aFieldOutsideTheNetworkIsNamed() {
        val link = "$base?type=ws&security=tls&sni=a.example&serviceName=svc#n"
        val draft = V2Configs.parseLine(link)
        assertNotNull("the link must parse", draft)
        val notes = V2Configs.importNotes(draft!!, link)
        assertTrue("serviceName outside gRPC must be named: $notes", notes.any { it.contains("serviceName") })
    }

    @Test fun aSecurityLeftoverIsNamed() {
        val link = "$base?type=ws&security=tls&sni=a.example&pbk=cHVibGlj&sid=0a0b#n"
        val draft = V2Configs.parseLine(link)
        assertNotNull("the link must parse", draft)
        val notes = V2Configs.importNotes(draft!!, link)
        assertTrue("a reality leftover under tls must be named: $notes",
            notes.any { it.contains("pbk") || it.contains("publicKey") || it.contains("shortId") })
    }

    @Test fun theShadowsocksPluginIsNamed() {
        val link = "ss://" + java.util.Base64.getEncoder().encodeToString("aes-256-gcm:pw".toByteArray()) +
            "@192.0.2.1:8388?plugin=obfs-local%3Bobfs%3Dhttp#n"
        val draft = V2Configs.parseLine(link)
        assertNotNull("the ss link must parse", draft)
        val notes = V2Configs.importNotes(draft!!, link)
        assertTrue("the plugin must be named at import: $notes", notes.any { it.contains("plugin") })
    }

    @Test fun aForcedOverrideIsNamed() {
        val link = "hysteria2://secret@192.0.2.1:443?sni=a.example#n"
        val draft = V2Configs.parseLine(link)
        assertNotNull("the hysteria2 link must parse", draft)
        val notes = V2Configs.importNotes(draft!!, link)
        assertTrue("the forced security=tls must be named: $notes",
            notes.any { it.contains("security") && it.contains("tls") })
    }
}
