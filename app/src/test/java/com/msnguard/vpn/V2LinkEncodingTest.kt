package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardProfile
import com.msnguard.vpn.shard.ShardType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * 3.5.48 link round-trip: the saved link must parse back for every password and
 * username, including when its base64 userinfo carries '/', which java.net.URI
 * does not allow in userinfo (item 13). And a Hysteria2 link that explicitly
 * says obfs=none must not be saved back with an obfs key (item 14).
 */
class V2LinkEncodingTest {

    private fun b64(s: String): String = Base64.getEncoder().encodeToString(s.toByteArray(Charsets.UTF_8))

    // '/' only ever appears in the base64 of non-ASCII text: "p¿" and "u¿" are
    // chosen because their base64 carries it (checked below).
    private val password = "p¿"
    private val username = "u¿"

    @Test fun shadowsocksLinkWithASlashInItsUserinfoParsesBack() {
        val method = "aes-128-gcm"
        val pw = password
        assertTrue("the base64 of the password must carry '/': ${b64("$method:$pw")}", b64("$method:$pw").contains('/'))
        val p = ShardProfile.create(ShardType.SHADOWSOCKS).apply {
            remarks = "ss"
            server = "192.0.2.1"
            serverPort = "443"
            this.method = method
            password = pw
        }
        val link = V2Configs.toLink(p)
        val reopened = V2Configs.parseLine(link)
        assertNotNull("a saved Shadowsocks link must parse back: $link", reopened)
        assertEquals(method, reopened!!.method)
        assertEquals(pw, reopened.password)
    }

    @Test fun socksLinkWithASlashInItsUserinfoParsesBack() {
        val user = username
        val pw = "secret"
        assertTrue("the base64 of the userinfo must carry '/': ${b64("$user:$pw")}", b64("$user:$pw").contains('/'))
        val p = ShardProfile.create(ShardType.SOCKS).apply {
            remarks = "socks"
            server = "192.0.2.1"
            serverPort = "1080"
            this.username = user
            password = pw
        }
        val link = V2Configs.toLink(p)
        val reopened = V2Configs.parseLine(link)
        assertNotNull("a saved SOCKS link must parse back: $link", reopened)
        assertEquals(user, reopened!!.username)
        assertEquals(pw, reopened.password)
    }

    @Test fun aSocksPasswordWithoutAUsernameSurvives() {
        val p = ShardProfile.create(ShardType.SOCKS).apply {
            remarks = "socks-pw"
            server = "192.0.2.1"
            serverPort = "1080"
            password = "pw-only"
        }
        val reopened = V2Configs.parseLine(V2Configs.toLink(p))
        assertNotNull(reopened)
        assertEquals("pw-only", reopened!!.password)
    }

    @Test fun hysteria2ExplicitObfsNoneIsNotWrittenAsAnObfs() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?security=tls&obfs=none#hy2-none")
        assertNotNull(p)
        val link = V2Configs.toLink(p!!)
        assertFalse("an explicit none must not be written as an obfs: $link", link.contains("obfs=none"))
    }
}
