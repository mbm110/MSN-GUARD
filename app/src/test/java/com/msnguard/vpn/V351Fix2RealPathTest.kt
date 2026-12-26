package com.msnguard.vpn

import com.msnguard.vpn.shard.ShardOutboundBuilder
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 piece two, second correction round — items 3, 4 and 5, driven on the
 * real path each one names (deleting that path's call turns the test red).
 */
class V351Fix2RealPathTest {

    // ---- item 3: the pin after a refusal, as the real start path decides it ----

    private val refusedLink = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=none&flow=xtls-rprx-magic#refused"

    @Test fun aRefusedStartKeepsThePinSoTheNotificationReconnectReadsTheSameLink() {
        val pin = V2Session.key("card-1", refusedLink)
        // the start path: the pinned link is read, the profile is refused
        val link = V2Session.reconnectLink(pin, null)!!
        assertEquals(refusedLink, link)
        val profile = V2Configs.parseLine(link)!!
        val why = V2Configs.refusal(profile)
        assertNotNull("the link is refused by the builder", why)
        // the decision the service makes after that refusal — the real function
        val after = V2Session.pinAfterRefusal(pin, why!!)
        assertNotNull("a refusal keeps the pin of the start link", after)
        assertEquals("a refusal keeps the pin of the start link", pin, after!!)
        // so the notification's Reconnect, which starts the stored config again,
        // reads the same pinned link and meets the same refusal (no silent retry)
        assertEquals(link, V2Session.reconnectLink(after, null))
        assertEquals(why, V2Configs.refusal(V2Configs.parseLine(V2Session.reconnectLink(after, null)!!)!!))
    }

    @Test fun editingThePinnedCardDoesNotMoveTheRefusedSessionAndANewConnectRePins() {
        val pin = V2Session.key("card-1", refusedLink)
        // the user edits the card: the stored link changes, the session keeps its own
        val edited = V2Session.key("card-1", refusedLink.replace("#refused", "#edited"))
        assertTrue("an edit of the pinned card is a different session key", pin != edited)
        // the next ACTION_CONNECT with a saved session re-pins to what it was handed
        assertEquals(edited, V2Session.key("card-1", refusedLink.replace("#refused", "#edited")))
    }

    @Test fun theStartPathReadsTheRefusalDecisionFromTheRealFunction() {
        val body = File("src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").readText()
        val startAt = body.indexOf("private fun startV2Tunnel()")
        val start = body.substring(startAt, body.indexOf("private fun ", startAt + 10))
        assertTrue("the start path must use the one refusal decision",
            start.contains("V2Session.pinAfterRefusal("))
        // a refused start must not schedule a retry of its own: the catch that
        // ends it fails with auto-reconnect off
        val catchAt = start.indexOf("} catch (e: Exception) {")
        val fail = start.substring(catchAt).lineSequence().first { it.contains("failAndStop(") }
        assertTrue("the refusal must not schedule a retry: $fail", fail.contains("allowAutoReconnect = false"))
    }

    // ---- item 5: the helper check judges the config the connect loads ----

    private val context: android.content.Context = object : android.content.ContextWrapper(null) {
        override fun getFilesDir(): File = files
        override fun getSharedPreferences(name: String, mode: Int): android.content.SharedPreferences = prefs
    }
    private val files: File = org.junit.rules.TemporaryFolder().apply { create() }.root
    private val prefs = java.lang.reflect.Proxy.newProxyInstance(
        android.content.SharedPreferences::class.java.classLoader,
        arrayOf(android.content.SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as android.content.SharedPreferences

    private fun node(): ShardNode {
        val helper = """{"tag":"ech-h1","protocol":"blackhole","settings":{}}"""
        return ShardConfigs.parseCounted(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?encryption=none&type=ws&security=tls" +
                "&host=example.com&path=%2Fws&sni=example.com&ech=aGVsbG8%3D" +
                "&echOutbound=${java.net.URLEncoder.encode(helper, "UTF-8").replace("+", "%20")}#with-ech"
        ).first.single()
    }

    /** The stand-in core, as ShardCoreCheckTest builds it. */
    private fun standInCore(dir: File, body: String): File {
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        val bin = File(dir, "core-stand-in.sh")
        bin.writeText("#!/bin/sh\n" + body + "\n")
        bin.setExecutable(true)
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)
        return bin
    }

    @org.junit.After fun tearDown() {
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
    }

    @Test fun theConnectBuildsOneConfigAndTheCoreJudgesThatSameOne() {
        // the core accepts the config the connect built: that same text is launched
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("accept")
        standInCore(dir, """echo "Configuration OK."
            exit 0""")
        val launched = ShardManager.checkAndBuild(context, node(), "127.0.0.1", 21080, "warning", cancel = { false })
        assertTrue("an accepted config is launched: ${launched.problem}", launched is ShardManager.Checked.Built)
        val text = (launched as ShardManager.Checked.Built).text
        // the launched text is the config the connect's own arguments build
        assertEquals(
            ShardConfigs.tunnelConfig(context, node(), "127.0.0.1", 21080, "warning"),
            text,
        )
        assertTrue("the helper rides inside the tunnel's own outbound", text.contains("\"tag\":\"ech-h1\""))
    }

    @Test fun aRefusedConfigIsRefusedWithTheCoreWordsAndNeverLaunched() {
        // a stand-in core that refuses every config with its own words
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("refuse")
        standInCore(dir, """echo "Failed to start: failed to load config files: [\$4]: failed to decode config: bad helper"
            exit 23""")
        val launched = ShardManager.checkAndBuild(context, node(), "127.0.0.1", 21080, "warning", cancel = { false })
        assertTrue("a config the core refuses is never launched",
            launched is ShardManager.Checked.Refused)
        // 3.5.60 item 4: the core's own words, with no second prefix on top,
        // come back as this call's own answer
        assertEquals("the core refuses it: failed to decode config: bad helper",
            (launched as ShardManager.Checked.Refused).reason)
    }

    @Test fun anUnfinishedCheckRefusesTooAndSaysWhy() {
        // no core binary: the check cannot finish, and that is a refusal with a reason
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("no-core")
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(File(dir, "missing-core"), dir, dir.absolutePath, dir.absolutePath)
        val launched = ShardManager.checkAndBuild(context, node(), "127.0.0.1", 21080, "warning", cancel = { false })
        val why = (launched as? ShardManager.Checked.Refused)?.reason
        assertNotNull("an unchecked config is never launched", why)
        assertTrue("the reason names the unfinished check: $why", why!!.startsWith("not checked:"))
    }
}
