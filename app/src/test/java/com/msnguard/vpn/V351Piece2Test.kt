package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.msnguard.vpn.shard.ShardOutboundBuilder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.51 piece two (six items):
 *  1. the quick-settings tile never starts the DNS transport;
 *  2. the suite runner discovers plain module-level python tests and never
 *     counts a partial (stale XML) JVM batch as green — python side;
 *  3. the "not recognised" clipboard message names every real scheme and an
 *     aether link glued to , ; comes out clean;
 *  4. after a refusal: what the real service does (no auto reconnect; the kept
 *     pin is a service field the refused session never reaches again);
 *  5. the core check sees the tunnel's own config (in, in-http, the real proxy
 *     protocol and settings, policy, dns, routing, fakedns), direct-frag is a
 *     tunnel tag, and the proxy-tag refusal is word-for-word the same on the
 *     single, batch and tunnel paths;
 *  6. the unknown-obfs note says no mask is written.
 */
class V351Piece2Test {
    @get:Rule val files = TemporaryFolder()

    @After fun forgetEveryCachedVerdict() {
        ShardCoreCheck.clearCache()
        ShardCoreCheck.testPaths = null
    }

    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as SharedPreferences

    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = files.root
    }

    private fun helperLink(host: String = "192.0.2.1", port: Int = 443, text: String) =
        "vless://11111111-2222-3333-4444-555555555555@$host:$port" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&ech=aGVsbG8%3D&echOutbound=${URLEncoder.encode(text, "UTF-8").replace("+", "%20")}#with-ech"

    private fun helperNode(text: String) =
        ShardConfigs.parseCounted(helperLink(text = text)).first.single()

    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    // ---- item 1: the tile's own transport decision ----

    @Test fun theDnsTransportIsSeenInTheConfigTheTileWouldSend() {
        assertTrue(
            "the DNS transport's stored config must be recognised",
            CoreConfig.isDnsTransport("""{"log":{},"protocol":"masterdns"}"""),
        )
        assertFalse(CoreConfig.isDnsTransport("""{"log":{},"protocol":"masque"}"""))
        assertFalse(CoreConfig.isDnsTransport("""{"log":{},"protocol":"wireguard"}"""))
        assertFalse("garbage is not the DNS transport", CoreConfig.isDnsTransport("not json"))
    }

    // ---- item 3: clipboard message and aether link trimming ----

    @Test fun theNotRecognisedMessageNamesEveryRealScheme() {
        val text = DnsClipboardImport.allSchemesText().lowercase()
        listOf(
            "masterdns://", "stormdns://", "cottendns://", "soar://",
            "slipnet://", "slipnet-enc://", "slipnet-bundle-enc://", "msn-enc://",
            "pmd://", "pingng-masterdns://", "aether://",
            "vless://", "vmess://", "trojan://", "ss://", "socks://", "socks5://", "socks4://",
            "hysteria2://", "hy2://", "wireguard://", "masque://",
        ).forEach { assertTrue("message misses $it: $text", text.contains(it)) }
        val parts = text.split(", ").map { it.trim() }.filter { it.isNotEmpty() }
        assertEquals("a scheme must be named once: $text", parts.distinct(), parts)
    }

    @Test fun anAetherLinkGluedToPunctuationComesOutClean() {
        assertEquals(
            "aether://h:443?protocol=wg#A",
            AetherLink.linkIn("see aether://h:443?protocol=wg#A, then"),
        )
        assertEquals(
            "aether://h:443?protocol=wg#A",
            AetherLink.linkIn("aether://h:443?protocol=wg#A;"),
        )
        assertEquals(
            listOf("aether://a?x=1", "aether://b?y=2"),
            AetherLink.linksIn("x aether://a?x=1; aether://b?y=2، done"),
        )
    }

    // ---- item 4: what the real service does after a refusal (real functions) ----

    @Test fun thePinnedStartLinkIsWhatTheNextAttemptOfThatSessionReads() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls#r"
        val pin = V2Session.key("c1", link)
        assertEquals("the pin survives and is the next attempt's link", link, V2Session.reconnectLink(pin, null))
        val refused = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs=foo&obfs-password=x#bad")!!
        assertNotNull("this profile is refused in words", V2Configs.refusal(refused))
    }

    // ---- item 5 ----

    @Test fun directFragIsATunnelTagAndIsInTheCheckContext() {
        assertTrue(
            "direct-frag is one of the tunnel's own outbound tags",
            ShardCoreCheck.TUNNEL_TAGS.contains("direct-frag"),
        )
        val ctx = ShardCoreCheck.tunnelContextOutbounds()
        val tags = (0 until ctx.length()).map { ctx.getJSONObject(it).optString("tag") }
        assertTrue("the check context must carry a direct-frag outbound: $tags", tags.contains("direct-frag"))
        val single = ShardConfigs.echHelperProblem(
            context, helperNode("""{"tag":"direct-frag","protocol":"blackhole","settings":{}}"""),
        )
        assertEquals(
            "a helper named direct-frag must be refused as a tunnel tag",
            "echOutbound: ECH helper tag \"direct-frag\" is already a tunnel tag",
            single,
        )
    }

    @Test fun theCoreIsGivenTheTunnelsOwnConfigNotAHelperShell() {
        val dir = files.newFolder("ctx2")
        val assets = files.newFolder("ctx2-assets")
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        val capture = File(files.root, "captured-config.json")
        val need = listOf(
            "\"tag\":\"in\"", "\"tag\":\"in-http\"", "\"tag\":\"proxy\"", "\"protocol\":\"vless\"",
            "\"policy\"", "\"dns\"", "\"routing\"", "\"fakedns\"", "\"settings\"",
        )
        val checks = need.joinToString(" || ") { "! grep -q '$it' \"\$4\"" }
        val bin = script("core-ctx2.sh", """
            cp "${'$'}4" "$capture"
            if $checks; then
              echo "Failed to start: failed to load config files: [${'$'}4]: failed to decode config: helper shell"
              exit 23
            fi
            echo 'Configuration OK.'
            exit 0
        """.trimIndent())
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, files.root.absolutePath, assets.absolutePath)
        val verdict = ShardConfigs.echHelperProblem(
            context, helperNode("""{"tag":"ech-ctx2","protocol":"blackhole","settings":{}}"""),
        )
        assertNull("the core must load the helper inside the tunnel's own config: $verdict", verdict)
        val text = capture.readText()
        need.forEach { assertTrue("the core never saw $it in the check config", text.contains(it)) }
        assertTrue(
            "the check config must carry the proxy's real protocol, not a blackhole stand-in",
            text.contains("\"tag\":\"proxy\"") && text.contains("\"protocol\":\"vless\""),
        )
    }

    @Test fun theProxyHelperTagIsRefusedWithTheSameWordsOnEveryPath() {
        val node = helperNode("""{"tag":"proxy","protocol":"blackhole","settings":{}}""")
        val single = ShardConfigs.echHelperProblem(context, node)
        assertNotNull("the single path must refuse helper tag proxy", single)
        assertTrue("single: $single", single!!.contains("needs a tag of its own"))
        // the production batch (tunnelCheck — the same single-path check), and
        // the legacy helper seam too: both carry the single path's words verbatim
        val batch = ShardConfigs.probeBatch(
            context, listOf(node), 20000,
            tunnelCheck = { n, _ -> ShardConfigs.echHelperProblem(context, n) },
        )
        assertEquals("the batch must say what the single path says", single, batch.buildErrors[0])
        val legacy = ShardConfigs.probeBatch(context, listOf(node), 20000) { _ ->
            ShardConfigs.echHelperProblem(context, node)
        }
        assertEquals("the legacy seam must not double the prefix either", single, legacy.buildErrors[0])
        val thrown = try {
            ShardConfigs.tunnelConfig(context, node, "0.0.0.0", 10808, "warning")
            null
        } catch (e: Exception) {
            e.message
        }
        // the builder's refusal names the field itself, so the tunnel, the
        // single path and the batch give the same words with no second prefix
        assertEquals("the tunnel must say what the single path says", single, thrown)
        assertEquals("no second prefix", 1, Regex("echOutbound:").findAll(single!!).count())
    }

    // ---- item 6: unknown obfs mask note ----

    @Test fun theUnknownObfsMaskNoteSaysNoMaskIsWritten() {
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs=foo&obfs-password=s3cr3t#hy2-u")!!
        // 3.5.51 piece-two item 6: an unknown mask is refused in words before any
        // outbound is built — the builder never writes a salamander mask for it.
        val why = ShardOutboundBuilder.inputProblem(p)
        assertNotNull("the unknown mask must be refused in words", why)
        assertEquals("obfs", why!!.first)
        assertTrue("the refusal must name the value: ${why.second}", why.second.contains("obfs=foo"))
        val thrown = try {
            ShardOutboundBuilder.outbound(p, "proxy")
            null
        } catch (e: ShardOutboundBuilder.Unsupported) {
            e.message
        }
        assertEquals("the connect refusal must carry the same words", why.second + "; connect refused", thrown)
        // a profile that reaches notes() (known mask without a password, or a lone
        // password) never hears that a salamander mask was written
        val lone = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs-password=s3cr3t#hy2-lone")!!
        val loneNotes = ShardOutboundBuilder.notes(lone)
        assertTrue("a lone password must be named: $loneNotes", loneNotes.any { it.contains("obfs-password") && it.contains("no mask is written") })
        assertFalse("no note may claim a salamander mask was written", loneNotes.any { it.contains("wrote salamander") })
    }
}
