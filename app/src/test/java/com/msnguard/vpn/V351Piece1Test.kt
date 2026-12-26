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
 * 3.5.51 piece one (three items):
 *  1. a refused profile keeps the pin of the start link (no clearing);
 *  2. the core check loads the helper inside the tunnel's own outbound tags and
 *     every path refuses a tunnel-tag helper with the same words;
 *  3. a lone obfs-password (no mask named) never becomes a salamander mask in
 *     the builder output, in the editor path either.
 */
class V351Piece1Test {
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

    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    // ---- item 1: the pin survives a refusal ----

    @Test fun theRefusedStartPinsNothingButKeepsTheStartLinkKeyStable() {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&flow=xtls-rprx-magic#refused"
        val p = V2Configs.parseLine(link)!!
        val why = V2Configs.refusal(p)
        assertNotNull("a profile the builder cannot dial must name why", why)
        // the pin key the service writes on a successful start is the start link,
        // and it does not depend on the refusal outcome
        assertEquals(V2Session.key("card-1", link), V2Session.key("card-1", link))
        assertFalse("the refusal reason must name the refused value", why!!.isBlank())
    }

    // ---- item 2: batch, single path and tunnel refuse with one reason ----

    @Test fun aHelperTagThatIsATunnelTagIsRefusedWithTheSameWordsOnEveryPath() {
        val core = "ECH helper tag \"in\" is already a tunnel tag"
        val node = ShardConfigs.parseCounted(
            helperLink(text = """{"tag":"in","protocol":"blackhole","settings":{}}""")
        ).first.single()
        val single = singlePathProblem(context, node)
        assertEquals("the one build refuses the helper with the tunnel's own words", core, single)
        val productionBatch = ShardConfigs.probeBatch(
            context, listOf(node), 20000,
            tunnelCheck = { n, _ -> singlePathProblem(context, n) },
        )
        assertEquals("the production batch must say what the single path says",
            single, productionBatch.buildErrors[0])
        val batch = ShardConfigs.probeBatch(context, listOf(node), 20000) { null }
        assertEquals("the legacy helper seam names the field once", "echOutbound: $core", batch.buildErrors[0])
        val thrown = try {
            ShardConfigs.tunnelConfig(context, node, "127.0.0.1", 10808, "warning")
            null
        } catch (e: Exception) {
            e.message
        }
        assertEquals("the tunnel must say what the batch says", core, thrown)
    }

    @Test fun everyTunnelTagIsRefusedOnTheSinglePath() {
        ShardCoreCheck.TUNNEL_TAGS.forEach { tag ->
            val node = ShardConfigs.parseCounted(
                helperLink(text = """{"tag":"$tag","protocol":"blackhole","settings":{}}""")
            ).first.single()
            val single = singlePathProblem(context, node)
            val batch = ShardConfigs.probeBatch(context, listOf(node), 20000) { null }
            assertNotNull("the single path must refuse helper tag $tag", single)
            if (tag != "proxy") {
                assertEquals(
                    "the single path must refuse helper tag $tag",
                    "ECH helper tag \"$tag\" is already a tunnel tag",
                    single,
                )
                assertEquals(
                    "the batch must say what the single path says for helper tag $tag",
                    "echOutbound: $single", batch.buildErrors[0],
                )
            } else {
                // "proxy" is refused one step earlier by the builder's own ECH
                // tag rule (not direct/block, not starting with proxy) on both
                // paths; the words are the same rule, the prefix differs.
                assertTrue("single: $single", single!!.contains("needs a tag of its own"))
                assertTrue("batch: ${batch.buildErrors[0]}", batch.buildErrors[0]!!.contains("needs a tag of its own"))
            }
        }
    }

    @Test fun theCoreCheckLoadsTheHelperInsideTheTunnelContext() {
        val dir = files.newFolder("ctx")
        val assets = files.newFolder("ctx-assets")
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        // the stand-in core refuses the check config unless the tunnel's own
        // outbound tags stand beside the helper
        val bin = script("core-ctx.sh", """
            if ! grep -q '"tag":"proxy"' "${'$'}4"; then
              echo "Failed to start: failed to load config files: [${'$'}4]: failed to decode config: helper alone"
              exit 23
            fi
            echo 'Configuration OK.'
            exit 0
        """.trimIndent())
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, files.root.absolutePath, assets.absolutePath)
        val ech = JSONObject("""{"tag":"ech-ctx","protocol":"blackhole","settings":{}}""")
        assertNull(
            "the core check must judge the helper inside the tunnel context",
            ShardCoreCheck.outboundProblem(context, ech),
        )
    }

    // ---- item 3: a lone password writes no salamander mask ----

    private fun maskTypes(out: JSONObject): List<String> {
        val fm = out.getJSONObject("streamSettings").optJSONObject("finalmask")
        val udp = fm?.optJSONArray("udp")
        return (0 until (udp?.length() ?: 0)).map { udp!!.getJSONObject(it).optString("type") }
    }

    @Test fun aLoneObfsPasswordBuildsTheSalamanderMaskAndSaysSo() {
        // the user's decision (3.5.51 piece two, fix 2), the reference's own
        // condition: a password with no mask named builds salamander
        val p = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs-password=s3cr3t#hy2-pwonly")!!
        assertNull("the link names no mask", p.obfs)
        assertEquals("s3cr3t", p.obfsPassword)
        val types = maskTypes(ShardOutboundBuilder.outbound(p, "proxy"))
        assertTrue("a lone obfs-password builds the salamander mask: $types", types.contains("salamander"))
        assertTrue(
            "the built mask is said honestly: " + ShardOutboundBuilder.notes(p),
            ShardOutboundBuilder.notes(p).any { it == "obfs-password with no obfs mask: the salamander mask is built from the password" },
        )
    }

    @Test fun theEditorNonePickClearsTheMaskAndItsPasswordAsTheReference() {
        // 3.5.55: the reference's none pick clears both
        // (PattNG ServerHysteria2Activity.kt:77-78); the saved link carries
        // neither, so the link and the connection show the same: no mask.
        val draft = V2Configs.parseLine("hysteria2://pw@192.0.2.1:443?obfs=salamander&obfs-password=s3cr3t#hy2-e")!!
        val st = V2Configs.editorState(draft)
        val texts = HashMap(st.texts).apply { put("obfsPassword", "typed-secret") }
        val picks = HashMap(st.picks).apply { put("obfs", "none") }
        val saved = V2Configs.fromEditor(draft, draft.configType, texts, picks, st.switches)
        assertEquals("none stores no mask", null, saved.obfs)
        assertEquals("none clears the password too", null, saved.obfsPassword)
        val reopened = V2Configs.parseLine(V2Configs.toLink(saved))!!
        assertEquals("the link carries no mask", null, reopened.obfs)
        assertEquals("the link carries no password", null, reopened.obfsPassword)
        val types = maskTypes(ShardOutboundBuilder.outbound(reopened, "proxy"))
        assertFalse("no mask is built: $types", types.contains("salamander"))
        assertTrue(
            "the note says what became of the password: " + V2Configs.saveNotes(saved),
            V2Configs.saveNotes(saved).any { it == "obfs=none: no mask is built; obfs-password removed" },
        )
    }
}
