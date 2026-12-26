package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder

/**
 * 3.5.49 item 32: the core check the pinned path (ShardManager) and the WARP
 * path (WarpExitManager) both call is exercised for real, through
 * [singlePathProblem] (the one build) and a stand-in core — the same seam
 * ShardCoreCheckTest uses: real ProcessBuilder, real temp files, and a fake
 * Context built with Proxy (no Robolectric).
 */
class ShardCoreCheckPathsTest {
    @get:Rule val files = TemporaryFolder()

    @After fun forget() {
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

    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    private fun useStandInCore(bin: File, dir: File) {
        // 3.5.50 item 6: the real start path unpacks the geo databases before the
        // check; the JVM folder mirrors that state so the core is really asked.
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        ShardCoreCheck.testPaths =
            ShardCoreCheck.Paths(bin, dir, files.root.absolutePath, dir.absolutePath)
    }

    private fun helperLink(text: String) =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&ech=aGVsbG8%3D&echOutbound=${URLEncoder.encode(text, "UTF-8").replace("+", "%20")}#with-ech"

    private fun plainLink() =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws#plain"

    @Test fun aHelperTheCoreAcceptsPassesOnTheSinglePath() {
        val dir = files.newFolder("accept")
        val bin = script("ok.sh", "echo 'Configuration OK.'\nexit 0")
        useStandInCore(bin, dir)
        val nodes = ShardConfigs.parseCounted(
            helperLink("""{"tag":"ech","protocol":"freedom","settings":{}}""")
        ).first
        assertNull(
            "an accepted helper must pass the pinned/WARP path",
            singlePathProblem(context, nodes[0]),
        )
        assertTrue("no temp file may remain", dir.listFiles()!!.none { it.name.startsWith("ech-") })
    }

    @Test fun aNodeWithoutAnEchHelperNeverRunsTheCore() {
        // 3.5.60 item 3: the single path is the one build, which asks the core
        // about every node's whole config; what still holds — and what this
        // pins — is the batch's rule: a node with no helper body is never
        // handed to the core as a helper check.
        val dir = files.newFolder("none")
        val marker = File(files.root, "ran.marker")
        val bin = script("boom.sh", "touch ${marker.absolutePath}\necho 'Configuration OK.'\nexit 0")
        useStandInCore(bin, dir)
        val nodes = ShardConfigs.parseCounted(plainLink()).first
        var checks = 0
        val batch = ShardConfigs.probeBatch(context, listOf(nodes[0]), 20000) { _ ->
            checks++
            null
        }
        assertEquals("the batch must not run a helper check for a node with no helper", 0, checks)
        assertNull("a node with no helper stays in the batch: ${batch.buildErrors}", batch.buildErrors[0])
        assertTrue("no core process may start for it", !marker.exists())
    }
}
