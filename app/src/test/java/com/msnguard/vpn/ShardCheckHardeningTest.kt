package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicInteger

/**
 * 3.5.50 items 5 and 6 — the core helper check and the probe batch around it.
 *
 * item 5: the round memo covers a check that throws; the cache cap is enforced
 * while the newest settled verdict still gets cached.
 * item 6: the geo databases are on disk before any helper check runs, so a
 * helper that reads `geosite:` is never refused (and cached) against a folder
 * that has no databases yet.
 *
 * Everything runs for real: real ProcessBuilder, real temp files, real cache,
 * a stand-in core script and a Proxy Context — no Robolectric.
 */
class ShardCheckHardeningTest {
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

    private fun context(dir: File): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = dir
        override fun getPackageName(): String = "com.msnguard.vpn"
        override fun getApplicationInfo(): ApplicationInfo = ApplicationInfo().apply {
            nativeLibraryDir = File(dir, "nolib").apply { mkdirs() }.absolutePath
        }
    }

    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    /** The two geo databases the tunnel and the check both read. */
    private fun geo(dir: File) {
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
    }

    private fun useStandInCore(bin: File, dir: File) {
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)
    }

    private fun helperLink(outbound: String) =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&ech=aGVsbG8%3D&echOutbound=${URLEncoder.encode(outbound, "UTF-8").replace("+", "%20")}#with-ech"

    private val helper = """{"tag":"ech","protocol":"freedom","settings":{}}"""

    // ---- item 5: the round memo covers a throwing check -------------------

    @Test fun aHelperCheckThatThrowsIsRememberedForTheRound() {
        val dir = files.newFolder("memo")
        geo(dir)
        val link = helperLink(helper)
        val nodes = ShardConfigs.parseCounted(link + "\n" + link.replace("#with-ech", "#second")).first
        assertEquals("both lines must parse", 2, nodes.size)
        val calls = AtomicInteger(0)
        val batch = ShardConfigs.probeBatch(
            context(dir), nodes, 21000,
            cancel = { false },
            helperCheck = { calls.incrementAndGet(); throw IllegalStateException("boom") },
        )
        assertEquals("one shared helper must be checked once per round", 1, calls.get())
        assertEquals("both nodes must be dropped", 2, batch.buildErrors.size)
        batch.buildErrors.forEach { (_, why) ->
            assertTrue(why, why.startsWith("echOutbound: not checked: boom"))
        }
    }

    // ---- item 5: the cap is enforced, newest verdict still cached ---------

    @Test fun theNewestVerdictIsStillCachedWhenTheTableIsFull() {
        for (i in 0 until ShardCoreCheck.CACHE_LIMIT) {
            ShardCoreCheck.checkCached("fill-$i") { ShardCoreCheck.Verdict.Accepted }
        }
        assertEquals(ShardCoreCheck.CACHE_LIMIT, ShardCoreCheck.cacheSize())
        var probes = 0
        val probe: (String) -> ShardCoreCheck.Verdict = {
            probes++
            ShardCoreCheck.Verdict.Accepted
        }
        ShardCoreCheck.checkCached("fresh", probe)
        ShardCoreCheck.checkCached("fresh", probe)
        assertEquals("the newest settled verdict must be remembered", 1, probes)
        assertTrue(
            "the cache must stay bounded: ${ShardCoreCheck.cacheSize()}",
            ShardCoreCheck.cacheSize() <= ShardCoreCheck.CACHE_LIMIT,
        )
    }

    // ---- item 5: an endless line is cut, not buffered whole ----------------

    @Test fun anEndlessLineIsCutAtTheCapInsteadOfReadWhole() {
        val cap = 4096
        val input = java.io.ByteArrayInputStream(ByteArray(5_000_000) { 'x'.code.toByte() })
        val started = System.nanoTime()
        val (text, cut) = ShardCoreCheck.readBounded(input, cap)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue("a line past the cap must be marked truncated", cut)
        assertEquals("only the cap may be held in memory", cap, text.length)
        assertTrue("bounded read took ${elapsedMs}ms", elapsedMs < 5_000)
    }

    // ---- item 6: the geo databases come first -----------------------------

    @Test fun theCheckWaitsForGeoAssetsAndCachesNothing() {
        val dir = files.newFolder("nogeo")
        val bin = script("ok.sh", "echo 'Configuration OK.'\nexit 0")
        useStandInCore(bin, dir)
        val nodes = ShardConfigs.parseCounted(helperLink(helper)).first
        val why = ShardConfigs.echHelperProblem(context(dir), nodes[0])
        assertNotNull("without the geo databases the helper must not be judged", why)
        assertTrue(why!!, why.contains("geo assets are not ready"))
        assertEquals("an unchecked helper leaves nothing cached", 0, ShardCoreCheck.cacheSize())
    }

    @Test fun theCheckRunsOnceGeoAssetsAreOnDisk() {
        val dir = files.newFolder("withgeo")
        geo(dir)
        val bin = script("ok2.sh", "echo 'Configuration OK.'\nexit 0")
        useStandInCore(bin, dir)
        val nodes = ShardConfigs.parseCounted(helperLink(helper)).first
        assertNull(
            "with the databases on disk the same helper is accepted",
            ShardConfigs.echHelperProblem(context(dir), nodes[0]),
        )
        assertEquals("an accepted helper is cached", 1, ShardCoreCheck.cacheSize())
    }
}
