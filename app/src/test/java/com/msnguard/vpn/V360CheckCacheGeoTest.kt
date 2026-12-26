package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.60 — the three technical items, each through the production entry point:
 *
 *  item 4: the core check's answer is a value the caller gets back, not only the
 *          shared ShardManager.lastError field (checkAndBuild must not write the
 *          field: two callers would overwrite each other's reason);
 *  item 5: the verdict cache is keyed by a digest of the config text, never by
 *          the text itself — a cache key that carries the credentials must not
 *          exist (reference: PattNG AetherCore.kt:425 digest, SHA-256 hex);
 *  item 6: the geo databases are unpacked beside the target and renamed over it
 *          (reference: PattNG UserAssetViewModel.kt:293-299 replaceAssetFile),
 *          so a failed unpack leaves the previous database whole.
 */
class V360CheckCacheGeoTest {
    @get:Rule val files = TemporaryFolder()

    private val prefs = V359FakePrefs()
    private val context: Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = prefs
        override fun getFilesDir(): File = files.root
        override fun getSystemService(name: String): Any? = null
    }

    @After fun cleanup() {
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
    }

    private fun geo(dir: File) {
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
    }

    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    private fun use(bin: File, dir: File) {
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)
    }

    private fun node(): ShardNode {
        val link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com#n"
        val parsed = ShardConfigs.parseCounted(link).first
        assertTrue("the base link must parse to a node", parsed.isNotEmpty())
        return parsed[0]
    }

    // ---- item 4: the answer is the returned value, not the shared field ----

    @Test fun aRefusalIsTheChecksOwnAnswerAndNotAFieldItWrote() {
        val dir = files.newFolder("indep")
        geo(dir)
        use(script("refuse.sh", "echo 'Failed to load config: unknown protocol: bogus' >&2\nexit 1"), dir)
        val before = ShardManager.lastError
        val checked = ShardManager.checkAndBuild(
            context, node(), "127.0.0.1", 21080, "warning", cancel = { false },
        )
        assertTrue("a refused config is never launched", checked is ShardManager.Checked.Refused)
        // 3.5.60 item 4: the answer is this call's own value, carrying the core's words
        val why = (checked as ShardManager.Checked.Refused).reason
        assertTrue("the refusal must carry the core's own words: $why",
            why.startsWith("the core refuses it:"))
        assertEquals(
            "checkAndBuild must answer its caller, not write the shared field that every caller reads",
            before, ShardManager.lastError,
        )
    }

    // ---- item 5: the cache key is a digest, never the config text ----------

    @Test fun theCacheKeyIsADigestOfTheTextAndNotTheText() {
        val dir = files.newFolder("cache")
        geo(dir)
        use(script("ok.sh", "echo 'Configuration OK.'\nexit 0"), dir)
        val config = "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":" +
            "{\"vnext\":[{\"address\":\"192.0.2.1\",\"port\":443,\"users\":" +
            "[{\"id\":\"11111111-2222-3333-4444-555555555555\",\"encryption\":\"none\"}]}]}}]}"
        assertNull("the stand-in core accepts the config",
            ShardCoreCheck.configProblem(context, config, cancel = { false }))
        val keys = ShardCoreCheck.cacheKeys()
        assertEquals("one accepted verdict is cached: $keys", 1, keys.size)
        assertTrue("the key keeps the kind it was stored under", keys[0].startsWith("config:"))
        assertFalse("the credential must not sit in a cache key: ${keys[0].take(80)}", keys[0].contains("11111111"))
        assertFalse("the config text must not be the key", keys[0].contains("outbounds"))
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(config.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        assertEquals("the key is the SHA-256 digest of the text, as the reference digests",
            "config:" + digest, keys[0])
    }

    // ---- item 6: the geo unpack is atomic ---------------------------------

    @Test fun aFailedUnpackLeavesTheOlderDatabaseWhole() {
        val dir = files.newFolder("geo")
        val old = "whole-geosite-v1"
        File(dir, "geosite.dat").writeText(old)
        File(dir, "geoip.dat").writeText("whole-geoip-v1")
        File(dir, "geo-version").writeText("old-version")
        val failing = { name: String ->
            if (name == "geosite.dat") object : InputStream() {
                private var n = 0
                override fun read(): Int {
                    if (n++ < 3) return 'x'.code
                    throw IOException("No space left on device")
                }
            } else ByteArrayInputStream("geoip-v2".toByteArray())
        }
        val ok = ShardManager.ensureGeoAssets(context, dir, failing)
        assertFalse("a failed unpack must report false", ok)
        assertEquals("the database on disk must be the whole old one, never half of the new",
            old, File(dir, "geosite.dat").readText())
        assertTrue("no temp file may be left behind: ${dir.list()?.toList()}",
            dir.listFiles()!!.none { it.name.startsWith("geosite.dat.") && it.name != "geosite.dat" })
    }

    @Test fun aGoodUnpackStillReplacesBothDatabases() {
        val dir = files.newFolder("geo-ok")
        val ok = ShardManager.ensureGeoAssets(context, dir) { name ->
            ByteArrayInputStream("$name-new".toByteArray())
        }
        assertTrue("a good unpack must succeed", ok)
        assertEquals("geosite.dat-new", File(dir, "geosite.dat").readText())
        assertEquals("geoip.dat-new", File(dir, "geoip.dat").readText())
    }
}
