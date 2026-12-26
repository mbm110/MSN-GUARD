package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.msnguard.vpn.ShardCoreCheck.Verdict
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * 3.5.47: real execution tests for ShardCoreCheck, against the real Kotlin, the
 * real ProcessBuilder and real temp files. A tiny shell script stands in for
 * the shipped core: it receives `run -test -c <file>` and answers the way the
 * core does.
 *
 * Every non-definite outcome (no binary, unwritable dir/file, start failure,
 * the 8 s deadline, exceptions) must be [Verdict.Unchecked], must keep the node
 * out of the batch with a visible reason, and must never be cached; only the
 * core's own accept ("Configuration OK") or refusal (with its words) is cached.
 */
class ShardCoreCheckTest {
    @get:Rule val files = TemporaryFolder()

    @After fun forgetEveryCachedVerdict() {
        ShardCoreCheck.clearCache()
        ShardCoreCheck.testPaths = null
    }

    private val helperText = """{"tag":"ech","protocol":"freedom","settings":{}}"""

    /** A script that behaves like the core: arguments `run -test -c <file>`. */
    private fun script(name: String, body: String): File {
        val f = File(files.root, name)
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    private fun run(
        bin: File?,
        dir: File?,
        text: String = helperText,
        timeoutMs: Long = ShardCoreCheck.CHECK_TIMEOUT_MS,
    ): Verdict = ShardCoreCheck.runProcessAt(bin, dir, files.root.absolutePath, text, timeoutMs)

    private fun uncheckedReason(v: Verdict): String {
        assertTrue("expected Unchecked, got $v", v is Verdict.Unchecked)
        return (v as Verdict.Unchecked).reason
    }

    // ---- what the core's output means ----

    @Test fun acceptedByTheCoreIsADefiniteAccept() {
        val dir = files.newFolder("ok")
        val bin = script("ok.sh", "echo 'Configuration OK.'\nexit 0")
        val v = run(bin, dir)
        assertTrue("expected Accepted, got $v", v is Verdict.Accepted)
        assertTrue("the temp file must be gone after a success", dir.listFiles()!!.isEmpty())
    }

    @Test fun refusedByTheCoreKeepsTheCoresOwnWords() {
        val dir = files.newFolder("refuse")
        val bin = script("refuse.sh", "echo 'Failed to load config: unknown protocol: bogus' >&2\nexit 1")
        val v = run(bin, dir)
        assertTrue("expected Refused, got $v", v is Verdict.Refused)
        assertEquals("the core refuses it: unknown protocol: bogus", (v as Verdict.Refused).reason)
        assertTrue("the temp file must be gone after a refusal", dir.listFiles()!!.isEmpty())
    }

    @Test fun exitZeroWithoutTheSuccessLineIsNotAPass() {
        assertTrue(ShardCoreCheck.verdictFromTestOutput(0, "some log, no verdict") is Verdict.Unchecked)
        assertTrue(ShardCoreCheck.verdictFromTestOutput(0, "") is Verdict.Unchecked)
        assertNotNull(
            "an unfinished check must never read as accepted",
            ShardCoreCheck.problemFromTestOutput(0, ""),
        )
    }

    @Test fun nonZeroExitWithNoOutputIsUncheckedNotARefusal() {
        val v = ShardCoreCheck.verdictFromTestOutput(1, "")
        assertEquals("the core exited 1 without a config refusal we can trust", uncheckedReason(v))
        assertTrue(ShardCoreCheck.problemFromTestOutput(0, "Configuration OK.") == null)
    }

    // ---- every non-definite way out is Unchecked ----

    @Test fun aMissingCoreBinaryIsUnchecked() {
        val dir = files.newFolder("nobin")
        val v = run(File(dir, "libxray.so"), dir)
        assertEquals("core binary not found", uncheckedReason(v))
        assertFalse(
            "nothing may be created for a missing binary",
            dir.listFiles()!!.any { it.name.startsWith("ech-") },
        )
    }

    @Test fun aCoreThatCannotStartIsUnchecked() {
        val dir = files.newFolder("nostart")
        val bin = File(files.root, "not-executable")
        bin.writeText("#!/bin/sh\necho 'Configuration OK.'\n")
        assertFalse(bin.canExecute())
        val v = run(bin, dir)
        val reason = uncheckedReason(v)
        assertTrue("start failure must say the check could not run: $reason", reason.startsWith("the check could not run: "))
        assertTrue("nothing may be left behind after a failed start", dir.listFiles()!!.isEmpty())
    }

    @Test fun aTempDirThatCannotBeCreatedIsUnchecked() {
        val blocker = File(files.root, "blocker")
        blocker.writeText("a file, not a directory")
        val bin = script("ok2.sh", "echo 'Configuration OK.'")
        val v = run(bin, File(blocker, "ech-check"))
        assertEquals("temp dir not writable", uncheckedReason(v))
    }

    @Test fun aTempFileThatCannotBeWrittenIsUnchecked() {
        val dir = files.newFolder("readonly")
        val bin = script("ok3.sh", "echo 'Configuration OK.'")
        assertTrue(dir.setWritable(false))
        try {
            val canStillWrite = try {
                File(dir, "probe").writeText("x")
                true
            } catch (_: Exception) {
                false
            }
            assumeFalse("a privileged user ignores the write bit", canStillWrite)
            val v = run(bin, dir)
            val reason = uncheckedReason(v)
            assertTrue("write failure must say the check could not run: $reason", reason.startsWith("the check could not run: "))
        } finally {
            dir.setWritable(true)
        }
    }

    @Test fun theDeadlineIsUncheckedAndLeavesNoTempFile() {
        val dir = files.newFolder("slow")
        val bin = script("slow.sh", "exec sleep 30")
        val started = System.nanoTime()
        val v = run(bin, dir, timeoutMs = 300)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        val reason = uncheckedReason(v)
        assertTrue("the deadline must be reported as a timeout: $reason", reason.contains("in time"))
        assertTrue("the deadline must end the run, took ${elapsedMs}ms", elapsedMs < 5_000)
        assertTrue("the temp file must be gone after a timeout", dir.listFiles()!!.isEmpty())
    }

    // ---- the cache holds definite verdicts only ----

    @Test fun aDefiniteAcceptIsCached() {
        val calls = AtomicInteger()
        val first = ShardCoreCheck.checkCached("accept-key") {
            calls.incrementAndGet()
            Verdict.Accepted
        }
        val second = ShardCoreCheck.checkCached("accept-key") {
            calls.incrementAndGet()
            Verdict.Refused("must not be asked")
        }
        assertTrue("first: $first", first is Verdict.Accepted)
        assertTrue("second: $second", second is Verdict.Accepted)
        assertEquals("a definite accept must be cached", 1, calls.get())
    }

    @Test fun aDefiniteRefusalIsCached() {
        val calls = AtomicInteger()
        ShardCoreCheck.checkCached("refuse-key") {
            calls.incrementAndGet()
            Verdict.Refused("the core refuses it: bad settings")
        }
        val second = ShardCoreCheck.checkCached("refuse-key") {
            calls.incrementAndGet()
            Verdict.Accepted
        }
        assertTrue("second: $second", second is Verdict.Refused)
        assertEquals("the core refuses it: bad settings", (second as Verdict.Refused).reason)
        assertEquals("a definite refusal must be cached", 1, calls.get())
    }

    @Test fun anUncheckedVerdictIsNotCachedAndIsCheckedAgainNextRound() {
        val calls = AtomicInteger()
        val first = ShardCoreCheck.checkCached("unchecked-key") {
            calls.incrementAndGet()
            Verdict.Unchecked("core binary not found")
        }
        val second = ShardCoreCheck.checkCached("unchecked-key") {
            calls.incrementAndGet()
            Verdict.Accepted
        }
        assertTrue("first: $first", first is Verdict.Unchecked)
        assertTrue("the next round must ask again and keep the healthy helper: $second", second is Verdict.Accepted)
        assertEquals("an unchecked answer must not be cached", 2, calls.get())
    }

    @Test fun aTimedOutCheckIsNotCachedAndRunsAgainNextRound() {
        val dir = files.newFolder("again")
        val bin = script("slow2.sh", "exec sleep 30")
        val calls = AtomicInteger()
        val probe: () -> Verdict = {
            calls.incrementAndGet()
            run(bin, dir, timeoutMs = 200)
        }
        val first = ShardCoreCheck.checkCached("timeout-key", probe)
        val second = ShardCoreCheck.checkCached("timeout-key", probe)
        assertTrue("first: $first", first is Verdict.Unchecked)
        assertTrue("second: $second", second is Verdict.Unchecked)
        assertEquals("a timed-out check must run again next round", 2, calls.get())
        assertTrue("no temp file may remain", dir.listFiles()!!.isEmpty())
    }

    // ---- one unique temp file per run ----

    @Test fun newTempFileIsUniqueUnderConcurrency() {
        val dir = files.newFolder("names")
        val names = ConcurrentLinkedQueue<String>()
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(8)
        try {
            repeat(200) {
                pool.submit {
                    start.await()
                    names.add(ShardCoreCheck.newTempFile(dir).name)
                }
            }
            start.countDown()
            pool.shutdown()
            assertTrue("temp file creation timed out", pool.awaitTermination(20, TimeUnit.SECONDS))
        } finally {
            pool.shutdownNow()
        }
        assertEquals(200, names.size)
        assertEquals("every run needs its own temp file", 200, names.toSet().size)
        val onDisk = dir.listFiles()!!.map { it.name }.toSet()
        for (name in names) assertTrue("$name must exist on disk", name in onDisk)
    }

    /**
     * Two helper bodies with the same Java String hash: "Aa" and "BB" are the
     * classic pair (both hash to 2112), so any shared prefix and suffix keeps
     * the whole-string hashes equal — the old temp-file name would have been
     * identical for these two.
     */
    private val collisionA = """{"tag":"xAa","protocol":"freedom","settings":{}}"""
    private val collisionB = """{"tag":"xBB","protocol":"freedom","settings":{}}"""

    /**
     * Appends the temp file name it was handed to `$XRAY_LOCATION_ASSET/names.txt`,
     * sleeps, and answers "Failed to load config:" if its file was rewritten
     * underneath it while it ran.
     */
    private val watchBody = """
        f="${'$'}4"
        tag=${'$'}(sed -n 's/.*"tag":"\([^"]*\)".*/\1/p' "${'$'}f")
        printf '%s\n' "${'$'}(basename "${'$'}f")" >> "${'$'}XRAY_LOCATION_ASSET/names.txt"
        sleep 0.3
        tag2=${'$'}(sed -n 's/.*"tag":"\([^"]*\)".*/\1/p' "${'$'}f")
        if [ "${'$'}tag" != "${'$'}tag2" ]; then
          echo 'Failed to load config: temp file rewritten while checking'
          exit 1
        fi
        echo 'Configuration OK.'
        exit 0
    """.trimIndent()

    @Test fun twoHelpersWithTheSameHashNeverShareATempFile() {
        val dir = files.newFolder("hashes")
        val bin = script("watch.sh", watchBody)
        assertEquals("these two must collide on hashCode", collisionA.hashCode(), collisionB.hashCode())
        assertNotEquals(collisionA, collisionB)
        val va = run(bin, dir, collisionA)
        val vb = run(bin, dir, collisionB)
        assertTrue("first helper must be accepted: $va", va is Verdict.Accepted)
        assertTrue("second helper must be accepted: $vb", vb is Verdict.Accepted)
        val used = File(dir, "names.txt").readLines().filter { it.isNotEmpty() }
        assertEquals("one temp file per run", 2, used.size)
        assertNotEquals("two helper texts with the same hash must not share a temp file", used[0], used[1])
        assertTrue("no temp file may remain", dir.listFiles()!!.none { it.name.startsWith("ech-") })
    }

    @Test fun concurrentChecksOfOneHelperDoNotOverwriteEachOther() {
        val dir = files.newFolder("concurrent")
        val bin = script("watch2.sh", watchBody)
        val start = CountDownLatch(1)
        val results = arrayOfNulls<Verdict>(2)
        val threads = (0..1).map { i ->
            Thread {
                start.await()
                results[i] = run(bin, dir, helperText)
            }.apply { isDaemon = true; start() }
        }
        start.countDown()
        for (t in threads) t.join(15_000)
        for (i in 0..1) assertTrue("run $i: ${results[i]}", results[i] is Verdict.Accepted)
        val used = File(dir, "names.txt").readLines().filter { it.isNotEmpty() }
        assertEquals("one temp file per run", 2, used.size)
        assertEquals("each concurrent run needs its own temp file", 2, used.toSet().size)
        assertTrue("no temp file may remain", dir.listFiles()!!.none { it.name.startsWith("ech-") })
    }

    // ---- one bad helper leaves only its own node out of the batch ----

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

    private fun helperLink(host: String = "192.0.2.1", port: Int = 443, text: String = helperText) =
        "vless://11111111-2222-3333-4444-555555555555@$host:$port" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&ech=aGVsbG8%3D&echOutbound=${URLEncoder.encode(text, "UTF-8").replace("+", "%20")}#with-ech"

    private fun plainLink(host: String, port: Int = 443) =
        "vless://11111111-2222-3333-4444-555555555555@$host:$port" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws#plain"

    private fun tagsOf(config: String, key: String): List<String> {
        val arr = JSONObject(config).getJSONArray(key)
        return (0 until arr.length()).map { arr.getJSONObject(it).getString("tag") }
    }

    @Test fun oneBadHelperLeavesOnlyItsOwnNodeOutAndKeepsTheRestHealthy() {
        val body = listOf(
            helperLink(),
            plainLink("192.0.2.10"),
            plainLink("192.0.2.11"),
        ).joinToString("\n")
        val nodes = ShardConfigs.parseCounted(body).first
        assertEquals(3, nodes.size)

        val dropped = ShardConfigs.probeBatch(context, nodes, 20000) {
            "not checked: core binary not found"
        }
        assertArrayEquals("only node 0 leaves the batch", intArrayOf(-1, 20001, 20002), dropped.ports)
        assertEquals(setOf(0), dropped.buildErrors.keys)
        assertEquals("echOutbound: not checked: core binary not found", dropped.buildErrors[0])
        assertEquals(
            "the batch keeps only the blackhole and the two healthy nodes",
            listOf("blackhole", "out-1", "out-2"),
            tagsOf(dropped.config, "outbounds"),
        )
        assertEquals(listOf("in-1", "in-2"), tagsOf(dropped.config, "inbounds"))

        // control: with the helper accepted the same three nodes all enter the batch
        val kept = ShardConfigs.probeBatch(context, nodes, 20000) { null }
        assertArrayEquals(intArrayOf(20000, 20001, 20002), kept.ports)
        assertTrue("no build errors when the helper passes: ${kept.buildErrors}", kept.buildErrors.isEmpty())
        assertTrue("the helper outbound must travel with the batch", tagsOf(kept.config, "outbounds").any { it == "ech" })
    }

    // ---- 3.5.48: what counts as a definite accept / refusal ----

    @Test fun aSuccessWordWithANonZeroExitIsNotAnAccept() {
        val v = ShardCoreCheck.verdictFromTestOutput(23, "Configuration OK.")
        assertTrue("expected Unchecked, got $v", v is Verdict.Unchecked)
        assertTrue(ShardCoreCheck.problemFromTestOutput(23, "Configuration OK.") != null)
    }

    @Test fun aSuccessWordBesideAnErrorLineIsNotAnAccept() {
        val out = "Configuration OK.\nFailed to start: something went wrong"
        assertTrue(ShardCoreCheck.verdictFromTestOutput(0, out) is Verdict.Unchecked)
        assertTrue(ShardCoreCheck.verdictFromTestOutput(23, out) is Verdict.Unchecked)
    }

    @Test fun theForksRefusalKeepsOnlyItsOwnWords() {
        val out = "Failed to start: failed to load config files: [/data/user/0/x/files/shard/ech-1.json]: failed to decode config: unknown protocol: bogus\n"
        val v = ShardCoreCheck.verdictFromTestOutput(23, out)
        assertTrue("expected Refused, got $v", v is Verdict.Refused)
        assertEquals(
            "the core refuses it: failed to decode config: unknown protocol: bogus",
            (v as Verdict.Refused).reason,
        )
    }

    @Test fun theRefusalPrefixIsStrippedForEveryLetterCase() {
        val v = ShardCoreCheck.verdictFromTestOutput(23, "FAILED TO START: Failed To Load Config: Bad Settings")
        assertTrue("expected Refused, got $v", v is Verdict.Refused)
        assertEquals("the core refuses it: Bad Settings", (v as Verdict.Refused).reason)
    }

    @Test fun aCrashOrOutOfMemoryOrKilledIsUncheckedNeverRefused() {
        val cases = listOf(
            2 to "panic: runtime error: index out of range",
            137 to "",
            23 to "Failed to start: fatal error: runtime: out of memory",
            1 to "Failed to start: failed to create server",
            0 to "",
        )
        for ((exit, out) in cases) {
            assertTrue("exit $exit: $out", ShardCoreCheck.verdictFromTestOutput(exit, out) is Verdict.Unchecked)
        }
    }

    @Test fun aTruncatedOutputIsUncheckedAndNotCacheable() {
        assertTrue(ShardCoreCheck.verdictFromTestOutput(23, "Failed to load config: bad", truncated = true) is Verdict.Unchecked)
        assertTrue(ShardCoreCheck.verdictFromTestOutput(0, "Configuration OK.", truncated = true) is Verdict.Unchecked)
    }

    @Test fun aRefusalWithoutWordsIsUnchecked() {
        val v = ShardCoreCheck.verdictFromTestOutput(23, "Failed to load config:   ")
        assertTrue("expected Unchecked, got $v", v is Verdict.Unchecked)
    }

    @Test fun anOverLongOutputMakesTheReadingUncertain() {
        val dir = files.newFolder("noisy")
        val bin = script("noisy.sh", """
            i=0
            while [ ${'$'}i -lt 20000 ]; do
              echo 'noise line 0123456789012345678901234567890123456789'
              i=${'$'}((i+1))
            done
            echo 'Configuration OK.'
            exit 0
        """.trimIndent())
        val v = run(bin, dir)
        val reason = uncheckedReason(v)
        assertTrue("the over-long output must be reported: $reason", reason.contains("too long"))
    }

    // ---- 3.5.48: cancellation, environment, caps ----

    @Test fun aCancelledCheckStopsAtOnceAndLeavesNoTempFile() {
        val dir = files.newFolder("cancel")
        val bin = script("slow3.sh", "exec sleep 30")
        val started = System.nanoTime()
        val v = ShardCoreCheck.runProcessAt(
            bin, dir, files.root.absolutePath, helperText, 8000,
            cancel = { (System.nanoTime() - started) > 200_000_000L },
        )
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        val reason = uncheckedReason(v)
        assertTrue("the cancel must be reported: $reason", reason.contains("cancelled"))
        assertTrue("cancel must not wait for the 8 s deadline, took ${elapsedMs}ms", elapsedMs < 5_000)
        assertTrue("the temp file must be gone after a cancel", dir.listFiles()!!.isEmpty())
    }

    @Test fun theCheckRunsWithTheRealLaunchEnvironment() {
        val dir = files.newFolder("env")
        val assets = files.newFolder("env-assets")
        val bin = script("env.sh", """
            if [ "${'$'}HOME" != "/home/probe" ]; then echo "Failed to load config: HOME=${'$'}HOME"; exit 23; fi
            if [ "${'$'}XRAY_LOCATION_ASSET" != "${assets.absolutePath}" ]; then echo "Failed to load config: ASSET=${'$'}XRAY_LOCATION_ASSET"; exit 23; fi
            if [ "${'$'}(pwd)" != "${dir.absolutePath}" ]; then echo "Failed to load config: PWD=${'$'}(pwd)"; exit 23; fi
            echo 'Configuration OK.'
            exit 0
        """.trimIndent())
        val v = ShardCoreCheck.runProcessAt(bin, dir, "/home/probe", helperText, 8000, assets.absolutePath)
        assertTrue("the check must see HOME, the asset dir and the cwd, got $v", v is Verdict.Accepted)
    }

    @Test fun theCacheIsBounded() {
        for (i in 0 until ShardCoreCheck.CACHE_LIMIT + 50) {
            ShardCoreCheck.checkCached("cap-$i") { Verdict.Accepted }
        }
        assertTrue(
            "the cache must stay bounded: ${ShardCoreCheck.cacheSize()}",
            ShardCoreCheck.cacheSize() <= ShardCoreCheck.CACHE_LIMIT,
        )
    }

    // ---- 3.5.48: batch and single paths wiring ----

    @Test fun aSharedUncheckedHelperIsCheckedOncePerBatch() {
        val body = listOf(
            helperLink(host = "192.0.2.1"),
            helperLink(host = "192.0.2.2"),
            helperLink(host = "192.0.2.3"),
        ).joinToString("\n")
        val nodes = ShardConfigs.parseCounted(body).first
        assertEquals(3, nodes.size)
        val calls = AtomicInteger()
        val batch = ShardConfigs.probeBatch(context, nodes, 20000) {
            calls.incrementAndGet()
            "not checked: core binary not found"
        }
        assertEquals("a shared helper must be checked once per batch", 1, calls.get())
        assertArrayEquals(intArrayOf(-1, -1, -1), batch.ports)
    }

    @Test fun aCheckerThatThrowsDropsOnlyItsNode() {
        val nodes = ShardConfigs.parseCounted(
            listOf(helperLink(), plainLink("192.0.2.10"), plainLink("192.0.2.11")).joinToString("\n")
        ).first
        val batch = ShardConfigs.probeBatch(context, nodes, 20000) { _ ->
            throw IllegalStateException("boom")
        }
        assertArrayEquals(intArrayOf(-1, 20001, 20002), batch.ports)
        assertEquals(setOf(0), batch.buildErrors.keys)
        assertTrue(
            "the exception must be named: ${batch.buildErrors[0]}",
            batch.buildErrors[0]!!.startsWith("echOutbound: not checked: boom"),
        )
    }

    @Test fun aCancelledBatchLeavesTheRestCancelled() {
        val nodes = ShardConfigs.parseCounted(
            listOf(plainLink("192.0.2.10"), plainLink("192.0.2.11")).joinToString("\n")
        ).first
        val batch = ShardConfigs.probeBatch(context, nodes, 20000, cancel = { true }) { null }
        assertArrayEquals(intArrayOf(-1, -1), batch.ports)
        assertEquals("cancelled", batch.buildErrors[0])
        assertEquals("cancelled", batch.buildErrors[1])
    }

    private fun useStandInCore(bin: File, dir: File, assets: File = dir) {
        // 3.5.50 item 6: the check waits for the geo databases; put them there.
        dir.mkdirs()
        if (!File(dir, "geosite.dat").exists()) File(dir, "geosite.dat").writeText("geosite")
        if (!File(dir, "geoip.dat").exists()) File(dir, "geoip.dat").writeText("geoip")
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, files.root.absolutePath, assets.absolutePath)
    }

    @Test fun theRealCheckAttachedToTheBatchDropsOnlyTheBadHelperNode() {
        val dir = files.newFolder("wired")
        val assets = files.newFolder("wired-assets")
        val bin = script("core.sh", """
            if grep -q bad-ech "${'$'}4"; then
              echo "Failed to start: failed to load config files: [${'$'}4]: failed to decode config: unknown protocol: bogus"
              exit 23
            fi
            echo 'Configuration OK.'
            exit 0
        """.trimIndent())
        useStandInCore(bin, dir, assets)
        val badHelper = """{"tag":"bad-ech","protocol":"bogus","settings":{}}"""
        val body = listOf(
            helperLink(text = badHelper),
            plainLink("192.0.2.10"),
            plainLink("192.0.2.11"),
        ).joinToString("\n")
        val nodes = ShardConfigs.parseCounted(body).first
        val batch = ShardConfigs.probeBatch(context, nodes, 20000) { ech ->
            ShardCoreCheck.outboundProblem(context, ech)
        }
        assertArrayEquals(intArrayOf(-1, 20001, 20002), batch.ports)
        assertEquals(
            "echOutbound: the core refuses it: failed to decode config: unknown protocol: bogus",
            batch.buildErrors[0],
        )
        // the same bad helper is a cached refusal now: a second batch drops it again
        val again = ShardConfigs.probeBatch(context, nodes, 20000) { ech ->
            ShardCoreCheck.outboundProblem(context, ech)
        }
        assertEquals(batch.buildErrors[0], again.buildErrors[0])
        assertTrue("no temp file may remain", dir.listFiles()!!.none { it.name.startsWith("ech-") })
    }

    @Test fun theSameCheckReachesThePinnedAndWarpPaths() {
        val dir = files.newFolder("single")
        val bin = script("core2.sh", """
            echo "Failed to start: failed to load config files: [${'$'}4]: failed to decode config: bad helper"
            exit 23
        """.trimIndent())
        useStandInCore(bin, dir)
        val nodes = ShardConfigs.parseCounted(helperLink()).first
        // fix 2, item 5: the one check every path runs — the queue, the pinned
        // and the WARP path, and both batches — over the whole final config
        val launched = ShardManager.checkAndBuild(context, nodes[0], "127.0.0.1", 21080, "warning")
        assertTrue("a config the core refuses is never launched",
            launched is ShardManager.Checked.Refused)
        // 3.5.60 item 4: the core's own words, with no second prefix on top,
        // are this call's own answer
        assertEquals("the core refuses it: failed to decode config: bad helper",
            (launched as ShardManager.Checked.Refused).reason)
        assertTrue("no temp file may remain", dir.listFiles()!!.none { it.name.startsWith("ech-") })
    }
}
