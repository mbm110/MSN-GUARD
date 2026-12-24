package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.net.URLEncoder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * 3.5.50 items 3, 4 and 7 — the real start paths run, not a copy of them.
 *
 * item 4: the queue path (ShardManager.connectOne) asks the core about the ECH
 * helper before it launches, the same question the pinned path and the probe
 * batch ask — so the complete tunnel context refuses the helper by name.
 * item 7: the pinned path and the WARP path are both EXECUTED here against a
 * stand-in core that refuses the helper; deleting the real call would turn
 * these tests red (the launch then fails with a different lastError).
 * item 3: a stop that lands while the WARP start waits on the helper check ends
 * the start as "connect cancelled" instead of leaving it running.
 *
 * The real xray binary is not available in JVM tests; the stand-in core is a
 * shell script on the same seam ShardCoreCheckTest uses.
 */
class TunnelGateCheckTest {
    @get:Rule val files = TemporaryFolder()

    @After fun forget() {
        ShardCoreCheck.clearCache()
        ShardCoreCheck.testPaths = null
        WarpExitManager.stop()
        ShardManager.stop()
    }

    private val preferences = Proxy.newProxyInstance(
        SharedPreferences::class.java.classLoader,
        arrayOf(SharedPreferences::class.java),
    ) { _, method, args ->
        when (method.name) {
            "getString", "getStringSet", "getInt", "getLong", "getFloat", "getBoolean" -> args!![1]
            "contains" -> false
            "getAll" -> emptyMap<String, Any>()
            "edit" -> editor
            else -> error("Unexpected preferences operation: ${method.name}")
        }
    } as SharedPreferences

    private val editor = Proxy.newProxyInstance(
        SharedPreferences.Editor::class.java.classLoader,
        arrayOf(SharedPreferences.Editor::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "putString", "putStringSet", "putInt", "putLong", "putFloat", "putBoolean", "remove", "clear" -> null
            "commit" -> true
            "apply" -> null
            else -> error("Unexpected editor operation: ${method.name}")
        }
    } as SharedPreferences.Editor

    private fun context(dir: File): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = dir
        override fun getPackageName(): String = "com.msnguard.vpn"
        override fun getApplicationInfo(): ApplicationInfo = ApplicationInfo().apply {
            // No libxray.so here on purpose: if a start ever reached the launch
            // step unrefused it would fail with "xray binary missing", which is
            // a different lastError than the core's refusal.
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

    private fun geo(dir: File) {
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
    }

    private fun useStandInCore(bin: File, dir: File) {
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)
    }

    private val helper = """{"tag":"ech","protocol":"freedom","settings":{}}"""

    private fun helperLink(outbound: String) =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            "&ech=aGVsbG8%3D&echOutbound=${URLEncoder.encode(outbound, "UTF-8").replace("+", "%20")}#with-ech"

    private val refusingCore = "echo 'Failed to load config: unknown protocol: bogus' >&2\nexit 1"

    private fun node(dir: File): ShardNode =
        ShardConfigs.parseCounted(helperLink(helper)).first[0]

    // ---- item 4: the queue path asks the core before launching ------------

    @Test fun theQueuePathRefusesAnEchHelperBeforeItLaunches() {
        val dir = files.newFolder("queue")
        geo(dir)
        useStandInCore(script("refuse.sh", refusingCore), dir)
        val method = ShardManager::class.java.getDeclaredMethod(
            "connectOne",
            Context::class.java,
            ShardNode::class.java,
            Boolean::class.javaPrimitiveType,
            Integer::class.javaPrimitiveType,
        )
        method.isAccessible = true
        val instance = ShardManager::class.java.getDeclaredField("INSTANCE").get(null)
        // stop() leaves the cancel flag true, and connectOne is reached in the
        // app only after start()/rotate() cleared it — do the same here.
        ShardManager::class.java.getDeclaredField("stopRequestedDuringStart")
            .apply { isAccessible = true; setBoolean(instance, false) }
        val ok = try {
            method.invoke(instance, context(dir), node(dir), false, 21080) as Boolean
        } catch (e: java.lang.reflect.InvocationTargetException) {
            throw AssertionError("connectOne threw: ${e.targetException}", e)
        }
        assertFalse("a refused helper must not connect", ok)
        assertTrue(
            "lastError was '${ShardManager.lastError}'",
            // fix 2 round 3: the connect paths check the whole config through the
            // ONE build (ShardManager.checkAndBuild) and answer with the core's
            // own words — the field name is no longer put in front of them
            ShardManager.lastError.startsWith("the core refuses it:"),
        )
    }

    // ---- item 7: the pinned path runs the check for real -------------------

    @Test fun thePinnedPathRefusesAnEchHelperBeforeItLaunches() {
        val dir = files.newFolder("pinned")
        geo(dir)
        useStandInCore(script("refuse2.sh", refusingCore), dir)
        assertFalse(
            "a refused helper must not start the pinned path",
            ShardManager.startPinned(context(dir), node(dir), verboseLog = false, port = 21081),
        )
        assertTrue(
            "lastError was '${ShardManager.lastError}'",
            ShardManager.lastError.startsWith("echOutbound: the core refuses it"),
        )
    }

    // ---- item 7: the WARP path runs the check for real ---------------------

    @Test fun theWarpPathRefusesAnEchHelperBeforeItLaunches() {
        val dir = files.newFolder("warp")
        geo(dir)
        useStandInCore(script("refuse3.sh", refusingCore), dir)
        assertFalse(
            "a refused helper must not start the WARP exit",
            WarpExitManager.start(context(dir), helperLink(helper)),
        )
        assertTrue(
            "lastError was '${WarpExitManager.lastError}'",
            WarpExitManager.lastError.startsWith("echOutbound: the core refuses it"),
        )
    }

    // ---- item 3: a stop during the WARP start cancels it -------------------

    @Test fun aStopDuringTheWarpHelperCheckCancelsTheStart() {
        val dir = files.newFolder("warpcancel")
        geo(dir)
        useStandInCore(script("slow.sh", "sleep 0.5\necho 'Configuration OK.'\nexit 0"), dir)
        val done = CountDownLatch(1)
        var started = true
        val worker = Thread({
            try {
                started = WarpExitManager.start(context(dir), helperLink(helper))
            } finally {
                done.countDown()
            }
        }, "warp-start-test")
        worker.start()
        Thread.sleep(200)
        WarpExitManager.stop()
        assertTrue("the start must finish after the stop", done.await(15, TimeUnit.SECONDS))
        worker.join(2_000)
        assertFalse("a cancelled start must not report success", started)
        assertTrue(
            "lastError was '${WarpExitManager.lastError}'",
            WarpExitManager.lastError == "connect cancelled",
        )
        assertFalse("no core may be left running behind the stop", WarpExitManager.isRunning)
    }
}
