package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.lang.reflect.Proxy
import java.net.ServerSocket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * 3.5.57 — the four WARP-cancel items, each driven through the real path:
 *
 *  1. the end of a cancelled WARP loop stops only its own generation
 *     (WarpExitManager.stopIfOwned on the epoch);
 *  2. the nodes a cancelled fast batch left out still name their reason in
 *     the log, before the cancel return;
 *  3. the method-switch cancel covers the pinned path and the node rotation
 *     (ShardManager.cancelTest), and neither stays alive after it;
 *  4. the winner's handoff to ShardManager is a call that reports its failure,
 *     ends an old listener holding the port first, and never swallows a kill.
 *
 * The real xray binary is not available in JVM tests; the stand-in core is a
 * shell script on the same seam ShardCoreCheckTest / TunnelGateCheckTest use.
 */
class V3557WarpCancelTest {
    @get:Rule val files = TemporaryFolder()

    @After fun cleanup() {
        ShardCoreCheck.clearCache()
        ShardCoreCheck.testPaths = null
        WarpExitManager.stop()
        ShardManager.stop()
        resetManager()
    }

    // ------------------------------------------------------------ stand-ins

    /** A process the tests can watch: destroy() flips [destroyed], waitFor ends at once. */
    private class FakeProcess : Process() {
        @Volatile var destroyed = false
        private val alive = AtomicBoolean(true)
        override fun destroy() {
            destroyed = true
            alive.set(false)
        }
        override fun destroyForcibly(): Process {
            destroy()
            return this
        }
        override fun isAlive(): Boolean = alive.get()
        override fun exitValue(): Int =
            if (alive.get()) throw IllegalThreadStateException() else 0
        override fun waitFor(): Int {
            alive.set(false)
            return 0
        }
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean {
            alive.set(false)
            return true
        }
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
    }

    /** A process that refuses to die: destroy() does nothing, waitFor times out. */
    private class StuckProcess : Process() {
        override fun destroy() {}
        override fun isAlive(): Boolean = true
        override fun exitValue(): Int = throw IllegalThreadStateException()
        override fun waitFor(): Int = throw IllegalThreadStateException()
        override fun waitFor(timeout: Long, unit: TimeUnit): Boolean = false
        override fun getOutputStream(): OutputStream = ByteArrayOutputStream()
        override fun getInputStream(): InputStream = ByteArrayInputStream(ByteArray(0))
        override fun getErrorStream(): InputStream = ByteArrayInputStream(ByteArray(0))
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

    /**
     * SharedPreferences.Editor is fluent: put/remove/clear return the editor so
     * callers can chain `.putString(...).apply()` (ShardHealth does, on a
     * background thread). Returning null there NPEs the whole chain, so the
     * proxy hands itself back.
     */
    private val editor: SharedPreferences.Editor = run {
        val p = Proxy.newProxyInstance(
            SharedPreferences.Editor::class.java.classLoader,
            arrayOf(SharedPreferences.Editor::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "putString", "putStringSet", "putInt", "putLong", "putFloat", "putBoolean",
                "remove", "clear" -> proxy
                "commit" -> true
                "apply" -> null
                "toString" -> "editor"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> args != null && args.isNotEmpty() && args[0] === proxy
                else -> error("Unexpected editor operation: ${method.name}")
            }
        } as SharedPreferences.Editor
        p
    }

    private fun context(dir: File, libDir: File): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = dir
        override fun getPackageName(): String = "com.msnguard.vpn"
        override fun getApplicationInfo(): ApplicationInfo = ApplicationInfo().apply {
            nativeLibraryDir = libDir.absolutePath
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

    // version answers; -test accepts the config; a real run stays alive and
    // never opens a listener, so a start waits for it until a cancel ends it.
    private val coreScript =
        "if [ \"\${1}\" = \"version\" ]; then echo \"xray stand-in\"; exit 0; fi\n" +
        "if [ \"\${2}\" = \"-test\" ]; then echo \"Configuration OK.\"; exit 0; fi\n" +
        "sleep 30"

    private val plainLink =
        "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
            "?encryption=none&type=ws&security=tls&sni=example.com&path=%2Fws#plain"

    // ------------------------------------------------------------ source pins

    private fun source(path: String): String =
        listOf(File(path), File("app/$path")).first { it.isFile }.readText()

    private fun count(text: String, needle: String): Int = text.split(needle).size - 1

    private fun block(text: String, start: String, end: String): String {
        val i = text.indexOf(start)
        assertTrue("missing marker: $start", i >= 0)
        val j = text.indexOf(end, i + start.length)
        assertTrue("missing end marker: $end", j > i)
        return text.substring(i, j)
    }

    private fun managerField(name: String): java.lang.reflect.Field =
        ShardManager::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun setManagerField(name: String, value: Any?) {
        managerField(name).set(ShardManager, value)
    }

    /**
     * Ends whatever the manager holds through its own path. `running` is a
     * final field (`private val running = AtomicBoolean(false)` on the object),
     * so the tests never assign it — killProcess() sets it false for us.
     */
    private fun resetManager() {
        ShardManager::class.java.getDeclaredMethod("killProcess").apply { isAccessible = true }.invoke(ShardManager)
    }

    private fun warpField(name: String): java.lang.reflect.Field =
        WarpExitManager::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun warpEpoch(): AtomicInteger = warpField("startEpoch").get(WarpExitManager) as AtomicInteger

    private fun stopIfOwnedMethod(): java.lang.reflect.Method? = try {
        WarpExitManager::class.java.getMethod("stopIfOwned", Integer.TYPE)
    } catch (_: NoSuchMethodException) {
        null
    }

    // ------------------------------------------------------------ item 1

    @Test fun aCancelledGenerationMustNotStopAFreshStart() {
        val m = stopIfOwnedMethod()
        assertNotNull("WarpExitManager must offer stopIfOwned(epoch)", m)
        val fresh = FakeProcess()
        warpField("process").set(WarpExitManager, fresh)
        val mine = warpEpoch().get()
        // a fresh start has taken the manager since this generation began
        warpEpoch().incrementAndGet()
        val stopped = m!!.invoke(WarpExitManager, mine) as Boolean
        assertFalse("a cancelled generation must not stop the fresh start", stopped)
        assertFalse("the fresh process must be left alive", fresh.destroyed)
        assertSame("the fresh process must still be the manager's", fresh, warpField("process").get(WarpExitManager))
    }

    @Test fun theOwningGenerationStillStopsItsOwnProcess() {
        val m = stopIfOwnedMethod()
        assertNotNull("WarpExitManager must offer stopIfOwned(epoch)", m)
        val fake = FakeProcess()
        warpField("process").set(WarpExitManager, fake)
        val mine = warpEpoch().get()
        val stopped = m!!.invoke(WarpExitManager, mine) as Boolean
        assertTrue("the generation that owns the manager stops its process", stopped)
        assertTrue("the owned process must be destroyed", fake.destroyed)
        assertNull("the process field must be cleared", warpField("process").get(WarpExitManager))
    }

    @Test fun theCancelledLoopOnlyStopsItsOwnGeneration() {
        val warp = source("src/main/java/com/msnguard/vpn/WarpExitManager.kt")
        val startFn = block(warp, "fun start(", "private fun parseExitNode(")
        assertFalse(
            "start() must not stop a generation it no longer owns",
            startFn.contains("stopAndWait()"),
        )
        assertEquals(
            "every cancelled exit of start() must end through the ownership check",
            5,
            count(startFn, "stopIfOwned(epoch)"),
        )
        val attach = block(warp, "fun attachToWarp(", "private fun binary(")
        assertFalse(
            "attachToWarp() must not stop a generation it no longer owns",
            attach.contains("stopAndWait()"),
        )
        assertEquals(
            "both preflight ends of attachToWarp() must go through the ownership check",
            2,
            count(attach, "stopIfOwned(epoch)"),
        )
        assertTrue(
            "the ownership check must claim the epoch atomically",
            warp.contains("startEpoch.compareAndSet(epoch, epoch + 1)"),
        )
    }

    // ------------------------------------------------------------ item 2

    @Test fun theDroppedNodesOfACancelledFastBatchStillNameTheirReason() {
        val fetcher = source("src/main/java/com/msnguard/vpn/WarpIdentityFetcher.kt")
        val fast = block(fetcher, "private fun tryFastShard(", "private fun finishShardProvision(")
        val batchCall = fast.indexOf("ShardConfigs.probeBatch(")
        val drop = fast.indexOf("WarpFastBatch.dropLine(", batchCall)
        val cancelReturn = fast.indexOf("if (cancelled(token)) return null", batchCall)
        assertTrue("the batch call must exist", batchCall > 0)
        assertTrue("the batch must log the nodes it left out", drop > batchCall)
        assertTrue("the cancel return must exist", cancelReturn > batchCall)
        assertEquals("the drop log must exist exactly once in the fast path", 1, count(fast, "WarpFastBatch.dropLine("))
        assertTrue(
            "the nodes left out by a cancelled batch must be logged before the cancel return " +
                "(drop=$drop, return=$cancelReturn)",
            drop < cancelReturn,
        )
    }

    // ------------------------------------------------------------ item 3

    @Test fun aMethodSwitchCancelsThePinnedStart() {
        val dir = files.newFolder("pinned")
        geo(dir)
        val lib = File(files.root, "pinned-lib").apply { mkdirs() }
        val core = script("pinned-core.sh", coreScript)
        File(lib, "libxray.so").apply {
            writeText("#!/bin/sh\n" + coreScript + "\n")
            setExecutable(true)
        }
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(core, dir, dir.absolutePath, dir.absolutePath)
        val ctx = context(dir, lib)
        val node = ShardConfigs.parseCounted(plainLink).first[0]
        val answer = AtomicReference<Boolean?>(null)
        val worker = Thread { answer.set(ShardManager.startPinned(ctx, node, false, 21193)) }
        worker.isDaemon = true
        worker.start()
        Thread.sleep(900)
        ShardManager.cancelTest("method switched")
        worker.join(4000)
        assertFalse("the pinned start must end when the method switches", worker.isAlive)
        assertEquals("connect cancelled", ShardManager.lastError)
        assertFalse("the pinned start must answer false", answer.get() == true)
        assertFalse("no core may stay alive after the cancel", ShardManager.isRunning)
    }

    @Test fun aMethodSwitchCancelsTheNodeRotation() {
        val dir = files.newFolder("rotate")
        geo(dir)
        val lib = File(files.root, "rotate-lib").apply { mkdirs() }
        val core = script("rotate-core.sh", coreScript)
        File(lib, "libxray.so").apply {
            writeText("#!/bin/sh\n" + coreScript + "\n")
            setExecutable(true)
        }
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(core, dir, dir.absolutePath, dir.absolutePath)
        val ctx = context(dir, lib)
        val nodes = ShardConfigs.parseCounted(plainLink).first
        val node = nodes[0]
        resetManager()
        setManagerField("activeNode", node)
        setManagerField("listenPort", 21194)
        setManagerField("healthyQueue", listOf(node, node.copy(label = "second")))
        setManagerField("healthyDelays", listOf(100L, 200L))
        setManagerField("queueIndex", 0)
        setManagerField("stopRequestedDuringStart", false)
        val answer = AtomicReference<Boolean?>(null)
        val worker = Thread { answer.set(ShardManager.rotate(ctx, false)) }
        worker.isDaemon = true
        worker.start()
        Thread.sleep(900)
        ShardManager.cancelTest("method switched")
        worker.join(4000)
        assertFalse("the node rotation must end when the method switches", worker.isAlive)
        assertEquals("connect cancelled", ShardManager.lastError)
        assertFalse("the node rotation must answer false", answer.get() == true)
        assertFalse("no core may stay alive after the cancel", ShardManager.isRunning)
    }

    @Test fun theMethodSwitchCancelCoversPinnedAndRotation() {
        val manager = source("src/main/java/com/msnguard/vpn/ShardManager.kt")
        val pinned = block(manager, "fun startPinned(", "private fun connectFromQueue(")
        assertTrue("startPinned must mark the manager as starting", pinned.contains("duringStart {"))
        val rotate = block(manager, "fun rotate(", "fun isHealthy(")
        assertTrue("rotate must mark the manager as starting", rotate.contains("duringStart {"))
        val start = block(manager, "fun start(", "private fun startLocked(")
        assertTrue("start must mark the manager as starting", start.contains("duringStart {"))
        val await = block(manager, "private fun awaitListener(port: Int)", "private fun logLanSharing(")
        assertTrue("the listener wait must see a cancel", await.contains("if (stopRequestedDuringStart) return false"))
        val cancel = block(manager, "fun cancelTest(", "@Synchronized")
        assertTrue("cancelTest must set the stop latch", cancel.contains("stopRequestedDuringStart = true"))
        assertEquals("start, startPinned and rotate must all mark the manager", 3, count(manager, "duringStart {"))
        assertEquals(
            "a cancelled pinned wait must name itself",
            1,
            count(manager, "connect cancelled while the pinned listener was coming up"),
        )
        assertEquals(
            "a cancelled connect wait must name itself",
            1,
            count(manager, "connect cancelled while the listener was coming up"),
        )
        val activity = source("src/main/java/com/msnguard/vpn/MainActivity.kt")
        assertEquals(
            "the method switch in the activity must cancel the Shard test",
            1,
            count(activity, "ShardManager.cancelTest(\"method switched\")"),
        )
    }

    // ------------------------------------------------------------ item 4

    @Test fun theWinnerHandoffEndsTheOldCoreAndAdoptsTheNewOne() {
        val m = try {
            ShardManager::class.java.getMethod("adoptWinner", Process::class.java, ShardNode::class.java)
        } catch (_: NoSuchMethodException) {
            null
        }
        assertNotNull("ShardManager must expose adoptWinner(process, node)", m)
        val old = FakeProcess()
        val fresh = FakeProcess()
        val node = ShardConfigs.parseCounted(plainLink).first[0]
        resetManager()
        setManagerField("process", old)
        val reason = m!!.invoke(ShardManager, fresh, node) as String?
        assertNull("a clean handoff reports no reason", reason)
        assertTrue("the old core holding the port must be ended by the handoff", old.destroyed)
        assertSame("the winner must be the manager's process", fresh, managerField("process").get(ShardManager))
        assertTrue("the manager must report the winner as running", ShardManager.isRunning)
        assertSame("the winner node must be the active node", node, ShardManager.activeNode)
    }

    @Test fun aFailedWinnerHandoffNamesItsReason() {
        val m = try {
            ShardManager::class.java.getMethod("adoptWinner", Process::class.java, ShardNode::class.java)
        } catch (_: NoSuchMethodException) {
            null
        }
        assertNotNull("ShardManager must expose adoptWinner(process, node)", m)
        val stuck = StuckProcess()
        val fresh = FakeProcess()
        val node = ShardConfigs.parseCounted(plainLink).first[0]
        resetManager()
        setManagerField("process", stuck)
        val reason = m!!.invoke(ShardManager, fresh, node) as String?
        assertNotNull("a handoff that could not end the old core must say why", reason)
        assertTrue("the reason must name the previous core: $reason", reason!!.contains("previous core"))
        assertSame("the old core must stay the manager's process when the handoff failed", stuck, managerField("process").get(ShardManager))
        assertFalse("the failed handoff must not mark the new process running", ShardManager.isRunning)
    }

    @Test fun theWinnerIsNotLaunchedOverAnOldListener() {
        val m = try {
            ShardManager::class.java.getMethod("prepareWinnerPort", Integer.TYPE)
        } catch (_: NoSuchMethodException) {
            null
        }
        assertNotNull("ShardManager must expose prepareWinnerPort(port)", m)
        resetManager()
        ServerSocket(0).use { held ->
            val busy = m!!.invoke(ShardManager, held.localPort) as Boolean
            assertFalse("a port held by an old listener must not be reported free", busy)
        }
        val freePort = ServerSocket(0).use { it.localPort }
        val free = m!!.invoke(ShardManager, freePort) as Boolean
        assertTrue("a free port must be reported free", free)
    }

    @Test fun theWinnerHandoffSwallowsNothing() {
        val fetcher = source("src/main/java/com/msnguard/vpn/WarpIdentityFetcher.kt")
        val fast = block(fetcher, "private fun tryFastShard(", "private fun finishShardProvision(")
        assertFalse(
            "the winner handoff must not patch ShardManager's private fields behind its back",
            fast.contains("getDeclaredField(\"process\")"),
        )
        assertTrue(
            "the winner must be handed over through ShardManager.adoptWinner",
            fast.contains("ShardManager.adoptWinner(proc, winner)"),
        )
        assertTrue(
            "the winner's port must be freed before it launches",
            fast.contains("ShardManager.prepareWinnerPort(ShardManager.SOCKS_PORT)"),
        )
        assertTrue("the winner handoff failure must be logged", fast.contains("fast winner handoff failed"))
        assertTrue(
            "the probe core must be ended through endProcess",
            fast.contains("endProcess(probeProc, \"fast probe core\")"),
        )
        assertEquals(
            "every kill in the fast path must go through endProcess (4 winner exits + the probe + the call)",
            6,
            count(fast, "endProcess("),
        )
        val alive = fast.indexOf("if (!proc.isAlive) break")
        val port = fast.indexOf("if (portAccepts(ShardManager.SOCKS_PORT, 400)) { up = true; break }")
        assertTrue("the process check must come before the port check", alive in 1 until port)
    }
}
