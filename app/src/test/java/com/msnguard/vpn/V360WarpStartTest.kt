package com.msnguard.vpn

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import java.io.File
import java.lang.reflect.Proxy
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * 3.5.60 item 2 — a WARP exit that really comes up, and a cancel that names itself.
 *
 * The stand-in core sits where the manager launches its core
 * (nativeLibraryDir/libxray.so): it answers `run -test` the way the core does and
 * then behaves like the tunnel — listening on the exit's SOCKS port, or doing
 * nothing so the listener never answers. Nothing inside the manager is mocked:
 * start() and stop() are the production entry points.
 */
class V360WarpStartTest {
    @get:Rule val files = TemporaryFolder()

    private val editor = Proxy.newProxyInstance(
        SharedPreferences.Editor::class.java.classLoader,
        arrayOf(SharedPreferences.Editor::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "putString", "putStringSet", "putInt", "putLong", "putFloat", "putBoolean",
            "remove", "clear" -> null
            "commit" -> true
            "apply" -> null
            else -> error("Unexpected editor operation: ${method.name}")
        }
    } as SharedPreferences.Editor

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

    @After fun cleanup() {
        WarpExitManager.stop()
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
    }

    private fun context(dir: File, libDir: File): Context = object : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
        override fun getFilesDir(): File = dir
        override fun getPackageName(): String = "com.msnguard.vpn"
        override fun getApplicationInfo(): ApplicationInfo = ApplicationInfo().apply {
            nativeLibraryDir = libDir.absolutePath
        }
    }

    private fun geo(dir: File) {
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
    }

    private fun core(libDir: File, body: String): File {
        val f = File(libDir, "libxray.so")
        f.writeText("#!/bin/sh\n" + body + "\n")
        f.setExecutable(true)
        assertTrue("the stand-in core must be executable", f.canExecute())
        return f
    }

    private fun link() = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443" +
        "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com#warp-exit"

    /** Answers `run -test` like the core, then listens on the exit's SOCKS port. */
    private val serving = listOf(
        "if [ \"\$2\" = \"-test\" ]; then",
        "  echo 'Configuration OK.'",
        "  exit 0",
        "fi",
        "exec python3 -c \"import socket,time; s=socket.socket(); " +
            "s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); " +
            "s.bind(('127.0.0.1',1826)); s.listen(4); time.sleep(30)\"",
    ).joinToString("\n")

    @Test fun aHealthyCoreComesUpAndTheStopEndsIt() {
        val dir = files.newFolder("warp-up")
        val lib = files.newFolder("warp-up-lib")
        geo(dir)
        val bin = core(lib, serving)
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)

        val started = WarpExitManager.start(context(dir, lib), link())
        assertTrue("a healthy core must start the exit: ${WarpExitManager.lastError}", started)
        assertTrue("the exit must report running", WarpExitManager.isRunning)

        WarpExitManager.stop()
        assertFalse("stop must end it", WarpExitManager.isRunning)
    }

    @Test fun aStopWhileTheLaunchedCoreIsNotListeningIsNamedAsACancel() {
        val dir = files.newFolder("warp-cancel")
        val lib = files.newFolder("warp-cancel-lib")
        geo(dir)
        val marker = File(files.root, "launched.marker")
        val bin = core(lib, listOf(
            "if [ \"\$2\" = \"-test\" ]; then",
            "  echo 'Configuration OK.'",
            "  exit 0",
            "fi",
            "touch \"${marker.absolutePath}\"",
            "exec sleep 30",
        ).joinToString("\n"))
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)

        var started = true
        val done = CountDownLatch(1)
        val worker = Thread({
            try {
                started = WarpExitManager.start(context(dir, lib), link())
            } finally {
                done.countDown()
            }
        }, "warp-cancel-test")
        worker.start()
        val deadline = System.currentTimeMillis() + 10_000
        while (!marker.exists() && System.currentTimeMillis() < deadline) Thread.sleep(20)
        assertTrue("the stand-in core must have been launched", marker.exists())
        Thread.sleep(200)
        WarpExitManager.stop()
        assertTrue("start must return after the stop", done.await(15, TimeUnit.SECONDS))
        worker.join(2_000)
        assertFalse("a cancelled start must not report success", started)
        assertEquals("a cancel must be named as one", "connect cancelled", WarpExitManager.lastError)
    }
}
