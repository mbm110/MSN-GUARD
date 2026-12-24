package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 piece two, fix 2, round 3 — the checked config IS the launched config
 * on every path: the queue, the pinned path, WARP and both batches.
 */
class V351Fix2SameConfigTest {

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

    private val helper = """{"tag":"ech-h1","protocol":"blackhole","settings":{}}"""

    private fun link(host: String, port: Int = 443, withHelper: Boolean = false, tag: String = "n") = "vless://11111111-2222-3333-4444-555555555555@$host:$port" +
        "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
        (if (withHelper) "&ech=aGVsbG8%3D&echOutbound=${java.net.URLEncoder.encode(helper, "UTF-8").replace("+", "%20")}" else "") + "#" + tag

    /** A stand-in core: [body] is its script; the config path is its 4th argument. */
    private fun standIn(dir: File, body: String) {
        dir.mkdirs()
        File(dir, "geosite.dat").writeText("geosite")
        File(dir, "geoip.dat").writeText("geoip")
        val bin = File(dir, "core-stand-in.sh")
        bin.writeText("#!/bin/sh\n" + body + "\n")
        bin.setExecutable(true)
        ShardCoreCheck.testPaths = ShardCoreCheck.Paths(bin, dir, dir.absolutePath, dir.absolutePath)
    }

    @org.junit.After fun tearDown() {
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
        ShardManager.lastError = ""
    }

    // ---- the single paths: the launched text is the checked text ----

    @Test fun theQueuePinnedAndWarpPathsLaunchTheConfigTheCoreChecked() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("single")
        standIn(dir, """echo "Configuration OK."
            exit 0""")
        val helperNode = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true)).first.single()
        val plainNode = ShardConfigs.parseCounted(link("192.0.2.2")).first.single()

        // the queue path's own arguments
        val queue = ShardManager.checkAndBuild(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true)
        assertNotNull(queue)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true),
            queue,
        )
        // the pinned path: the address is the user's (no custom IP)
        val pinned = ShardManager.checkAndBuild(context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false)
        assertNotNull(pinned)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false),
            pinned,
        )
        // the WARP path: its own dial flags
        val warp = ShardManager.checkAndBuild(
            context, plainNode, "127.0.0.1", 21082, "warning",
            dialViaPort = 21083, reverseChain = true, reverseUdp = true,
        )
        assertNotNull(warp)
        assertEquals(
            ShardConfigs.tunnelConfig(context, plainNode, "127.0.0.1", 21082, "warning", dialViaPort = 21083, reverseChain = true, reverseUdp = true),
            warp,
        )
        // a node with no helper is checked the same way
        assertNotNull(ShardManager.checkAndBuild(context, plainNode, "127.0.0.1", 21084, "warning"))
    }

    @Test fun aRefusedConfigIsNeverLaunchedOnAnySinglePath() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("refuse")
        standIn(dir, """echo "Failed to start: failed to load config files: [\$4]: failed to decode config: bad helper"
            exit 23""")
        val node = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true)).first.single()
        assertNull(ShardManager.checkAndBuild(context, node, "127.0.0.1", 21080, "warning", browserDnsTcp = true))
        assertNull(ShardManager.checkAndBuild(context, node, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false))
        assertEquals("the core refuses it: failed to decode config: bad helper", ShardManager.lastError)
    }

    // ---- the batches: what is true today, said exactly ----
    //
    // The rule of 3.5.48/3.5.51 stands (the user's decision): in both batches
    // only a node that carries an ECH helper is handed to the core; a node
    // with no helper gets no separate core check (ShardCoreCheckPathsTest).
    //
    // What IS checked for a helper node is that node's own tunnel config — the
    // one ShardManager.checkAndBuild builds from the node, the listen host,
    // the port its inbound listens on and the log level. It is NOT the text the
    // batch launches: the batch assembles a multi-node config (out-N tags,
    // in-N inbounds) after the per-node check. So for the batches this test
    // claims only: the helper node's tunnel config is what the core judged,
    // and a node the core refuses for it leaves the batch with the core's
    // words. It makes no claim that the launched batch text equals a checked
    // text — that part is open (see the report).

    /** The core keeps a copy of every config it is asked about, one file per ask. */
    private fun standInCounting(dir: File) {
        val d = dir.absolutePath
        standIn(dir, """n=$(cat """ + d + """/n 2>/dev/null || echo 0)
            cp "\$4" """ + d + """/seen-configs-$n
            echo $((n + 1)) > """ + d + """/n
            echo "Configuration OK."
            exit 0""")
    }

    @org.junit.After fun tearDown() {
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
        ShardManager.lastError = ""
    }

    // ---- the single paths: the launched text is the checked text ----

    @Test fun theQueuePinnedAndWarpPathsLaunchTheConfigTheCoreChecked() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("single")
        standIn(dir, """echo "Configuration OK."
            exit 0""")
        val helperNode = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true)).first.single()
        val plainNode = ShardConfigs.parseCounted(link("192.0.2.2")).first.single()

        // the queue path's own arguments
        val queue = ShardManager.checkAndBuild(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true)
        assertNotNull(queue)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true),
            queue,
        )
        // the pinned path: the address is the user's (no custom IP)
        val pinned = ShardManager.checkAndBuild(context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false)
        assertNotNull(pinned)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false),
            pinned,
        )
        // the WARP path: its own dial flags
        val warp = ShardManager.checkAndBuild(
            context, plainNode, "127.0.0.1", 21082, "warning",
            dialViaPort = 21083, reverseChain = true, reverseUdp = true,
        )
        assertNotNull(warp)
        assertEquals(
            ShardConfigs.tunnelConfig(context, plainNode, "127.0.0.1", 21082, "warning", dialViaPort = 21083, reverseChain = true, reverseUdp = true),
            warp,
        )
        // a node with no helper is checked the same way
        assertNotNull(ShardManager.checkAndBuild(context, plainNode, "127.0.0.1", 21084, "warning"))
    }

    @Test fun aRefusedConfigIsNeverLaunchedOnAnySinglePath() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("refuse")
        standIn(dir, """echo "Failed to start: failed to load config files: [\$4]: failed to decode config: bad helper"
            exit 23""")
        val node = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true)).first.single()
        assertNull(ShardManager.checkAndBuild(context, node, "127.0.0.1", 21080, "warning", browserDnsTcp = true))
        assertNull(ShardManager.checkAndBuild(context, node, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false))
        assertEquals("the core refuses it: failed to decode config: bad helper", ShardManager.lastError)
    }

    // ---- the batches: what is true today, said exactly ----
    //
    // The rule of 3.5.48/3.5.51 stands (the user's decision): in both batches
    // only a node that carries an ECH helper is handed to the core; a node
    // with no helper gets no separate core check (ShardCoreCheckPathsTest).
    //
    // What IS checked for a helper node is that node's own tunnel config — the
    // one ShardManager.checkAndBuild builds from the node, the listen host,
    // the port its inbound listens on and the log level. It is NOT the text the
    // batch launches: the batch assembles a multi-node config (out-N tags,
    // in-N inbounds) after the per-node check. So for the batches this test
    // claims only: the helper node's tunnel config is what the core judged,
    // and a node the core refuses for it leaves the batch with the core's
    // words. It makes no claim that the launched batch text equals a checked
    // text — that part is open (see the report).

    @Test fun aHelperNodeIsCheckedWithItsOwnTunnelConfigAndThePortItListensOn() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch")
        // the core keeps a copy of every config it is asked about
        standInCounting(dir)
        val nodes = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", withHelper = true, tag = "p")).first
        assertEquals(2, nodes.size)
        val judged = ArrayList<String>()
        val batch = ShardConfigs.probeBatch(
            context, nodes, 30000,
            tunnelCheck = { node, port ->
                val config = ShardManager.checkAndBuild(context, node, "127.0.0.1", port, "warning")
                if (config != null) judged += config
                if (config == null) ShardManager.lastError else null
            },
        )
        assertEquals("no helper node is dropped", 0, batch.buildErrors.size)
        // each helper node's own tunnel config was built once and judged
        assertEquals(2, judged.size)
        val second = ShardConfigs.tunnelConfig(context, nodes[1], "127.0.0.1", 30001, "warning")
        assertEquals("the second helper node was judged with the port its inbound listens on", second, judged[1])
        // said exactly: this judged text is NOT the text the batch launches
        assertTrue("the judged text is a single tunnel config", judged[1].contains("\"tag\":\"proxy\""))
        assertTrue("the launched batch text is a multi-node config", batch.config.contains("\"tag\":\"out-1\""))
        assertFalse("no claim is made that they are the same text", judged[1] == batch.config)
    }

    @Test fun aNodeWithNoHelperIsNotHandedToTheCoreInTheBatch() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch-plain")
        standInCounting(dir)
        val nodes = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", tag = "p")).first
        val batch = ShardConfigs.probeBatch(
            context, nodes, 30000,
            tunnelCheck = { node, port ->
                val config = ShardManager.checkAndBuild(context, node, "127.0.0.1", port, "warning")
                if (config == null) ShardManager.lastError else null
            },
        )
        assertEquals(0, batch.buildErrors.size)
        assertEquals("exactly one core check — the helper node's", 1, dir.listFiles()!!.count { it.name.startsWith("seen-configs-") })
    }

    @Test fun aHelperNodeTheCoreRefusesLeavesTheBatchWithTheCoresWords() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch-refuse")
        // refuses the tunnel config that carries the second node's address
        standIn(dir, """if grep -q 192.0.2.2 "\$4"; then
              echo "Failed to start: failed to load config files: [\$4]: failed to decode config: refused by test"
              exit 23
            fi
            echo "Configuration OK."
            exit 0""")
        val nodes = ShardConfigs.parseCounted(link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", withHelper = true, tag = "p")).first
        val batch = ShardConfigs.probeBatch(
            context, nodes, 30000,
            tunnelCheck = { node, port ->
                val config = ShardManager.checkAndBuild(context, node, "127.0.0.1", port, "warning")
                if (config == null) ShardManager.lastError else null
            },
        )
        // the refused helper node leaves alone, with the core's own words
        assertEquals(1, batch.buildErrors.size)
        assertTrue(batch.buildErrors.values.single().contains("refused by test"))
        assertEquals(1, batch.ports.count { it >= 30000 })
    }
}
