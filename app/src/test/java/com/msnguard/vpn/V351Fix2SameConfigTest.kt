package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 piece two, fix 2, round 3 — the checked config and the launched config.
 *
 * Single paths (queue, pinned, WARP): the launched text IS the text the core
 * judged, byte for byte — claimed and proven here.
 *
 * Batches: see the note above the batch tests; no claim of "same text" is made
 * for them.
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

    private fun link(host: String, withHelper: Boolean = false, tag: String = "n") =
        "vless://11111111-2222-3333-4444-555555555555@$host:443" +
            "?encryption=none&type=ws&security=tls&host=example.com&path=%2Fws&sni=example.com" +
            (if (withHelper) {
                "&ech=aGVsbG8%3D&echOutbound=" + java.net.URLEncoder.encode(helper, "UTF-8").replace("+", "%20")
            } else "") +
            "#" + tag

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

    /** A stand-in core that accepts every config and keeps one copy of each it is asked about. */
    private fun standInCounting(dir: File) {
        val d = dir.absolutePath
        standIn(
            dir,
            "n=\$(cat $d/count 2>/dev/null || echo 0)\n" +
                "cp \"\$4\" $d/seen-configs-\$n\n" +
                "echo \$((\$n + 1)) > $d/count\n" +
                "echo \"Configuration OK.\"\n" +
                "exit 0",
        )
    }

    @org.junit.After fun tearDown() {
        ShardCoreCheck.testPaths = null
        ShardCoreCheck.clearCache()
    }

    private fun node(host: String, withHelper: Boolean, tag: String = "n") =
        ShardConfigs.parseCounted(link(host, withHelper, tag)).first.single()

    // ---- the single paths: the launched text is the checked text ----

    @Test fun theQueuePinnedAndWarpPathsLaunchTheConfigTheCoreChecked() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("single")
        standIn(dir, "echo \"Configuration OK.\"\nexit 0")
        val helperNode = node("192.0.2.1", withHelper = true)
        val plainNode = node("192.0.2.2", withHelper = false)

        // the queue path's own arguments
        val queue = ShardManager.checkAndBuild(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true, cancel = { false })
        assertTrue("the queue path launches what the core accepted: ${queue.problem}",
            queue is ShardManager.Checked.Built)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21080, "warning", browserDnsTcp = true),
            (queue as ShardManager.Checked.Built).text,
        )
        // the pinned path: the address is the user's (no custom IP)
        val pinned = ShardManager.checkAndBuild(
            context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false, cancel = { false },
        )
        assertTrue("the pinned path launches what the core accepted: ${pinned.problem}",
            pinned is ShardManager.Checked.Built)
        assertEquals(
            ShardConfigs.tunnelConfig(context, helperNode, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false),
            (pinned as ShardManager.Checked.Built).text,
        )
        // the WARP path: its own dial flags
        val warp = ShardManager.checkAndBuild(
            context, plainNode, "127.0.0.1", 21082, "warning",
            dialViaPort = 21083, reverseChain = true, reverseUdp = true, cancel = { false },
        )
        assertTrue("the WARP path launches what the core accepted: ${warp.problem}",
            warp is ShardManager.Checked.Built)
        assertEquals(
            ShardConfigs.tunnelConfig(
                context, plainNode, "127.0.0.1", 21082, "warning",
                dialViaPort = 21083, reverseChain = true, reverseUdp = true,
            ),
            (warp as ShardManager.Checked.Built).text,
        )
        // a node with no helper is checked the same way on the single paths
        assertTrue(
            ShardManager.checkAndBuild(context, plainNode, "127.0.0.1", 21084, "warning", cancel = { false })
                is ShardManager.Checked.Built,
        )
    }

    @Test fun aRefusedConfigIsNeverLaunchedOnAnySinglePath() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("refuse")
        standIn(
            dir,
            "echo \"Failed to start: failed to load config files: [\$4]: failed to decode config: bad helper\"\nexit 23",
        )
        val n = node("192.0.2.1", withHelper = true)
        val refused = ShardManager.checkAndBuild(context, n, "127.0.0.1", 21080, "warning", browserDnsTcp = true, cancel = { false })
        assertEquals("the core refuses it: failed to decode config: bad helper",
            (refused as? ShardManager.Checked.Refused)?.reason)
        assertTrue("the pinned path refuses the same config too",
            ShardManager.checkAndBuild(context, n, "127.0.0.1", 21081, "warning", browserDnsTcp = true, useCustomIp = false, cancel = { false })
                is ShardManager.Checked.Refused)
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
    // in-N inbounds) after the per-node check. So for the batches these tests
    // claim only: the helper node's tunnel config is what the core judged, and
    // a node the core refuses for it leaves the batch with the core's words.
    // No claim is made that the launched batch text equals a checked text —
    // that part is open, and the report says so.

    private fun tunnelCheckOf(): (ShardNode, Int) -> String? = { node, port ->
        val checked = ShardManager.checkAndBuild(context, node, "127.0.0.1", port, "warning", cancel = { false })
        // 3.5.60 item 4: null when the core loaded it, its own words when not
        if (checked is ShardManager.Checked.Built) null else checked.problem
    }

    @Test fun aHelperNodeIsCheckedWithItsOwnTunnelConfigAndThePortItListensOn() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch")
        standInCounting(dir)
        val nodes = ShardConfigs.parseCounted(
            link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", withHelper = true, tag = "p"),
        ).first
        assertEquals(2, nodes.size)
        val judged = ArrayList<String>()
        val batch = ShardConfigs.probeBatch(
            context, nodes, 30000,
            tunnelCheck = { node, port ->
                val answer = tunnelCheckOf()(node, port)
                if (answer == null) judged += ShardConfigs.tunnelConfig(context, node, "127.0.0.1", port, "warning")
                answer
            },
        )
        assertEquals("no helper node is dropped", 0, batch.buildErrors.size)
        // each helper node's own tunnel config was built once and judged
        assertEquals(2, judged.size)
        assertEquals(
            "the second helper node was judged with the port its inbound listens on",
            ShardConfigs.tunnelConfig(context, nodes[1], "127.0.0.1", 30001, "warning"),
            judged[1],
        )
        // said exactly: this judged text is NOT the text the batch launches
        assertTrue("the judged text is a single tunnel config", judged[1].contains("\"tag\":\"proxy\""))
        assertTrue("the launched batch text is a multi-node config", batch.config.contains("\"tag\":\"out-1\""))
        assertFalse("no claim is made that they are the same text", judged[1] == batch.config)
    }

    @Test fun aNodeWithNoHelperIsNotHandedToTheCoreInTheBatch() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch-plain")
        standInCounting(dir)
        val nodes = ShardConfigs.parseCounted(
            link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", withHelper = false, tag = "p"),
        ).first
        val batch = ShardConfigs.probeBatch(context, nodes, 30000, tunnelCheck = tunnelCheckOf())
        assertEquals(0, batch.buildErrors.size)
        assertEquals(
            "exactly one core check — the helper node's",
            1,
            dir.listFiles()!!.count { it.name.startsWith("seen-configs-") },
        )
    }

    @Test fun aHelperNodeTheCoreRefusesLeavesTheBatchWithTheCoresWords() {
        val dir = org.junit.rules.TemporaryFolder().apply { create() }.newFolder("batch-refuse")
        // refuses the tunnel config that carries the second node's address
        standIn(
            dir,
            "if grep -q 192.0.2.2 \"\$4\"; then\n" +
                "  echo \"Failed to start: failed to load config files: [\$4]: failed to decode config: refused by test\"\n" +
                "  exit 23\n" +
                "fi\n" +
                "echo \"Configuration OK.\"\nexit 0",
        )
        val nodes = ShardConfigs.parseCounted(
            link("192.0.2.1", withHelper = true) + "\n" + link("192.0.2.2", withHelper = true, tag = "p"),
        ).first
        val batch = ShardConfigs.probeBatch(context, nodes, 30000, tunnelCheck = tunnelCheckOf())
        // the refused helper node leaves alone, with the core's own words
        assertEquals(1, batch.buildErrors.size)
        assertTrue(batch.buildErrors.values.single().contains("refused by test"))
        assertEquals(1, batch.ports.count { it >= 30000 })
    }
}
