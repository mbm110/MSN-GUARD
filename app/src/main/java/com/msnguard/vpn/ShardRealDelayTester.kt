package com.msnguard.vpn

import android.content.Context
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Real delay for SHARD: a real HTTPS request through each config, measured
 * through the pinned core's own outbound.
 *
 * Value-for-value parity with the reference "Test Real Delays":
 *
 *  * URL https://www.gstatic.com/generate_204 (ShardProbe.HOST/PATH), the
 *    reference's default delay test URL;
 *  * one 12 s budget for the whole measurement, both attempts included;
 *  * TLS handshake budget 6 s ([ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS]);
 *  * two attempts per config, the faster successful one is the result;
 *  * HTTP 200 or 204 with the whole body read; anything else is a failure;
 *  * concurrency 16 (the setting's default, clamped 1..128).
 *
 * Nothing is added to the health criterion: no TCP pre-check, no web gate and
 * no site-specific check. A config is healthy when that one request passes.
 *
 * Xray model: no gomobile libv2ray here, so the probe is an xray process with
 * one loopback SOCKS inbound per config (ShardConfigs.probeBatch) and the
 * request is made through that inbound (ShardProbe) — the same dial the
 * reference makes through an outbound tag.
 */
object ShardRealDelayTester {

    const val UNTESTED = -1L

    /** The reference's default delay test URL (PattNG AppConfig.DELAY_TEST_URL). */
    const val DELAY_TEST_URL = ShardProbe.PROBE_URL

    /** Whole measurement budget per config, both attempts included. */
    const val TIMEOUT_MS = 12_000

    /** Attempts per config; the faster success wins. */
    const val ATTEMPTS = 2

    /** Concurrent measurements; the reference's default setting. */
    const val CONCURRENCY = 16

    private const val FIRST_PORT = 21400
    private const val LAST_PORT = 60000
    private const val PORT_WAIT_MS = 6_000
    private val nextPort = AtomicInteger(FIRST_PORT)

    data class NodeResult(val node: ShardNode, val delayMs: Long, val reason: String) {
        val ok: Boolean get() = delayMs >= 0
    }

    /**
     * Measure every node, reporting each as it lands.
     *
     * @param cancelFlag checked between nodes, between attempts and while the
     *   probe process is starting; a true ends the run and marks the rest
     *   "cancelled" so no stale probe keeps running in the background.
     */
    fun measureAll(
        context: Context,
        nodes: List<ShardNode>,
        concurrency: Int = CONCURRENCY,
        cancelFlag: () -> Boolean = { false },
        onProgress: ((done: Int, total: Int) -> Unit)? = null,
        onResult: ((NodeResult) -> Unit)? = null,
    ): List<NodeResult> {
        if (nodes.isEmpty()) return emptyList()
        val total = nodes.size
        val results = arrayOfNulls<NodeResult>(total)
        val done = AtomicInteger(0)
        val lock = Any()

        fun emit(index: Int, r: NodeResult) {
            synchronized(lock) {
                if (results[index] != null) return
                results[index] = r
            }
            synchronized(lock) {
                // Progress counters/UI callbacks must observe one ordered stream.
                try { onResult?.invoke(r) } catch (_: Exception) {}
                try { onProgress?.invoke(done.incrementAndGet(), total) } catch (_: Exception) {}
            }
        }

        val working = nodes.indices.map { it to nodes[it] }
        runBatch(context, working, concurrency.coerceIn(1, 128), cancelFlag, ::emit)

        val out = ArrayList<NodeResult>(total)
        nodes.indices.forEach { i ->
            val r = synchronized(lock) { results[i] }
            out.add(r ?: NodeResult(nodes[i], UNTESTED, "cancelled").also {
                try { onProgress?.invoke(done.incrementAndGet(), total) } catch (_: Exception) {}
            })
        }
        return out
    }

    // ------------------------------------------------------------ batching

    private fun allocatePorts(count: Int): Int {
        while (true) {
            val start = nextPort.getAndAccumulate(count + 1) { cur, inc ->
                if (cur + inc > LAST_PORT) FIRST_PORT else cur + inc
            }
            if (start + count <= LAST_PORT) return start
        }
    }

    /**
     * Probe a set of nodes in one xray process. If the core refuses the config
     * (process dies, no inbound opens) the set is halved and retried, so one
     * unrepresentable config cannot fail every other node in the batch.
     */
    private fun runBatch(
        context: Context,
        items: List<Pair<Int, ShardNode>>,
        concurrency: Int,
        cancelFlag: () -> Boolean,
        emit: (Int, NodeResult) -> Unit,
    ) {
        if (items.isEmpty()) return
        if (cancelFlag()) {
            items.forEach { (i, n) -> emit(i, NodeResult(n, UNTESTED, "cancelled")) }
            return
        }
        val basePort = allocatePorts(items.size)
        // 3.5.46: the core's own `run -test` verdict over each ECH helper body,
        // before the node enters the batch — a helper the core cannot build
        // drops only its own node, with the core's reason.
        // 3.5.48: one shared helper is checked once per round (an Unchecked
        // answer included), and a user cancel is seen before and during checks.
        val batch = ShardConfigs.probeBatch(
            context = context,
            nodes = items.map { it.second },
            basePort = basePort,
            cancel = { cancelFlag() },
            // 3.5.51 piece-two item 5: the helper is judged inside the node's own
            // tunnel config, the check the single paths run.
            // Fix item 4: with the port this node's inbound really listens on.
            // fix 2, item 5: each node's config is built once, the core is asked
            // about that same text (the whole configuration, every tag it carries)
            tunnelCheck = { node, port ->
                val checked = ShardManager.checkAndBuild(
                    context, node, "127.0.0.1", port, "warning", cancel = { cancelFlag() },
                )
                // 3.5.60 item 4: the answer is this call's own value — null when
                // the core loaded it, the core's own words when it did not
                if (checked is ShardManager.Checked.Built) null else checked.problem
            },
        )
        val runners = ArrayList<Triple<Int, ShardNode, Int>>(items.size)
        items.forEachIndexed { pos, (index, node) ->
            val err = batch.buildErrors[pos]
            if (err != null) {
                val why = if (err == "cancelled") "cancelled" else "config: $err"
                emit(index, NodeResult(node, UNTESTED, why))
            } else {
                runners.add(Triple(index, node, batch.ports[pos]))
            }
        }
        if (runners.isEmpty()) return

        val configFile = ShardConfigs.writeConfig(context, "real-delay-batch.json", batch.config)
        val tail = StringBuilder()
        var proc: Process? = null
        try {
            proc = launch(context, configFile, tail)
            if (proc == null) {
                runners.forEach { (i, n, _) -> emit(i, NodeResult(n, UNTESTED, "xray binary missing")) }
                return
            }
            val firstPort = runners.first().third
            if (!awaitPort(firstPort, PORT_WAIT_MS, proc, cancelFlag)) {
                // The core did not come up with this config at all: it rejected
                // one of the outbounds. Split until the offender is alone.
                if (runners.size > 1) {
                    kill(proc)
                    proc = null
                    val half = runners.size / 2
                    val left = runners.subList(0, half).map { it.first to it.second }
                    val right = runners.subList(half, runners.size).map { it.first to it.second }
                    runBatch(context, left, concurrency, cancelFlag, emit)
                    runBatch(context, right, concurrency, cancelFlag, emit)
                } else {
                    val (index, node, _) = runners.first()
                    val why = if (cancelFlag()) "cancelled" else "core refused the config${tailSuffix(tail)}"
                    emit(index, NodeResult(node, UNTESTED, why))
                }
                return
            }

            // Cancelling must not wait for a 12 s probe to time out: watch the
            // flag and kill the probe process as soon as it turns true.
            val watched = proc
            Thread({
                try {
                    while (watched.isAlive) {
                        if (cancelFlag()) { kill(watched); return@Thread }
                        Thread.sleep(150)
                    }
                } catch (_: InterruptedException) {
                } catch (_: Exception) {
                }
            }, "real-delay-cancel").apply { isDaemon = true }.start()

            val pool = Executors.newFixedThreadPool(concurrency.coerceAtMost(runners.size))
            val latch = CountDownLatch(runners.size)
            runners.forEach { (index, node, port) ->
                if (cancelFlag()) {
                    emit(index, NodeResult(node, UNTESTED, "cancelled"))
                    latch.countDown()
                    return@forEach
                }
                pool.execute {
                    try {
                        emit(index, measureNode(context, node, port, cancelFlag))
                    } catch (e: Exception) {
                        emit(index, NodeResult(node, UNTESTED, "error: ${e.javaClass.simpleName}"))
                    } finally {
                        latch.countDown()
                    }
                }
            }
            try { latch.await() } catch (_: InterruptedException) { Thread.currentThread().interrupt() }
            pool.shutdownNow()
        } finally {
            if (proc != null) kill(proc)
            try { configFile.delete() } catch (_: Exception) {}
        }
    }

    /** A single node through its own inbound: up to [ATTEMPTS] attempts inside [TIMEOUT_MS]. */
    private fun measureNode(
        context: Context,
        node: ShardNode,
        port: Int,
        cancelFlag: () -> Boolean,
    ): NodeResult {
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        var best = UNTESTED
        var okAttempts = 0
        var lastReason = "timeout"
        for (attempt in 0 until ATTEMPTS) {
            if (cancelFlag()) return NodeResult(node, UNTESTED, "cancelled")
            if (System.currentTimeMillis() >= deadline) break
            // The reference request: one GET of the default delay URL, 200/204
            // with the body read to the end. Nothing else decides health.
            val probe = ShardProbe.timed(port, deadline)
            if (probe.ok) {
                okAttempts++
                if (best < 0 || probe.ms < best) best = probe.ms
            } else {
                lastReason = probe.reason
            }
        }
        val reason = if (best >= 0) "ok · $okAttempts/$ATTEMPTS attempts" else lastReason
        val r = NodeResult(node, best, reason)
        recordHealth(context, r)
        return r
    }

    private fun recordHealth(context: Context, r: NodeResult) {
        try {
            if (r.ok) ShardHealth.recordSuccess(context, r.node, r.delayMs.toInt())
            else ShardHealth.recordFailure(context, r.node)
        } catch (_: Exception) {}
    }

    // ------------------------------------------------------------ process

    private fun launch(context: Context, configFile: File, tail: StringBuilder): Process? {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        if (!bin.exists()) return null
        val b = ProcessBuilder(bin.absolutePath, "run", "-c", configFile.absolutePath)
        b.directory(configFile.parentFile)
        b.redirectErrorStream(true)
        b.environment()["HOME"] = context.filesDir.absolutePath
        b.environment()["XRAY_LOCATION_ASSET"] = configFile.parent
        return try {
            val p = b.start()
            Thread({
                try {
                    BufferedReader(InputStreamReader(p.inputStream)).forEachLine { line ->
                        synchronized(tail) {
                            tail.append(line).append('\n')
                            if (tail.length > 4000) tail.delete(0, tail.length - 4000)
                        }
                    }
                } catch (_: Exception) {}
            }, "real-delay-log").apply { isDaemon = true }.start()
            p
        } catch (_: Exception) { null }
    }

    private fun kill(proc: Process) {
        try {
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
        } catch (_: Exception) {}
    }

    private fun awaitPort(port: Int, timeoutMs: Int, proc: Process, cancelFlag: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelFlag()) return false
            if (!proc.isAlive) return false
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 300); return true }
            } catch (_: Exception) {}
            try { Thread.sleep(80) } catch (_: InterruptedException) { return false }
        }
        return false
    }

    private fun tailSuffix(tail: StringBuilder): String {
        val text = synchronized(tail) { tail.toString() }
        val lines = text.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val pick = lines.lastOrNull { it.contains("error", true) || it.contains("fail", true) } ?: lines.lastOrNull()
        return if (pick == null) "" else ": ${pick.take(120)}"
    }
}
