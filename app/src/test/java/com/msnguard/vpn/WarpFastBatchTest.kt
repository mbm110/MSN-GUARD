package com.msnguard.vpn

import java.io.File
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.51 item 6: the WARP fast batch is tested by running its pieces, not by
 * reading the source: the wait for the batch's listener really dials a socket
 * and really stops on cancel, and the dropped-node line really names the node
 * and the reason it left.
 *
 * The parts that need the native core (xray) are not reachable in a JVM test;
 * the source pins below keep their wiring in the fast path.
 */
class WarpFastBatchTest {

    private fun source(path: String): String =
        listOf(File(path), File("app/$path")).first { it.isFile }.readText()

    private val fetcher: String
        get() = source("src/main/java/com/msnguard/vpn/WarpIdentityFetcher.kt")

    private fun fastPath(): String {
        val start = fetcher.indexOf("private fun tryFastShard")
        assertTrue("tryFastShard must exist", start >= 0)
        val end = fetcher.indexOf("\n    private fun ", start + 10)
        return if (end < 0) fetcher.substring(start) else fetcher.substring(start, end)
    }

    @Test fun theFastBatchIsBuiltWithTheCheckedBatch() {
        val fast = fastPath()
        assertFalse(
            "the fast path must not build the batch with the shape-only probeConfig",
            fast.contains("ShardConfigs.probeConfig("),
        )
        assertTrue(
            "the fast path must build the batch with probeBatch",
            fast.contains("ShardConfigs.probeBatch("),
        )
    }

    @Test fun theFastBatchPassesTheCheckingHelper() {
        val fast = fastPath()
        // 3.5.51 piece-two item 5: the fast path hands probeBatch the tunnel-config
        // check (the same single-path check), and probeBatch itself refuses a
        // helper tag that is a tunnel tag before running any check.
        // the call's own text, up to the closing of the probeBatch( call: the
        // fast path hands over the tunnel-config check with the node's real port
        val call = fast.substring(fast.indexOf("ShardConfigs.probeBatch(")).substringBefore("            )")
        assertTrue(
            "probeBatch must be given the helper check: $call",
            call.contains("tunnelCheck = { node, port ->"),
        )
        assertTrue(
            "the fast helper check must be the tunnel-config check, with the node's real port",
            call.contains("context, node, { cancelled(token) }, \"127.0.0.1\", port, \"warning\","),
        )
        // the tunnel-tag refusal itself is exercised for real in V351Piece1Test
        // (batch vs single path, every tunnel tag).
    }

    @Test fun theFastBatchGetsTheCancel() {
        val fast = fastPath()
        assertTrue(
            "probeBatch must be cancellable from the fetch cancel flag",
            fast.contains("cancel = { cancelled(token) }"),
        )
        assertTrue(
            "the listener wait must be cancellable too",
            fast.contains("WarpFastBatch.awaitPort(ports[live.first()], 4000) { cancelled(token) }"),
        )
    }

    @Test fun thePortMapFollowsTheNodesThatRemained() {
        val fast = fastPath()
        assertTrue(
            "the port map must read the batch's own port array, not the raw base+i",
            fast.contains("batch.ports") || fast.contains(".ports["),
        )
        assertFalse(
            "the port map must not use basePort+index blindly",
            fast.contains("probeBase + idx"),
        )
    }

    @Test fun theReasonANodeLeftTheBatchIsLogged() {
        val fast = fastPath()
        assertTrue(
            "a node left out of the fast batch must leave its reason in the log",
            fast.contains("WarpFastBatch.dropLine(xray[i].key, batch.buildErrors[i] ?: \"not built\")"),
        )
        val line = WarpFastBatch.dropLine("vless://192.0.2.1:443#node", "network=h2: the core removed the HTTP/QUIC transports")
        assertTrue("the line must name the node tag: $line", line.contains("nd n"))
        assertTrue("the line must carry the reason: $line", line.contains("network=h2"))
        assertTrue("the line must carry its own marker: $line", line.startsWith("Warp Identity: fast dropped"))
    }

    @Test fun theListenerWaitAcceptsAnOpenPort() {
        ServerSocket(0).use { ss ->
            val port = ss.localPort
            val t0 = System.currentTimeMillis()
            assertTrue("an open loopback port must answer true", WarpFastBatch.awaitPort(port, 2000))
            assertTrue("an open port must not wait out the timeout", System.currentTimeMillis() - t0 < 1500)
        }
    }

    @Test fun theListenerWaitGivesUpOnAClosedPort() {
        val port = ServerSocket(0).use { it.localPort }
        val t0 = System.currentTimeMillis()
        assertFalse("a closed port must answer false", WarpFastBatch.awaitPort(port, 300))
        val took = System.currentTimeMillis() - t0
        assertTrue("it must honour the timeout, took $took ms", took in 250..1500)
    }

    @Test fun theListenerWaitLeavesAtOnceWhenCancelled() {
        val port = ServerSocket(0).use { it.localPort }
        val cancel = AtomicBoolean(false)
        Thread({ Thread.sleep(250); cancel.set(true) }).apply { isDaemon = true }.start()
        val t0 = System.currentTimeMillis()
        assertFalse(
            "a cancel must end the wait with false",
            WarpFastBatch.awaitPort(port, 6000) { cancel.get() },
        )
        val took = System.currentTimeMillis() - t0
        assertTrue("a cancel must not wait out the 6 s budget, took $took ms", took < 2500)
    }

    @Test fun theListenerWaitRefusesAPortThatIsNotThere() {
        assertEquals("no port means no wait", false, WarpFastBatch.awaitPort(0, 5000))
        assertEquals("a negative port means no wait", false, WarpFastBatch.awaitPort(-1, 5000))
    }
}
