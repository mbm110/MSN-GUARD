package com.msnguard.vpn

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.50 item 1: the WARP fast path that builds a probe batch.
 *
 * The fast path used the shape-only `ShardConfigs.probeConfig`, which has no
 * ECH helper check and no cancel: a bad helper's outbound is written into the
 * one xray config the batch shares, so the core refuses the whole batch and
 * every healthy node is lost. The batch build must go through the same checked
 * batch the delay test uses, and carry the cancel.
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
        assertTrue(
            "probeBatch must be given the core helper check",
            Regex("probeBatch\\([^)]*\\{ *ech ->").containsMatchIn(fast) ||
                fast.contains("helperCheck"),
        )
    }

    @Test fun theFastBatchGetsTheCancel() {
        val fast = fastPath()
        assertTrue(
            "probeBatch must be cancellable from the fetch cancel flag",
            fast.contains("cancelRequested") || fast.contains("cancelRequested()") ||
                fast.contains("cancelled(token)"),
        )
    }

    @Test fun thePortMapFollowsTheNodesThatRemained() {
        val fast = fastPath()
        assertTrue(
            "the port map must read the batch's own port array, not the raw base+i",
            fast.contains("batch.ports") || fast.contains(".ports[") ,
        )
        assertFalse(
            "the port map must not use basePort+index blindly",
            fast.contains("probeBase + idx"),
        )
    }
}
