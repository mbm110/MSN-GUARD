package com.msnguard.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * 3.4.76: the boot-from-log gate, executed rather than described.
 *
 * 3.4.75 deleted this check and pinned STARTUP_MODE to "resolvers" on every
 * start, so each Fast connect paid for a full MTU sweep of all 7629 resolvers
 * (~30 min at ~4/s) and the SOCKS port never opened in time. These cases pin the
 * four facts the mode selection depends on: the file name shape, non-emptiness,
 * the seven-day window, and that the directory read is the config's own stable
 * logs dir.
 */
class MasterDnsBootFromLogsTest {

    private val day = 24L * 60 * 60 * 1000

    private fun root(): File = Files.createTempDirectory("msn-boot-from-logs").toFile()

    private fun cache(root: File, name: String, bytes: String, ageMs: Long): File {
        val logs = File(root, "logs").apply { mkdirs() }
        return File(logs, name).apply {
            writeText(bytes)
            setLastModified(System.currentTimeMillis() - ageMs)
        }
    }

    @Test
    fun no_logs_directory_is_not_fresh() {
        assertFalse(MasterDnsEngine.hasFreshResolverCache(root()))
    }

    @Test
    fun an_empty_cache_is_not_fresh() {
        val root = root()
        cache(root, "resolver_cache_1700000000.log", "", ageMs = 0)
        assertFalse(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun a_fresh_non_empty_cache_is_fresh() {
        val root = root()
        cache(root, "resolver_cache_1700000000.log", "2026-01-01T00:00:00Z 1.1.1.1:53 a.example UP=1 DOWN=1\n", 0)
        assertTrue(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun six_days_old_is_still_fresh() {
        val root = root()
        cache(root, "resolver_cache_1700000000.log", "x\n", ageMs = 6 * day)
        assertTrue(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun eight_days_old_is_not_fresh() {
        val root = root()
        cache(root, "resolver_cache_1700000000.log", "x\n", ageMs = 8 * day)
        assertFalse(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun only_the_engines_own_cache_name_counts() {
        val root = root()
        cache(root, "client_resolvers.txt", "1.1.1.1\n", ageMs = 0)
        cache(root, "resolvers_cache_1700000000.log", "x\n", ageMs = 0)
        cache(root, "resolver_cache_1700000000.txt", "x\n", ageMs = 0)
        cache(root, "session.log", "x\n", ageMs = 0)
        assertFalse(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun one_fresh_log_among_stale_and_empty_ones_is_enough() {
        val root = root()
        cache(root, "resolver_cache_1600000000.log", "old\n", ageMs = 30 * day)
        cache(root, "resolver_cache_1600000001.log", "", ageMs = 0)
        cache(root, "resolver_cache_1600000002.log", "new\n", ageMs = day)
        assertTrue(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun it_reads_the_stable_logs_dir_not_a_run_dir() {
        // What a per-start runtime directory would look like: a fresh, non-empty
        // cache that the engine never reads, because LOG_DIR is <root>/logs.
        val root = root()
        val run = File(root, "run/s-1700000000").apply { mkdirs() }
        cache(run, "resolver_cache_1700000000.log", "x\n", ageMs = 0)
        assertFalse(MasterDnsEngine.hasFreshResolverCache(root))
    }

    @Test
    fun the_window_is_seven_days() {
        assertTrue(
            "the freshness window must stay 7 days (see hasFreshResolverCache)",
            MasterDnsEngine.RESOLVER_CACHE_FRESH_MS == 7L * day,
        )
    }
}
