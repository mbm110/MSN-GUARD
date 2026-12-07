package com.msnguard.vpn

/**
 * 3.4.64: the settings a resolver *scan* runs with, as pure logic.
 *
 * Two things about a scan are now the user's to choose or are pinned for the
 * scan alone, and neither may reach a connect:
 *
 *  - **Workers** — how many resolvers the scan tests at once. One value for
 *    both probes: the engine's scan gets it as its parallelism, SlipNet's
 *    phase 1 gets it as its own concurrency. It replaces what used to be a
 *    fixed 50 ([DEFAULT_WORKERS]) and a fixed 70.
 *  - **The scan's verdict thresholds** — the engine is asked to accept a
 *    resolver at the limits the reference scanner uses, so the two scanners
 *    agree on what "healthy" means. They are written into the scan's TOML
 *    only ([SCAN_OVERRIDES]); a connect keeps the tuning base's values.
 *
 * The mapping is text in, text out, with no Android class in it, so a JVM
 * unit test can pin every number here and the engine's TOML cannot drift
 * from the test.
 */
object ResolverScanTuning {

    /** The fewest resolvers a scan tests at once. */
    const val MIN_WORKERS = 1

    /**
     * The most resolvers a scan tests at once. Also the value every scan used
     * before this setting existed, which is why it is the default: a scan
     * that was never configured behaves exactly as it did.
     */
    const val MAX_WORKERS = 50
    const val DEFAULT_WORKERS = MAX_WORKERS

    /** SharedPreferences file and key the Workers value is kept under. */
    const val PREFS = "resolver_scan_settings"
    const val WORKERS_KEY = "workers"

    /**
     * The engine's key for how many resolvers it tests at once. The scan's
     * TOML carries the Workers value under it; the engine caps it itself at
     * the number of resolvers it was given.
     */
    const val PARALLELISM_KEY = MasterDnsTuning.MTU_PARALLELISM_KEY

    /**
     * The verdict thresholds a scan runs with, as the TOML lines that carry
     * them. In the tuning base these are 1.5 / 120 / 320; the reference
     * scanner judges a resolver at these instead, and a scan that judges
     * harder than the tool it is compared with finds fewer resolvers for
     * reasons that have nothing to do with the network.
     *
     * Only these three. Retries, the maximums, duplication and compression
     * stay whatever the profile says.
     */
    val SCAN_OVERRIDES: Map<String, String> = linkedMapOf(
        "MTU_TEST_TIMEOUT_RESOLVERS" to "2.5",
        "MIN_UPLOAD_MTU" to "40",
        "MIN_DOWNLOAD_MTU" to "300",
    )

    /** The value a Workers control may hold: [raw] clamped to the range, or the default when it is not a number. */
    fun clampWorkers(raw: Int?): Int = when {
        raw == null -> DEFAULT_WORKERS
        raw < MIN_WORKERS -> MIN_WORKERS
        raw > MAX_WORKERS -> MAX_WORKERS
        else -> raw
    }

    /**
     * The text a stored Workers value is read back from. Anything that is not
     * a whole number is the default, never a guess: a corrupted store must not
     * turn into a scan of one worker that looks like a hang.
     */
    fun parseWorkers(stored: String?): Int = stored?.trim()?.toIntOrNull().let { clampWorkers(it) }

    /** Workers as the engine's parallelism: the same number, written as TOML text. */
    fun parallelismFor(workers: Int): String = clampWorkers(workers).toString()

    /**
     * Workers as SlipNet's phase-1 concurrency: the same number, already
     * clamped. Phase 2 keeps its own smaller figure — its six checks are the
     * heavy half of that scan and are not what this setting is about.
     */
    fun slipnetPhase1For(workers: Int): Int = clampWorkers(workers)

    /**
     * What the editor's scan adds to its TOML for [workers]: the three verdict
     * thresholds and the Workers value under the engine's parallelism key.
     *
     * Handed to `EngineScanner.scan` as its `scanOverrides`, which writes each
     * entry as `KEY = value` once and removes the same keys from everything
     * else in the scan's TOML.
     */
    fun scanOverrides(workers: Int): Map<String, String> =
        LinkedHashMap<String, String>(SCAN_OVERRIDES).apply { put(PARALLELISM_KEY, parallelismFor(workers)) }

    /**
     * The same values as the TOML lines that carry them, each on its own line,
     * in the order [scanOverrides] lists them.
     */
    fun scanBlock(workers: Int): String =
        scanOverrides(workers).entries.joinToString("\n") { "${it.key} = ${it.value}" }

    /** Every key the scan-only block defines — what has to be removed from the rest of the scan's TOML. */
    fun scanKeys(): Set<String> = SCAN_OVERRIDES.keys + PARALLELISM_KEY
}
