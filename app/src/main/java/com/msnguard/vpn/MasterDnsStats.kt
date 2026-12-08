package com.msnguard.vpn

/**
 * 3.4.75: the DNS session's live numbers, straight from the engine's own lines.
 *
 * Until now the speed on screen was the app-UID byte counter, which counts
 * everything this process sends — the engine's resolver sockets included — and
 * only exists once a second when the sampler runs. The engine already reports
 * its real tunnel throughput once a second and its live resolver pool whenever
 * that pool changes, so the app reads those instead (WhiteDNS does the same; it
 * has no second counter to reconcile).
 *
 * Two line shapes, both taken from the engine's source rather than guessed:
 *
 * ```
 * 📊 ↑ 12.34 KB/s (Total: 1.20 MB) | ↓ 3.00 KB/s (Total: 2.50 MB)
 * WD_RESOLVERS active=<list> standby=<list> valid=<list>
 * ```
 *
 * The traffic line comes from `internal/client/traffic_stats.go` at
 * STATS_REPORT_INTERVAL_SECONDS (1.0 in the tuning base) and carries speeds in
 * B/s, KB/s, MB/s or GB/s and totals in B, KB, MB or GB — all powers of 1024.
 * The resolver line comes from `internal/client/resolver_runtime_state.go` and
 * carries comma-separated resolver labels (or a single `-` when empty), so the
 * counts are their lengths, not a number the engine prints.
 *
 * Nothing else is accepted: a line without both halves of the traffic pair
 * leaves the last true numbers alone rather than publishing half of them.
 */
object MasterDnsStats {

    /** `↑ speed (Total: bytes) | ↓ speed (Total: bytes)`. */
    data class Traffic(
        val upSpeed: Long,
        val downSpeed: Long,
        val upTotal: Long,
        val downTotal: Long,
    )

    /** Live pool: [active] is what carries traffic, [valid] what measured OK. */
    data class Resolvers(val active: Int, val valid: Int, val standby: Int)

    private val lock = Any()

    @Volatile private var traffic: Traffic? = null
    @Volatile private var resolvers: Resolvers? = null

    /** ANSI SGR and the engine's inline colour markup, as on every other line. */
    private val ansi = Regex("\u001B\\[[0-9;]*m")
    private val tag = Regex("</?[a-zA-Z]+>")

    private val up = Regex("""↑\s*([0-9.]+)\s*([KMG]?B/s)\s*\(Total:\s*([0-9.]+)\s*([KMG]?B)\)""")
    private val down = Regex("""↓\s*([0-9.]+)\s*([KMG]?B/s)\s*\(Total:\s*([0-9.]+)\s*([KMG]?B)\)""")

    private val resolverLine =
        Regex("""WD_RESOLVERS\s+active=(\S*)\s+standby=(\S*)\s+valid=(\S*)""")

    fun reset() {
        synchronized(lock) {
            traffic = null
            resolvers = null
        }
    }

    fun traffic(): Traffic? = traffic

    fun resolvers(): Resolvers? = resolvers

    /** Feeds one engine line; anything unrecognized is a no-op. */
    fun offer(line: String) {
        if (line.isEmpty()) return
        val text = tag.replace(ansi.replace(line, ""), "")
        if (text.contains("WD_RESOLVERS")) {
            val m = resolverLine.find(text) ?: return
            val next = Resolvers(
                active = count(m.groupValues[1]),
                valid = count(m.groupValues[3]),
                standby = count(m.groupValues[2]),
            )
            synchronized(lock) { resolvers = next }
            return
        }
        if (!text.contains("Total:")) return
        val u = up.find(text) ?: return
        val d = down.find(text) ?: return
        val next = Traffic(
            upSpeed = rate(u.groupValues[1], u.groupValues[2]) ?: return,
            downSpeed = rate(d.groupValues[1], d.groupValues[2]) ?: return,
            upTotal = bytes(u.groupValues[3], u.groupValues[4]) ?: return,
            downTotal = bytes(d.groupValues[3], d.groupValues[4]) ?: return,
        )
        synchronized(lock) { traffic = next }
    }

    /** `a,b,c` → 3; `-`, empty or a lone comma → 0. */
    private fun count(list: String): Int =
        list.split(',').count { it.isNotBlank() && it != "-" }

    /** "12.34 KB/s" → 12636 bytes per second. */
    internal fun rate(number: String, unit: String): Long? {
        val value = number.toDoubleOrNull() ?: return null
        if (value < 0 || value.isNaN() || value.isInfinite()) return null
        return (value * multiplier(unit.removeSuffix("/s"))).toLong()
    }

    /** "1.20 MB" → 1258291 bytes. */
    internal fun bytes(number: String, unit: String): Long? {
        val value = number.toDoubleOrNull() ?: return null
        if (value < 0 || value.isNaN() || value.isInfinite()) return null
        return (value * multiplier(unit)).toLong()
    }

    /** The engine formats every figure with 1<<10 steps; these must match. */
    private fun multiplier(unit: String): Double = when (unit) {
        "GB" -> 1024.0 * 1024.0 * 1024.0
        "MB" -> 1024.0 * 1024.0
        "KB" -> 1024.0
        else -> 1.0
    }
}
