package com.msnguard.vpn.proton

/**
 * Round-trip measurement for one Proton node. Returns the round trip in
 * milliseconds, or null when the node does not answer. Real network probing
 * is not part of this file; callers inject an implementation.
 */
interface ProtonProbe {
    fun roundTripMillis(node: ProtonNodeMeta): Long?
}

/** Monotonic millisecond clock, injected so cache expiry can be tested. */
interface ProtonClock {
    fun nowMillis(): Long
}

/**
 * Automatic server choice for a Proton account. A manual choice (non-null
 * node id) is returned as-is and is never probed or overridden.
 *
 * Automatic choice: cities are grouped by normalised name; each city keeps
 * its first [CITY_ATTEMPTS] nodes in (load, name, id) order. Representatives
 * are probed first, and a failed attempt sends its city to the back of the
 * queue. The first [FINALISTS] answering nodes are confirmed with two more
 * samples each. A timeout counts as [PROBE_TIMEOUT_MS]. A finalist is confirmed
 * when its median sample is below [PROBE_TIMEOUT_MS]. The winner is the
 * confirmed finalist with the lowest (round trip, load, id).
 *
 * Fallback: when nothing is confirmed, the first node in (load, name, id) order
 * is returned. The fallback is not cached. It is only a starting point for the
 * tunnel. It does not bypass the later handshake or agent admission.
 *
 * A confirmed result is cached for [RESULT_TTL_MS] for the same catalog revision.
 * Probing is sequential and synchronous. No sockets are opened here.
 */
class ProtonServerSelector(
    private val probe: ProtonProbe,
    private val clock: ProtonClock,
) {
    private var cachedRevision: String? = null
    private var cachedNodeId: String? = null
    private var cachedAt: Long = 0L

    /** True when the last automatic choice fell back to the first node instead of a confirmed winner. */
    var fallbackUsed: Boolean = false
        private set

    fun choose(catalog: List<ProtonNodeMeta>, manualNodeId: String?, catalogRevision: String): ProtonNodeMeta? {
        fallbackUsed = false
        if (manualNodeId != null) return catalog.firstOrNull { it.id == manualNodeId }
        if (catalog.isEmpty()) return null
        val sorted = catalog.sortedWith(compareBy<ProtonNodeMeta> { it.load }.thenBy { it.name }.thenBy { it.id })
        val now = clock.nowMillis()
        val cachedId = cachedNodeId
        if (cachedRevision == catalogRevision && cachedId != null && now - cachedAt < RESULT_TTL_MS) {
            sorted.firstOrNull { it.id == cachedId }?.let { return it }
        }
        val winner = scan(sorted)
        if (winner == null) {
            fallbackUsed = true
            return sorted.first()
        }
        cachedRevision = catalogRevision
        cachedNodeId = winner.id
        cachedAt = now
        return winner
    }

    private fun scan(sorted: List<ProtonNodeMeta>): ProtonNodeMeta? {
        val cities = LinkedHashMap<String, ArrayList<ProtonNodeMeta>>()
        for (node in sorted) cities.getOrPut(cityKey(node)) { ArrayList() }.add(node)
        val candidates = cities.values.map { it.take(CITY_ATTEMPTS) }

        // Queue of (city index, attempt index). Representatives go first; a failed attempt goes to the back.
        val queue = ArrayDeque<Pair<Int, Int>>()
        for (city in candidates.indices) queue.addLast(city to 0)
        val finalists = ArrayList<Pair<ProtonNodeMeta, Long>>()
        while (queue.isNotEmpty() && finalists.size < FINALISTS) {
            val (city, attempt) = queue.removeFirst()
            val node = candidates[city][attempt]
            val rtt = probe.roundTripMillis(node)
            if (rtt != null) {
                finalists.add(node to rtt)
            } else if (attempt + 1 < candidates[city].size) {
                queue.addLast(city to attempt + 1)
            }
        }

        var best: Triple<ProtonNodeMeta, Long, Int>? = null
        for ((node, first) in finalists) {
            val second = sample(node)
            val third = sample(node)
            val median = listOf(first, second, third).sorted()[1]
            if (median >= PROBE_TIMEOUT_MS) continue
            val current = best
            if (current == null || compareResult(node, median, current) < 0) {
                best = Triple(node, median, node.load)
            }
        }
        return best?.first
    }

    private fun compareResult(node: ProtonNodeMeta, median: Long, current: Triple<ProtonNodeMeta, Long, Int>): Int {
        if (median != current.second) return median.compareTo(current.second)
        if (node.load != current.third) return node.load.compareTo(current.third)
        return node.id.compareTo(current.first.id)
    }

    private fun sample(node: ProtonNodeMeta): Long = probe.roundTripMillis(node) ?: PROBE_TIMEOUT_MS

    private fun cityKey(node: ProtonNodeMeta): String {
        val normal = node.city.trim().replace(Regex("\\s+"), " ").lowercase()
        return if (normal.isEmpty()) "id:${node.id}" else "city:$normal"
    }

    companion object {
        const val CITY_ATTEMPTS = 3
        const val FINALISTS = 5
        const val RESULT_TTL_MS = 30_000L
        const val PROBE_TIMEOUT_MS = 1_000L
    }
}
