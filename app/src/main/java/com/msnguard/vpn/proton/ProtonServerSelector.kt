package com.msnguard.vpn.proton

import java.util.ArrayDeque
import java.util.TreeMap
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletionService
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Round-trip measurement for one Proton node. Returns the round trip in
 * milliseconds, or null when the node does not answer. Real network probing
 * is not part of this file; callers inject an implementation.
 */
interface ProtonProbe {
    fun roundTripMillis(node: ProtonNodeMeta): Long?
    /** Underlay generation the probe is bound to; null means no proven carrier. */
    fun generation(): Long? = 0L
}

/** Monotonic millisecond clock, injected so cache expiry can be tested. */
interface ProtonClock {
    fun nowMillis(): Long
}

/**
 * Automatic server choice for a Proton account, matching the reference
 * algorithm. A manual choice (non-null node id) is returned as-is and is never
 * probed or overridden.
 *
 * Automatic choice: nodes are grouped by (country, normalised state,
 * normalised city, id when city is blank), in the tuple's sorted order. Each
 * city keeps its first [CITY_ATTEMPTS] nodes by (historical estimate present,
 * historical round trip, load, name, id). Representatives and retries are
 * scanned with up to [DEFAULT_CONCURRENCY] probes in flight; a failed attempt
 * sends its city to the back of the queue so retries wait for the other
 * cities' first representatives. The first [FINALISTS] answering nodes are
 * confirmed with two more samples each. A timeout counts as [PROBE_TIMEOUT_MS].
 * A finalist is confirmed only when at least one extra sample answered, and
 * its median sample must be below [PROBE_TIMEOUT_MS]. The winner is the
 * confirmed finalist with the lowest (round trip, load, id).
 *
 * Observations from one complete scan are kept for [HISTORY_TTL_MS] and rank
 * the next scan's city candidates. A confirmed winner is cached for
 * [RESULT_TTL_MS] for the same account, catalogue revision and underlay
 * generation. A scan is discarded on cancellation or an underlay change.
 *
 * Fallback: when nothing is confirmed, the first node in the input directory
 * order is returned. The fallback is not cached. It is only a starting point
 * for the tunnel. It does not bypass the later handshake or agent admission.
 *
 * Probing uses injected probe workers; this class opens no sockets itself.
 */
class ProtonServerSelector(
    private val probe: ProtonProbe,
    private val clock: ProtonClock,
    private val cancel: ProtonCancel? = null,
    private val concurrency: Int = DEFAULT_CONCURRENCY,
) {
    private data class PeerKey(
        val id: String,
        val host: String,
        val port: Int,
        val publicKey: String,
    )

    private class City(
        val country: String,
        val state: String,
        val city: String,
        val id: String?,
    ) : Comparable<City> {
        override fun compareTo(other: City): Int {
            var result = country.compareTo(other.country)
            if (result != 0) return result
            result = state.compareTo(other.state)
            if (result != 0) return result
            result = city.compareTo(other.city)
            if (result != 0) return result
            if (id == null && other.id == null) return 0
            if (id == null) return -1
            if (other.id == null) return 1
            return id.compareTo(other.id)
        }
    }

    private class Observation(val at: Long, val rtt: Long)

    private class Candidate(
        val meta: ProtonNodeMeta,
        val state: String,
        val host: String,
        val port: Int,
        val publicKey: String,
        val node: ProtonNode? = null,
    )

    private class Cache {
        var scope: List<Any>? = null
        val observations = HashMap<PeerKey, Observation>()
        var winner: Pair<Long, PeerKey>? = null
    }

    private class Measurement(
        val index: Int,
        val candidate: Candidate,
        val rtt: Long?,
        val failure: ProtonFailure?,
    )

    private val cache = Cache()

    /** True when the last automatic choice fell back to the first node instead of a confirmed winner. */
    var fallbackUsed: Boolean = false
        private set

    /**
     * Chooses from full directory peers. [accountId] and [catalogRevision]
     * scope the short-lived estimate and winner cache together with the
     * probe's underlay generation.
     */
    fun chooseNodes(
        nodes: List<ProtonNode>,
        manualNodeId: String?,
        accountId: String,
        catalogRevision: String,
    ): ProtonNode? {
        fallbackUsed = false
        if (manualNodeId != null) return nodes.firstOrNull { it.meta.id == manualNodeId }
        val candidates = nodes.map { node ->
            Candidate(node.meta, node.state, node.host, node.port, node.publicKey, node)
        }
        return select(candidates, accountId, catalogRevision).node
    }

    /** Chooses from metadata-only catalogue entries; state and endpoint are empty. */
    fun choose(catalog: List<ProtonNodeMeta>, manualNodeId: String?, catalogRevision: String): ProtonNodeMeta? {
        fallbackUsed = false
        if (manualNodeId != null) return catalog.firstOrNull { it.id == manualNodeId }
        val candidates = catalog.map { meta -> Candidate(meta, "", "", 0, "") }
        return select(candidates, "", catalogRevision).meta
    }

    private fun select(nodes: List<Candidate>, accountId: String, catalogRevision: String): Candidate {
        val generation = probe.generation() ?: throw ProtonFailure("underlay_changed")
        check(generation)
        if (nodes.isEmpty() || nodes.size > MAX_CATALOG_NODES) {
            throw ProtonFailure("invalid_server_directory")
        }
        val scope = listOf(accountId, catalogRevision, generation)
        if (cache.scope != scope) {
            cache.scope = scope
            cache.observations.clear()
            cache.winner = null
        }
        val now = clock.nowMillis()
        val cached = cache.winner
        if (cached != null && now - cached.first < RESULT_TTL_MS) {
            val hit = nodes.firstOrNull { keyOf(it) == cached.second }
            if (hit != null) return hit
        }
        cache.winner = null
        cache.observations.entries.removeAll { now - it.value.at >= HISTORY_TTL_MS }

        val groups = groups(nodes)
        val result = scan(groups, generation)
        check(generation)

        cache.observations.clear()
        val observedAt = clock.nowMillis()
        for ((candidate, rtt) in result.observations) {
            cache.observations[keyOf(candidate)] = Observation(observedAt, rtt)
        }
        val winner = result.winner
        val peer = winner ?: nodes[0]
        if (winner != null) {
            cache.winner = clock.nowMillis() to keyOf(peer)
        }
        fallbackUsed = winner == null
        return peer
    }

    private fun keyOf(candidate: Candidate): PeerKey =
        PeerKey(candidate.meta.id, candidate.host, candidate.port, candidate.publicKey)

    private fun isWhitespace(codePoint: Int): Boolean =
        Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint) || codePoint == 0x85

    /** Matches the reference normalisation: Unicode whitespace runs collapse to one space, then lowercase. */
    private fun normalize(value: String): String {
        val builder = StringBuilder(value.length)
        var pendingSpace = false
        var started = false
        var index = 0
        while (index < value.length) {
            val codePoint = value.codePointAt(index)
            index += Character.charCount(codePoint)
            if (isWhitespace(codePoint)) {
                if (started) pendingSpace = true
            } else {
                if (pendingSpace) {
                    builder.append(' ')
                    pendingSpace = false
                }
                started = true
                builder.appendCodePoint(codePoint)
            }
        }
        return builder.toString().lowercase()
    }

    private fun cityOf(candidate: Candidate): City {
        val city = normalize(candidate.meta.city)
        return City(
            candidate.meta.country,
            normalize(candidate.state),
            city,
            if (city.isEmpty()) candidate.meta.id else null,
        )
    }

    private fun groups(nodes: List<Candidate>): List<ArrayDeque<Candidate>> {
        val cities = TreeMap<City, ArrayList<Candidate>>()
        for (node in nodes) cities.getOrPut(cityOf(node)) { ArrayList() }.add(node)
        return cities.values.map { members ->
            members.sortWith(
                compareBy<Candidate>(
                    { cache.observations[keyOf(it)] == null },
                    { cache.observations[keyOf(it)]?.rtt ?: 0L },
                    { it.meta.load },
                    { it.meta.name },
                    { it.meta.id },
                ),
            )
            ArrayDeque(members.take(CITY_ATTEMPTS))
        }
    }

    private class ScanResult(
        val observations: List<Pair<Candidate, Long>>,
        val winner: Candidate?,
    )

    private class FinalistResult(val index: Int, val rtt: Long?, val failure: ProtonFailure?)

    private fun check(generation: Long) {
        if (cancel?.isCancelled == true) throw ProtonFailure("cancelled")
        if (probe.generation() != generation) throw ProtonFailure("underlay_changed")
    }

    private fun measure(candidate: Candidate, generation: Long, probes: ExecutorService): Long? {
        check(generation)
        val task: Future<Long?> = probes.submit(Callable { probe.roundTripMillis(candidate.meta) })
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PROBE_TIMEOUT_MS)
        try {
            while (true) {
                try {
                    val rtt = task.get(50, TimeUnit.MILLISECONDS)
                    check(generation)
                    return rtt
                } catch (_: TimeoutException) {
                    check(generation)
                    if (System.nanoTime() >= deadlineNanos) {
                        task.cancel(true)
                        return null
                    }
                }
            }
        } catch (_: InterruptedException) {
            task.cancel(true)
            Thread.currentThread().interrupt()
            throw ProtonFailure("cancelled")
        } catch (_: CancellationException) {
            throw ProtonFailure("cancelled")
        } catch (failure: ExecutionException) {
            val cause = failure.cause
            if (cause is ProtonFailure) throw cause
            throw ProtonFailure("api_transport_failed")
        }
    }

    private fun scan(groups: List<ArrayDeque<Candidate>>, generation: Long): ScanResult {
        val workers = concurrency.coerceIn(1, MAX_CONCURRENCY)
        val executor = Executors.newFixedThreadPool(workers) { runnable ->
            Thread(runnable, "proton-select").apply { isDaemon = true }
        }
        val probes = Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "proton-probe").apply { isDaemon = true }
        }
        try {
            val completion = ExecutorCompletionService<Measurement>(executor)
            val pending = ArrayDeque<Int>()
            for (index in groups.indices) pending.addLast(index)
            val found = ArrayList<Pair<Candidate, Long>>()
            var active = 0
            while (pending.isNotEmpty() || active > 0) {
                while (active < workers) {
                    val index = pending.pollFirst() ?: break
                    val peer = groups[index].pollFirst() ?: continue
                    completion.submit {
                        try {
                            Measurement(index, peer, measure(peer, generation, probes), null)
                        } catch (failure: ProtonFailure) {
                            Measurement(index, peer, null, failure)
                        }
                    }
                    active++
                }
                if (active == 0) break
                val measurement = await(completion, generation, executor)
                active--
                measurement.failure?.let { throw it }
                val rtt = measurement.rtt
                if (rtt != null) {
                    found.add(measurement.candidate to rtt)
                } else if (groups[measurement.index].isNotEmpty()) {
                    pending.addLast(measurement.index)
                }
            }
            found.sortWith(
                compareBy<Pair<Candidate, Long>>(
                    { it.second },
                    { it.first.meta.load },
                    { it.first.meta.id },
                ),
            )
            val finalistCount = minOf(FINALISTS, found.size)
            val finalists = ArrayList<Pair<Candidate, Long>>()
            for (index in 0 until finalistCount) finalists.add(found[index])

            val confirm = ExecutorCompletionService<FinalistResult>(executor)
            var nextFinalist = 0
            var finalistActive = 0
            while (nextFinalist < finalistCount || finalistActive > 0) {
                while (finalistActive < workers && nextFinalist < finalistCount) {
                    val slot = nextFinalist
                    val peer = finalists[slot].first
                    val initial = finalists[slot].second
                    confirm.submit {
                        try {
                            val first = measure(peer, generation, probes)
                            val second = measure(peer, generation, probes)
                            val samples = listOf(initial, first ?: PROBE_TIMEOUT_MS, second ?: PROBE_TIMEOUT_MS).sorted()
                            val confirmed = if (first != null || second != null) samples[1] else null
                            FinalistResult(slot, confirmed ?: PROBE_TIMEOUT_MS, null)
                        } catch (failure: ProtonFailure) {
                            FinalistResult(slot, null, failure)
                        }
                    }
                    finalistActive++
                    nextFinalist++
                }
                if (finalistActive == 0) break
                val future = pollFuture(confirm, generation, executor)
                finalistActive--
                val result = try {
                    future.get()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    throw ProtonFailure("cancelled")
                } catch (_: ExecutionException) {
                    throw ProtonFailure("api_transport_failed")
                }
                result.failure?.let { throw it }
                found[result.index] = found[result.index].first to (result.rtt ?: PROBE_TIMEOUT_MS)
            }
            val confirmed = ArrayList<Pair<Candidate, Long>>()
            for (index in 0 until finalistCount) {
                if (found[index].second < PROBE_TIMEOUT_MS) confirmed.add(found[index])
            }
            confirmed.sortWith(
                compareBy<Pair<Candidate, Long>>(
                    { it.second },
                    { it.first.meta.load },
                    { it.first.meta.id },
                ),
            )
            val winner = confirmed.firstOrNull()?.first
            val observations = found.filter { it.second < PROBE_TIMEOUT_MS }
            return ScanResult(observations, winner)
        } finally {
            executor.shutdownNow()
            probes.shutdownNow()
            try {
                executor.awaitTermination(1, TimeUnit.SECONDS)
                probes.awaitTermination(1, TimeUnit.SECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun <T> await(completion: CompletionService<T>, generation: Long, executor: java.util.concurrent.ExecutorService): T {
        val future = pollFuture(completion, generation, executor)
        return try {
            future.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw ProtonFailure("cancelled")
        } catch (_: ExecutionException) {
            throw ProtonFailure("api_transport_failed")
        }
    }

    private fun <T> pollFuture(completion: CompletionService<T>, generation: Long, executor: java.util.concurrent.ExecutorService): Future<T> {
        while (true) {
            try {
                val done = completion.poll(50, TimeUnit.MILLISECONDS)
                if (done != null) return done
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw ProtonFailure("cancelled")
            }
            try {
                check(generation)
            } catch (failure: ProtonFailure) {
                throw failure
            }
        }
    }

    companion object {
        const val CITY_ATTEMPTS = 3
        const val FINALISTS = 5
        const val RESULT_TTL_MS = 30_000L
        const val HISTORY_TTL_MS = 300_000L
        const val PROBE_TIMEOUT_MS = 1_000L
        const val DEFAULT_CONCURRENCY = 8
        const val MAX_CONCURRENCY = 16
    }
}
