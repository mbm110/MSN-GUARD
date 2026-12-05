package com.msnguard.vpn

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Collections

/**
 * One-shot liveness check for the custom resolvers a main-method config carries.
 *
 * Why this exists: `applyDns` publishes the custom resolvers FIRST on the TUN
 * interface and the public ones behind them. Android asks the servers in order,
 * so a resolver that answers nothing stalls EVERY lookup — including Android's
 * own `generate_204` validation probe — which is the persistent "!" next to the
 * key icon and the slow first page after connect.
 *
 * What a probe means here: a resolver that answers at all is alive. NXDOMAIN and
 * SERVFAIL count as answers; only a full timeout counts as dead. An Iran-only
 * resolver may well refuse to resolve a foreign name and still be perfectly
 * useful for domestic names, so liveness — not "resolves google" — is the test.
 *
 * Fail-safe contract: the whole batch is bounded by [TOTAL_BUDGET_MS], runs in
 * parallel daemon threads, and never throws. A probe that is still running when
 * the budget expires is treated as dead and its thread dies with the socket.
 * The caller only ever *reorders* the resolvers for this one connection.
 */
internal object TunnelDnsHealth {
    /** Two attempts, so a single dropped UDP datagram is not a death sentence. */
    const val ATTEMPTS = 2

    const val ATTEMPT_TIMEOUT_MS = 350

    /** Hard cap for the whole batch — the connect path pays at most this. */
    const val TOTAL_BUDGET_MS = 900L

    /**
     * A name every Iranian resolver (and every public one) can answer: the
     * registry that runs .ir. Any response proves the resolver is reachable.
     */
    const val PROBE_NAME = "irnic.ir"

    val PUBLIC_FALLBACKS = listOf("1.1.1.1", "8.8.8.8")

    data class Result(val address: String, val responseMs: Long?)

    data class Assessment(
        /** One entry per custom resolver, in the order they were given. */
        val results: List<Result>,
        /** True when at least one public fallback answered. */
        val fallbackAlive: Boolean,
    ) {
        val dead: List<String> = results.filter { it.responseMs == null }.map { it.address }

        fun describe(): String = results.joinToString(", ") { result ->
            val timing = result.responseMs?.let { "${it}ms" } ?: "dead"
            "${result.address} $timing"
        }
    }

    /**
     * Probes [customs] and the public fallbacks in one parallel batch.
     * Returns an empty assessment for an empty list (nothing to check).
     */
    fun assess(customs: List<InetAddress>): Assessment {
        if (customs.isEmpty()) return Assessment(emptyList(), fallbackAlive = false)

        val customKeys = customs.map { it.hostAddress ?: it.toString() }.distinct()
        val fallbackKeys = PUBLIC_FALLBACKS.filter { it !in customKeys }
        val targets = (customKeys + fallbackKeys).distinct()

        val timings = Collections.synchronizedMap(HashMap<String, Long?>())
        val threads = targets.map { key ->
            Thread({
                timings[key] = probeWithRetry(key)
            }, "dns-health").apply { isDaemon = true }
        }
        threads.forEach { it.start() }

        val deadline = System.nanoTime() + TOTAL_BUDGET_MS * 1_000_000L
        for (thread in threads) {
            val leftMs = (deadline - System.nanoTime()) / 1_000_000L
            if (leftMs <= 0) break
            runCatching { thread.join(leftMs) }
        }

        val results = customKeys.map { key -> Result(key, timings[key]) }
        val fallbackAlive = fallbackKeys.any { timings[it] != null }
        return Assessment(results, fallbackAlive)
    }

    private fun probeWithRetry(host: String): Long? {
        repeat(ATTEMPTS) {
            val answer = queryOnce(host, ATTEMPT_TIMEOUT_MS)
            if (answer != null) return answer
        }
        return null
    }

    /** Returns the round trip in ms when the resolver answered anything at all. */
    fun queryOnce(host: String, timeoutMs: Int): Long? {
        val server = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
        val query = buildQuery(PROBE_NAME)
        val started = System.nanoTime()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(query, query.size, server, DNS_PORT))
                val buffer = ByteArray(1500)
                val reply = DatagramPacket(buffer, buffer.size)
                socket.receive(reply)
                if (reply.length < DNS_HEADER_BYTES) return null
                // Any well-formed answer counts, including NXDOMAIN/SERVFAIL.
                if (!matchesTransactionId(query, buffer)) return null
                (System.nanoTime() - started) / 1_000_000L
            }
        } catch (e: Exception) {
            null
        }
    }

    /** Minimal A/IN query — no dependency on any DNS library. */
    fun buildQuery(name: String): ByteArray {
        val out = ByteArrayOutputStream(64)
        val id = (System.nanoTime() ushr 8).toInt() and 0xFFFF
        out.write(id shr 8)
        out.write(id and 0xFF)
        out.write(0x01) // recursion desired
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT
        out.write(0x00); out.write(0x00) // ANCOUNT
        out.write(0x00); out.write(0x00) // NSCOUNT
        out.write(0x00); out.write(0x00) // ARCOUNT
        for (label in name.trim('.').split('.')) {
            if (label.isEmpty() || label.length > 63) continue
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00) // root label
        out.write(0x00); out.write(0x01) // TYPE A
        out.write(0x00); out.write(0x01) // CLASS IN
        return out.toByteArray()
    }

    fun matchesTransactionId(query: ByteArray, reply: ByteArray): Boolean {
        if (query.size < 2 || reply.size < DNS_HEADER_BYTES) return false
        return query[0] == reply[0] && query[1] == reply[1]
    }

    private const val DNS_PORT = 53
    private const val DNS_HEADER_BYTES = 12
}
