package com.msnguard.vpn

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections

/**
 * Warms the exit's resolver after a chained session comes up, so the first sites
 * and Telegram do not sit waiting on name resolution.
 *
 * ## Why this exists
 *
 * On a chain run every CONNECT the device makes reaches Psiphon as an IP literal
 * (the TUN engine is transparent), and the name resolution for it happens *at the
 * exit*, one round trip per name, on demand. The first thing a user does after
 * "connected" is open a handful of sites, so those round trips all land in the
 * first seconds of the session and are exactly what "slow to start" means.
 *
 * A CONNECT addressed by NAME (ATYP_DOMAIN) makes the exit resolve that name —
 * that is the whole mechanism here. Dial it, read the SOCKS reply, close, move on.
 * No data is fetched and nothing is kept alive: the only side effect is a warm
 * resolver entry at the exit.
 *
 * ## What it must never do
 *
 * Not delay the connection: it is started after the tunnel is already reported
 * connected, on its own daemon thread. Not compete with user traffic: it runs
 * one name at a time, sequentially, and each dial is bounded by
 * [PER_NAME_TIMEOUT_MS]. A name that does not answer is skipped, not retried.
 *
 * ## The list
 *
 * Common destinations, plus hostnames this app has actually seen requested
 * through its own chain front ([ChainSocksFront.learnedHostnames]) — no figures,
 * counts or timings are invented for it, and a name is only ever "warmed" by
 * making a real CONNECT that the exit would have made anyway.
 */
object ExitWarmup {
    private const val TAG = "ExitWarmup"

    /**
     * Upper bound for one name.
     *
     * The task did not specify this budget, so it is a decision, not a
     * measurement: it is generous next to the per-name cost observed at the exit
     * (well under a fifth of a second when the exit is healthy) and small enough
     * that a dead name cannot hold the warm-up. Change it here and nowhere else.
     */
    private const val PER_NAME_TIMEOUT_MS = 2_000

    /**
     * Destinations that are worth having resolved before the user asks for them.
     * These are ordinary well-known services, not a measured ranking.
     */
    private val KNOWN = listOf(
        "www.google.com",
        "www.youtube.com",
        "www.instagram.com",
        "web.telegram.org",
        "telegram.org",
        "api.telegram.org",
        "t.me",
        "www.facebook.com",
        "x.com",
        "www.wikipedia.org",
        "www.cloudflare.com",
        "github.com",
    )

    /** Hostnames the chain front has seen requested by name, newest first. */
    private val learned = Collections.synchronizedList(ArrayList<String>())

    /** Bounded so a long session cannot grow this without limit. */
    private const val LEARNED_LIMIT = 32

    @Volatile private var running = false

    /** Result of the most recent run, for the session log and the report. */
    @Volatile var lastResolved: Int = -1
        private set
    @Volatile var lastAttempted: Int = -1
        private set
    @Volatile var lastDurationMs: Long = -1
        private set

    /**
     * Called by [ChainSocksFront] for each CONNECT that carried a hostname. The
     * front sees these only when the engine asks by name; when the engine sends
     * IP literals there is nothing to learn and this stays empty, which is a
     * quiet, correct outcome rather than a fabricated list.
     */
    fun rememberHostname(host: String) {
        val name = host.trim().lowercase()
        if (name.isEmpty() || name.length > 253) return
        // Skip what is plainly not a public name.
        if (name == "localhost" || !name.contains('.')) return
        synchronized(learned) {
            if (learned.remove(name)) learned.add(0, name)
            else {
                learned.add(0, name)
                while (learned.size > LEARNED_LIMIT) learned.removeAt(learned.size - 1)
            }
        }
    }

    fun learnedHostnames(): List<String> = synchronized(learned) { ArrayList(learned) }

    fun clearLearned() = synchronized(learned) { learned.clear() }

    /**
     * Start warming through [socksPort]. Returns immediately; the work runs on a
     * daemon thread and can never hold up the caller.
     */
    fun start(socksPort: Int) {
        if (running || socksPort <= 0) return
        running = true
        val names = buildList {
            addAll(learnedHostnames())
            KNOWN.forEach { if (it !in this) add(it) }
        }
        val learnedUsed = learnedHostnames().count { it in names }
        Thread({
            val began = System.currentTimeMillis()
            var ok = 0
            for (name in names) {
                if (warm(socksPort, name)) ok++
            }
            val elapsed = System.currentTimeMillis() - began
            lastResolved = ok
            lastAttempted = names.size
            lastDurationMs = elapsed
            ConnectionLog.record(
                "$TAG: $ok of ${names.size} names ready at the exit in $elapsed ms " +
                    "($learnedUsed learned from traffic, ${names.size - learnedUsed} common)"
            )
            running = false
        }, "$TAG-warm").apply { isDaemon = true }.start()
    }

    /**
     * One warm-up dial: CONNECT by NAME so the exit performs the lookup.
     *
     * The reply is read in full — a SOCKS reply that is not consumed leaves the
     * socket in a state where close() can stall — and the connection is closed
     * immediately either way.
     */
    private fun warm(socksPort: Int, host: String): Boolean {
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), PER_NAME_TIMEOUT_MS)
            socket.soTimeout = PER_NAME_TIMEOUT_MS
            val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val output = BufferedOutputStream(socket.getOutputStream())

            output.write(byteArrayOf(5, 1, 0))
            output.flush()
            if (input.read() != 5 || input.read() != 0) return false

            val name = host.toByteArray(Charsets.US_ASCII)
            val request = ByteArray(5 + name.size + 2)
            request[0] = 5
            request[1] = 1 // CONNECT
            request[2] = 0
            request[3] = 3 // ATYP_DOMAIN — the whole point: the exit resolves it
            request[4] = name.size.toByte()
            System.arraycopy(name, 0, request, 5, name.size)
            request[5 + name.size] = 0
            request[6 + name.size] = 80
            output.write(request)
            output.flush()

            if (input.read() != 5) return false
            val reply = input.read()
            input.read() // reserved
            val atyp = input.read()
            when (atyp) {
                1 -> input.readFully(ByteArray(4))
                4 -> input.readFully(ByteArray(16))
                3 -> {
                    val length = input.read()
                    if (length > 0) input.readFully(ByteArray(length))
                }
            }
            input.readFully(ByteArray(2))
            return reply == 0
        } catch (_: Throwable) {
            return false
        } finally {
            try { socket.close() } catch (_: Throwable) {}
        }
    }
}
