package com.msnguard.vpn

import android.os.Looper
import android.os.SystemClock
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Connect-time diagnostics for the eight main transports.
 *
 * Two things live here, and neither may ever change what the connection does:
 *
 * 1. [awaitCoreReady] — a bounded wait for the engine's own SOCKS listener
 *    before the UI is told "Connected". A tunnel whose routing engine is not
 *    listening yet is the "Connected but nothing loads" state; waiting is capped
 *    well under a second and always fails open, because a slow connect is bad
 *    but a connect that hangs or fails is worse.
 *
 * 2. [onConnected] — ONE async `generate_204` through the tunnel, 3 s timeouts,
 *    no retry ever, result written to the connection log only. It exists to say
 *    which transport and how long after `establish()` the tunnel actually
 *    carried traffic, so the persistent "!" can be diagnosed from a user log.
 *    It is deliberately not wired to the UI and never gates anything.
 */
internal object TunnelDiagnostics {
    /** Android's own validation target — the exact URL the "!" probe uses. */
    const val PROBE_URL = "https://www.gstatic.com/generate_204"

    const val PROBE_CONNECT_TIMEOUT_MS = 3_000

    const val PROBE_READ_TIMEOUT_MS = 3_000

    /** Total wait before "Connected" is reported anyway. Under the 1 s budget. */
    const val READINESS_BUDGET_MS = 900L

    const val READINESS_STEP_MS = 100L

    const val READINESS_PROBE_TIMEOUT_MS = 150

    private val selfTestFired = AtomicBoolean(false)

    @Volatile private var establishedAtMs = 0L

    @Volatile private var lastProbeCode: Int = 0

    @Volatile private var lastProbeDetail: String = ""

    /** Which DNS mode this connection is using, for the connect-time log line. */
    @Volatile private var dnsMode: String = "unknown"

    fun noteDnsMode(mode: String) {
        dnsMode = mode
    }

    fun dnsModeSummary(): String = dnsMode

    fun resetSession() {
        selfTestFired.set(false)
        establishedAtMs = 0L
        lastProbeCode = 0
        lastProbeDetail = ""
        dnsMode = "unknown"
    }

    /** Called the moment a TUN fd is stored — the real `establish()` exit. */
    fun onTunEstablished() {
        if (establishedAtMs == 0L) establishedAtMs = SystemClock.elapsedRealtime()
    }

    /**
     * Waits, bounded, until [port] accepts a loopback connection.
     *
     * Returns true when the listener is up (or when there is nothing to wait
     * for), false when the budget expired. Callers report Connected either way.
     * Never blocks the main thread: a UI-thread caller gets `true` immediately.
     */
    fun awaitCoreReady(port: Int): Boolean {
        if (port <= 0) return true
        if (Looper.myLooper() == Looper.getMainLooper()) return true
        if (socksListening(port)) return true
        val deadline = SystemClock.elapsedRealtime() + READINESS_BUDGET_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            runCatching { Thread.sleep(READINESS_STEP_MS) }
            if (socksListening(port)) return true
        }
        return false
    }

    private fun socksListening(port: Int): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), READINESS_PROBE_TIMEOUT_MS)
            true
        }
    }.getOrDefault(false)

    /**
     * Fires the one-shot tunnel self-test on the first "Connected" of a session.
     *
     * [throughTunnel] is false in proxy mode, where there is no TUN to test —
     * the probe is skipped rather than run over the plain network and reported
     * as if it had crossed the tunnel.
     */
    fun onConnected(method: String, throughTunnel: Boolean) {
        if (!selfTestFired.compareAndSet(false, true)) return
        val establishedAt = establishedAtMs
        val connectedAt = SystemClock.elapsedRealtime()
        if (!throughTunnel) {
            ConnectionLog.record("Probe: skipped for $method — proxy mode, nothing is tunnelled to test")
            return
        }
        Thread({
            val started = SystemClock.elapsedRealtime()
            val code = runCatching { fetchProbeCode() }.getOrNull()
            val elapsed = SystemClock.elapsedRealtime() - started
            val sinceEstablish = if (establishedAt > 0L) connectedAt - establishedAt else -1L
            if (code == null) {
                lastProbeCode = 0
                lastProbeDetail = "no answer within ${PROBE_CONNECT_TIMEOUT_MS}ms"
                ConnectionLog.record(
                    "Probe: $method — $PROBE_URL did not answer within " +
                        "${PROBE_CONNECT_TIMEOUT_MS}ms (diagnosis only; the connection is untouched)"
                )
            } else {
                lastProbeCode = code
                lastProbeDetail = "${code} in ${elapsed}ms"
                val establishNote = if (sinceEstablish >= 0L) {
                    "${sinceEstablish}ms after the TUN came up"
                } else {
                    "TUN time unknown"
                }
                ConnectionLog.record(
                    "Probe: $method — $PROBE_URL answered $code in ${elapsed}ms " +
                        "(dns=$dnsMode, ${establishNote}, " +
                        "${SystemClock.elapsedRealtime() - connectedAt}ms after Connected)"
                )
            }
        }, "tunnel-selftest").apply { isDaemon = true }.start()
    }

    fun lastProbeSummary(): String = lastProbeDetail

    /**
     * One GET, no retry, no redirect following (a captive portal must not be
     * able to turn this into a 200), no cache. Runs on the caller's thread —
     * that thread is a throwaway daemon thread owned by [onConnected].
     */
    private fun fetchProbeCode(): Int {
        val connection = URL(PROBE_URL).openConnection() as HttpURLConnection
        return try {
            connection.connectTimeout = PROBE_CONNECT_TIMEOUT_MS
            connection.readTimeout = PROBE_READ_TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.requestMethod = "GET"
            connection.setRequestProperty("Connection", "close")
            connection.responseCode
        } finally {
            runCatching { connection.disconnect() }
        }
    }
}
