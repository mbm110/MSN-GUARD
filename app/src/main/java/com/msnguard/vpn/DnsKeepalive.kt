package com.msnguard.vpn

import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.74: the app-side traffic keepalive for DNS sessions, as WhiteDNS has it.
 *
 * WhiteDNS's warm-up is not an engine feature — its own `WhiteDnsTrafficWarmup`
 * and `startTrafficKeepalive` run it from the app against the session's local
 * SOCKS5 listener. That is why a newer engine binary is not needed here: this
 * object does the same job with [DnsKeepaliveProbe].
 *
 * Shape, taken from WhiteDNS:
 *  - warm-up: four probes, 300 ms apart, then one line —
 *    `DNS warmup completed: N/4 probes ok`;
 *  - keepalive: one probe every 2 s for as long as the session lives;
 *  - success is never logged. A failure is logged only when the previous probe
 *    had succeeded (a real state change) or at most once a minute, so a dead
 *    tunnel cannot flood the log.
 *
 * Hard rule, and the reason this is a separate object with no access to the
 * service: a failed probe is ONLY a log line. It can never disconnect, stop
 * the engine, fail the connect or touch the dial. The 3.4.71 decision to take
 * HTTP probes out of the connect gate stands — this keeps them where WhiteDNS
 * keeps them, beside a session that is already up.
 */
object DnsKeepalive {

    const val WARMUP_PROBES = 4
    const val WARMUP_GAP_MS = 300L
    const val INTERVAL_MS = 2_000L

    /** A failing probe is re-logged at most this often once the change is known. */
    const val FAILURE_LOG_EVERY_MS = 60_000L

    /** The live job's stop flag; null when nothing is running. */
    @Volatile
    private var run: AtomicBoolean? = null

    /** True while a job is running (tests and the contract check read this). */
    val isRunning: Boolean get() = run?.get() == false

    fun start(port: Int) {
        stop()
        val flag = AtomicBoolean(false)
        run = flag
        ConnectionLog.record(
            "DNS keepalive: starting on 127.0.0.1:$port — " +
                "$WARMUP_PROBES warm-up probes ${WARMUP_GAP_MS}ms apart, then every ${INTERVAL_MS / 1000}s; " +
                "a failed probe is only ever logged"
        )
        Thread {
            try {
                var ok = 0
                for (i in 0 until WARMUP_PROBES) {
                    if (flag.get()) break
                    if (DnsKeepaliveProbe.probe(port)) ok++
                    if (i < WARMUP_PROBES - 1) Thread.sleep(WARMUP_GAP_MS)
                }
                if (!flag.get()) {
                    ConnectionLog.record("DNS warmup completed: $ok/$WARMUP_PROBES probes ok")
                    var lastOk = ok > 0
                    var lastFailureLog = 0L
                    while (!flag.get()) {
                        Thread.sleep(INTERVAL_MS)
                        if (flag.get()) break
                        val good = DnsKeepaliveProbe.probe(port)
                        if (good) {
                            // Success is not logged: every 2 s would be log spam.
                            lastOk = true
                        } else {
                            val now = System.currentTimeMillis()
                            if (lastOk || now - lastFailureLog >= FAILURE_LOG_EVERY_MS) {
                                ConnectionLog.record(
                                    "DNS keepalive probe failed on 127.0.0.1:$port — " +
                                        "logged only, the session is not touched"
                                )
                                lastFailureLog = now
                                lastOk = false
                            }
                        }
                    }
                }
            } catch (_: InterruptedException) {
                // stop() interrupts nothing; the flag is the only signal.
            }
        }.apply {
            isDaemon = true
            name = "dns-keepalive"
        }.start()
    }

    /** Ends the job at its next tick. Safe to call when nothing is running. */
    fun stop() {
        run?.set(true)
        run = null
    }
}
