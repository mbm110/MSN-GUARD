package com.msnguard.vpn

import android.content.Context
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.72: the SlipNet two-phase scan, run BESIDE a connect for its numbers only.
 *
 * 3.4.71 showed a count while connecting for the MasterDNS/Storm/Cotten
 * engines, because those print their own (`Accepted (16/7629) … totals:
 * valid=8`). SlipNet's sidecar prints none — its resolver scan lives in the
 * editor and only runs when the user asks for it — so a SlipNet connect showed
 * a bare "Connecting…" for the whole of it.
 *
 * This runs the very same scan the editor runs (`SlipNetResolverScan.scan`:
 * phase 1 alive-check, phase 2 six checks), in its own daemon thread, on the
 * resolver list this config already carries, with the config's own domain and
 * DNS payload size and the editor's Workers value for phase 1. It is display
 * only, and the rails are deliberate:
 *
 *  - the engine starts first and is never waited on; this thread starts after
 *    `SlipNetEngine.start` returned, so a connect cannot be slowed by it;
 *  - the engine's own resolver list is read, never written — the numbers say
 *    nothing about which resolvers the engine dials;
 *  - no domain or no resolvers means no scan at all, and an exception inside
 *    the scan is logged and dies with the thread;
 *  - `done` is `settled` (3.4.66's final verdicts), so it only reaches `total`
 *    when the scan has really finished;
 *  - one flag ends it: Connected, user disconnect, or the scan finishing.
 */
object DnsDisplayScan {

    /** The live run's cancel flag; null when nothing is running. */
    @Volatile
    private var run: AtomicBoolean? = null

    fun start(context: Context, config: MasterDnsConfigs.Config) {
        cancel()
        val domain = config.domain.trim()
        val tokens = SlipNetSettings.resolverTokens(SlipNetEngine.resolverText(context, config))
        if (domain.isEmpty() || tokens.isEmpty()) {
            ConnectionLog.record(
                "SlipNet display scan: not started — " +
                    if (domain.isEmpty()) "the tunnel domain is empty" else "no resolver to scan"
            )
            return
        }
        val workers = ResolverScanTuning.parseWorkers(
            context.getSharedPreferences(ResolverScanTuning.PREFS, Context.MODE_PRIVATE)
                .getString(ResolverScanTuning.WORKERS_KEY, null)
        )
        val flag = AtomicBoolean(false)
        run = flag
        ConnectionLog.record(
            "SlipNet display scan: ${tokens.size} resolvers beside the connect, " +
                "phase-1 workers $workers — display only, the engine's list is untouched"
        )
        Thread {
            try {
                SlipNetResolverScan.scan(
                    tokens,
                    domain = domain,
                    querySize = config.slipnet.dnsPayloadSize,
                    // `settled` is the done the row shows (3.4.66); the mapping and
                    // its cancel rule live in DnsScanProgress, where a JVM test pins them.
                    onProgress = { p ->
                        DnsScanProgress.updateFrom(p.settled, p.total, p.healthy, flag.get())
                    },
                    cancelled = { flag.get() },
                    phase1Workers = ResolverScanTuning.slipnetPhase1For(workers),
                    logLabel = "SlipNet display scan",
                )
            } catch (t: Throwable) {
                // A display scan that fails is not a session that fails: the
                // row keeps "Connecting…" and the connect goes on untouched.
                ConnectionLog.record(
                    "SlipNet display scan stopped: " + (t.message ?: t.javaClass.simpleName)
                )
            }
        }.apply {
            isDaemon = true
            name = "slipnet-display-scan"
        }.start()
    }

    /** Ends the run at the next tick. Safe to call when nothing is running. */
    fun cancel() {
        run?.set(true)
        run = null
    }
}
