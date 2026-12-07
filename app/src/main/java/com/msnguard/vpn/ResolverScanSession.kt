package com.msnguard.vpn

import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.64: the one live resolver scan, and what it remembers.
 *
 * Until 3.4.63 a scan's state lived in the editor page's own local variables
 * and its work on a thread the page owned, so closing the page — or letting
 * the screen go off while the activity was torn down — killed the scan and
 * forgot the position a Resume would have continued from. The state now lives
 * here, in one object the scan service owns for as long as the scan runs, and
 * the editor page only reads it.
 *
 * Pure logic over lists plus one atomic flag; no Android class, so every rule
 * about keeping a partial result and continuing it is pinned by a JVM unit
 * test rather than discovered on a phone.
 *
 * Threading: [stopFlag] is written by whichever thread handles Stop and read
 * by the worker. The three lists are replaced wholesale on the scan's worker
 * thread between its runs and read by the UI, so each write installs a new
 * list (never mutates the published one).
 */
class ResolverScanSession {

    /** Flipped to stop the running scan: the worker polls it. */
    val stopFlag = AtomicBoolean(false)

    /** Every resolver the scan was started on, in the probe's own tokens. */
    @Volatile var list: List<String> = emptyList()
        private set

    /** The resolvers a probe has passed a verdict on, valid or rejected. */
    @Volatile var scanned: List<String> = emptyList()
        private set

    /** The resolvers the probes called healthy across every run so far. */
    @Volatile var healthy: List<String> = emptyList()
        private set

    /** True between the start of a run and its ending. */
    @Volatile var running: Boolean = false
        private set

    /**
     * How many resolvers the scan has passed a verdict on so far — across
     * every run, so on a Resume it starts from what the earlier run reached.
     * This is the number the notification and the editor's status line show
     * while the scan runs; [scanned] itself is only folded in when a run ends.
     */
    @Volatile var done: Int = 0
        private set

    /** How many resolvers the scan has called healthy so far, kept + fresh. */
    @Volatile var healthyCount: Int = 0
        private set

    /**
     * 3.4.66: whether this session's probe answers with an alive count. The
     * SlipNet two-phase scan does; the engine's own probe has no such notion.
     * Fixed when the session begins, so the page and the notification print
     * the same shape for the same scan.
     */
    @Volatile var tracksAlive: Boolean = false
        private set

    /**
     * The alive resolvers left to account for: in phase 1 the survivors found
     * so far, in phase 2 those still waiting for their six checks, so it falls
     * to zero as phase 2 finishes. Written on every probe report like [done].
     * Only meaningful while [tracksAlive].
     */
    @Volatile var aliveCount: Int = 0
        private set

    /**
     * The smallest gap between two progress reports, in milliseconds. A
     * probe reports every resolver it finishes — thousands for the built-in
     * lists — and each report becomes a notification update and a message to
     * the editor; at that rate the system would throttle the notifications
     * and the editor would be repainted thousands of times for no visible
     * change. Four a second is what a person can read.
     *
     * In a companion object because `const val` is not allowed in a plain
     * class; the name is unchanged, so callers still say
     * `ResolverScanSession.PROGRESS_INTERVAL_MS`.
     */
    companion object {
        const val PROGRESS_INTERVAL_MS = 250L
    }

    /** When the last progress report was let through (elapsed-realtime clock). */
    @Volatile private var lastReportAt = Long.MIN_VALUE

    /** The scan's total, as the status line and the notification print it. */
    val total: Int get() = list.size

    /** The resolvers a Resume would continue with; empty once everything was reached. */
    fun remaining(): List<String> = ResolverScanState.remaining(list, scanned)

    /** True while a stopped scan still has something to continue. */
    fun canResume(): Boolean = !running && remaining().isNotEmpty()

    /** A fresh start: forgets any earlier position and adopts [resolvers] as the whole list. */
    fun begin(list: List<String>, tracksAlive: Boolean = false) {
        this.list = list
        this.tracksAlive = tracksAlive
        scanned = emptyList()
        healthy = emptyList()
        running = true
        done = 0
        healthyCount = 0
        aliveCount = 0
        lastReportAt = Long.MIN_VALUE
        stopFlag.set(false)
    }

    /** A resumed run keeps its position and only turns the running flag back on. */
    fun resume() {
        running = true
        stopFlag.set(false)
        // The counts already hold what the earlier run reached; only the rate
        // limiter starts over, so the resumed run's first report goes out.
        lastReportAt = Long.MIN_VALUE
    }

    /**
     * One run's outcome is folded in: the healthy resolvers are merged into
     * the ones already kept (no resolver twice, the list's order), and the
     * resolvers the run reached join the ones already reached.
     */
    fun finish(healthyFound: List<String>, scannedNow: List<String>) {
        healthy = ResolverScanState.mergeHealthy(healthy, healthyFound, list)
        scanned = ResolverScanState.mergeReached(scanned, scannedNow)
        // The counts settle on what the lists hold once the run is folded in.
        done = scanned.size
        healthyCount = healthy.size
        running = false
    }

    /**
     * Records that the scan has reached [doneNow] resolvers and found
     * [healthyNow] healthy so far, and says whether this call should be
     * reported on: the first one always, then at most one per
     * [PROGRESS_INTERVAL_MS]. The count is written on every call, so a reader
     * that comes by between two reports still sees the latest number.
     *
     * 3.4.66: [aliveNow] is the SlipNet scan's alive figure — the one count
     * that can FALL, because phase 2 takes the survivors out of it as it runs
     * their checks. A negative value (the default) means this probe has no
     * alive count at all, and leaves the stored one alone.
     *
     * [nowMs] is injected so the rate limit is pinned by a unit test.
     */
    fun progress(doneNow: Int, healthyNow: Int, nowMs: Long, aliveNow: Int = -1): Boolean {
        if (doneNow > done) done = doneNow
        if (healthyNow > healthyCount) healthyCount = healthyNow
        if (aliveNow >= 0) aliveCount = aliveNow
        if (lastReportAt != Long.MIN_VALUE && nowMs - lastReportAt < PROGRESS_INTERVAL_MS) return false
        lastReportAt = nowMs
        return true
    }

    /** Nothing is left to continue: the position is dropped for good. */
    fun clear() {
        list = emptyList()
        scanned = emptyList()
        healthy = emptyList()
        running = false
        done = 0
        healthyCount = 0
        aliveCount = 0
        tracksAlive = false
        lastReportAt = Long.MIN_VALUE
    }
}
