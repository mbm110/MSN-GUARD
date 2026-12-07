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

    /** The scan's total, as the status line and the notification print it. */
    val total: Int get() = list.size

    /** The resolvers a Resume would continue with; empty once everything was reached. */
    fun remaining(): List<String> = ResolverScanState.remaining(list, scanned)

    /** True while a stopped scan still has something to continue. */
    fun canResume(): Boolean = !running && remaining().isNotEmpty()

    /** A fresh start: forgets any earlier position and adopts [resolvers] as the whole list. */
    fun begin(list: List<String>) {
        this.list = list
        scanned = emptyList()
        healthy = emptyList()
        running = true
        stopFlag.set(false)
    }

    /** A resumed run keeps its position and only turns the running flag back on. */
    fun resume() {
        running = true
        stopFlag.set(false)
    }

    /**
     * One run's outcome is folded in: the healthy resolvers are merged into
     * the ones already kept (no resolver twice, the list's order), and the
     * resolvers the run reached join the ones already reached.
     */
    fun finish(healthyFound: List<String>, scannedNow: List<String>) {
        healthy = ResolverScanState.mergeHealthy(healthy, healthyFound, list)
        scanned = ResolverScanState.mergeReached(scanned, scannedNow)
        running = false
    }

    /** Nothing is left to continue: the position is dropped for good. */
    fun clear() {
        list = emptyList()
        scanned = emptyList()
        healthy = emptyList()
        running = false
    }
}
