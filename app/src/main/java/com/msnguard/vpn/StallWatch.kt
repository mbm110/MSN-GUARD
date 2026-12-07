package com.msnguard.vpn

/**
 * 3.4.63: the stall budget of one resolver scan, as pure logic.
 *
 * A scan is stuck when the engine has been *silent* for [budgetMs] — not when
 * the scan has *run* for [budgetMs]. The distinction is the whole point: a
 * 7,629-resolver scan legitimately runs for many minutes, and a budget counted
 * from the start killed every such scan at 90 s (3.4.61), with the engine still
 * working.
 *
 * The clock is injected, so the behaviour is pinned by a unit test and not
 * discovered on a phone. [EngineScanner.scan] is the one user.
 */
internal class StallWatch(private val budgetMs: Long) {

    /** The instant the scan is declared stalled, if nothing arrives before it. */
    private var deadline: Long = 0

    /** True between [start] and [reset]. */
    private var running = false

    /** Starts the budget: the scan is stalled at [nowMs] + [budgetMs] unless a line arrives. */
    fun start(nowMs: Long) {
        deadline = nowMs + budgetMs
        running = true
    }

    /** A line arrived — any line — so the silence starts over from [nowMs]. */
    fun lineArrived(nowMs: Long) {
        deadline = nowMs + budgetMs
    }

    /** True when the engine has said nothing for the whole budget. */
    fun isStalled(nowMs: Long): Boolean = running && nowMs > deadline

    /** The instant the scan would be declared stalled at. */
    fun deadline(): Long = deadline

    fun stop() {
        running = false
    }
}
