package com.msnguard.vpn

/**
 * The queued DNS swap's generation. One instance for the whole process, so a
 * stop that never passes through the activity — the quick-settings tile, the
 * notification's stop, the service's own actions — retires the swap exactly as
 * the user's stop in the activity does, with the page open or closed.
 *
 * The swap has two halves: stop the other transport, then (on the DISCONNECTED
 * that stop produces) connect the DNS config. The stop the swap itself asks
 * for must not retire the waiter it just armed, or the second half never runs.
 * Any other stop — the user's, the tile's, the notification's, a rail change,
 * the main dial, another card's start — retires it.
 *
 * The reference (PattNG) has no DNS-only transport and no queued swap, so this
 * rule is this app's own.
 */
object DnsSwitchGuard {
    /** The swap whose stop the DNS bar asked for; its generation, or -1. */
    const val EXTRA_SWAP_STOP = "dns_swap_stop_seq"

    private var generation = 0L
    @Volatile private var armed: Long? = null
    /** The generation of the swap whose own stop is on its way to the service. */
    @Volatile private var ownStopInFlight: Long = -1L

    /** Arms the waiter for a new swap and returns its generation. */
    @Synchronized fun queue(): Long {
        generation++
        armed = generation
        return generation
    }

    /** True while [gen] is the swap still waiting for its stop's DISCONNECTED. */
    @Synchronized fun stillArmed(gen: Long): Boolean = armed == gen

    /** The generation of the swap still waiting, or 0 when none is. */
    @Synchronized fun armedGeneration(): Long = armed ?: 0L

    /** Marks the stop the swap itself asks for. */
    @Synchronized fun ownStop(): Long {
        ownStopInFlight = armed ?: -1L
        return ownStopInFlight
    }

    /**
     * The DISCONNECTED has arrived. True and the waiter cleared when it was
     * the swap's own stop (the second half may run); false, and the swap
     * retired, when the stop came from anywhere else.
     */
    @Synchronized fun onDisconnected(): Boolean {
        val gen = armed
        val own = gen != null && ownStopInFlight == gen
        ownStopInFlight = -1L
        if (!own) {
            retireLocked()
            return false
        }
        // the waiter stays armed until the activity takes it (takeIfStillArmed)
        return true
    }

    /** True when [gen] is the armed swap, and clears the waiter: the second half may run once. */
    @Synchronized fun takeIfStillArmed(gen: Long): Boolean {
        if (armed != gen) return false
        armed = null
        return true
    }

    /** Any newer user decision: the queued swap must never dial. */
    @Synchronized fun retire() = retireLocked()

    private fun retireLocked() {
        generation++
        armed = null
        ownStopInFlight = -1L
    }
}
