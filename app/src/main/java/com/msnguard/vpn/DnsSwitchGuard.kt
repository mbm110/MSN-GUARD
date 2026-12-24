package com.msnguard.vpn

/**
 * 3.5.51 piece two, second correction round, item 1 — the queued DNS swap's
 * generation. Pure state, so a JVM test drives the real rule.
 *
 * The swap has two halves: stop the other transport, then (on the DISCONNECTED
 * that stop produces) connect the DNS config. The stop the swap itself asks for
 * must not retire the waiter it just armed, or the second half never runs.
 * Any other stop — the user's, a rail change, the main dial, a tile stop, the
 * notification's stop, another card's start — retires it.
 *
 * The reference (PattNG) has no DNS-only transport and no queued swap, so this
 * rule is this app's own.
 */
internal class DnsSwitchGuard {
    private var generation = 0L
    private var armed: Long? = null

    /** Arms the waiter for a new swap and returns its generation. */
    fun queue(): Long {
        generation++
        armed = generation
        return generation
    }

    /** True while [gen] is the swap still waiting for its stop's DISCONNECTED. */
    fun stillArmed(gen: Long): Boolean = armed == gen

    /** The DISCONNECTED of the swap's own stop: runs the second half once. */
    fun fire(gen: Long): Boolean {
        if (armed != gen) return false
        armed = null
        return true
    }

    /** Any newer user decision: the queued swap must never dial. */
    fun retire() {
        generation++
        armed = null
    }

    fun armed(): Int = if (armed == null) 0 else 1

    /** The generation of the swap still waiting, or 0 when none is. */
    fun armedGeneration(): Long = armed ?: 0L
}
