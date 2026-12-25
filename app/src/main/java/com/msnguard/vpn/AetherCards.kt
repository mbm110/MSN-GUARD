package com.msnguard.vpn

/**
 * 3.5.54: the confirm cards for links that arrived together, one at a time.
 *
 * A card is built only after the one before it closed, so two dialogs are
 * never built back to back; the order is the order the links were written.
 * Pure Kotlin so a JVM test can pin every step without a device.
 */
internal class AetherCards<T>(private val present: (T, () -> Unit) -> Unit) {
    private val queue = ArrayDeque<T>()
    private var open = false

    /** Cards waiting behind the open one. */
    val waiting: Int get() = queue.size

    /** True while a card is open (the presenter has not called its done yet). */
    val isOpen: Boolean get() = open

    fun offer(item: T) {
        queue.addLast(item)
        pump()
    }

    private fun pump() {
        if (open) return
        val next = queue.removeFirstOrNull() ?: return
        open = true
        // A presenter that calls done twice cannot advance the queue twice.
        var closed = false
        present(next) {
            if (closed) return@present
            closed = true
            open = false
            pump()
        }
    }
}
