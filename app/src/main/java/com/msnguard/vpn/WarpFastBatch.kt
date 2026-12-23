package com.msnguard.vpn

import java.net.InetSocketAddress
import java.net.Socket

/**
 * 3.5.51 item 6: the parts of the WARP fast batch that can be exercised without
 * the native core — the wait for the batch's listener with its cancel, and the
 * one-line reason a node that left the batch leaves in the log.
 */
object WarpFastBatch {

    /**
     * Waits until [port] accepts a loopback connection, up to [timeoutMs]; a
     * [cancelled] answer ends the wait at once instead of holding the connect
     * until the timeout runs out.
     */
    fun awaitPort(port: Int, timeoutMs: Int, cancelled: () -> Boolean = { false }): Boolean {
        if (port <= 0) return false
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelled()) return false
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 200)
                    return true
                }
            } catch (_: Exception) {
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        return false
    }

    /** The log line for a node that did not enter the fast batch, and why. */
    fun dropLine(nodeKey: String, why: String): String =
        "Warp Identity: fast dropped nd ${LogRedactor.nodeTag(nodeKey)} — $why"
}
