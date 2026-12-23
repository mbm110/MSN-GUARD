package com.msnguard.vpn

/** Red-run stub: compiles the executable test against the old code. */
object WarpFastBatch {
    fun awaitPort(port: Int, timeoutMs: Int, cancelled: () -> Boolean = { false }): Boolean = false
    fun dropLine(nodeKey: String, why: String): String = ""
}
