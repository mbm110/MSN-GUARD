package com.msnguard.vpn

/**
 * 3.5.51 piece two, second correction round, item 1 — the queued DNS swap's
 * generation. Pure state, so a JVM test drives the real rule.
 */
internal class DnsSwitchGuard {
    fun queue(): Long = 0
    fun stillArmed(gen: Long): Boolean = false
    fun fire(gen: Long): Boolean = false
    fun retire() {}
    fun armed(): Int = 0
}
