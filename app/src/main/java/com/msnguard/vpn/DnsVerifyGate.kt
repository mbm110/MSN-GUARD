package com.msnguard.vpn

/**
 * 3.4.72: the DNS connect gate's liveness verdict, as pure logic.
 *
 * The 3.4.71 gate waited on the engine's SOCKS listener and nothing else, so an
 * engine that exited mid-wait left the row on "Connecting…" until the user
 * disconnected by hand. WhiteDNS does not hang there: its `waitForProxyPort`
 * checks the process on every iteration and fails the wait when the engine has
 * gone before the port ever answered.
 *
 * This is that rule, in the form the two engine kinds can answer it:
 *
 *  - the MasterDNS/Storm/Cotten engine has a child process, and
 *    `MasterDnsEngine.isRunning` is `process.isAlive` — the truth already;
 *  - a SlipNet engine's `isRunning` is a flag set at start and cleared only by
 *    `stop()`, so a sidecar that dies on its own still reads as running. Its
 *    child is therefore required as well, which is what the flag stands for.
 *
 * A live engine with a silent listener is NOT dead: the caller keeps waiting,
 * with no deadline, exactly as in 3.4.71.
 */
object DnsVerifyGate {

    fun engineAlive(
        masterRunning: Boolean,
        slipnetRunning: Boolean,
        slipnetChildAlive: Boolean,
    ): Boolean = masterRunning || (slipnetRunning && slipnetChildAlive)
}
