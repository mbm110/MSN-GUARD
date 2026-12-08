package com.msnguard.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.72: the liveness verdict the DNS connect gate polls every 500 ms.
 *
 * The gate must fail a wait whose engine has exited (WhiteDNS's rule) and must
 * NOT fail a wait whose engine is alive but whose listener is quiet — that
 * state keeps waiting with no deadline, exactly as in 3.4.71.
 */
class DnsVerifyGateTest {

    @Test
    fun the_master_engine_alone_is_enough() {
        assertTrue(DnsVerifyGate.engineAlive(masterRunning = true, slipnetRunning = false, slipnetChildAlive = false))
        assertTrue(DnsVerifyGate.engineAlive(masterRunning = true, slipnetRunning = true, slipnetChildAlive = true))
    }

    @Test
    fun a_slipnet_engine_with_a_live_child_is_alive() {
        assertTrue(DnsVerifyGate.engineAlive(masterRunning = false, slipnetRunning = true, slipnetChildAlive = true))
    }

    @Test
    fun a_slipnet_flag_without_its_child_is_a_dead_engine() {
        // The 3.4.72 case: `running` is only cleared by stop(), so a sidecar
        // that crashed still reads as running. The gate must not believe it.
        assertFalse(DnsVerifyGate.engineAlive(masterRunning = false, slipnetRunning = true, slipnetChildAlive = false))
    }

    @Test
    fun nothing_running_is_dead() {
        assertFalse(DnsVerifyGate.engineAlive(masterRunning = false, slipnetRunning = false, slipnetChildAlive = false))
        // A child without the flag is not a session either.
        assertFalse(DnsVerifyGate.engineAlive(masterRunning = false, slipnetRunning = false, slipnetChildAlive = true))
    }
}
