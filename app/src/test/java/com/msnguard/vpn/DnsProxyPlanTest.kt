package com.msnguard.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.59: the pure numbers and bytes behind the DNS proxy path.
 *
 * Nothing here touches a socket or a service: the upstream mapping decides
 * which listener a published SOCKS port forwards into, and the greeting check
 * decides whether the UI is allowed to say Connected. Both were drifting risks
 * worth pinning separately from the service's structural tests.
 */
class DnsProxyPlanTest {

    @Test
    fun masterdns_family_publishes_the_engines_own_port() {
        assertEquals(MasterDnsEngine.PORT, DnsProxyPlan.upstreamPort(slipnet = false))
        assertEquals(18000, DnsProxyPlan.upstreamPort(slipnet = false))
    }

    @Test
    fun slipnet_publishes_the_bridge_not_the_engine_port() {
        assertEquals(SlipNetEngine.BRIDGE_PORT, DnsProxyPlan.upstreamPort(slipnet = true))
        assertEquals(10886, DnsProxyPlan.upstreamPort(slipnet = true))
        assertTrue(
            "SlipNet's SOCKS face is the bridge, never the tunnel port",
            DnsProxyPlan.upstreamPort(slipnet = true) != SlipNetEngine.ENGINE_PORT
        )
    }

    @Test
    fun the_greeting_is_socks5_with_no_auth() {
        assertArrayEquals(byteArrayOf(0x05, 0x01, 0x00), DnsProxyPlan.greeting())
    }

    @Test
    fun only_the_no_auth_reply_counts_as_accepted() {
        assertTrue(DnsProxyPlan.accepted(byteArrayOf(0x05, 0x00), 2))
        // A refusal (0xFF = no acceptable methods) is a listener that cannot be
        // used, not a working proxy.
        assertFalse(DnsProxyPlan.accepted(byteArrayOf(0x05, 0xFF.toByte()), 2))
        // Version 4 is a different protocol.
        assertFalse(DnsProxyPlan.accepted(byteArrayOf(0x04, 0x00), 2))
        // A truncated or absent reply proves nothing.
        assertFalse(DnsProxyPlan.accepted(byteArrayOf(0x05), 1))
        assertFalse(DnsProxyPlan.accepted(ByteArray(2), 0))
    }
}
