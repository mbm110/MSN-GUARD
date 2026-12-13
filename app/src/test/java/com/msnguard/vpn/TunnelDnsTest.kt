package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The resolver list of the two device-wide Psiphon paths (standalone and chained).
 *
 * These are the values that end up in VpnService.Builder.addDnsServer, so the
 * assertions are on the published addresses themselves, not on the shape of the
 * code that produces them: a real resolver on either of these interfaces is a
 * UDP/53 flow the upstream refuses, and one refused query is one dead name.
 */
class TunnelDnsTest {

    /** The synthetic address Hev's mapdns answers on, and nothing else. */
    private val mapDns = HevEngine.MAP_DNS_ADDRESS

    private val router = "172.16.0.2"

    @Test
    fun hev_publishes_the_synthetic_resolver_alone() {
        assertEquals(listOf(mapDns), TunnelDns.resolvers(TunEnginePref.HEV, router))
    }

    @Test
    fun zeptun_publishes_the_synthetic_resolver_alone() {
        // Zeptun's fake-IP table answers the same synthetic address; publishing
        // anything else would put a real resolver back on a CONNECT-only path.
        assertEquals(listOf(mapDns), TunnelDns.resolvers(TunEnginePref.ZEPTUN, router))
    }

    @Test
    fun the_synthetic_case_is_exactly_one_server() {
        // The chained path asks for the synthetic address alone. Android asks the
        // published resolvers in order and stalls on one that answers nothing —
        // and on the chained path the engine is already up, so there is nothing
        // to stall on. (The standalone path passes realFallback = true; see the
        // test below for why it cannot do the same.)
        val published = TunnelDns.resolvers(TunEnginePref.HEV, router)
        assertEquals(1, published.size)
    }

    @Test
    fun the_standalone_path_publishes_the_real_resolvers_behind_the_synthetic_one() {
        // The synthetic address exists only inside the TUN: an app reaches it
        // because the app's packets enter the TUN, the core does not because its
        // sockets are protected out of it. The core also resolves before it
        // connects, while the engine that answers that address starts after — so
        // on the standalone path a list of the synthetic address alone is a list
        // of nothing for the core. The 3.5.8 device log shows both engines dying
        // there in `resolve canceled` and EstablishTunnelTimeout (1m0s) while the
        // same build connected on BadVPN, whose list never lost these two.
        assertEquals(
            listOf(mapDns, "1.1.1.1", "8.8.8.8"),
            TunnelDns.resolvers(TunEnginePref.HEV, router, realFallback = true),
        )
        assertEquals(
            listOf(mapDns, "1.1.1.1", "8.8.8.8"),
            TunnelDns.resolvers(TunEnginePref.ZEPTUN, router, realFallback = true),
        )
    }

    @Test
    fun the_fallback_is_never_ahead_of_the_synthetic_address() {
        // Apps must keep getting the in-process answer first, or a name stops
        // reaching the exit as a name — which is the one thing this path fixed.
        for (engine in listOf(TunEnginePref.HEV, TunEnginePref.ZEPTUN)) {
            assertEquals(
                "$engine: the synthetic address answers first",
                mapDns,
                TunnelDns.resolvers(engine, router, realFallback = true).first(),
            )
        }
    }

    @Test
    fun no_real_resolver_survives_on_a_mapdns_engine() {
        for (engine in listOf(TunEnginePref.HEV, TunEnginePref.ZEPTUN)) {
            val published = TunnelDns.resolvers(engine, router)
            assertFalse("$engine: router must not be published", published.contains(router))
            assertFalse("$engine: 1.1.1.1 must not be published", published.contains("1.1.1.1"))
            assertFalse("$engine: 8.8.8.8 must not be published", published.contains("8.8.8.8"))
        }
    }

    @Test
    fun badvpn_keeps_the_list_this_path_has_always_published() {
        // BadVPN owns no fake-IP table: the synthetic address would be a
        // resolver nothing answers, so its list is unchanged.
        assertEquals(
            listOf(router, "1.1.1.1", "8.8.8.8"),
            TunnelDns.resolvers(TunEnginePref.LEGACY, router),
        )
    }

    @Test
    fun the_router_is_the_one_handed_in() {
        // The address plan is chosen per device; a hardcoded router here would
        // publish a resolver that is not this interface's own.
        assertEquals(
            "10.0.0.2",
            TunnelDns.resolvers(TunEnginePref.LEGACY, "10.0.0.2").first(),
        )
    }

    @Test
    fun an_unknown_engine_falls_back_to_the_unchanged_list() {
        // TunEnginePref.get already coerces anything unknown to HEV, so this is
        // belt and braces: no key may produce an empty list, or the interface
        // would come up with no resolver at all.
        assertEquals(listOf(router, "1.1.1.1", "8.8.8.8"), TunnelDns.resolvers("", router))
    }

    @Test
    fun mapdns_only_is_claimed_only_for_the_engines_that_have_one() {
        assertTrue(TunnelDns.isMapDnsOnly(TunEnginePref.HEV))
        assertTrue(TunnelDns.isMapDnsOnly(TunEnginePref.ZEPTUN))
        assertFalse(TunnelDns.isMapDnsOnly(TunEnginePref.LEGACY))
        assertFalse(TunnelDns.isMapDnsOnly(""))
    }
}
