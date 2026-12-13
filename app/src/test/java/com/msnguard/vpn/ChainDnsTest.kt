package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The chained interface's resolver list.
 *
 * These are the values that end up in VpnService.Builder.addDnsServer, so the
 * assertions are on the published addresses themselves, not on the shape of the
 * code that produces them: a real resolver on a chained interface is a UDP/53
 * flow the front refuses, and one refused query is one dead name.
 */
class ChainDnsTest {

    /** The synthetic address Hev's mapdns answers on, and nothing else. */
    private val mapDns = HevEngine.MAP_DNS_ADDRESS

    private val router = "172.16.0.2"

    @Test
    fun hev_publishes_the_synthetic_resolver_alone() {
        assertEquals(listOf(mapDns), ChainDns.resolvers(TunEnginePref.HEV, router))
    }

    @Test
    fun zeptun_publishes_the_synthetic_resolver_alone() {
        // Zeptun's fake-IP table answers the same synthetic address; publishing
        // anything else would put a real resolver back on a CONNECT-only path.
        assertEquals(listOf(mapDns), ChainDns.resolvers(TunEnginePref.ZEPTUN, router))
    }

    @Test
    fun the_synthetic_case_is_exactly_one_server() {
        // Android asks the published resolvers in order and stalls on one that
        // answers nothing. A second entry behind mapdns would be that stall.
        val published = ChainDns.resolvers(TunEnginePref.HEV, router)
        assertEquals(1, published.size)
    }

    @Test
    fun no_real_resolver_survives_on_a_mapdns_engine() {
        for (engine in listOf(TunEnginePref.HEV, TunEnginePref.ZEPTUN)) {
            val published = ChainDns.resolvers(engine, router)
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
            ChainDns.resolvers(TunEnginePref.LEGACY, router),
        )
    }

    @Test
    fun the_router_is_the_one_handed_in() {
        // The address plan is chosen per device; a hardcoded router here would
        // publish a resolver that is not this interface's own.
        assertEquals(
            "10.0.0.2",
            ChainDns.resolvers(TunEnginePref.LEGACY, "10.0.0.2").first(),
        )
    }

    @Test
    fun an_unknown_engine_falls_back_to_the_unchanged_list() {
        // TunEnginePref.get already coerces anything unknown to HEV, so this is
        // belt and braces: no key may produce an empty list, or the interface
        // would come up with no resolver at all.
        assertEquals(listOf(router, "1.1.1.1", "8.8.8.8"), ChainDns.resolvers("", router))
    }

    @Test
    fun mapdns_only_is_claimed_only_for_the_engines_that_have_one() {
        assertTrue(ChainDns.isMapDnsOnly(TunEnginePref.HEV))
        assertTrue(ChainDns.isMapDnsOnly(TunEnginePref.ZEPTUN))
        assertFalse(ChainDns.isMapDnsOnly(TunEnginePref.LEGACY))
        assertFalse(ChainDns.isMapDnsOnly(""))
    }
}
