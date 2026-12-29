package com.msnguard.vpn.proton

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProtonServerSelectorTest {
    private class FakeClock(var now: Long = 0L) : ProtonClock {
        override fun nowMillis(): Long = now
    }

    /** Scripted probe: each id yields its list in order; the last value repeats. Missing ids never answer. */
    private class FakeProbe(private val script: Map<String, List<Long?>>) : ProtonProbe {
        val calls = ArrayList<String>()
        private val cursor = HashMap<String, Int>()

        override fun roundTripMillis(node: ProtonNodeMeta): Long? {
            calls.add(node.id)
            val values = script[node.id] ?: return null
            val index = cursor.getOrDefault(node.id, 0)
            cursor[node.id] = index + 1
            return values[minOf(index, values.size - 1)]
        }

        fun callsFor(id: String): Int = calls.count { it == id }
    }

    private fun node(id: String, city: String, load: Int, name: String = id) =
        ProtonNodeMeta(id = id, name = name, country = "NL", city = city, load = load)

    @Test
    fun manualNodeIsReturnedWithoutAnyProbe() {
        val probe = FakeProbe(mapOf("a" to listOf(5L)))
        val selector = ProtonServerSelector(probe, FakeClock())
        val catalog = listOf(node("a", "City1", 1), node("b", "City2", 2))

        val chosen = selector.choose(catalog, manualNodeId = "b", catalogRevision = "rev-1")

        assertEquals("b", chosen?.id)
        assertEquals(emptyList<String>(), probe.calls)
    }

    @Test
    fun manualUnknownNodeReturnsNullAndProbesNothing() {
        val probe = FakeProbe(emptyMap())
        val selector = ProtonServerSelector(probe, FakeClock())

        assertNull(selector.choose(listOf(node("a", "City1", 1)), manualNodeId = "zzz", catalogRevision = "rev-1"))
        assertEquals(emptyList<String>(), probe.calls)
    }

    @Test
    fun manualChoiceIsNotOverriddenByAWarmAutomaticCache() {
        val probe = FakeProbe(mapOf("a" to listOf(10L), "b" to listOf(50L)))
        val clock = FakeClock()
        val selector = ProtonServerSelector(probe, clock)
        val catalog = listOf(node("a", "City1", 1), node("b", "City2", 2))

        assertEquals("a", selector.choose(catalog, null, "rev-1")?.id)
        val callsBefore = probe.calls.size
        assertEquals("a", selector.choose(catalog, manualNodeId = "a", catalogRevision = "rev-1")?.id)
        assertEquals("b", selector.choose(catalog, manualNodeId = "b", catalogRevision = "rev-1")?.id)
        assertEquals(callsBefore, probe.calls.size)
    }

    @Test
    fun emptyCatalogReturnsNull() {
        val probe = FakeProbe(emptyMap())
        assertNull(ProtonServerSelector(probe, FakeClock()).choose(emptyList(), null, "rev-1"))
        assertEquals(emptyList<String>(), probe.calls)
    }

    @Test
    fun automaticPicksLowestConfirmedMedian() {
        val probe = FakeProbe(
            mapOf(
                "a" to listOf(90L, 90L, 90L),
                "b" to listOf(40L, 42L, 41L),
                "c" to listOf(60L, 60L, 60L),
            ),
        )
        val catalog = listOf(node("a", "City1", 1), node("b", "City2", 2), node("c", "City3", 3))

        assertEquals("b", ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")?.id)
    }

    @Test
    fun equalRttTiesBreakByLoadThenIdAndTimeoutCountsAsOneSecond() {
        // "x" and "y" tie on RTT 50; "y" has lower load so it wins.
        // "z" answers once then times out twice: median is 1000, so it is not confirmed.
        val probe = FakeProbe(
            mapOf(
                "x" to listOf(50L),
                "y" to listOf(50L),
                "z" to listOf(1L, null, null),
            ),
        )
        val catalog = listOf(node("x", "Cx", 9), node("y", "Cy", 4), node("z", "Cz", 0))

        assertEquals("y", ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")?.id)
    }

    @Test
    fun cityCapsCandidatesAtThreeInLoadNameIdOrder() {
        // All four nodes in one city fail, so only the first three by (load, name, id) are probed.
        val probe = FakeProbe(emptyMap())
        val catalog = listOf(
            node("d", "Same City", 4),
            node("c", "Same City", 3),
            node("b", "Same City", 2),
            node("a", "Same City", 1),
        )

        ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        assertEquals(listOf("a", "b", "c"), probe.calls)
    }

    @Test
    fun failedRepresentativeSendsItsCityToTheBackOfTheQueue() {
        // City A's first node fails, so its second node is tried only after city B's representative.
        val probe = FakeProbe(mapOf("a2" to listOf(20L), "b1" to listOf(30L)))
        val catalog = listOf(
            node("a1", "CityA", 1),
            node("a2", "CityA", 2),
            node("b1", "CityB", 3),
        )

        ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        assertEquals(listOf("a1", "b1", "a2"), probe.calls.take(3))
    }

    @Test
    fun cityKeyIgnoresCaseAndWhitespaceAndUsesIdWhenCityIsBlank() {
        // "Tehran" and " tehran  " are one city, so the second entry is only tried after the first fails.
        // The blank-city node groups alone by its id.
        val probe = FakeProbe(emptyMap())
        val catalog = listOf(
            node("t1", "Tehran", 1),
            node("t2", " tehran  ", 2),
            node("blank", "   ", 3),
        )

        ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        assertEquals(listOf("t1", "blank", "t2"), probe.calls)
    }

    @Test
    fun onlyFiveFinalistsAreConfirmed() {
        val script = (1..7).associate { "n$it" to listOf(10L + it) }
        val probe = FakeProbe(script)
        val catalog = (1..7).map { node("n$it", "City$it", it) }

        ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        // Five finalists: one representative sample plus two confirm samples each.
        assertEquals(3, probe.callsFor("n1"))
        assertEquals(3, probe.callsFor("n5"))
        assertEquals(0, probe.callsFor("n6"))
        assertEquals(0, probe.callsFor("n7"))
    }

    @Test
    fun noResponseFallsBackToFirstSortedNodeAndIsNotCached() {
        val probe = FakeProbe(emptyMap())
        val clock = FakeClock()
        val selector = ProtonServerSelector(probe, clock)
        val catalog = listOf(node("late", "C2", 7), node("first", "C1", 1))

        assertEquals("first", selector.choose(catalog, null, "rev-1")?.id)

        // The fallback was not cached: once the probe answers, the next call probes again and picks the winner.
        val answering = FakeProbe(mapOf("late" to listOf(5L), "first" to listOf(200L)))
        val second = ProtonServerSelector(answering, clock)
        second.choose(catalog, null, "rev-1")
        assertEquals("late", second.choose(catalog, null, "rev-1")?.id)
    }

    @Test
    fun cacheHoldsWithinThirtySecondsAndExpiresAtThirty() {
        val probe = FakeProbe(mapOf("a" to listOf(10L), "b" to listOf(50L)))
        val clock = FakeClock(0L)
        val selector = ProtonServerSelector(probe, clock)
        val catalog = listOf(node("a", "C1", 1), node("b", "C2", 2))

        assertEquals("a", selector.choose(catalog, null, "rev-1")?.id)
        val probed = probe.calls.size

        clock.now = 29_999L
        assertEquals("a", selector.choose(catalog, null, "rev-1")?.id)
        assertEquals(probed, probe.calls.size)

        clock.now = 30_000L
        selector.choose(catalog, null, "rev-1")
        assertEquals(true, probe.calls.size > probed)
    }

    @Test
    fun cacheIsKeyedByCatalogRevision() {
        val probe = FakeProbe(mapOf("a" to listOf(10L)))
        val selector = ProtonServerSelector(probe, FakeClock())
        val catalog = listOf(node("a", "C1", 1))

        selector.choose(catalog, null, "rev-1")
        val probed = probe.calls.size
        selector.choose(catalog, null, "rev-2")
        assertEquals(true, probe.calls.size > probed)
    }
}
