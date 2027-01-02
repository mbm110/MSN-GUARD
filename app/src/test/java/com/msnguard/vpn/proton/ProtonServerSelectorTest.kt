package com.msnguard.vpn.proton

import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonServerSelectorTest {
    private class FakeClock(var now: Long = 0L) : ProtonClock {
        override fun nowMillis(): Long = now
    }

    /**
     * Scripted probe: each id yields its list in order; the last value repeats.
     * Missing ids use [fallback] when present, otherwise never answer.
     */
    private class FakeProbe(
        private val script: Map<String, List<Long?>>,
        private val fallback: List<Long?>? = null,
        private val delayMs: Map<String, Long> = emptyMap(),
    ) : ProtonProbe {
        val calls: MutableList<String> = Collections.synchronizedList(ArrayList())
        private val cursor = HashMap<String, Int>()
        @Volatile var generationValue: Long? = 0L
        val active = AtomicInteger()
        val peak = AtomicInteger()

        override fun generation(): Long? = generationValue

        override fun roundTripMillis(node: ProtonNodeMeta): Long? {
            val running = active.incrementAndGet()
            peak.updateAndGet { maxOf(it, running) }
            calls.add(node.id)
            try {
                val delay = delayMs[node.id]
                if (delay != null && delay > 0) {
                    try {
                        Thread.sleep(delay)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return null
                    }
                }
                val values = synchronized(this) {
                    val list = script[node.id] ?: fallback ?: return null
                    val index = cursor.getOrDefault(node.id, 0)
                    cursor[node.id] = index + 1
                    list[minOf(index, list.size - 1)]
                }
                return values
            } finally {
                active.decrementAndGet()
            }
        }

        fun callsFor(id: String): Int = calls.count { it == id }
    }

    private fun node(id: String, city: String, load: Int, name: String = id) =
        ProtonNodeMeta(id = id, name = name, country = "NL", city = city, load = load)

    private fun fullNode(
        id: String,
        city: String,
        load: Int,
        port: Int = 51820,
        host: String = "192.0.2.1",
        publicKey: String = "public-key",
    ) = ProtonNode(
        meta = node(id, city, load),
        state = "",
        domain = "agent.example.invalid",
        host = host,
        port = port,
        publicKey = publicKey,
        label = null,
    )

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
    fun emptyCatalogIsRejectedAsInvalidServerDirectory() {
        val probe = FakeProbe(emptyMap())
        val selector = ProtonServerSelector(probe, FakeClock())
        var reason: String? = null
        try {
            selector.choose(emptyList(), null, "rev-1")
        } catch (failure: ProtonFailure) {
            reason = failure.reason
        }
        assertEquals("invalid_server_directory", reason)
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
    fun medianConfirmationRejectsALuckyFastSample() {
        val probe = FakeProbe(
            mapOf(
                "unstable" to listOf(1L, 200L, 200L),
                "stable" to listOf(30L, 30L, 30L),
            ),
        )
        val catalog = listOf(node("unstable", "A", 0), node("stable", "B", 99))

        assertEquals("stable", ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")?.id)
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

        ProtonServerSelector(probe, FakeClock(), concurrency = 1).choose(catalog, null, "rev-1")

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

        ProtonServerSelector(probe, FakeClock(), concurrency = 1).choose(catalog, null, "rev-1")

        assertEquals(listOf("a1", "b1", "a2"), probe.calls.take(3))
    }

    @Test
    fun failedRepresentativeUsesSameCityBackupAfterOtherCities() {
        val probe = FakeProbe(mapOf("failed" to listOf(null), "backup" to listOf(5L), "not-needed" to listOf(1L)))
        val catalog = listOf(
            node("failed", "A", 1),
            node("backup", "A", 2),
            node("not-needed", "A", 3),
            node("other-city", "B", 1),
        )

        val chosen = ProtonServerSelector(probe, FakeClock(), concurrency = 1).choose(catalog, null, "rev-1")

        assertEquals("backup", chosen?.id)
        val other = probe.calls.indexOf("other-city")
        val backup = probe.calls.indexOf("backup")
        assertTrue("other city must be tried before the city backup", other >= 0 && backup >= 0 && other < backup)
        assertEquals(0, probe.callsFor("not-needed"))
    }

    @Test
    fun cityKeyIgnoresCaseAndWhitespaceAndUsesIdWhenCityIsBlank() {
        // "Tehran" and " tehran  " are one city, so the second entry is only tried after the first fails.
        // The blank-city node groups alone by its id and sorts before named cities.
        val probe = FakeProbe(emptyMap())
        val catalog = listOf(
            node("t1", "Tehran", 1),
            node("t2", " tehran  ", 2),
            node("blank", "   ", 3),
        )

        ProtonServerSelector(probe, FakeClock(), concurrency = 1).choose(catalog, null, "rev-1")

        assertEquals(listOf("blank", "t1", "t2"), probe.calls)
    }

    @Test
    fun smallCatalogueCoversEachCityInsteadOfProbingEveryNode() {
        fun selected(id: String, country: String, state: String, city: String, load: Int) = ProtonNode(
            meta = ProtonNodeMeta(id = id, name = id, country = country, city = city, load = load),
            state = state,
            domain = "agent.example.invalid",
            host = "192.0.2.1",
            port = 51820,
            publicKey = "public-key",
            label = null,
        )
        val probe = FakeProbe(emptyMap(), fallback = listOf(10L))
        val catalog = listOf(
            selected("a", "US", "California", " Los   Angeles ", 5),
            selected("same-city", "US", " california ", "los angeles", 10),
            selected("different-state", "US", "Other", "Los Angeles", 5),
            selected("different-country", "CA", "California", "Los Angeles", 5),
            selected("unknown-1", "US", "", "", 5),
            selected("unknown-2", "US", "", "  ", 5),
        )

        ProtonServerSelector(probe, FakeClock()).chooseNodes(catalog, null, "account-1", "rev-1")

        for (id in listOf("a", "different-state", "different-country", "unknown-1", "unknown-2")) {
            assertEquals(id, 3, probe.callsFor(id))
        }
        assertEquals(0, probe.callsFor("same-city"))
    }

    @Test
    fun everyCityIsCoveredAndParallelismIsBounded() {
        val catalog = (0 until 140).map { node("node-%03d".format(it), "City $it", 0) }
        val delays = catalog.associate { it.id to 20L }
        for ((configured, expected) in listOf(8 to 8, 100 to 16)) {
            val probe = FakeProbe(emptyMap(), fallback = listOf(10L), delayMs = delays)
            val selector = ProtonServerSelector(probe, FakeClock(), concurrency = configured)

            selector.choose(catalog, null, "rev-1")

            assertTrue(catalog.all { probe.callsFor(it.id) > 0 })
            assertEquals(140 + 10, probe.calls.size)
            assertEquals(expected, probe.peak.get())
            assertEquals(0, probe.active.get())
        }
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
        // The sixth and seventh city representatives answer once and are never confirmed.
        assertEquals(1, probe.callsFor("n6"))
        assertEquals(1, probe.callsFor("n7"))
    }

    @Test
    fun unconfirmedSixthCandidateCannotWinAgainstConfirmedMedians() {
        val script = (1..6).associate { "$it" to listOf(it.toLong(), 20L + it, 20L + it) }
        val probe = FakeProbe(script)
        val catalog = (1..6).map { node("$it", "$it", 0) }

        val chosen = ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        assertEquals("1", chosen?.id)
        assertEquals(1, probe.callsFor("6"))
    }

    @Test
    fun timeoutsDoNotBecomeZeroLatencyOrCachedSuccess() {
        val catalog = (0 until 4).map { node("node-$it", "Same", it) }
        val probe = FakeProbe(emptyMap(), fallback = listOf(null, null))
        val selector = ProtonServerSelector(probe, FakeClock())

        for (round in 0 until 2) {
            assertEquals("node-0", selector.choose(catalog, null, "rev-1")?.id)
        }
        assertEquals(
            listOf("node-0", "node-1", "node-2", "node-0", "node-1", "node-2"),
            probe.calls,
        )
    }

    @Test
    fun slowProbeTimesOutAtOneSecondAndNeverBecomesZeroLatency() {
        val probe = FakeProbe(
            mapOf("a" to listOf(10L), "b" to listOf(50L)),
            delayMs = mapOf("a" to 1_500L),
        )
        val catalog = listOf(node("a", "CityA", 0), node("b", "CityB", 1))
        val started = System.nanoTime()

        val chosen = ProtonServerSelector(probe, FakeClock()).choose(catalog, null, "rev-1")

        val elapsedMs = (System.nanoTime() - started) / 1_000_000L
        assertEquals("b", chosen?.id)
        assertEquals(1, probe.callsFor("a"))
        assertTrue("outer probe timeout must cut the hanging probe near one second: $elapsedMs", elapsedMs >= 950L && elapsedMs < 3_000L)
        assertEquals(0, probe.active.get())
    }

    @Test
    fun noResponseFallsBackToFirstInputNodeAndIsNotCached() {
        val probe = FakeProbe(mapOf("late" to listOf(null, 300L), "first" to listOf(null, 10L)))
        val clock = FakeClock()
        val selector = ProtonServerSelector(probe, clock)
        val catalog = listOf(node("late", "C2", 7), node("first", "C1", 1))

        assertEquals("late", selector.choose(catalog, null, "rev-1")?.id)
        val afterFirst = probe.calls.size
        assertEquals("first", selector.choose(catalog, null, "rev-1")?.id)
        assertTrue("the fallback must not be cached", probe.calls.size > afterFirst)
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
    fun winnerExpiresButRecentCityHistoryPrefersAWorkingBackup() {
        val probe = FakeProbe(mapOf("lowest-load" to listOf(null), "working" to listOf(5L)))
        val clock = FakeClock(0L)
        val selector = ProtonServerSelector(probe, clock)
        val catalog = listOf(node("lowest-load", "A", 1), node("working", "A", 2))

        assertEquals("working", selector.choose(catalog, null, "rev-1")?.id)
        assertEquals(4, probe.calls.size)
        assertEquals("working", selector.choose(catalog, null, "rev-1")?.id)
        assertEquals(4, probe.calls.size)

        clock.now = 30_000L
        selector.choose(catalog, null, "rev-1")
        assertEquals(listOf("working", "working", "working"), probe.calls.drop(4).take(3))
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

    @Test
    fun cacheIsInvalidatedByNetworkAccountCatalogueOrEndpointChanges() {
        val probe = FakeProbe(mapOf("node" to listOf(10L)))
        val selector = ProtonServerSelector(probe, FakeClock())
        var nodes = listOf(fullNode("node", "A", 1))
        var account = "account-1"
        var revision = "rev-1"
        for (step in 0..4) {
            when (step) {
                1 -> probe.generationValue = 2L
                2 -> account = "account-2"
                3 -> revision = "rev-2"
                4 -> nodes = listOf(fullNode("node", "A", 1, port = 51821))
            }
            selector.chooseNodes(nodes, null, account, revision)
            assertEquals((step + 1) * 3, probe.calls.size)
        }
    }

    @Test
    fun cancellationJoinsProbesWithoutPublishingPartialResults() {
        val calls: MutableList<String> = Collections.synchronizedList(ArrayList())
        val active = AtomicInteger()
        val probe = object : ProtonProbe {
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                calls.add(node.id)
                active.incrementAndGet()
                try {
                    try {
                        Thread.sleep(500)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                    return null
                } finally {
                    active.decrementAndGet()
                }
            }
        }
        val cancel = ProtonCancel()
        val selector = ProtonServerSelector(probe, FakeClock(), cancel)
        val catalog = (0 until 20).map { node("$it", "$it", 0) }
        var failure: ProtonFailure? = null
        val worker = Thread {
            try {
                selector.choose(catalog, null, "rev-1")
            } catch (e: ProtonFailure) {
                failure = e
            }
        }
        worker.start()
        val deadline = System.nanoTime() + 2_000_000_000L
        while (calls.size < 8 && System.nanoTime() < deadline) Thread.sleep(5)
        cancel.cancel()
        worker.join(5_000)
        assertTrue("worker must finish after cancellation", !worker.isAlive)
        assertEquals("cancelled", failure?.reason)
        assertEquals(0, active.get())
        assertEquals(8, calls.size)
    }

    @Test
    fun generationChangeCancelsScanAndJoinsProbes() {
        val calls: MutableList<String> = Collections.synchronizedList(ArrayList())
        val active = AtomicInteger()
        val generation = java.util.concurrent.atomic.AtomicLong(1L)
        val probe = object : ProtonProbe {
            override fun generation(): Long = generation.get()
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                calls.add(node.id)
                active.incrementAndGet()
                try {
                    try {
                        Thread.sleep(500)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                    }
                    return null
                } finally {
                    active.decrementAndGet()
                }
            }
        }
        val selector = ProtonServerSelector(probe, FakeClock())
        val catalog = (0 until 20).map { node("$it", "$it", 0) }
        var failure: ProtonFailure? = null
        val worker = Thread {
            try {
                selector.choose(catalog, null, "rev-1")
            } catch (e: ProtonFailure) {
                failure = e
            }
        }
        worker.start()
        val deadline = System.nanoTime() + 2_000_000_000L
        while (calls.size < 8 && System.nanoTime() < deadline) Thread.sleep(5)
        generation.set(2L)
        worker.join(5_000)
        assertTrue("worker must finish after underlay change", !worker.isAlive)
        assertEquals("underlay_changed", failure?.reason)
        assertEquals(0, active.get())
        assertEquals(8, calls.size)
    }

    @Test
    fun probeFailurePropagates() {
        val probe = object : ProtonProbe {
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                throw ProtonFailure("api_transport_failed")
            }
        }
        val selector = ProtonServerSelector(probe, FakeClock())
        var reason: String? = null
        try {
            selector.choose(listOf(node("a", "A", 0)), null, "rev-1")
        } catch (failure: ProtonFailure) {
            reason = failure.reason
        }
        assertEquals("api_transport_failed", reason)
    }
}
