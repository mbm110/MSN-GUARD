package com.msnguard.vpn.proton

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonConnectTest {
    private val b64 = { bytes: ByteArray -> Base64.getEncoder().encodeToString(bytes) }
    private val meta = ProtonNodeMeta(id = "n1", name = "NL#1", country = "NL", city = "Amsterdam", load = 10)
    private val node = ProtonNode(
        meta = meta,
        state = "Enabled",
        domain = "node.example.com",
        host = "9.9.9.9",
        port = 51820,
        publicKey = b64(ByteArray(32) { 9 }),
        label = null,
    )
    private val meta2 = ProtonNodeMeta(id = "n2", name = "NL#2", country = "NL", city = "Rotterdam", load = 20)
    private val node2 = ProtonNode(
        meta = meta2,
        state = "Enabled",
        domain = "node2.example.com",
        host = "8.8.8.8",
        port = 51820,
        publicKey = b64(ByteArray(32) { 8 }),
        label = null,
    )

    private fun record(
        serverId: String? = null,
        identity: String = "login",
        rotationPending: Boolean = false,
        catalog: List<ProtonNodeMeta> = listOf(meta),
        currentNode: ProtonNode = node,
    ) =
        ProtonRecord(
            version = 2,
            id = "11111111-1111-1111-1111-111111111111",
            revision = 1,
            name = "profile",
            identity = identity,
            apiIdentity = ProtonIdentity("appver", "agent", "en"),
            session = ProtonSession("uid-1", "access-1", "refresh-1", "user-1"),
            ed25519Seed = b64(ByteArray(32) { 7 }),
            maxTier = 2,
            node = currentNode,
            serverId = serverId,
            serverCatalog = catalog,
            retiredSessions = emptyList(),
            catalogRevision = "22222222-2222-2222-2222-222222222222",
            rotationPending = rotationPending,
            permissionsAt = 0,
        )

    private class ToggleProbe(var answers: Boolean) : ProtonProbe {
        var calls = 0
        override fun roundTripMillis(node: ProtonNodeMeta): Long? {
            calls++
            return if (answers) 5L else null
        }
    }

    private fun buildProtonConnect(
        record: ProtonRecord,
        selector: ProtonServerSelector,
        nodeFor: (ProtonNodeMeta) -> ProtonNode?,
        tunnel: ChainTunnel = FakeTunnel(),
        agent: ChainAgent = FakeAgent(),
        agentFor: (ProtonResolvedEndpoint) -> ChainAgent = { agent },
        startCarrier: () -> Boolean = { true },
        ensureCertificate: () -> Boolean = { true },
        expiresAt: () -> Long = { 10_000L },
        clock: () -> Long = { 1_000L },
        liveRecord: () -> ProtonRecord = { record },
        log: (String) -> Unit = {},
    ): ProtonConnect = ProtonConnect(
        record = record,
        selector = selector,
        nodeFor = nodeFor,
        startCarrier = startCarrier,
        carrierHealthy = { true },
        stopCarrier = {},
        ensureCertificateFn = ensureCertificate,
        expiresAtFn = expiresAt,
        tunnelFor = { _, _ -> tunnel },
        agentFor = agentFor,
        clock = clock,
        log = log,
        liveRecord = liveRecord,
    )

    private class FakeProbe : ProtonProbe {
        var calls = 0
        override fun roundTripMillis(node: ProtonNodeMeta): Long? {
            calls++
            return 5L
        }
    }

    private class FakeTunnel : ChainTunnel {
        var handshakes = 0
        var closed = 0
        override fun handshake(): Boolean {
            handshakes++
            return true
        }
        override fun rebuild() = Unit
        override fun close() {
            closed++
        }
    }

    private class FakeAgent : ChainAgent {
        var certificate = 0
        var authorizations = 0
        var closed = 0
        var pollCalls = 0
        var pollResult: AgentResult = AgentResult(authorized = true)
        val authorizeResults = ArrayList<AgentResult>()
        val recoverCalls = ArrayList<Int>()
        var recoverResult = true
        override fun ensureCertificate(): Boolean {
            certificate++
            return true
        }
        override fun authorize(): AgentResult {
            authorizations++
            if (authorizeResults.isNotEmpty()) return authorizeResults.removeAt(0)
            return AgentResult(authorized = true)
        }
        override fun close() {
            closed++
        }
        override fun recover(code: Int): Boolean {
            recoverCalls.add(code)
            return recoverResult
        }
        override fun isAuthorized(nowSeconds: Long): Boolean = true
        override fun certificateExpiresAt(): Long = 10_000L
        override fun pollStatus(): AgentResult {
            pollCalls++
            return pollResult
        }
    }

    private class LoggingAgent(private val events: MutableList<String>) : ChainAgent {
        override fun ensureCertificate(): Boolean = true
        override fun authorize(): AgentResult {
            events.add("authorize")
            return AgentResult(authorized = true)
        }
        override fun close() {
            events.add("close")
        }
        override fun recover(code: Int): Boolean = false
        override fun isAuthorized(nowSeconds: Long): Boolean = true
        override fun certificateExpiresAt(): Long = 100_000L
        override fun pollStatus(): AgentResult = AgentResult(authorized = true)
    }

    private fun connect(
        record: ProtonRecord = record(),
        probe: ProtonProbe = FakeProbe(),
        tunnel: FakeTunnel = FakeTunnel(),
        agent: FakeAgent = FakeAgent(),
        certificateOk: Boolean = true,
        log: MutableList<String> = ArrayList(),
    ): Triple<ProtonConnectResult, FakeAgent, MutableList<String>> {
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        var started = 0
        var stopped = 0
        var healthy = true
        val built = ProtonConnect(
            record = record,
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == node.meta.id) node else null },
            startCarrier = {
                started++
                true
            },
            carrierHealthy = { healthy },
            stopCarrier = {
                stopped++
                healthy = false
            },
            ensureCertificateFn = { certificateOk },
            expiresAtFn = { 10_000L },
            tunnelFor = { _, _ -> tunnel },
            agentFor = { agent },
            clock = { 1_000L },
            log = { line -> log.add(line) },
        )
        val result = built.connect()
        return Triple(result, agent, log)
    }

    @Test
    fun connectRunsEveryStepInSequenceOrderAndOpensTheGate() {
        val tunnel = FakeTunnel()
        val agent = FakeAgent()
        val (result, _, log) = connect(record(serverId = "n1"), tunnel = tunnel, agent = agent)
        assertNull(result.failure)
        assertEquals(
            listOf(
                ChainStep.CARRIER,
                ChainStep.SELECTION_PROBE,
                ChainStep.ENDPOINT,
                ChainStep.CERTIFICATE,
                ChainStep.TUNNEL_HANDSHAKE,
                ChainStep.AGENT_AUTHORIZATION,
                ChainStep.GATE_OPEN,
            ),
            result.steps,
        )
        assertTrue(result.gate?.isOpen == true)
        assertEquals(1, tunnel.handshakes)
        assertEquals(1, agent.authorizations)
        assertTrue(result.closeOrder.isEmpty())
        assertTrue(log.isEmpty())
    }

    @Test
    fun manualUnavailableServerIsExplicitNodeUnavailableWithNoFallback() {
        val probe = FakeProbe()
        val tunnel = FakeTunnel()
        val (result, agent, log) = connect(record(serverId = "missing"), probe = probe, tunnel = tunnel)
        assertEquals("node_unavailable", result.failure)
        assertEquals(ChainStep.SELECTION_PROBE, result.failedStep)
        assertEquals(0, probe.calls)
        assertEquals(0, tunnel.handshakes)
        assertEquals(0, agent.authorizations)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            result.closeOrder,
        )
        assertTrue(log.any { it == "Proton: SELECTION_PROBE failed - node_unavailable" })
    }

    @Test
    fun automaticSelectionUsesTheSelectorAndRunsTheSameSteps() {
        val probe = FakeProbe()
        val (result, _, _) = connect(record(serverId = null), probe = probe)
        assertNull(result.failure)
        assertTrue(result.automatic)
        assertTrue(probe.calls > 0)
        assertTrue(result.steps.contains(ChainStep.SELECTION_PROBE))
        assertTrue(result.steps.contains(ChainStep.GATE_OPEN))
    }

    @Test
    fun certificateFailureIsExplicitAndDisconnectsInOrder() {
        val tunnel = FakeTunnel()
        val agent = FakeAgent()
        val (result, _, log) = connect(record(serverId = "n1"), tunnel = tunnel, agent = agent, certificateOk = false)
        assertEquals("certificate_unavailable", result.failure)
        assertEquals(ChainStep.CERTIFICATE, result.failedStep)
        assertEquals(0, tunnel.handshakes)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            result.closeOrder,
        )
        assertTrue(log.any { it == "Proton: CERTIFICATE failed - certificate_unavailable" })
        assertTrue(log.any { it == "Proton: disconnect GATE -> AGENT -> TUNNEL -> CARRIER" })
    }

    @Test
    fun guestAccountIsAcceptedAndPendingRotationIsExplicit() {
        val (guest, _, _) = connect(record(serverId = "n1", identity = "guest"))
        assertNull(guest.failure)

        val probe = FakeProbe()
        val (pending, _, log) = connect(record(serverId = "n1", rotationPending = true), probe = probe)
        assertEquals("reauthentication_required", pending.failure)
        assertNull(pending.failedStep)
        assertEquals(0, probe.calls)
        assertTrue(log.any { it == "Proton: account failed - reauthentication_required" })
    }

    @Test
    fun automaticSelectionProbesInsideTheSequenceBetweenCarrierAndCertificate() {
        val events = ArrayList<String>()
        var probed = false
        val probe = object : ProtonProbe {
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                if (!probed) {
                    probed = true
                    events.add("probe")
                }
                return 5L
            }
        }
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val tunnel = object : ChainTunnel {
            override fun handshake(): Boolean {
                events.add("handshake")
                return true
            }
            override fun rebuild() = Unit
            override fun close() = Unit
        }
        val built = buildProtonConnect(
            record = record(serverId = null),
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == meta.id) node else null },
            tunnel = tunnel,
            startCarrier = {
                events.add("carrier")
                true
            },
            ensureCertificate = {
                events.add("certificate")
                true
            },
        )
        val result = built.connect()
        assertNull(result.failure)
        assertFalse(result.fallbackUsed)
        assertEquals(listOf("carrier", "probe", "certificate", "handshake"), events)
    }

    @Test
    fun automaticNoResponseFallbackIsUsedButNotCachedInTheConnectPath() {
        val probe = ToggleProbe(answers = false)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val catalog = listOf(meta, meta2)
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate ->
            when (candidate.id) {
                meta.id -> node
                meta2.id -> node2
                else -> null
            }
        }
        val automaticRecord = record(serverId = null, catalog = catalog)
        val first = buildProtonConnect(automaticRecord, selector, lookup).connect()
        assertNull(first.failure)
        assertTrue(first.automatic)
        assertTrue(first.fallbackUsed)
        val callsAfterFirst = probe.calls
        assertTrue(callsAfterFirst > 0)

        probe.answers = true
        val second = buildProtonConnect(automaticRecord, selector, lookup).connect()
        assertNull(second.failure)
        assertFalse(second.fallbackUsed)
        assertTrue(probe.calls > callsAfterFirst)
    }

    @Test
    fun manualSelectionIsNeverProbedOrOverriddenEvenWithWarmAutomaticCache() {
        val probe = ToggleProbe(answers = true)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val catalog = listOf(meta, meta2)
        val automatic = selector.choose(catalog, null, "22222222-2222-2222-2222-222222222222")
        assertEquals("n1", automatic?.id)
        val callsBefore = probe.calls
        val lookedUp = ArrayList<String>()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate ->
            lookedUp.add(candidate.id)
            when (candidate.id) {
                meta.id -> node
                meta2.id -> node2
                else -> null
            }
        }
        val manualRecord = record(serverId = "n2", catalog = catalog)
        val result = buildProtonConnect(manualRecord, selector, lookup).connect()
        assertNull(result.failure)
        assertFalse(result.automatic)
        assertEquals(callsBefore, probe.calls)
        assertEquals(listOf("n2"), lookedUp)
    }

    @Test
    fun automaticWithEmptyCatalogFailsExplicitlyWithoutFallback() {
        val probe = ToggleProbe(answers = false)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val built = buildProtonConnect(
            record = record(serverId = null, catalog = emptyList()),
            selector = selector,
            nodeFor = { null },
        )
        val result = built.connect()
        assertEquals("no_free_wireguard_nodes", result.failure)
        assertEquals(ChainStep.SELECTION_PROBE, result.failedStep)
        assertEquals(0, probe.calls)
    }

    @Test
    fun certificateRenewalClosesRedialsReopensGateAndLogsConnected() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val events = ArrayList<String>()
        var now = 1_000L
        var expires = 10_000L
        var certCalls = 0
        lateinit var built: ProtonConnect
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agentFor = {
                assertFalse(built.sequence!!.gate.isOpen)
                events.add("dial")
                LoggingAgent(events)
            },
            ensureCertificate = {
                certCalls++
                events.add("certificate")
                assertFalse(built.sequence!!.gate.isOpen)
                if (certCalls > 1) expires = 20_000L
                true
            },
            expiresAt = { expires },
            clock = { now },
            log = { line -> events.add(line) },
        )
        val connected = built.connect()
        assertNull(connected.failure)
        assertEquals(1, certCalls)
        events.clear()
        now = 9_900L

        val tick = built.watchdogTick()

        assertNull(tick.failure)
        assertTrue(tick.renewed)
        assertTrue(tick.connected)
        assertTrue(built.sequence!!.gate.isOpen)
        assertEquals(2, certCalls)
        assertEquals(
            listOf("close", "certificate", "dial", "authorize", "Proton: Connected"),
            events,
        )
    }

    @Test
    fun statusPollUsesTheOpenAgentAndReportsExplicitFailureWithoutRetry() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val agent = FakeAgent()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            expiresAt = { 100_000L },
        )
        assertNull(built.connect().failure)

        agent.pollResult = AgentResult(authorized = true)
        val healthy = built.watchdogTick()
        assertNull(healthy.failure)
        assertTrue(healthy.connected)
        assertEquals(1, agent.pollCalls)
        assertTrue(built.sequence!!.gate.isOpen)

        agent.pollResult = AgentResult(false, reason = "local_agent_io")
        val failed = built.watchdogTick()
        assertEquals("local_agent_io", failed.failure)
        assertEquals(ChainStep.AGENT_AUTHORIZATION, failed.failedStep)
        assertEquals(2, agent.pollCalls)
        assertFalse(built.sequence!!.gate.isOpen)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            failed.closeOrder,
        )
    }

    @Test
    fun keyOrNameChangeRequestsReconnectWithoutPollingTheAgent() {
        val record = record(serverId = "n1")
        var live = record
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val agent = FakeAgent()
        val logs = ArrayList<String>()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            expiresAt = { 100_000L },
            liveRecord = { live },
            log = { line -> logs.add(line) },
        )
        assertNull(built.connect().failure)

        live = record.copy(name = "renamed")
        val renamed = built.watchdogTick()
        assertTrue(renamed.reconnect)
        assertNull(renamed.failure)
        assertTrue(logs.contains("Proton: Reconnect"))

        live = record.copy(ed25519Seed = b64(ByteArray(32) { 8 }))
        val rekeyed = built.watchdogTick()
        assertTrue(rekeyed.reconnect)

        live = record.copy(node = node.copy(publicKey = b64(ByteArray(32) { 6 })))
        val nodeKeyChanged = built.watchdogTick()
        assertTrue(nodeKeyChanged.reconnect)

        live = record.copy(node = node.copy(meta = meta.copy(name = "NL#9")))
        val nodeNameChanged = built.watchdogTick()
        assertTrue(nodeNameChanged.reconnect)
        assertEquals(0, agent.pollCalls)
    }

    @Test
    fun connectPhaseCertificateCodeRecoversAfterTheSequenceClosesTheAgent() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val agent = FakeAgent()
        agent.authorizeResults.add(AgentResult(false, code = 86101, reason = "local_agent_rejected"))
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        var dials = 0
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            agentFor = {
                dials++
                agent
            },
        )
        val result = built.connect()
        assertNull(result.failure)
        assertEquals(listOf(86101), agent.recoverCalls)
        assertEquals(2, dials)
        assertTrue(result.gate?.isOpen == true)
    }

    @Test
    fun certificatePollCodeGetsOneRecoveryThenFailsExplicitly() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val agent = FakeAgent()
        val logs = ArrayList<String>()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            expiresAt = { 100_000L },
            log = { line -> logs.add(line) },
        )
        assertNull(built.connect().failure)

        agent.pollResult = AgentResult(false, code = 86101, reason = "local_agent_rejected")
        val first = built.watchdogTick()
        assertNull(first.failure)
        assertTrue(first.recovered)
        assertTrue(first.connected)
        assertEquals(listOf(86101), agent.recoverCalls)
        assertTrue(built.sequence!!.gate.isOpen)
        assertTrue(logs.contains("Proton: Connected"))

        agent.pollResult = AgentResult(false, code = 86102, reason = "local_agent_rejected")
        val second = built.watchdogTick()
        assertEquals("local_agent_rejected", second.failure)
        assertEquals(listOf(86101), agent.recoverCalls)
        assertFalse(built.sequence!!.gate.isOpen)
    }

    @Test
    fun renewalCertificateFailureIsExplicitAndDisconnectsInOrder() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        var now = 1_000L
        var certCalls = 0
        val agent = FakeAgent()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            ensureCertificate = {
                certCalls++
                certCalls == 1
            },
            expiresAt = { 10_000L },
            clock = { now },
        )
        assertNull(built.connect().failure)
        now = 9_900L

        val failed = built.watchdogTick()

        assertEquals("certificate_unavailable", failed.failure)
        assertEquals(ChainStep.CERTIFICATE, failed.failedStep)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            failed.closeOrder,
        )
        assertFalse(built.sequence!!.gate.isOpen)
    }

    @Test
    fun disconnectUsesTheSequenceOrder() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(FakeProbe(), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val log = ArrayList<String>()
        val built = ProtonConnect(
            record = record,
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == meta.id) node else null },
            startCarrier = { true },
            carrierHealthy = { true },
            stopCarrier = {},
            ensureCertificateFn = { true },
            expiresAtFn = { 10_000L },
            tunnelFor = { _, _ -> FakeTunnel() },
            agentFor = { FakeAgent() },
            clock = { 1_000L },
            log = { log.add(it) },
        )
        val result = built.connect()
        assertNotNull(result.gate)
        val order = built.disconnect()
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            order,
        )
        assertTrue(log.any { it == "Proton: disconnect GATE -> AGENT -> TUNNEL -> CARRIER" })
        assertFalse(built.sequence!!.gate.isOpen)
    }
}
