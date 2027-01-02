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
        connectionCache: ProtonConnectionCache? = ProtonConnectionCache(
            directoryAt = 900,
            peers = listOf(currentNode),
            directoryComplete = true,
        ),
    ) =
        ProtonRecord(
            version = 5,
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
            connectionCache = connectionCache,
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
        prepare: () -> ProtonRecord = { record },
        rotateCertificateFn: (() -> Unit)? = null,
        refreshMetadataFn: (() -> Unit)? = null,
        selection: ProtonConnectionSelection? = null,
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
        prepare = prepare,
        rotateCertificateFn = rotateCertificateFn,
        refreshMetadataFn = refreshMetadataFn,
        selection = selection,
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
    fun manualUnavailableServerIsExplicitSelectedServerUnavailableWithNoFallback() {
        val probe = FakeProbe()
        val tunnel = FakeTunnel()
        val (result, agent, log) = connect(record(serverId = "missing"), probe = probe, tunnel = tunnel)
        assertEquals("selected_server_unavailable", result.failure)
        assertEquals(ChainStep.SELECTION_PROBE, result.failedStep)
        assertEquals(0, probe.calls)
        assertEquals(0, tunnel.handshakes)
        assertEquals(0, agent.authorizations)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            result.closeOrder,
        )
        assertTrue(log.any { it == "Proton: SELECTION_PROBE failed - selected_server_unavailable" })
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
        val manualRecord = record(serverId = "n2", catalog = catalog).copy(
            connectionCache = ProtonConnectionCache(
                directoryAt = 900,
                peers = listOf(node, node2),
                directoryComplete = true,
            ),
        )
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
        assertEquals("invalid_server_directory", result.failure)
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
                // The old certificate is fetched while the live gate stays up;
                // the gate is closed only after rotation, before the re-dial.
                if (certCalls == 1) assertFalse(built.sequence!!.gate.isOpen) else assertTrue(built.sequence!!.gate.isOpen)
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
            listOf("certificate", "close", "dial", "authorize", "Proton: Connected"),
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
    fun recordDivergenceFailsReauthenticationAndNameChangeIsIgnored() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }

        // A display-name change is not part of the held-record comparison; the
        // watchdog continues and polls the open agent.
        var live = record.copy(name = "renamed", node = node.copy(meta = meta.copy(name = "NL#9")))
        val agent = FakeAgent()
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            expiresAt = { 100_000L },
            liveRecord = { live },
        )
        assertNull(built.connect().failure)
        live = record.copy(name = "renamed", node = node.copy(meta = meta.copy(name = "NL#9")))
        val renamed = built.watchdogTick()
        assertTrue(renamed.connected)
        assertFalse(renamed.reconnect)
        assertNull(renamed.failure)
        assertEquals(1, agent.pollCalls)

        // Any held-record field changed outside the lease (seed, node key,
        // rotation flag) fails explicitly as reauthentication_required.
        for (changed in listOf(
            record.copy(ed25519Seed = b64(ByteArray(32) { 8 })),
            record.copy(tunnelSeed = b64(ByteArray(32) { 5 })),
            record.copy(node = node.copy(publicKey = b64(ByteArray(32) { 6 }))),
            record.copy(rotationPending = true),
        )) {
            var current = record
            val other = FakeAgent()
            val logs = ArrayList<String>()
            val diverged = buildProtonConnect(
                record = record,
                selector = selector,
                nodeFor = lookup,
                agent = other,
                expiresAt = { 100_000L },
                liveRecord = { current },
                log = { line -> logs.add(line) },
            )
            assertNull(diverged.connect().failure)
            current = changed
            val failed = diverged.watchdogTick()
            assertEquals("reauthentication_required", failed.failure)
            assertNull(failed.failedStep)
            assertFalse(failed.reconnect)
            assertEquals(0, other.pollCalls)
            assertFalse(diverged.sequence!!.gate.isOpen)
            assertTrue(logs.contains("Proton: ACCOUNT failed - reauthentication_required"))
        }
    }

    @Test
    fun accountTierChangeOnRenewalOrMetadataRequestsReconnect() {
        val base = record(serverId = "n1").copy(
            certificateChain = "chain",
            expiresAt = 200_000L,
            refreshAt = 2_000L,
        )
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        var now = 1_000L
        val logs = ArrayList<String>()
        val renewal = buildProtonConnect(
            record = base,
            selector = selector,
            nodeFor = lookup,
            agentFor = { LoggingAgent(ArrayList()) },
            expiresAt = { base.expiresAt },
            clock = { now },
            liveRecord = { base },
            log = { line -> logs.add(line) },
            rotateCertificateFn = { throw ProtonFailure("account_tier_changed") },
        )
        assertNull(renewal.connect().failure)
        now = 2_000L
        val renewalTick = renewal.watchdogTick()
        assertTrue(renewalTick.reconnect)
        assertNull(renewalTick.failure)
        assertTrue(logs.contains("Proton: Reconnect"))

        val metadataBase = record(serverId = "n1").copy(
            certificateChain = "chain",
            expiresAt = 200_000L,
            refreshAt = 100_000L,
            connectionCache = ProtonConnectionCache(
                directoryAt = 0,
                peers = listOf(node),
                directoryComplete = false,
            ),
        )
        now = 1_000L
        val metadataLogs = ArrayList<String>()
        val metadata = buildProtonConnect(
            record = metadataBase,
            selector = selector,
            nodeFor = lookup,
            agentFor = { LoggingAgent(ArrayList()) },
            expiresAt = { metadataBase.expiresAt },
            clock = { now },
            liveRecord = { metadataBase },
            log = { line -> metadataLogs.add(line) },
            refreshMetadataFn = { throw ProtonFailure("account_tier_changed") },
        )
        assertNull(metadata.connect().failure)
        now = 2_000L
        val metadataTick = metadata.watchdogTick()
        assertTrue(metadataTick.reconnect)
        assertNull(metadataTick.failure)
        assertTrue(metadataLogs.contains("Proton: Reconnect"))
    }

    @Test
    fun keyChangingRecoveryRequestsReconnectWithoutAuthorizingTheOldTunnel() {
        val base = record(serverId = "n1").copy(tunnelSeed = b64(ByteArray(32) { 11 }))
        val newKey = b64(ByteArray(32) { 12 })
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }

        // Watchdog poll code 86102 replaces the tunnel key: reconnect, no gate reopen.
        var live = base
        val logs = ArrayList<String>()
        val agent = object : ChainAgent {
            var authorizations = 0
            var pollCalls = 0
            override fun ensureCertificate(): Boolean = true
            override fun authorize(): AgentResult {
                authorizations++
                return AgentResult(true)
            }
            override fun close() = Unit
            override fun recover(code: Int): Boolean {
                live = live.copy(tunnelSeed = newKey)
                return true
            }
            override fun isAuthorized(nowSeconds: Long): Boolean = true
            override fun certificateExpiresAt(): Long = 100_000L
            override fun pollStatus(): AgentResult {
                pollCalls++
                return AgentResult(false, code = 86102, reason = "local_agent_rejected")
            }
        }
        val built = buildProtonConnect(
            record = base,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            expiresAt = { 100_000L },
            liveRecord = { live },
            log = { line -> logs.add(line) },
        )
        assertNull(built.connect().failure)
        assertEquals(1, agent.authorizations)
        val tick = built.watchdogTick()
        assertTrue(tick.reconnect)
        assertNull(tick.failure)
        assertFalse(tick.recovered)
        assertEquals(1, agent.authorizations)
        assertTrue(logs.contains("Proton: Reconnect"))
        assertFalse(built.sequence!!.gate.isOpen)

        // Connect-phase code 86102 replaces the key: explicit reconnect result.
        var connectLive = base
        val connectLogs = ArrayList<String>()
        val connectAgent = object : ChainAgent {
            var authorizations = 0
            override fun ensureCertificate(): Boolean = true
            override fun authorize(): AgentResult {
                authorizations++
                if (authorizations == 1) return AgentResult(false, code = 86102, reason = "local_agent_rejected")
                return AgentResult(true)
            }
            override fun close() = Unit
            override fun recover(code: Int): Boolean {
                connectLive = connectLive.copy(tunnelSeed = newKey)
                return true
            }
            override fun isAuthorized(nowSeconds: Long): Boolean = true
            override fun certificateExpiresAt(): Long = 10_000L
            override fun pollStatus(): AgentResult = AgentResult(true)
        }
        val connectBuilt = buildProtonConnect(
            record = base,
            selector = selector,
            nodeFor = lookup,
            agent = connectAgent,
            liveRecord = { connectLive },
            log = { line -> connectLogs.add(line) },
        )
        val result = connectBuilt.connect()
        assertTrue(result.reconnect)
        assertEquals("reconnect", result.failure)
        assertEquals(ChainStep.AGENT_AUTHORIZATION, result.failedStep)
        assertEquals(1, connectAgent.authorizations)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            result.closeOrder,
        )
        assertTrue(connectLogs.contains("Proton: Reconnect"))
    }

    @Test
    fun pinnedSelectionSkipsTheSelectorAndNeverProbes() {
        val selection = ProtonConnectionSelection()
        val account = record().id
        selection.remember(account, null, "n1")
        val probe = object : ProtonProbe {
            var calls = 0
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                calls++
                return if (node.id == "n2") 5L else 50L
            }
        }
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val catalog = listOf(meta, meta2)
        val automatic = record(serverId = null, catalog = catalog).copy(
            connectionCache = ProtonConnectionCache(
                directoryAt = 900,
                peers = listOf(node, node2),
                directoryComplete = true,
            ),
        )
        val lookedUp = ArrayList<String>()
        val built = buildProtonConnect(
            record = automatic,
            selector = selector,
            nodeFor = { candidate ->
                lookedUp.add(candidate.id)
                if (candidate.id == meta.id) node else node2
            },
            selection = selection,
        )
        val result = built.connect()
        assertNull(result.failure)
        assertTrue(result.automatic)
        assertFalse(result.fallbackUsed)
        assertEquals(0, probe.calls)
        assertEquals(listOf("n1"), lookedUp)
        assertEquals("n1", built.connectionNode?.meta?.id)
    }

    @Test
    fun pinnedMissingNodeFailsSelectedServerUnavailableWithoutProbe() {
        val selection = ProtonConnectionSelection()
        val automatic = record(serverId = null, catalog = listOf(meta, meta2))
        selection.remember(automatic.id, null, "n2")
        val probe = ToggleProbe(answers = true)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val built = buildProtonConnect(
            record = automatic,
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == meta.id) node else null },
            selection = selection,
        )
        val result = built.connect()
        assertEquals("selected_server_unavailable", result.failure)
        assertEquals(ChainStep.SELECTION_PROBE, result.failedStep)
        assertEquals(0, probe.calls)
    }

    @Test
    fun automaticSelectionRemembersTheChosenNodeForTheConnection() {
        val selection = ProtonConnectionSelection()
        val probe = ToggleProbe(answers = false)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val catalog = listOf(meta, meta2)
        val automatic = record(serverId = null, catalog = catalog).copy(
            connectionCache = ProtonConnectionCache(
                directoryAt = 900,
                peers = listOf(node, node2),
                directoryComplete = true,
            ),
        )
        val built = buildProtonConnect(
            record = automatic,
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == meta.id) node else node2 },
            selection = selection,
        )
        val result = built.connect()
        assertNull(result.failure)
        assertTrue(result.fallbackUsed)
        assertEquals("n1", selection.selected(automatic.id, null))
        assertNull(selection.selected(automatic.id, "manual"))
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
    fun manualSelectionResolvesThePreparedPeerFromTheFreshCache() {
        val events = ArrayList<String>()
        val stale = record(serverId = "n2", catalog = listOf(meta2))
        var current = stale
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate ->
            current.connectionCache?.peers?.firstOrNull { it.meta.id == candidate.id }
                ?: current.node.takeIf { it.meta.id == candidate.id }
        }
        val fresh = stale.copy(
            serverCatalog = listOf(meta, meta2),
            connectionCache = ProtonConnectionCache(
                directoryAt = 900,
                peers = listOf(node, node2),
                directoryComplete = true,
            ),
        )
        val lookedUp = ArrayList<String>()
        val probe = ToggleProbe(answers = true)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val built = buildProtonConnect(
            record = stale,
            selector = selector,
            nodeFor = { candidate ->
                lookedUp.add(candidate.id)
                lookup(candidate)
            },
            startCarrier = {
                events.add("carrier")
                true
            },
            ensureCertificate = {
                events.add("certificate")
                true
            },
            prepare = {
                events.add("prepare")
                current = fresh
                fresh
            },
        )
        val result = built.connect()
        assertNull(result.failure)
        assertEquals(listOf("n2"), lookedUp)
        assertEquals(0, probe.calls)
        assertEquals(listOf("carrier", "prepare", "certificate"), events.filter { it != "handshake" })
    }

    @Test
    fun automaticSelectionPreparesTheFreshDirectoryBeforeProbingEveryPeer() {
        val events = ArrayList<String>()
        val stale = record(serverId = null, catalog = listOf(meta))
        var current = stale
        val fresh = stale.copy(
            serverCatalog = listOf(meta, meta2),
            connectionCache = ProtonConnectionCache(
                directoryAt = 900,
                peers = listOf(node, node2),
                directoryComplete = true,
            ),
        )
        val probed = LinkedHashSet<String>()
        val probe = object : ProtonProbe {
            override fun roundTripMillis(node: ProtonNodeMeta): Long? {
                if (events.none { it == "probe" }) events.add("probe")
                probed.add(node.id)
                return 5L
            }
        }
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookedUp = ArrayList<String>()
        val built = buildProtonConnect(
            record = stale,
            selector = selector,
            nodeFor = { candidate ->
                lookedUp.add(candidate.id)
                current.connectionCache?.peers?.firstOrNull { it.meta.id == candidate.id }
                    ?: current.node.takeIf { it.meta.id == candidate.id }
            },
            startCarrier = {
                events.add("carrier")
                true
            },
            ensureCertificate = {
                events.add("certificate")
                true
            },
            prepare = {
                events.add("prepare")
                current = fresh
                fresh
            },
        )
        val result = built.connect()
        assertNull(result.failure)
        assertEquals(setOf("n1", "n2"), probed)
        assertEquals(1, lookedUp.size)
        assertTrue(lookedUp[0] in setOf("n1", "n2"))
        assertEquals(listOf("carrier", "prepare", "probe", "certificate"), events.filter { it != "handshake" })
    }

    @Test
    fun prepareFailureIsExplicitAtSelectionProbeAndDisconnectsInOrder() {
        val probe = ToggleProbe(answers = true)
        val selector = ProtonServerSelector(probe, object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val log = ArrayList<String>()
        val built = buildProtonConnect(
            record = record(serverId = null),
            selector = selector,
            nodeFor = { candidate -> if (candidate.id == meta.id) node else null },
            log = { log.add(it) },
            prepare = { throw ProtonFailure("selected_server_unavailable") },
        )
        val result = built.connect()
        assertEquals("selected_server_unavailable", result.failure)
        assertEquals(ChainStep.SELECTION_PROBE, result.failedStep)
        assertEquals(0, probe.calls)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            result.closeOrder,
        )
        assertTrue(log.any { it == "Proton: SELECTION_PROBE failed - selected_server_unavailable" })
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

    @Test
    fun expiredCertificateFailsExplicitlyBeforeRenewal() {
        val record = record(serverId = "n1")
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        var certCalls = 0
        var now = 1_000L
        val agent = FakeAgent()
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        val built = buildProtonConnect(
            record = record,
            selector = selector,
            nodeFor = lookup,
            agent = agent,
            ensureCertificate = {
                certCalls++
                true
            },
            expiresAt = { 10_000L },
            clock = { now },
        )
        assertNull(built.connect().failure)
        assertEquals(1, certCalls)
        now = 10_000L

        val failed = built.watchdogTick()

        assertEquals("credential_expired", failed.failure)
        assertEquals(ChainStep.CERTIFICATE, failed.failedStep)
        assertEquals(1, certCalls)
        assertEquals(0, agent.pollCalls)
        assertFalse(built.sequence!!.gate.isOpen)
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            failed.closeOrder,
        )
    }

    @Test
    fun transientRenewalFailureKeepsConnectionAndRetriesWithBackoff() {
        val base = record(serverId = "n1").copy(
            certificateChain = "chain",
            expiresAt = 200_000L,
            refreshAt = 2_000L,
        )
        var live = base
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        var now = 1_000L
        val rotations = ArrayList<Long>()
        val events = ArrayList<String>()
        var failuresLeft = 2
        val logs = ArrayList<String>()
        val built = buildProtonConnect(
            record = base,
            selector = selector,
            nodeFor = lookup,
            agentFor = {
                events.add("dial")
                LoggingAgent(events)
            },
            expiresAt = { live.expiresAt },
            clock = { now },
            liveRecord = { live },
            log = { line -> logs.add(line) },
            rotateCertificateFn = {
                rotations.add(now)
                if (failuresLeft > 0) {
                    failuresLeft--
                    throw ProtonFailure("api_timeout", httpStatus = 503)
                }
                live = live.copy(certificateChain = "chain2", expiresAt = 300_000L, refreshAt = 100_000L)
            },
        )
        assertNull(built.connect().failure)
        assertTrue(rotations.isEmpty())
        events.clear()

        now = 2_000L
        val kept = built.watchdogTick()
        assertNull(kept.failure)
        assertTrue(kept.connected)
        assertFalse(kept.renewed)
        assertTrue(built.sequence!!.gate.isOpen)
        assertEquals(listOf(2_000L), rotations)
        assertTrue(events.isEmpty())
        assertTrue(logs.contains("Proton: certificate refresh failed - api_timeout; keeping existing certificate"))

        now = 2_029L
        val waiting = built.watchdogTick()
        assertNull(waiting.failure)
        assertEquals(listOf(2_000L), rotations)

        now = 2_030L
        val second = built.watchdogTick()
        assertNull(second.failure)
        assertEquals(listOf(2_000L, 2_030L), rotations)
        assertTrue(events.isEmpty())

        now = 2_089L
        val secondWaiting = built.watchdogTick()
        assertNull(secondWaiting.failure)
        assertEquals(2, rotations.size)

        now = 2_090L
        val third = built.watchdogTick()
        assertNull(third.failure)
        assertTrue(third.renewed)
        assertTrue(third.connected)
        assertEquals(listOf(2_000L, 2_030L, 2_090L), rotations)
        assertTrue(built.sequence!!.gate.isOpen)
        assertEquals(listOf("close", "dial", "authorize"), events)
        assertTrue(logs.contains("Proton: Connected"))
    }

    @Test
    fun metadataRefreshRunsWhenCacheStaleAndBacksOffOnTransientFailure() {
        val base = record(serverId = "n1").copy(
            certificateChain = "chain",
            expiresAt = 200_000L,
            refreshAt = 100_000L,
            connectionCache = ProtonConnectionCache(
                directoryAt = 0,
                peers = listOf(node),
                directoryComplete = false,
            ),
        )
        val selector = ProtonServerSelector(ToggleProbe(answers = true), object : ProtonClock {
            override fun nowMillis(): Long = 1_000L
        })
        val lookup: (ProtonNodeMeta) -> ProtonNode? = { candidate -> if (candidate.id == meta.id) node else null }
        var now = 1_000L
        val refreshes = ArrayList<Long>()
        var failuresLeft = 1
        val built = buildProtonConnect(
            record = base,
            selector = selector,
            nodeFor = lookup,
            agentFor = { LoggingAgent(ArrayList()) },
            expiresAt = { base.expiresAt },
            clock = { now },
            liveRecord = { base },
            refreshMetadataFn = {
                refreshes.add(now)
                if (failuresLeft > 0) {
                    failuresLeft--
                    throw ProtonFailure("api_timeout")
                }
            },
        )
        assertNull(built.connect().failure)

        now = 2_000L
        val first = built.watchdogTick()
        assertNull(first.failure)
        assertTrue(first.connected)
        assertEquals(listOf(2_000L), refreshes)

        now = 2_029L
        val waiting = built.watchdogTick()
        assertNull(waiting.failure)
        assertEquals(1, refreshes.size)

        now = 2_030L
        val second = built.watchdogTick()
        assertNull(second.failure)
        assertEquals(listOf(2_000L, 2_030L), refreshes)
        assertTrue(built.sequence!!.gate.isOpen)
    }
}
