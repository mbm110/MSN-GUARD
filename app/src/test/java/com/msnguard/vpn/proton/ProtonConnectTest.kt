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

    private fun record(serverId: String? = null, identity: String = "login", rotationPending: Boolean = false) =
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
            node = node,
            serverId = serverId,
            serverCatalog = listOf(meta),
            retiredSessions = emptyList(),
            catalogRevision = "22222222-2222-2222-2222-222222222222",
            rotationPending = rotationPending,
            permissionsAt = 0,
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
        override fun ensureCertificate(): Boolean {
            certificate++
            return true
        }
        override fun authorize(): AgentResult {
            authorizations++
            return AgentResult(authorized = true)
        }
        override fun close() {
            closed++
        }
        override fun recover(code: Int): Boolean = false
        override fun isAuthorized(nowSeconds: Long): Boolean = true
        override fun certificateExpiresAt(): Long = 10_000L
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
