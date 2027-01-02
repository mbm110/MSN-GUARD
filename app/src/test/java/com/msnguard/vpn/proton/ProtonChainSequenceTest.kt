package com.msnguard.vpn.proton

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonChainSequenceTest {

    private class FakeCarrier(
        var startOk: Boolean = true,
        var selection: SelectionResult = SelectionResult(available = true, fallbackUsed = false),
        var endpoint: ProtonResolvedEndpoint? = ProtonResolvedEndpoint("9.9.9.9", 51820, "node.example.com"),
        var healthy: Boolean = true,
    ) : ChainCarrier {
        var started = 0
        var stopped = 0
        override fun start(): Boolean { started++; return startOk }
        override fun probeSelection(automatic: Boolean): SelectionResult = selection
        override fun endpoint(): ProtonResolvedEndpoint? = endpoint
        override fun isHealthy(): Boolean = healthy
        override fun stop() { stopped++ }
    }

    private class FakeAgent(
        var certificateOk: Boolean = true,
        var results: MutableList<AgentResult> = mutableListOf(AgentResult(authorized = true)),
        var recoverOk: Boolean = true,
        var authorizedNow: Boolean = true,
        var expiresAt: Long = 10_000,
    ) : ChainAgent {
        var closed = 0
        var recovered = mutableListOf<Int>()
        override fun ensureCertificate(): Boolean = certificateOk
        override fun authorize(): AgentResult = if (results.isEmpty()) AgentResult(false) else results.removeAt(0)
        override fun close() { closed++ }
        override fun recover(code: Int): Boolean { recovered.add(code); return recoverOk }
        override fun isAuthorized(nowSeconds: Long): Boolean = authorizedNow
        override fun certificateExpiresAt(): Long = expiresAt
    }

    private class FakeTunnel(var handshakes: MutableList<Boolean> = mutableListOf(true)) : ChainTunnel {
        var rebuilt = 0
        var closed = 0
        override fun handshake(): Boolean = if (handshakes.isEmpty()) false else handshakes.removeAt(0)
        override fun rebuild() { rebuilt++ }
        override fun close() { closed++ }
    }

    private var now = 1_000L

    private fun sequence(
        carrier: FakeCarrier = FakeCarrier(),
        agent: FakeAgent = FakeAgent(),
        tunnel: FakeTunnel = FakeTunnel(),
        automatic: Boolean = false,
    ) = ProtonChainSequence(carrier, agent, tunnel, automatic) { now }

    private fun reasonOf(block: () -> Unit): String =
        try { block(); "none" } catch (e: ProtonFailure) { e.reason }

    private fun upToHandshake(seq: ProtonChainSequence) {
        seq.advance(); seq.advance(); seq.advance(); seq.advance()
        seq.advance()
    }

    private fun upToAgent(seq: ProtonChainSequence) {
        upToHandshake(seq)
        seq.advance()
    }

    @Test
    fun stepsRunInThePinnedOrder() {
        val seq = sequence()
        seq.acceptPlatform()
        val seen = mutableListOf<ChainStep>()
        repeat(7) { seen.add(seq.advance()) }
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
            seen,
        )
    }

    @Test
    fun carrierFailureIsExplicit() {
        val seq = sequence(carrier = FakeCarrier(startOk = false))
        assertEquals("carrier_unavailable", reasonOf { seq.advance() })
        assertEquals(ChainStep.CARRIER, seq.step)
    }

    @Test
    fun manualNodeUnavailableIsExplicit() {
        val seq = sequence(carrier = FakeCarrier(selection = SelectionResult(false, false)))
        seq.advance()
        assertEquals("selected_server_unavailable", reasonOf { seq.advance() })
        assertEquals(ChainStep.SELECTION_PROBE, seq.step)
    }

    @Test
    fun automaticWithNoNodeIsExplicit() {
        val seq = sequence(carrier = FakeCarrier(selection = SelectionResult(false, false)), automatic = true)
        seq.advance()
        assertEquals("no_free_wireguard_nodes", reasonOf { seq.advance() })
    }

    @Test
    fun fallbackNodeIsUsedButNeverCached() {
        val seq = sequence(carrier = FakeCarrier(selection = SelectionResult(true, true)), automatic = true)
        seq.advance(); seq.advance()
        assertTrue(seq.fallbackUsed)
        assertFalse(seq.cachesFallback)
    }

    @Test
    fun missingEndpointIsExplicit() {
        val seq = sequence(carrier = FakeCarrier(endpoint = null))
        seq.advance(); seq.advance()
        assertEquals("endpoint_unavailable", reasonOf { seq.advance() })
    }

    @Test
    fun certificateFailureIsExplicit() {
        val seq = sequence(agent = FakeAgent(certificateOk = false))
        seq.advance(); seq.advance(); seq.advance()
        assertEquals("certificate_unavailable", reasonOf { seq.advance() })
    }

    @Test
    fun handshakeExpiresAt35SecondsThenRebuildsOnce() {
        val tunnel = FakeTunnel(mutableListOf(false, false, true))
        val seq = sequence(tunnel = tunnel)
        upToHandshake(seq)
        assertEquals(ChainStep.TUNNEL_HANDSHAKE, seq.step)
        now += 35L
        seq.advance()
        assertEquals(1, tunnel.rebuilt)
        seq.advance()
        assertEquals(ChainStep.AGENT_AUTHORIZATION, seq.step)
    }

    @Test
    fun rebuildWaitIsOneSecondOnlyWhenNotConnected() {
        assertEquals(1L, ChainLimits.HANDSHAKE_REBUILD_DELAY_SECONDS)
        val seq = sequence()
        assertEquals(0L, seq.rebuildDelaySeconds(connected = true))
        assertEquals(1L, seq.rebuildDelaySeconds(connected = false))
    }

    @Test
    fun silentNodeCapsArePinned() {
        assertEquals(10L, ChainLimits.FIRST_REPLY_TIMEOUT_SECONDS)
        assertEquals(15L, ChainLimits.NODE_TIMEOUT_SECONDS)
        assertEquals(35L, ChainLimits.CANDIDATE_CAP_SECONDS)
        assertEquals(35L, ChainLimits.HANDSHAKE_TIMEOUT_SECONDS)
    }

    @Test
    fun handshakePastConnectDeadlineIsExplicit() {
        val tunnel = FakeTunnel(mutableListOf(false))
        val seq = sequence(tunnel = tunnel)
        upToHandshake(seq)
        now += 181L
        assertEquals("handshake_timeout", reasonOf { seq.advance() })
    }

    @Test
    fun connectDeadlineIs180SecondsForAManualNode() {
        val seq = sequence()
        seq.advance()
        assertEquals(1_000L + 180L, seq.connectDeadline())
    }

    @Test
    fun chainedAutomaticDeadlineAdds180Seconds() {
        val seq = sequence(automatic = true)
        seq.advance()
        assertEquals(1_000L + 360L, seq.connectDeadline())
    }

    @Test
    fun connectTimeoutIsExplicit() {
        val seq = sequence()
        seq.advance(); seq.advance()
        now += 181L
        assertEquals("connect_timeout", reasonOf { seq.advance() })
    }

    @Test
    fun rejectedAgentWithoutRecoveryCodeIsExplicit() {
        val agent = FakeAgent(results = mutableListOf(AgentResult(false, 86103)))
        val seq = sequence(agent = agent)
        upToHandshake(seq)
        assertEquals("local_agent_rejected", reasonOf { seq.advance() })
        assertTrue(agent.recovered.isEmpty())
    }

    @Test
    fun recoveryCodesGetExactlyOneRecovery() {
        for (code in listOf(86101, 86102, 86105)) {
            val agent = FakeAgent(results = mutableListOf(AgentResult(false, code), AgentResult(true)))
            val seq = sequence(agent = agent)
            upToHandshake(seq)
            seq.advance()
            assertEquals(listOf(code), agent.recovered)
            assertEquals(1, agent.closed)
            seq.advance()
            assertEquals(ChainStep.GATE_OPEN, seq.step)
        }
    }

    @Test
    fun secondRecoveryIsRefused() {
        val agent = FakeAgent(results = mutableListOf(AgentResult(false, 86101), AgentResult(false, 86101)))
        val seq = sequence(agent = agent)
        upToHandshake(seq)
        seq.advance()
        assertEquals("local_agent_rejected", reasonOf { seq.advance() })
        assertEquals(listOf(86101), agent.recovered)
    }

    @Test
    fun failedRecoveryIsExplicit() {
        val agent = FakeAgent(results = mutableListOf(AgentResult(false, 86102)), recoverOk = false)
        val seq = sequence(agent = agent)
        upToHandshake(seq)
        assertEquals("local_agent_rejected", reasonOf { seq.advance() })
    }

    @Test
    fun gateNeedsAllFourLocks() {
        assertTrue(ChainGate(true, true, true, true).isOpen)
        assertTrue(ChainGate(true, true, true, true).packetsAllowed)
        assertFalse(ChainGate(false, true, true, true).isOpen)
        assertFalse(ChainGate(true, false, true, true).isOpen)
        assertFalse(ChainGate(true, true, false, true).isOpen)
        assertFalse(ChainGate(true, true, true, false).isOpen)
    }

    @Test
    fun aClosedGateDropsBothDirections() {
        val gate = ChainGate(true, true, false, true)
        assertFalse(gate.packetsAllowed)
        assertFalse(gate.uploadsAllowed)
        assertFalse(gate.downloadsAllowed)
        assertEquals("local_agent_rejected", gate.blockedReason)
    }

    @Test
    fun gateStaysClosedWithoutPlatformAdmission() {
        val seq = sequence()
        upToAgent(seq)
        assertEquals("platform_not_accepted", reasonOf { seq.advance() })
    }

    @Test
    fun agentDropClosesTheGateAtGateOpen() {
        val seq = sequence(agent = FakeAgent(authorizedNow = false))
        upToAgent(seq)
        seq.acceptPlatform()
        assertEquals("local_agent_rejected", reasonOf { seq.advance() })
    }

    @Test
    fun carrierUnhealthyClosesTheGate() {
        val seq = sequence(carrier = FakeCarrier(healthy = false))
        upToAgent(seq)
        seq.acceptPlatform()
        assertEquals("carrier_unhealthy", reasonOf { seq.advance() })
    }

    @Test
    fun expiredCertificateClosesTheGate() {
        val seq = sequence(agent = FakeAgent(expiresAt = 1_000L))
        upToAgent(seq)
        seq.acceptPlatform()
        assertEquals("certificate_expired", reasonOf { seq.advance() })
    }

    @Test
    fun platformAdmissionOpensTheGate() {
        val seq = sequence()
        upToAgent(seq)
        seq.acceptPlatform()
        assertEquals(ChainStep.GATE_OPEN, seq.advance())
        assertTrue(seq.gate.isOpen)
    }

    @Test
    fun renewalClosesThenReopensTheGate() {
        val agent = FakeAgent(expiresAt = 20_000L)
        val seq = sequence(agent = agent)
        upToAgent(seq)
        seq.acceptPlatform()
        seq.advance()
        assertTrue(seq.gate.isOpen)
        agent.authorizedNow = false
        seq.deauthorize()
        assertFalse(seq.gate.isOpen)
        assertFalse(seq.gate.packetsAllowed)
        agent.authorizedNow = true
        agent.expiresAt = 30_000L
        seq.reauthorize()
        assertTrue(seq.gate.isOpen)
    }

    @Test
    fun disconnectClosesGateThenAgentTunnelCarrier() {
        val carrier = FakeCarrier()
        val agent = FakeAgent()
        val tunnel = FakeTunnel()
        val seq = sequence(carrier, agent, tunnel)
        upToAgent(seq)
        seq.acceptPlatform()
        seq.advance()
        val order = seq.disconnect()
        assertEquals(
            listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER),
            order,
        )
        assertFalse(seq.gate.isOpen)
        assertEquals(1, agent.closed)
        assertEquals(1, tunnel.closed)
        assertEquals(1, carrier.stopped)
        assertEquals(ChainStep.CLOSED, seq.step)
    }
}
