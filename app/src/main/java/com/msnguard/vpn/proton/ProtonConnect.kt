package com.msnguard.vpn.proton

import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/**
 * Wiring of the existing Proton chain pieces for one page-two connect.
 *
 * The account state, certificate, selection, endpoint, inner tunnel and local
 * agent are injected, so this class owns only the step order and the explicit
 * failure report. [ProtonChainSequence] remains the order, gate and disconnect
 * authority; no numbers, retries or fallbacks are added here.
 */
class ProtonConnect(
    private val record: ProtonRecord,
    private val selector: ProtonServerSelector,
    private val nodeFor: (ProtonNodeMeta) -> ProtonNode?,
    private val startCarrier: () -> Boolean,
    private val carrierFailureReason: () -> String? = { null },
    private val carrierHealthy: () -> Boolean,
    private val stopCarrier: () -> Unit,
    private val ensureCertificateFn: () -> Boolean,
    private val expiresAtFn: () -> Long,
    private val tunnelFor: (ProtonInnerWireGuard.Params, ProtonResolvedEndpoint) -> ChainTunnel,
    private val agentFor: (ProtonResolvedEndpoint) -> ChainAgent,
    private val clock: () -> Long,
    private val log: (String) -> Unit,
    private val liveRecord: () -> ProtonRecord = { record },
    private val device: ChainDevice? = null,
    private val cancel: ProtonCancel? = null,
) {
    var sequence: ProtonChainSequence? = null
        private set

    private var selectedMeta: ProtonNodeMeta? = null
    private var selectedNode: ProtonNode? = null
    private var resolvedEndpoint: ProtonResolvedEndpoint? = null
    private var currentTunnel: ChainTunnel? = null
    private var currentAgent: ChainAgent? = null
    private var closeOrder: List<ChainCloseStep> = emptyList()
    private var connectedIdentity: String? = null
    private var agentRecoveries = 0

    private val carrier = object : ChainCarrier {
        override fun start(): Boolean {
            val started = startCarrier()
            if (!started) {
                val reason = carrierFailureReason()
                if (!reason.isNullOrBlank()) throw ProtonFailure(reason)
            }
            return started
        }

        override fun probeSelection(automatic: Boolean): SelectionResult {
            val manual = record.selectedServer()
            if (!automatic && manual == null) return SelectionResult(false, false)
            // Both modes use the selector. Its manual branch returns the node
            // as-is without probing or overriding it; automatic runs the probe.
            val meta = selector.choose(record.serverCatalog, manual, record.catalogRevision)
            // A chosen node missing from the saved catalog is an explicit
            // error; automatic selection is never substituted for it.
            if (manual != null && meta == null) throw ProtonFailure("node_unavailable")
            selectedMeta = meta ?: return SelectionResult(false, false)
            val fallback = automatic && manual == null && selector.fallbackUsed
            return SelectionResult(true, fallback)
        }

        override fun endpoint(): ProtonResolvedEndpoint? {
            val meta = selectedMeta ?: return null
            val node = nodeFor(meta) ?: return null
            selectedNode = node
            val physical = JSONObject()
                .put("EntryIP", node.host)
                .put("Domain", node.domain)
            val ports = JSONArray().put(node.port)
            val clientConfig = JSONObject()
                .put("DefaultPorts", JSONObject().put("WireGuard", JSONObject().put("UDP", ports)))
            val resolved = try {
                ProtonEndpoint.resolve(physical, clientConfig)
            } catch (_: ProtonFailure) {
                return null
            }
            resolvedEndpoint = resolved
            return resolved
        }

        override fun isHealthy(): Boolean = carrierHealthy()

        override fun stop() = stopCarrier()
    }

    private val agent = object : ChainAgent {
        override fun ensureCertificate(): Boolean = ensureCertificateFn()

        override fun authorize(): AgentResult {
            val endpoint = resolvedEndpoint ?: return AgentResult(false, reason = "endpoint_unavailable")
            val active = currentAgent ?: agentFor(endpoint).also { currentAgent = it }
            return active.authorize()
        }

        override fun close() {
            currentAgent?.close()
            currentAgent = null
        }

        override fun recover(code: Int): Boolean {
            if (code !in ChainLimits.RECOVERY_CODES) return false
            if (agentRecoveries >= ChainLimits.AGENT_RECOVERY_ATTEMPTS) return false
            val endpoint = resolvedEndpoint ?: return false
            // The sequence closes the agent before calling recover; rebuild the
            // agent over the existing endpoint so recovery can re-dial and reopen.
            val active = currentAgent ?: agentFor(endpoint).also { currentAgent = it }
            agentRecoveries++
            return active.recover(code)
        }

        override fun isAuthorized(nowSeconds: Long): Boolean =
            currentAgent?.isAuthorized(nowSeconds) ?: false

        override fun certificateExpiresAt(): Long = expiresAtFn()

        override fun pollStatus(): AgentResult =
            currentAgent?.pollStatus() ?: AgentResult(false, reason = ProtonAgentSession.REASON_CLOSED)
    }

    private val tunnel = object : ChainTunnel {
        override fun handshake(): Boolean {
            val endpoint = resolvedEndpoint ?: return false
            val active = currentTunnel ?: run {
                val node = selectedNode ?: return false
                val effective = if (node.meta.id == record.node.meta.id) record else record.copy(node = node)
                val params = ProtonInnerWireGuard.build(effective, endpoint)
                tunnelFor(params, endpoint).also { currentTunnel = it }
            }
            return active.handshake()
        }

        override fun rebuild() {
            currentTunnel?.rebuild()
        }

        override fun close() {
            currentTunnel?.close()
            currentTunnel = null
        }
    }

    /**
     * Runs one connect sequence to DONE or to an explicit failed step.
     * A failure tears the partial chain down in [ProtonChainSequence] order.
     */
    fun connect(onStep: (ChainStep) -> Unit = {}): ProtonConnectResult {
        val accountFailure = accountFailure()
        if (accountFailure != null) {
            log("Proton: account failed - $accountFailure")
            return ProtonConnectResult(failure = accountFailure, failedStep = null)
        }
        val automatic = record.selectedServer() == null
        connectedIdentity = null
        agentRecoveries = 0
        val seq = ProtonChainSequence(carrier, agent, tunnel, automatic, device, clock)
        sequence = seq
        val steps = ArrayList<ChainStep>()
        var failedStep: ChainStep? = null
        var failure: String? = null
        try {
            while (seq.step != ChainStep.DONE && seq.step != ChainStep.CLOSED) {
                cancel?.throwIfCancelled()
                val before = seq.step
                if (before == ChainStep.GATE_OPEN) seq.acceptPlatform()
                val done = seq.advance()
                steps.add(done)
                onStep(done)
                if (done == ChainStep.TUNNEL_HANDSHAKE && seq.step == ChainStep.TUNNEL_HANDSHAKE) {
                    val waitSeconds = seq.rebuildDelaySeconds(connected = false)
                    if (waitSeconds > 0) Thread.sleep(TimeUnit.SECONDS.toMillis(waitSeconds))
                }
            }
        } catch (e: ProtonFailure) {
            failedStep = seq.step
            failure = e.reason
            log("Proton: ${failedStep.name} failed - $failure")
            closeOrder = disconnect()
        } catch (_: InterruptedException) {
            failedStep = seq.step
            failure = "cancelled"
            Thread.currentThread().interrupt()
            log("Proton: ${failedStep.name} failed - $failure")
            closeOrder = disconnect()
        } catch (_: Exception) {
            failedStep = seq.step
            failure = "failed"
            log("Proton: ${failedStep.name} failed - $failure")
            closeOrder = disconnect()
        }
        if (failure == null && seq.step == ChainStep.DONE) {
            connectedIdentity = identityOf(record, selectedNode ?: record.node)
        }
        return ProtonConnectResult(
            failure = failure,
            failedStep = failedStep,
            steps = steps,
            gate = seq.gate,
            closeOrder = closeOrder,
            automatic = automatic,
            fallbackUsed = seq.fallbackUsed,
        )
    }

    /**
     * Renews the certificate on the connected chain.
     * Order: gate closed, old agent socket closed, certificate refreshed, new
     * agent dialed and opened, gate reopened, then Connected is logged.
     */
    private fun renewCertificate(): ProtonWatchResult {
        val seq = sequence ?: return failWatch(ChainStep.AGENT_AUTHORIZATION, "local_agent_closed")
        seq.deauthorize()
        agent.close()
        if (!ensureCertificateFn()) {
            return failWatch(ChainStep.CERTIFICATE, "certificate_unavailable")
        }
        val auth = agent.authorize()
        if (!auth.authorized) {
            val code = auth.code
            if (code != null && code in ChainLimits.RECOVERY_CODES) return recoverAfterGateClosed(code)
            return failWatch(ChainStep.AGENT_AUTHORIZATION, auth.reason ?: "local_agent_rejected")
        }
        seq.reauthorize()
        if (!seq.gate.isOpen) {
            return failWatch(ChainStep.GATE_OPEN, seq.gate.blockedReason ?: "local_agent_rejected")
        }
        log("Proton: Connected")
        return ProtonWatchResult(connected = true, renewed = true)
    }

    /** One recovery after the gate is already closed by renewal or poll. */
    private fun recoverAfterGateClosed(code: Int): ProtonWatchResult {
        val seq = sequence ?: return failWatch(ChainStep.AGENT_AUTHORIZATION, "local_agent_closed")
        if (!agent.recover(code)) {
            return failWatch(ChainStep.AGENT_AUTHORIZATION, "local_agent_rejected")
        }
        seq.reauthorize()
        if (!seq.gate.isOpen) {
            return failWatch(ChainStep.GATE_OPEN, seq.gate.blockedReason ?: "local_agent_rejected")
        }
        log("Proton: Connected")
        return ProtonWatchResult(connected = true, recovered = true)
    }

    /**
     * One watchdog turn on the connected chain. A key or name change asks for
     * Reconnect, a due certificate renews, else the open agent is polled.
     * Every failure is explicit and never falls back.
     */
    fun watchdogTick(): ProtonWatchResult {
        val seq = sequence
        if (seq == null || seq.step != ChainStep.DONE || !seq.gate.isOpen) {
            return failWatch(ChainStep.GATE_OPEN, "local_agent_closed")
        }
        val live = try {
            liveRecord()
        } catch (e: ProtonFailure) {
            return failWatch(null, e.reason)
        } catch (_: Exception) {
            return failWatch(null, "invalid_record")
        }
        val identity = connectedIdentity
        if (identity == null || identityOf(live) != identity) {
            log("Proton: Reconnect")
            return ProtonWatchResult(reconnect = true)
        }
        if (expiresAtFn() - clock() <= ProtonCertificate.REFRESH_LEAD) {
            return renewCertificate()
        }
        val poll = agent.pollStatus()
        if (poll.authorized) {
            if (!seq.gate.isOpen) seq.reauthorize()
            if (!seq.gate.isOpen) {
                return failWatch(ChainStep.GATE_OPEN, seq.gate.blockedReason ?: "local_agent_rejected")
            }
            return ProtonWatchResult(connected = true)
        }
        val code = poll.code
        if (code != null && code in ChainLimits.RECOVERY_CODES) {
            seq.deauthorize()
            return recoverAfterGateClosed(code)
        }
        return failWatch(ChainStep.AGENT_AUTHORIZATION, poll.reason ?: "local_agent_rejected")
    }

    private fun failWatch(step: ChainStep?, reason: String): ProtonWatchResult {
        val name = step?.name ?: "ACCOUNT"
        log("Proton: $name failed - $reason")
        closeOrder = disconnect()
        return ProtonWatchResult(failure = reason, failedStep = step, closeOrder = closeOrder)
    }

    private fun identityOf(rec: ProtonRecord, node: ProtonNode = rec.node): String =
        listOf(rec.ed25519Seed, rec.name, node.publicKey, node.meta.name, node.label.orEmpty()).joinToString("|")

    /** Closes the chain in the sequence's fixed order and returns that order. */
    fun disconnect(): List<ChainCloseStep> {
        val seq = sequence ?: return closeOrder
        val order = seq.disconnect()
        closeOrder = order
        log("Proton: disconnect " + order.joinToString(" -> ") { it.name })
        return order
    }

    private fun accountFailure(): String? {
        return try {
            when {
                record.rotationPending -> "reauthentication_required"
                record.identity != "guest" && record.identity != "login" -> "invalid_record"
                !record.session.isUsable() -> "reauthentication_required"
                else -> {
                    record.validate()
                    null
                }
            }
        } catch (e: ProtonFailure) {
            e.reason
        } catch (_: Exception) {
            "invalid_record"
        }
    }
}

data class ProtonConnectResult(
    val failure: String? = null,
    val failedStep: ChainStep? = null,
    val steps: List<ChainStep> = emptyList(),
    val gate: ChainGate? = null,
    val closeOrder: List<ChainCloseStep> = emptyList(),
    val automatic: Boolean = false,
    val fallbackUsed: Boolean = false,
)

data class ProtonWatchResult(
    val connected: Boolean = false,
    val renewed: Boolean = false,
    val recovered: Boolean = false,
    val reconnect: Boolean = false,
    val failure: String? = null,
    val failedStep: ChainStep? = null,
    val closeOrder: List<ChainCloseStep> = emptyList(),
)
