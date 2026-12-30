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
    private val carrierHealthy: () -> Boolean,
    private val stopCarrier: () -> Unit,
    private val ensureCertificateFn: () -> Boolean,
    private val expiresAtFn: () -> Long,
    private val tunnelFor: (ProtonInnerWireGuard.Params, ProtonResolvedEndpoint) -> ChainTunnel,
    private val agentFor: (ProtonResolvedEndpoint) -> ChainAgent,
    private val clock: () -> Long,
    private val log: (String) -> Unit,
) {
    var sequence: ProtonChainSequence? = null
        private set

    private var selectedMeta: ProtonNodeMeta? = null
    private var selectedNode: ProtonNode? = null
    private var resolvedEndpoint: ProtonResolvedEndpoint? = null
    private var currentTunnel: ChainTunnel? = null
    private var currentAgent: ChainAgent? = null
    private var closeOrder: List<ChainCloseStep> = emptyList()

    private val carrier = object : ChainCarrier {
        override fun start(): Boolean = startCarrier()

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

        override fun recover(code: Int): Boolean = currentAgent?.recover(code) ?: false

        override fun isAuthorized(nowSeconds: Long): Boolean =
            currentAgent?.isAuthorized(nowSeconds) ?: false

        override fun certificateExpiresAt(): Long = expiresAtFn()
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
        val seq = ProtonChainSequence(carrier, agent, tunnel, automatic, clock)
        sequence = seq
        val steps = ArrayList<ChainStep>()
        var failedStep: ChainStep? = null
        var failure: String? = null
        try {
            while (seq.step != ChainStep.DONE && seq.step != ChainStep.CLOSED) {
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
