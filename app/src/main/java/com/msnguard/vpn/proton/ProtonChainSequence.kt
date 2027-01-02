package com.msnguard.vpn.proton

/**
 * Pure connect sequence and gate machine for Proton over the existing WARP carrier.
 *
 * Order, numbers and gate rules copied from the reference:
 * startup retries and readiness, carrier/underlay health, platform admission,
 * agent authorization and certificate expiry, the inner handshake expiry and
 * the restart wait, and the connect budget that adds a second window when the
 * node is chosen automatically while chaining.
 *
 * No socket is opened here. The carrier, agent and tunnel are injected; the
 * wiring chunk supplies them, the carrier side being WarpExitManager.isRunning
 * (WarpExitManager.kt:34) and WarpExitManager.start (WarpExitManager.kt:218).
 */
enum class ChainStep {
    CARRIER,
    SELECTION_PROBE,
    ENDPOINT,
    CERTIFICATE,
    TUNNEL_HANDSHAKE,
    AGENT_AUTHORIZATION,
    GATE_OPEN,
    WHOLE_PHONE,
    DONE,
    CLOSED,
}

/** Disconnect order: the gate closes before anything it protects is torn down. */
enum class ChainCloseStep { GATE, AGENT, TUNNEL, CARRIER }

object ChainLimits {
    /** An unfinished inner handshake is abandoned after this long. */
    const val HANDSHAKE_TIMEOUT_SECONDS = 35L

    /** Restart wait before retrying an inner handshake, only while not connected. */
    const val HANDSHAKE_REBUILD_DELAY_SECONDS = 1L

    /** Base connect budget: the underlay floor for a manually chosen node. */
    const val CARRIER_BUDGET_SECONDS = 180L

    /** Extra window added when the node is selected automatically while chaining. */
    const val CHAIN_BUDGET_SECONDS = 180L

    /** How long a node may stay completely silent before another attempt gets the budget. */
    const val FIRST_REPLY_TIMEOUT_SECONDS = 10L

    /** Budget of one node attempt inside a country round. */
    const val NODE_TIMEOUT_SECONDS = 15L

    /** Upper bound of one candidate's share of the remaining budget. */
    const val CANDIDATE_CAP_SECONDS = 35L

    /** One agent read/write budget. */
    const val IO_BUDGET_SECONDS = 10L

    /** Agent status poll cadence. */
    const val STATUS_INTERVAL_SECONDS = 30L

    /** First retry delay after a failed certificate renewal. */
    const val RENEWAL_RETRY_SECONDS = 30L

    /** First retry delay after a failed metadata refresh. */
    const val METADATA_RETRY_SECONDS = 30L

    /** Upper bound of the renewal and metadata retry backoff. */
    const val RETRY_MAX_SECONDS = 300L

    /** Window granted to re-authorize after a connection drops, including renewal. */
    const val AUTHORIZATION_DEADLINE_SECONDS = 35L

    const val MAX_FRAME_BYTES = 32768

    /** Agent codes that earn exactly one credential recovery. */
    val RECOVERY_CODES = setOf(86101, 86102, 86105)

    /** One recovery in total, shared by the TLS-alert and protocol-code paths. */
    const val AGENT_RECOVERY_ATTEMPTS = 1
}

/** Selection outcome of the probe step. */
data class SelectionResult(val available: Boolean, val fallbackUsed: Boolean)

/** Agent authorization outcome; a null code means no agent code was reported. */
data class AgentResult(val authorized: Boolean, val code: Int? = null, val reason: String? = null)

/** Result of one gate evaluation. A missing lock drops both directions. */
data class ChainGate(
    val carrierHealthy: Boolean,
    val platformAccepted: Boolean,
    val agentAuthorized: Boolean,
    val certificateUnexpired: Boolean,
) {
    val isOpen: Boolean
        get() = carrierHealthy && platformAccepted && agentAuthorized && certificateUnexpired

    val packetsAllowed: Boolean get() = isOpen
    val uploadsAllowed: Boolean get() = isOpen
    val downloadsAllowed: Boolean get() = isOpen

    /** The reason for the first missing lock, in gate evaluation order. */
    val blockedReason: String?
        get() = when {
            !carrierHealthy -> "carrier_unhealthy"
            !platformAccepted -> "platform_not_accepted"
            !agentAuthorized -> "local_agent_rejected"
            !certificateUnexpired -> "certificate_expired"
            else -> null
        }

    companion object {
        val CLOSED = ChainGate(false, false, false, false)
    }
}

interface ChainCarrier {
    fun start(): Boolean
    fun probeSelection(automatic: Boolean): SelectionResult
    fun endpoint(): ProtonResolvedEndpoint?
    fun isHealthy(): Boolean
    fun stop()
}

interface ChainAgent {
    fun ensureCertificate(): Boolean
    fun authorize(): AgentResult
    fun close()

    /** One credential recovery for the given agent code; false when it did not help. */
    fun recover(code: Int): Boolean
    fun isAuthorized(nowSeconds: Long): Boolean
    fun certificateExpiresAt(): Long

    /** Status poll on the open agent socket; never opens a new socket. */
    fun pollStatus(): AgentResult = AgentResult(false, reason = "local_agent_closed")
}

interface ChainTunnel {
    fun handshake(): Boolean
    fun rebuild()
    fun close()
}

/** Whole-phone TUN ownership after the gate opens. Reference establishes it last. */
interface ChainDevice {
    fun start(): Boolean
    fun stop()
}

/**
 * One connect sequence. Each [advance] runs the current step and either moves
 * on or fails with an explicit reason; there is no silent fallback.
 */
class ProtonChainSequence(
    private val carrier: ChainCarrier,
    private val agent: ChainAgent,
    private val tunnel: ChainTunnel,
    private val automatic: Boolean,
    private val device: ChainDevice? = null,
    private val clock: () -> Long,
) {
    var step: ChainStep = ChainStep.CARRIER
        private set

    var gate: ChainGate = ChainGate.CLOSED
        private set

    var fallbackUsed: Boolean = false
        private set

    /** A node picked as an automatic fallback is used now and never stored. */
    val cachesFallback: Boolean get() = false

    private var startedAt: Long? = null
    private var platformAccepted = false
    private var handshakeDeadline = 0L
    private var recoveries = 0

    fun connectDeadline(): Long {
        val base = startedAt ?: return 0L
        val budget = ChainLimits.CARRIER_BUDGET_SECONDS +
            if (automatic) ChainLimits.CHAIN_BUDGET_SECONDS else 0L
        return base + budget
    }

    fun rebuildDelaySeconds(connected: Boolean): Long =
        if (connected) 0L else ChainLimits.HANDSHAKE_REBUILD_DELAY_SECONDS

    /** Platform acknowledgement of the configured network. */
    fun acceptPlatform() {
        platformAccepted = true
        gate = gateNow()
    }

    /** Certificate renewal begins: the agent lock drops and the gate closes. */
    fun deauthorize() {
        gate = gateNow(agentAuthorized = false)
    }

    /** Renewal finished and the agent authorized again. */
    fun reauthorize() {
        gate = gateNow()
    }

    private fun gateNow(agentAuthorized: Boolean = agent.isAuthorized(clock())) = ChainGate(
        carrierHealthy = carrier.isHealthy(),
        platformAccepted = platformAccepted,
        agentAuthorized = agentAuthorized,
        certificateUnexpired = agent.certificateExpiresAt() > clock(),
    )

    private fun checkDeadline(reason: String) {
        val deadline = connectDeadline()
        if (deadline != 0L && clock() >= deadline) throw ProtonFailure(reason)
    }

    fun advance(): ChainStep {
        val current = step
        when (step) {
            ChainStep.CARRIER -> {
                startedAt = clock()
                if (!carrier.start()) throw ProtonFailure("carrier_unavailable")
                step = ChainStep.SELECTION_PROBE
            }
            ChainStep.SELECTION_PROBE -> {
                checkDeadline("connect_timeout")
                val result = carrier.probeSelection(automatic)
                if (!result.available) {
                    throw ProtonFailure(if (automatic) "no_free_wireguard_nodes" else "selected_server_unavailable")
                }
                fallbackUsed = result.fallbackUsed
                step = ChainStep.ENDPOINT
            }
            ChainStep.ENDPOINT -> {
                checkDeadline("connect_timeout")
                if (carrier.endpoint() == null) throw ProtonFailure("endpoint_unavailable")
                step = ChainStep.CERTIFICATE
            }
            ChainStep.CERTIFICATE -> {
                checkDeadline("connect_timeout")
                if (!agent.ensureCertificate()) throw ProtonFailure("certificate_unavailable")
                handshakeDeadline = clock() + ChainLimits.HANDSHAKE_TIMEOUT_SECONDS
                step = ChainStep.TUNNEL_HANDSHAKE
            }
            ChainStep.TUNNEL_HANDSHAKE -> {
                if (clock() >= connectDeadline()) throw ProtonFailure("handshake_timeout")
                if (tunnel.handshake()) {
                    step = ChainStep.AGENT_AUTHORIZATION
                } else if (clock() >= handshakeDeadline) {
                    tunnel.rebuild()
                    handshakeDeadline = clock() + ChainLimits.HANDSHAKE_TIMEOUT_SECONDS
                }
            }
            ChainStep.AGENT_AUTHORIZATION -> {
                checkDeadline("connect_timeout")
                val result = agent.authorize()
                if (result.authorized) {
                    step = ChainStep.GATE_OPEN
                } else {
                    val code = result.code
                    if (code != null && ChainLimits.RECOVERY_CODES.contains(code) &&
                        recoveries < ChainLimits.AGENT_RECOVERY_ATTEMPTS
                    ) {
                        recoveries++
                        agent.close()
                        if (!agent.recover(code)) throw ProtonFailure("local_agent_rejected")
                    } else {
                        throw ProtonFailure(result.reason ?: "local_agent_rejected")
                    }
                }
            }
            ChainStep.GATE_OPEN -> {
                checkDeadline("connect_timeout")
                val current = gateNow()
                gate = current
                if (!current.isOpen) throw ProtonFailure(current.blockedReason ?: "local_agent_rejected")
                step = if (device != null) ChainStep.WHOLE_PHONE else ChainStep.DONE
            }
            ChainStep.WHOLE_PHONE -> {
                checkDeadline("connect_timeout")
                if (device == null || !device.start()) throw ProtonFailure("device_tunnel_failed")
                step = ChainStep.DONE
            }
            ChainStep.DONE, ChainStep.CLOSED -> Unit
        }
        return current
    }

    /** Tears the chain down in the reference order and reports that order. */
    fun disconnect(): List<ChainCloseStep> {
        gate = ChainGate.CLOSED
        platformAccepted = false
        device?.stop()
        agent.close()
        tunnel.close()
        carrier.stop()
        step = ChainStep.CLOSED
        return listOf(ChainCloseStep.GATE, ChainCloseStep.AGENT, ChainCloseStep.TUNNEL, ChainCloseStep.CARRIER)
    }
}
