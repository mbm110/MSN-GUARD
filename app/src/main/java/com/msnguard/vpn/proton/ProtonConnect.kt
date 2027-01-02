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
    private var record: ProtonRecord,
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
    private val prepare: () -> ProtonRecord = { record },
    private val rotateCertificateFn: (() -> Unit)? = null,
    private val refreshMetadataFn: (() -> Unit)? = null,
    private val selection: ProtonConnectionSelection? = null,
) {
    var sequence: ProtonChainSequence? = null
        private set

    /** Node chosen for this connection (manual, pinned or probed); null before selection. */
    val connectionNode: ProtonNode? get() = selectedNode

    private var selectedMeta: ProtonNodeMeta? = null
    private var selectedNode: ProtonNode? = null
    private var resolvedEndpoint: ProtonResolvedEndpoint? = null
    private var currentTunnel: ChainTunnel? = null
    private var currentAgent: ChainAgent? = null
    private var closeOrder: List<ChainCloseStep> = emptyList()
    private var keyRecovered = false
    private var agentRecoveries = 0
    private var renewalRetryAt: Long? = null
    private var renewalRetryDelay = ChainLimits.RENEWAL_RETRY_SECONDS
    private var metadataRetryAt = 0L
    private var metadataRetryDelay = ChainLimits.METADATA_RETRY_SECONDS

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
            record = prepare()
            val manual = record.selectedServer()
            if (!automatic && manual == null) return SelectionResult(false, false)
            // A manual choice or a connection-pinned node is resolved from the
            // prepared directory without probing or overriding it. Only an
            // automatic choice without a pin runs the selector.
            val pinned = selection?.selected(record.id, manual)
            val selected = manual ?: pinned
            if (selected != null) {
                val meta = record.connectionCache?.peers?.firstOrNull { it.meta.id == selected }?.meta
                    ?: throw ProtonFailure("selected_server_unavailable")
                selection?.remember(record.id, manual, meta.id)
                selectedMeta = meta
                return SelectionResult(true, false)
            }
            val meta = selector.choose(record.serverCatalog, null, record.catalogRevision)
                ?: return SelectionResult(false, false)
            selection?.remember(record.id, manual, meta.id)
            selectedMeta = meta
            return SelectionResult(true, selector.fallbackUsed)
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
        override fun ensureCertificate(): Boolean {
            val ok = ensureCertificateFn()
            if (ok) record = reloadRecord(record)
            return ok
        }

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
            val beforeKey = credentialKey(record)
            agentRecoveries++
            val recovered = active.recover(code)
            val live = reloadRecord(record)
            record = live
            // A recovery that replaced the tunnel key cannot continue on the
            // old inner tunnel; the caller reconnects with the new key.
            if (recovered && credentialKey(live) != beforeKey) {
                keyRecovered = true
                throw ProtonFailure("reconnect")
            }
            return recovered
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
        keyRecovered = false
        agentRecoveries = 0
        renewalRetryAt = null
        renewalRetryDelay = ChainLimits.RENEWAL_RETRY_SECONDS
        metadataRetryAt = 0L
        metadataRetryDelay = ChainLimits.METADATA_RETRY_SECONDS
        val seq = ProtonChainSequence(carrier, agent, tunnel, automatic, device, clock)
        sequence = seq
        val steps = ArrayList<ChainStep>()
        var failedStep: ChainStep? = null
        var failure: String? = null
        var reconnect = false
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
            if (keyRecovered) {
                reconnect = true
                log("Proton: Reconnect")
            } else {
                log("Proton: ${failedStep.name} failed - $failure")
            }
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
        return ProtonConnectResult(
            failure = failure,
            failedStep = failedStep,
            steps = steps,
            gate = seq.gate,
            closeOrder = closeOrder,
            automatic = automatic,
            fallbackUsed = seq.fallbackUsed,
            reconnect = reconnect,
        )
    }

    /**
     * Renews the certificate on the connected chain. The old agent and gate
     * stay up while the certificate is fetched. A transient failure keeps the
     * old certificate and only schedules the retry backoff. After a successful
     * rotation: gate closed, old agent socket closed, new agent dialed and
     * opened, gate reopened, then Connected is logged.
     */
    private fun renewCertificate(): ProtonWatchResult {
        val seq = sequence ?: return failWatch(ChainStep.AGENT_AUTHORIZATION, "local_agent_closed")
        val before = reloadRecord()
        var rotated = false
        try {
            val rotate = rotateCertificateFn
            rotated = if (rotate != null) {
                rotate()
                true
            } else {
                ensureCertificateFn()
            }
        } catch (e: ProtonFailure) {
            record = reloadRecord(record)
            if (e.reason == "account_tier_changed") return reconnectWatch()
            if (canKeepOldCertificate(e)) return keepOldCertificate(e)
            return failWatch(ChainStep.CERTIFICATE, e.reason)
        }
        if (!rotated) {
            record = reloadRecord(record)
            return failWatch(ChainStep.CERTIFICATE, "certificate_unavailable")
        }
        val after = reloadRecord(before)
        record = after
        if (credentialKey(before) != credentialKey(after) ||
            credentialDomain(before) != credentialDomain(after)
        ) {
            return failWatch(ChainStep.CERTIFICATE, "credential_expired")
        }
        renewalRetryAt = null
        renewalRetryDelay = ChainLimits.RENEWAL_RETRY_SECONDS
        seq.deauthorize()
        agent.close()
        val auth = agent.authorize()
        if (!auth.authorized) {
            val code = auth.code
            if (code != null && code in ChainLimits.RECOVERY_CODES) {
                return recoverAfterGateClosed(code)
            }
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
        val recovered = try {
            agent.recover(code)
        } catch (e: ProtonFailure) {
            if (keyRecovered) return reconnectWatch()
            return failWatch(ChainStep.AGENT_AUTHORIZATION, e.reason)
        }
        if (keyRecovered) return reconnectWatch()
        if (!recovered) {
            return failWatch(ChainStep.AGENT_AUTHORIZATION, "local_agent_rejected")
        }
        seq.reauthorize()
        if (!seq.gate.isOpen) {
            return failWatch(ChainStep.GATE_OPEN, seq.gate.blockedReason ?: "local_agent_rejected")
        }
        log("Proton: Connected")
        return ProtonWatchResult(connected = true, recovered = true)
    }

    /** A transient renewal failure may keep the old certificate while it is unexpired. */
    private fun canKeepOldCertificate(error: ProtonFailure): Boolean {
        val live = try {
            liveRecord()
        } catch (_: Exception) {
            return false
        }
        return ProtonWorkflow.transient(error) && !live.rotationPending &&
            live.expiresAt > clock()
    }

    /** Keeps the live connection untouched and schedules the retry backoff. */
    private fun keepOldCertificate(error: ProtonFailure): ProtonWatchResult {
        val now = clock()
        renewalRetryAt = now + renewalRetryDelay
        renewalRetryDelay = minOf(renewalRetryDelay * 2, ChainLimits.RETRY_MAX_SECONDS)
        log("Proton: certificate refresh failed - ${error.reason}; keeping existing certificate")
        return ProtonWatchResult(connected = true)
    }

    /**
     * One watchdog turn on the connected chain. A record changed outside the
     * lease fails as reauthentication_required, an expired certificate fails,
     * a due renewal rotates first with the transient retry backoff, due
     * metadata refreshes with its own backoff (a tier change reconnects once),
     * else the open agent is polled. Every failure is explicit.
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
        if (live.rotationPending || !ProtonWorkflow.unchanged(record, live)) {
            return failWatch(null, "reauthentication_required")
        }
        val now = clock()
        val expires = expiresAtFn()
        if (now >= expires) {
            return failWatch(ChainStep.CERTIFICATE, "credential_expired")
        }
        val refreshDue = if (live.refreshAt > 0) {
            now >= live.refreshAt
        } else {
            expires - now <= ProtonCertificate.REFRESH_LEAD
        }
        val retryDue = renewalRetryAt?.let { now >= it } ?: true
        if (refreshDue && retryDue) {
            return renewCertificate()
        }
        if (now < live.refreshAt && now >= metadataRetryAt) {
            val cache = live.connectionCache
            val stale = cache == null || cache.permissionsRefreshDue(now) ||
                cache.directoryRefreshDue(now) || cache.configRefreshDue(now)
            if (stale && refreshMetadataFn != null) {
                try {
                    refreshMetadataFn.invoke()
                    record = reloadRecord(record)
                    metadataRetryDelay = ChainLimits.METADATA_RETRY_SECONDS
                } catch (e: ProtonFailure) {
                    record = reloadRecord(record)
                    if (e.reason == "account_tier_changed") return reconnectWatch()
                    if (ProtonWorkflow.transient(e) || e.reason == "session_busy") {
                        metadataRetryAt = now + metadataRetryDelay
                        metadataRetryDelay = minOf(metadataRetryDelay * 2, ChainLimits.RETRY_MAX_SECONDS)
                    } else {
                        return failWatch(null, e.reason)
                    }
                }
            }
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

    /** Reconnect request from a live key-changing recovery or a tier change. */
    private fun reconnectWatch(): ProtonWatchResult {
        log("Proton: Reconnect")
        return ProtonWatchResult(reconnect = true)
    }

    /** Latest persisted record, falling back to the held snapshot. */
    private fun reloadRecord(fallback: ProtonRecord = record): ProtonRecord =
        try {
            liveRecord()
        } catch (_: Exception) {
            fallback
        }

    /** Tunnel key carried by the inner tunnel credentials. */
    private fun credentialKey(rec: ProtonRecord): String = rec.tunnelSeed ?: rec.ed25519Seed

    /** Server name carried by the inner tunnel credentials. */
    private fun credentialDomain(rec: ProtonRecord): String = (selectedNode ?: rec.node).domain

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
    val reconnect: Boolean = false,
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
