package com.msnguard.vpn.proton

import com.msnguard.vpn.ConnectionLog
import org.json.JSONObject
import java.util.UUID

/** A page's request bytes are tiny; anything bigger is refused before parsing. */
const val MAX_INPUT_BYTES = 40 * 1024

/** The page-facing picture of one setup job. */
data class ProtonJobView(
    val id: String,
    val state: String,
    val failure: String? = null,
    val phase: String? = null,
    val challengeId: String? = null,
    val profileId: String? = null,
    val apiCode: Int? = null,
    val httpStatus: Int? = null,
)

/**
 * One setup job: its state, and the gate a TOTP code or a verification result
 * comes through. The worker thread waits on the gate; commands answer it.
 */
class ProtonJob(val id: String = UUID.randomUUID().toString()) : ProtonInteraction {

    @Volatile var state: String = "running"
        private set
    @Volatile var failure: String? = null
        private set
    @Volatile var phase: String = "underlay"
        private set
    @Volatile var apiCode: Int? = null
        private set
    @Volatile var httpStatus: Int? = null
        private set
    @Volatile var challengeId: String? = null
        private set
    @Volatile var profileId: String? = null
        private set

    private val gate = Object()
    private var waitingKind: String? = null
    private var waitingChallenge: String? = null
    private var waitingExpiresAt: Long? = null
    private var answer: String? = null

    fun view(): ProtonJobView = ProtonJobView(
        id = id,
        state = state,
        failure = failure,
        phase = phase,
        challengeId = challengeId,
        profileId = profileId,
        apiCode = apiCode,
        httpStatus = httpStatus,
    )

    override fun phase(name: String) {
        phase = name
    }

    override fun totp(cancel: ProtonCancel): String {
        val input = waitFor(KIND_TOTP, null, 300L, cancel)
        if (input.length != 6 || input.any { it !in '0'..'9' }) throw ProtonFailure("invalid_totp")
        return input
    }

    override fun verify(challenge: String, methods: List<String>, cancel: ProtonCancel): Pair<String, String> {
        val id = UUID.randomUUID().toString()
        val expiry = System.currentTimeMillis() + 300_000L
        val input = waitFor(KIND_VERIFY, id, 300L, cancel)
        val value = try {
            JSONObject(input)
        } catch (_: Exception) {
            throw ProtonFailure("invalid_verification_result")
        }
        val kind = value.opt("type") as? String
        if (kind != "HUMAN_VERIFICATION_SUCCESS") throw ProtonFailure("invalid_verification_result")
        val payload = value.optJSONObject("payload") ?: throw ProtonFailure("invalid_api_response")
        val token = (payload.opt("token") as? String)?.takeIf {
            it.isNotEmpty() && it.length <= 8192 && it.all { c -> c.code in 33..126 }
        } ?: throw ProtonFailure("invalid_api_response")
        val method = payload.opt("type") as? String
        if (method == null || method !in methods ||
            (method != "captcha" && method != "sms" && method != "email")
        ) {
            throw ProtonFailure("unsupported_verification_method")
        }
        if (System.currentTimeMillis() >= expiry) throw ProtonFailure("verification_expired")
        return token to method
    }

    /** Answers the waiting worker with [input]; anything unexpected is refused and leaves the wait. */
    fun deliver(action: String, challenge: String?, input: String) {
        synchronized(gate) {
            val expires = waitingExpiresAt
            if (expires != null && expires <= System.currentTimeMillis()) {
                throw ProtonFailure("interaction_expired")
            }
            val valid = when (waitingKind) {
                KIND_VERIFY -> action == "verify" && challenge != null &&
                    challenge == waitingChallenge && input.isNotEmpty()
                KIND_TOTP -> action == "totp" && input.length == 6 && input.all { it in '0'..'9' }
                else -> false
            }
            if (!valid) throw ProtonFailure("unexpected_interaction")
            answer = input
            gate.notifyAll()
        }
    }

    /** The job's end: a saved account, a failure, or a cancelled wait. */
    fun finish(profileId: String?, error: ProtonFailure?, cancelled: Boolean) {
        synchronized(gate) {
            waitingKind = null
            waitingChallenge = null
            waitingExpiresAt = null
            answer = null
            challengeId = null
            if (profileId != null) {
                this.profileId = profileId
                state = "completed"
                phase = "complete"
            } else {
                state = if (cancelled) "cancelled" else "failed"
                failure = error?.reason
                apiCode = error?.code
                httpStatus = error?.httpStatus
            }
            gate.notifyAll()
        }
    }

    /** The job's end with no account left behind: forget and sign-out. */
    fun finishRemoved() {
        synchronized(gate) {
            waitingKind = null
            waitingChallenge = null
            waitingExpiresAt = null
            answer = null
            challengeId = null
            profileId = null
            state = "completed"
            phase = "complete"
            gate.notifyAll()
        }
    }

    private fun waitFor(kind: String, challenge: String?, seconds: Long, cancel: ProtonCancel): String {
        val expires = System.currentTimeMillis() + seconds * 1000L
        synchronized(gate) {
            if (waitingKind != null) throw ProtonFailure("interaction_busy")
            state = if (kind == KIND_VERIFY) "waiting_verification" else "waiting_totp"
            challengeId = challenge
            waitingKind = kind
            waitingChallenge = challenge
            waitingExpiresAt = expires
            answer = null
        }
        val delivered: String = try {
            synchronized(gate) {
                while (true) {
                    val ready = answer
                    if (ready != null) return@synchronized ready
                    if (cancel.isCancelled) throw ProtonFailure("cancelled")
                    val left = expires - System.currentTimeMillis()
                    if (left <= 0) throw ProtonFailure("interaction_expired")
                    gate.wait(minOf(left, 100L))
                }
                @Suppress("UNREACHABLE_CODE")
                throw ProtonFailure("interaction_expired")
            }
        } finally {
            synchronized(gate) {
                waitingKind = null
                waitingChallenge = null
                waitingExpiresAt = null
                answer = null
                challengeId = null
            }
        }
        synchronized(gate) {
            if (state == "waiting_verification" || state == "waiting_totp") state = "running"
        }
        return delivered
    }

    private companion object {
        const val KIND_VERIFY = "verify"
        const val KIND_TOTP = "totp"
    }
}

/**
 * The one job slot of the Proton setup: starts guest, sign-in, refresh and
 * sign-out jobs, answers the local account actions (server pages, server
 * choice, forget) from the sealed records, carries the page's answers to a
 * running job, and hands the page a snapshot. Nothing here opens a connection;
 * a finished job is a saved, encrypted account record.
 */
class ProtonEngine(
    private val store: ProtonStore,
    private val transport: ProtonTransport,
    private val device: ProtonDevice,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    private val selectedId: () -> String? = { null },
    private val activeIds: () -> Set<String> = { emptySet() },
) {

    class Snapshot(
        val job: ProtonJobView?,
        val profiles: List<AccountSummary>,
        val unreadable: Set<String>,
        val error: String?,
        val servers: List<ProtonNodeMeta> = emptyList(),
        val serverOffset: Int = 0,
        val serverTotal: Int = 0,
        val serverRevision: String? = null,
    )

    private val lock = Any()
    private var job: ProtonJob? = null
    private var cancel: ProtonCancel? = null
    private var running = false

    /** The saved account record the page-two connect operates on. */
    fun record(id: String): ProtonRecord = store.load(id)

    /**
     * Ensures a valid session certificate on the caller's worker and returns
     * the updated record. This reuses the same workflow as the page's async
     * "certificate" action, without opening a second page job.
     *
     * [via] is the transport this one call leaves by. The page keeps the
     * engine's own transport; a connect-time call passes the carrier's, so the
     * request goes where the chain has already been proven to work.
     */
    fun ensureCertificate(
        id: String,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        via: ProtonTransport = transport,
    ): ProtonRecord {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            val client = ProtonClient(via, device.identity(), device, ProtonSession())
            ProtonWorkflow.certificate(client, id, store, interaction, cancel, clock())
            return store.load(id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /**
     * Connection-time metadata preparation through [via]: retired-session
     * cleanup, permissions freshness, the full automatic directory and the
     * directory cache. Returns the refreshed record; no probe and no
     * certificate request happen here.
     */
    fun prepareConnection(
        id: String,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        via: ProtonTransport = transport,
        now: Long = clock(),
        selection: ProtonConnectionSelection? = null,
    ): ProtonRecord {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            val client = ProtonClient(via, device.identity(), device, ProtonSession())
            ProtonWorkflow.prepareMetadata(client, id, store, interaction, cancel, now, selection)
            return store.load(id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /** Clears the parsed peer directory and cached config after a failed chain start. */
    fun invalidatePeer(id: String) {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            ProtonWorkflow.invalidatePeer(store, id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /**
     * One credential recovery for the connected account: 86102/86105
     * regenerate the tunnel key before the certificate, 86101 rotates the
     * certificate only. The held record must still match [expected].
     */
    fun recoverCredential(
        id: String,
        code: Int,
        expected: ProtonRecord?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        via: ProtonTransport = transport,
        now: Long = clock(),
    ): ProtonRecord {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            val client = ProtonClient(via, device.identity(), device, ProtonSession())
            ProtonWorkflow.recoverCredential(client, id, store, interaction, cancel, now, code, expected)
            return store.load(id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /**
     * Connected certificate rotation: cleanup, permissions, tier check and a
     * fresh certificate for the saved tunnel key. The held record must still
     * match [expected].
     */
    fun rotateConnection(
        id: String,
        expected: ProtonRecord?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        via: ProtonTransport = transport,
        now: Long = clock(),
    ): ProtonRecord {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            val client = ProtonClient(via, device.identity(), device, ProtonSession())
            ProtonWorkflow.rotateCertificate(client, id, store, interaction, cancel, now, expected)
            return store.load(id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    /**
     * Connected metadata refresh: permissions and directory/config when due,
     * with the tier/uid check; a non-transient failure clears the cache.
     */
    fun refreshConnection(
        id: String,
        expected: ProtonRecord?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
        via: ProtonTransport = transport,
        now: Long = clock(),
    ): ProtonRecord {
        synchronized(lock) {
            if (running) throw ProtonFailure("job_busy")
            running = true
        }
        try {
            val client = ProtonClient(via, device.identity(), device, ProtonSession())
            ProtonWorkflow.refreshMetadata(client, id, store, interaction, cancel, now, expected)
            return store.load(id)
        } finally {
            synchronized(lock) { running = false }
        }
    }

    fun snapshot(error: String? = null): Snapshot {
        if (error != null) return Snapshot(null, emptyList(), emptySet(), error)
        synchronized(lock) {
            return replyWithJob()
        }
    }

    private fun replyWithJob(): Snapshot {
        val view = job?.view()
        var profiles: List<AccountSummary> = emptyList()
        var unreadable: Set<String> = emptySet()
        var failure: String? = null
        try {
            profiles = store.summaries(selectedId())
            unreadable = store.unreadable()
        } catch (item: ProtonFailure) {
            failure = item.reason
        }
        return Snapshot(view, profiles, unreadable, failure)
    }

    fun command(
        action: String,
        profileId: String? = null,
        jobId: String? = null,
        challengeId: String? = null,
        nodeId: String? = null,
        input: String? = null,
        offset: Int = 0,
    ): Snapshot {
        var refusal: String? = null
        var reply: Snapshot? = null
        synchronized(lock) {
            try {
                validate(action, profileId, jobId, challengeId, nodeId, input, offset)
                if (action in ACCOUNT_MUTATIONS || action == "choose_server") {
                    checkNotInUse(action, profileId)
                }
                when (action) {
                    "servers" -> {
                        val id = profileId ?: throw ProtonFailure("missing_profile")
                        val record = store.load(id)
                        var catalog = record.serverCatalog
                        if (nodeId != null) catalog = catalog.filter { it.id == nodeId }
                        val total = catalog.size
                        if (offset > total) throw ProtonFailure("invalid_request")
                        reply = Snapshot(
                            job = null,
                            profiles = emptyList(),
                            unreadable = emptySet(),
                            error = null,
                            servers = catalog.drop(offset).take(CATALOG_PAGE_SIZE),
                            serverOffset = offset,
                            serverTotal = total,
                            serverRevision = record.catalogRevision,
                        )
                    }
                    "choose_server" -> {
                        if (running) throw ProtonFailure("job_busy")
                        val id = profileId ?: throw ProtonFailure("missing_profile")
                        val record = store.load(id)
                        if (nodeId != null && record.serverCatalog.none { it.id == nodeId }) {
                            throw ProtonFailure("invalid_node")
                        }
                        store.save(record.copy(version = 5, serverId = nodeId))
                        val done = ProtonJob()
                        done.finish(id, null, false)
                        job = done
                        cancel = ProtonCancel()
                        reply = replyWithJob()
                    }
                    "forget" -> {
                        if (running) throw ProtonFailure("job_busy")
                        val id = profileId ?: throw ProtonFailure("missing_profile")
                        ProtonWorkflow.forget(store, id)
                        val done = ProtonJob()
                        done.finishRemoved()
                        job = done
                        cancel = ProtonCancel()
                        reply = replyWithJob()
                    }
                    "guest", "login", "refresh", "logout", "certificate" -> {
                        if (running) throw ProtonFailure("job_busy")
                        val request = ProtonRequest(
                            action = action,
                            jobId = UUID.randomUUID().toString(),
                            profileId = profileId,
                            name = "",
                            input = input.orEmpty(),
                        )
                        val fresh = ProtonJob()
                        val signal = ProtonCancel()
                        job = fresh
                        cancel = signal
                        running = true
                        reply = replyWithJob()
                        Thread({ run(request, fresh, signal) }, "proton-setup").start()
                    }
                    "cancel" -> {
                        val current = job
                        if (current == null || current.id != jobId) throw ProtonFailure("job_not_found")
                        cancel?.cancel()
                    }
                    "totp", "verify", "select_node" -> {
                        val current = job
                        if (current == null || current.id != jobId) throw ProtonFailure("job_not_found")
                        current.deliver(action, challengeId, input.orEmpty())
                    }
                    "get" -> {
                        val current = job
                        if (jobId != null && (current == null || current.id != jobId)) {
                            throw ProtonFailure("job_not_found")
                        }
                    }
                    else -> throw ProtonFailure("invalid_request")
                }
                if (reply == null) reply = replyWithJob()
            } catch (failure: ProtonFailure) {
                refusal = failure.reason
            }
        }
        if (refusal != null) return Snapshot(null, emptyList(), emptySet(), refusal)
        return reply ?: Snapshot(null, emptyList(), emptySet(), "invalid_request")
    }

    /**
     * An account in use by the active connection or, for sign-out and forget,
     * picked for the chain cannot be mutated or removed. Missing records are
     * tolerated only for sign-out and forget, which own the local removal.
     */
    private fun checkNotInUse(action: String, profileId: String?) {
        if (profileId == null) return
        val related = try {
            store.relatedIds(profileId)
        } catch (failure: ProtonFailure) {
            if (failure.reason == "session_not_found" && (action == "logout" || action == "forget")) {
                listOf(profileId)
            } else {
                throw failure
            }
        }
        val active = activeIds()
        val selected = selectedId()
        val removing = action == "logout" || action == "forget"
        if (related.any { it in active } || (removing && selected != null && selected in related)) {
            throw ProtonFailure("profile_in_use")
        }
    }

    /** The request's own shape is checked before any file, thread or socket is touched. */
    private fun validate(
        action: String,
        profileId: String?,
        jobId: String?,
        challengeId: String?,
        nodeId: String?,
        input: String?,
        offset: Int,
    ) {
        val allowed = setOf(
            "guest", "login", "get", "cancel", "totp", "verify", "select_node",
            "refresh", "logout", "forget", "servers", "choose_server", "certificate",
        )
        val needsJob = action == "cancel" || action == "totp" || action == "verify" || action == "select_node"
        val needsProfile = action == "refresh" || action == "logout" || action == "forget" ||
            action == "servers" || action == "choose_server" || action == "certificate"
        val badProfile = profileId != null && !validUuid(profileId)
        val badJob = jobId != null && !validUuid(jobId)
        val badChallenge = challengeId != null && !validUuid(challengeId)
        val badNode = nodeId != null && !validServerId(nodeId)
        if (action !in allowed || badProfile || badJob || badChallenge || badNode ||
            offset < 0 || offset > MAX_CATALOG_NODES || (offset != 0 && action != "servers") ||
            (needsJob && jobId == null) || (needsProfile && profileId == null) ||
            (action == "verify" && challengeId == null) || (action == "select_node" && nodeId == null)
        ) {
            throw ProtonFailure("invalid_request")
        }
        val bytes = input?.toByteArray(Charsets.UTF_8)?.size ?: 0
        if (bytes > MAX_INPUT_BYTES ||
            (action != "login" && action != "totp" && action != "verify" && !input.isNullOrEmpty())
        ) {
            throw ProtonFailure("invalid_sensitive_input")
        }
    }

    private fun run(request: ProtonRequest, target: ProtonJob, signal: ProtonCancel) {
        var result: String? = null
        var removed = false
        var error: ProtonFailure? = null
        var opened: ProtonClient? = null
        try {
            val built = ProtonClient(transport, device.identity(), device, ProtonSession())
            opened = built
            when (request.action) {
                "refresh" -> result = ProtonWorkflow.refresh(
                    built,
                    request.profileId ?: throw ProtonFailure("missing_profile"),
                    store,
                    target,
                    signal,
                )
                "certificate" -> result = ProtonWorkflow.certificate(
                    built,
                    request.profileId ?: throw ProtonFailure("missing_profile"),
                    store,
                    target,
                    signal,
                    clock(),
                )
                "logout" -> {
                    ProtonWorkflow.logout(
                        built,
                        request.profileId ?: throw ProtonFailure("missing_profile"),
                        store,
                        target,
                        signal,
                    )
                    removed = true
                }
                else -> result = ProtonWorkflow.provision(
                    built, request, request.input, store, target, signal, selectedId(), activeIds(),
                )
            }
        } catch (failure: ProtonFailure) {
            error = failure
        } catch (_: Throwable) {
            error = ProtonFailure("worker_failed_remote_state_unknown")
        }
        val client = opened
        if (error != null && client != null) {
            val cleanup = ProtonCancel()
            val clean = if (request.action == "refresh") {
                client.revokeRetired(cleanup)
            } else if (request.action == "certificate") {
                // A failed certificate request must not revoke the live session it uses.
                true
            } else {
                client.revokeAll(cleanup)
            }
            if (!clean) error = ProtonFailure("cleanup_failed_remote_state_unknown")
        }
        if (removed) target.finishRemoved() else target.finish(result, error, signal.isCancelled)
        if (error != null) ConnectionLog.record("Proton: ${request.action} failed - ${error.reason}")
        synchronized(lock) {
            running = false
        }
    }

    private companion object {
        val ACCOUNT_MUTATIONS = setOf("guest", "login", "refresh", "logout", "forget")
    }
}
