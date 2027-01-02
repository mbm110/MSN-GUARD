package com.msnguard.vpn.proton

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/**
 * Local-agent session for the proton tunnel, as a [ChainAgent].
 *
 * The transport is injected: [dial] supplies the carrier TCP socket to the agent
 * (the carrier door), and [tls] wraps it for mTLS. The client certificate and the
 * server trust policy belong to [tls]; this class defines neither. Frames, the gate
 * and the certificate recovery decision come from [ProtonAgentCodec].
 *
 * After TLS the session asks for status with `status-get`, waits for the first
 * status frame, then sends `features-set` and another `status-get`. It keeps
 * reading status frames until the agent reports connected with the echoed
 * bouncing label matching [label], a rejected reason arrives, or the
 * authorization window expires. Polls reuse the open socket. A status response
 * that is no longer authorized keeps the gate closed and waits through the
 * authorization window before reporting the waiting failure, and a response
 * received at or after the certificate expiry is a certificate failure.
 *
 * Waiting uses one reader across status heartbeats, so a partially received
 * frame survives the next status request. Failures are explicit: [REASON_IO] for
 * transport errors, the codec's protocol and rejected reasons for bad or refused
 * answers, [REASON_CLOSED] for a poll with no open socket. Nothing is retried
 * beyond the one certificate recovery. The 30 s status poll is driven by the caller,
 * which calls [pollStatus] every [ProtonAgentCodec.STATUS_INTERVAL_MILLIS].
 */
class ProtonAgentSession(
    private val label: String?,
    private val dial: () -> Socket,
    private val tls: (Socket) -> Socket,
    private val certificate: () -> Boolean,
    private val expiresAt: () -> Long,
    private val log: (String) -> Unit = {},
    private val authorizationDeadlineMillis: Long =
        TimeUnit.SECONDS.toMillis(ChainLimits.AUTHORIZATION_DEADLINE_SECONDS),
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
    private val recoverCredential: (Int) -> Boolean = { certificate() },
    private val wallClockSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
    private val tunnelKey: () -> String = { "" },
) : ChainAgent {

    private var socket: Socket? = null
    private var input: DataInputStream? = null
    private var output: DataOutputStream? = null
    private var authorized = false
    private var recovered = false
    private var currentStep = "idle"
    private var nextPoll = 0L
    private var waitingFailure = AgentResult(false, reason = REASON_IO)

    private val frameHeader = ByteArray(4)
    private var frameHeaderRead = 0
    private var frameBody: ByteArray? = null
    private var frameBodyRead = 0

    /** Starts a connect: the certificate is ensured and the one recovery is available again. */
    override fun ensureCertificate(): Boolean {
        recovered = false
        return certificate()
    }

    /** Opens the agent socket, requests status, applies the label preference, then waits for authorization. */
    override fun authorize(): AgentResult = guarded {
        close()
        while (true) {
            try {
                open()
                break
            } catch (e: ProtonTlsAlertException) {
                if (ProtonAgentCodec.tlsAlertRecovery(e.alert) && !recovered) {
                    recovered = true
                    currentStep = "recover certificate"
                    log("Proton: agent tls alert ${e.alert} - recovering certificate")
                    if (!recoverCredential(ProtonAgentCodec.TLS_ALERT_RECOVERY_CODE)) {
                        return@guarded AgentResult(
                            false,
                            ProtonAgentCodec.TLS_ALERT_RECOVERY_CODE,
                            ProtonAgentCodec.REASON_REJECTED,
                        )
                    }
                    close()
                    continue
                }
                throw e
            }
        }
        if (label != null && !ProtonAgentCodec.validLabel(label)) {
            throw ProtonFailure(ProtonAgentCodec.REASON_PROTOCOL)
        }
        val deadline = clock() + authorizationDeadlineMillis
        waitingFailure = AgentResult(false, reason = REASON_IO)
        currentStep = "send status-get"
        log("Proton: agent send status-get")
        send(ProtonAgentCodec.requestStatusGet())
        nextPoll = clock() + ProtonAgentCodec.STATUS_INTERVAL_MILLIS
        awaitAuthorization(deadline)
    }

    /** Status poll on the open socket. The caller schedules it every 30 s. */
    override fun pollStatus(): AgentResult = guarded {
        if (socket == null) throw ProtonFailure(REASON_CLOSED)
        socket?.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
        sendStatusGet()
        nextPoll = clock() + ProtonAgentCodec.STATUS_INTERVAL_MILLIS
        currentStep = "read status"
        val json = ProtonAgentCodec.decodeBody(receiveBefore(clock() + ProtonAgentCodec.IO_BUDGET_MILLIS))
        checkExpiry()
        val state = statusOf(json)
        if (state.first && state.second) {
            authorized = true
            AgentResult(true)
        } else {
            authorized = false
            waitingFailure = waitingResult(json, state.first, state.second, waitingFailure)
            waitForAuthorization(waitingFailure)
        }
    }

    /**
     * One recovery per connect for the certificate codes. The certificate is
     * renewed first; when the tunnel key changed the old inner tunnel cannot
     * carry the new credentials, so the session reports the recovery without
     * dialing and the caller reconnects. When the key is unchanged authorize
     * runs again on the same tunnel.
     */
    override fun recover(code: Int): Boolean {
        if (!ProtonAgentCodec.certificateRecoveryAllowed(code, recovered)) return false
        recovered = true
        close()
        val before = tunnelKey()
        if (!recoverCredential(code)) return false
        if (tunnelKey() != before) return true
        return authorize().authorized
    }

    override fun isAuthorized(nowSeconds: Long): Boolean =
        authorized && nowSeconds < expiresAt()

    override fun certificateExpiresAt(): Long = expiresAt()

    override fun close() {
        authorized = false
        socket?.let { runCatching { it.close() } }
        socket = null
        input = null
        output = null
        frameHeaderRead = 0
        frameBody = null
        frameBodyRead = 0
    }

    private fun open() {
        val raw = dial()
        raw.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
        val sock = try {
            tls(raw)
        } catch (e: Exception) {
            runCatching { raw.close() }
            throw e
        }
        sock.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
        socket = sock
        input = DataInputStream(sock.getInputStream())
        output = DataOutputStream(sock.getOutputStream())
        log("Proton: agent protocol start")
    }

    private fun awaitAuthorization(deadline: Long): AgentResult {
        var featuresSent = false
        while (true) {
            val now = clock()
            if (now >= deadline) return waitingFailure
            if (now >= nextPoll) {
                sendStatusGet()
                nextPoll = clock() + ProtonAgentCodec.STATUS_INTERVAL_MILLIS
                continue
            }
            currentStep = "read status"
            val body = try {
                receiveBefore(minOf(deadline, nextPoll))
            } catch (_: SocketTimeoutException) {
                continue
            }
            currentStep = "decode status"
            val json = ProtonAgentCodec.decodeBody(body)
            checkExpiry()
            val state = statusOf(json)
            if (!featuresSent) {
                currentStep = "send features-set"
                log("Proton: agent send features-set")
                send(ProtonAgentCodec.requestFeaturesSet(label))
                currentStep = "send status-get"
                log("Proton: agent send status-get")
                send(ProtonAgentCodec.requestStatusGet())
                featuresSent = true
            }
            if (state.first && state.second) {
                authorized = true
                socket?.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
                log("Proton: agent authorized")
                return AgentResult(true)
            }
            waitingFailure = waitingResult(json, state.first, state.second, waitingFailure)
        }
    }

    /**
     * Reference protocol loop after authorization is dropped: keep the gate closed
     * and read status frames until the authorization window expires. The next
     * status request is written when the status interval is due.
     */
    private fun waitForAuthorization(initial: AgentResult): AgentResult {
        waitingFailure = initial
        val authDeadline = clock() + authorizationDeadlineMillis
        while (true) {
            val now = clock()
            if (now >= authDeadline) return waitingFailure
            if (now >= nextPoll) {
                sendStatusGet()
                nextPoll = clock() + ProtonAgentCodec.STATUS_INTERVAL_MILLIS
                continue
            }
            currentStep = "read status"
            val body = try {
                receiveBefore(minOf(authDeadline, nextPoll))
            } catch (_: SocketTimeoutException) {
                continue
            }
            currentStep = "decode status"
            val reply = ProtonAgentCodec.decodeBody(body)
            checkExpiry()
            val state = statusOf(reply)
            if (state.first && state.second) {
                authorized = true
                socket?.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
                log("Proton: agent authorized")
                return AgentResult(true)
            }
            waitingFailure = waitingResult(reply, state.first, state.second, waitingFailure)
        }
    }

    /**
     * Reference waiting-failure rules: a non-connected status with a numeric code
     * replaces the waiting failure with that agent code; connected without
     * authorization is a protocol failure; anything else keeps the previous value.
     */
    private fun waitingResult(
        json: JSONObject,
        connected: Boolean,
        opens: Boolean,
        previous: AgentResult,
    ): AgentResult {
        if (!connected) {
            val code = reasonCode(json) ?: return previous
            return AgentResult(false, code, ProtonAgentCodec.REASON_REJECTED)
        }
        if (!opens) return AgentResult(false, reason = ProtonAgentCodec.REASON_PROTOCOL)
        return previous
    }

    private fun reasonCode(json: JSONObject): Int? {
        val value = json.optJSONObject("status")?.optJSONObject("reason")?.opt("code")
            ?: json.optJSONObject("error")?.opt("code")
        return when (value) {
            is Int -> value.takeIf { it >= 0 }
            is Long -> value.takeIf { it in 0..0xFFFF_FFFFL }?.toInt()
            else -> null
        }
    }

    private fun sendStatusGet() {
        currentStep = "send status-get"
        log("Proton: agent send status-get")
        send(ProtonAgentCodec.requestStatusGet())
    }

    private fun statusOf(json: JSONObject): Pair<Boolean, Boolean> {
        val connected = ProtonAgentCodec.status(json)
        val opens = ProtonAgentCodec.gateOpens(json, label)
        logStatus(json, opens)
        return connected to opens
    }

    private fun checkExpiry() {
        if (wallClockSeconds() >= expiresAt()) throw ProtonFailure("credential_expired")
    }

    private fun logStatus(json: JSONObject, authorizedNow: Boolean) {
        val state = json.optJSONObject("status")?.opt("state") as? String
        log("Proton: agent status state=${state ?: "none"} authorized=$authorizedNow")
    }

    private fun send(body: JSONObject) {
        val out = output ?: throw ProtonFailure(REASON_CLOSED)
        out.write(ProtonAgentCodec.encodeFrame(body.toString().toByteArray(Charsets.UTF_8)))
        out.flush()
    }

    /**
     * Reads one complete frame without dropping partially received bytes when the
     * read budget ends at a status heartbeat. Throws [SocketTimeoutException] when
     * [deadline] is reached before a full frame arrives.
     */
    private fun receiveBefore(deadline: Long): ByteArray {
        var body = frameBody
        while (body == null) {
            if (clock() >= deadline) throw SocketTimeoutException()
            val inp = input ?: throw ProtonFailure(REASON_CLOSED)
            socket?.soTimeout = (deadline - clock()).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            val n = try {
                inp.read(frameHeader, frameHeaderRead, frameHeader.size - frameHeaderRead)
            } catch (_: SocketTimeoutException) {
                if (clock() >= deadline) throw SocketTimeoutException() else continue
            }
            if (n < 0) throw EOFException()
            frameHeaderRead += n
            if (frameHeaderRead == frameHeader.size) {
                val length = ProtonAgentCodec.frameLength(frameHeader)
                body = ByteArray(length)
                frameBody = body
                frameBodyRead = 0
                frameHeaderRead = 0
            }
        }
        while (frameBodyRead < body.size) {
            if (clock() >= deadline) throw SocketTimeoutException()
            val inp = input ?: throw ProtonFailure(REASON_CLOSED)
            socket?.soTimeout = (deadline - clock()).coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
            val n = try {
                inp.read(body, frameBodyRead, body.size - frameBodyRead)
            } catch (_: SocketTimeoutException) {
                if (clock() >= deadline) throw SocketTimeoutException() else continue
            }
            if (n < 0) throw EOFException()
            frameBodyRead += n
        }
        frameBody = null
        frameBodyRead = 0
        return body
    }

    /** A refused or malformed answer keeps its codec reason; any failure closes the socket. */
    private fun guarded(block: () -> AgentResult): AgentResult = try {
        block()
    } catch (e: ProtonTlsAlertException) {
        log("Proton: agent $currentStep failed - tls alert ${e.alert}")
        close()
        AgentResult(false, reason = "certificate_unavailable")
    } catch (e: ProtonFailure) {
        log("Proton: agent $currentStep failed - ${e.reason}")
        close()
        AgentResult(false, e.code, e.reason)
    } catch (e: Exception) {
        log("Proton: agent $currentStep failed - ${e.javaClass.simpleName}: ${e.message?.take(120)}")
        close()
        AgentResult(false, reason = REASON_IO)
    }

    companion object {
        const val REASON_IO = "local_agent_io"
        const val REASON_CLOSED = "local_agent_closed"

        /** The local agent's inner address bytes, from the existing codec constant. */
        fun agentIpv4(): ByteArray =
            java.net.InetAddress.getByName(ProtonAgentCodec.SERVER_ADDRESS).address

        /** The local agent's inner port, from the existing codec constant. */
        val agentPort: Int get() = ProtonAgentCodec.SERVER_PORT
    }
}
