package com.msnguard.vpn.proton

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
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
 * authorization window expires. Polls reuse the open socket.
 *
 * Failures are explicit: [REASON_IO] for transport errors, the codec's protocol
 * and rejected reasons for bad or refused answers, [REASON_CLOSED] for a poll with no
 * open socket. Nothing is retried beyond the one certificate recovery. The 30 s status poll is driven by the caller,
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
) : ChainAgent {

    private var socket: Socket? = null
    private var input: DataInputStream? = null
    private var output: DataOutputStream? = null
    private var authorized = false
    private var recovered = false
    private var currentStep = "idle"

    /** Starts a connect: the certificate is ensured and the one recovery is available again. */
    override fun ensureCertificate(): Boolean {
        recovered = false
        return certificate()
    }

    /** Opens the agent socket, requests status, applies the label preference, then waits for authorization. */
    override fun authorize(): AgentResult = guarded {
        close()
        open()
        val deadline = clock() + authorizationDeadlineMillis
        currentStep = "send status-get"
        log("Proton: agent send status-get")
        send(ProtonAgentCodec.requestStatusGet())
        awaitAuthorization(deadline)
    }

    /** Status poll on the open socket. The caller schedules it every 30 s. */
    override fun pollStatus(): AgentResult = guarded {
        if (socket == null) throw ProtonFailure(REASON_CLOSED)
        socket?.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
        currentStep = "send status-get"
        log("Proton: agent send status-get")
        send(ProtonAgentCodec.requestStatusGet())
        currentStep = "read status"
        val json = ProtonAgentCodec.decodeBody(receive())
        val ok = ProtonAgentCodec.gateOpens(json, label)
        logStatus(json, ok)
        authorized = ok
        AgentResult(ok)
    }

    /** One recovery per connect for the certificate codes; the certificate is renewed, then authorize runs again. */
    override fun recover(code: Int): Boolean {
        if (!ProtonAgentCodec.certificateRecoveryAllowed(code, recovered)) return false
        recovered = true
        close()
        if (!certificate()) return false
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
        var waiting: AgentResult? = null
        while (true) {
            val remaining = deadline - clock()
            if (remaining <= 0) return waiting ?: AgentResult(false)
            socket?.soTimeout = remaining.coerceAtMost(Int.MAX_VALUE.toLong()).toInt().coerceAtLeast(1)
            currentStep = "read status"
            val body = try {
                receive()
            } catch (e: SocketTimeoutException) {
                if (waiting != null) return waiting
                throw e
            }
            currentStep = "decode status"
            val json = ProtonAgentCodec.decodeBody(body)
            val opens = ProtonAgentCodec.gateOpens(json, label)
            logStatus(json, opens)
            if (!featuresSent) {
                currentStep = "send features-set"
                log("Proton: agent send features-set")
                send(ProtonAgentCodec.requestFeaturesSet(label))
                currentStep = "send status-get"
                log("Proton: agent send status-get")
                send(ProtonAgentCodec.requestStatusGet())
                featuresSent = true
            }
            if (opens) {
                authorized = true
                socket?.soTimeout = ProtonAgentCodec.IO_BUDGET_MILLIS.toInt()
                log("Proton: agent authorized")
                return AgentResult(true)
            }
            waiting = waitingResult(json)
        }
    }

    private fun waitingResult(json: JSONObject): AgentResult {
        val status = json.optJSONObject("status")
        val reason = status?.optJSONObject("reason") ?: json.optJSONObject("error")
        val code = (reason?.opt("code") as? Number)?.toInt()
        if (code != null) return AgentResult(false, code, ProtonAgentCodec.REASON_REJECTED)
        if (status?.opt("state") == "connected") {
            return AgentResult(false, reason = ProtonAgentCodec.REASON_PROTOCOL)
        }
        return AgentResult(false)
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

    private fun receive(): ByteArray {
        val inp = input ?: throw ProtonFailure(REASON_CLOSED)
        val header = ByteArray(4)
        inp.readFully(header)
        val body = ByteArray(ProtonAgentCodec.frameLength(header))
        inp.readFully(body)
        return body
    }

    /** A refused or malformed answer keeps its codec reason; any failure closes the socket. */
    private fun guarded(block: () -> AgentResult): AgentResult = try {
        block()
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
