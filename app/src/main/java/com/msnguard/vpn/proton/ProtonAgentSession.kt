package com.msnguard.vpn.proton

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket

/**
 * Local-agent session for the proton tunnel, as a [ChainAgent].
 *
 * The transport is injected: [dial] supplies the carrier TCP socket to the agent
 * (the carrier door), and [tls] wraps it for mTLS. The client certificate and the
 * server trust policy belong to [tls]; this class defines neither. Frames, the gate
 * and the certificate recovery decision come from [ProtonAgentCodec]. The socket
 * carries [ProtonAgentCodec.IO_BUDGET_MILLIS] as its read timeout.
 *
 * Failures are explicit: [REASON_IO] for transport errors, the codec's protocol and
 * rejected reasons for bad or refused answers, [REASON_CLOSED] for a poll with no
 * open socket. Nothing is retried beyond the one certificate recovery. The 30 s status poll is driven by the caller,
 * which calls [pollStatus] every [ProtonAgentCodec.STATUS_INTERVAL_MILLIS].
 */
class ProtonAgentSession(
    private val label: String?,
    private val dial: () -> Socket,
    private val tls: (Socket) -> Socket,
    private val certificate: () -> Boolean,
    private val expiresAt: () -> Long,
) : ChainAgent {

    private var socket: Socket? = null
    private var input: DataInputStream? = null
    private var output: DataOutputStream? = null
    private var authorized = false
    private var recovered = false

    /** Starts a connect: the certificate is ensured and the one recovery is available again. */
    override fun ensureCertificate(): Boolean {
        recovered = false
        return certificate()
    }

    /** Opens the agent socket, sends the label preference, then reads the echoed status. */
    override fun authorize(): AgentResult = guarded {
        close()
        open()
        send(ProtonAgentCodec.requestFeaturesSet(label))
        pollOnce()
    }

    /** Status poll on the open socket. The caller schedules it every 30 s. */
    override fun pollStatus(): AgentResult = guarded {
        if (socket == null) throw ProtonFailure(REASON_CLOSED)
        pollOnce()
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
    }

    private fun pollOnce(): AgentResult {
        send(ProtonAgentCodec.requestStatusGet())
        val json: JSONObject = ProtonAgentCodec.decodeBody(receive())
        val ok = ProtonAgentCodec.gateOpens(json, label)
        authorized = ok
        return AgentResult(ok)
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
        close()
        AgentResult(false, e.code, e.reason)
    } catch (e: Exception) {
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
