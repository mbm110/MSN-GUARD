package com.msnguard.vpn.proton

import org.json.JSONObject

/** Classification of an agent reason code, used to pick the user-facing failure family. */
enum class AgentFailureKind { Authentication, Certificate, KeyReused, Restricted, MaxSessions, Policy, Server }

/**
 * Pure codec for the Proton local-agent control channel: framing, request bodies,
 * status and authorization decisions. No socket, no TLS, no clock, no caller.
 *
 * Frame: 4-byte big-endian unsigned length, then a UTF-8 JSON object body.
 * Length 0 or above [MAX_FRAME] is a protocol error. Transport errors (short
 * reads, timeouts) belong to the injected transport, not to this object.
 *
 * Failures are [ProtonFailure] with reason [REASON_PROTOCOL] for malformed
 * input, or [REASON_REJECTED] carrying the agent reason code.
 */
object ProtonAgentCodec {
    const val CLIENT_ADDRESS = "10.2.0.2"
    const val SERVER_ADDRESS = "10.2.0.1"
    const val SERVER_PORT = 65432
    const val MAX_FRAME = 32 * 1024
    const val IO_BUDGET_MILLIS = 10_000L
    const val STATUS_INTERVAL_MILLIS = 30_000L

    const val REASON_PROTOCOL = "local_agent_protocol"
    const val REASON_REJECTED = "local_agent_rejected"

    private const val MAX_LABEL_LENGTH = 64
    private const val MAX_UINT32 = 0xFFFF_FFFFL
    private const val RESTRICTED_CODE = 86104

    private val CERTIFICATE_CODES = setOf(86101, 86102, 86105)

    /** The certificate rotation code used for a client-certificate TLS alert. */
    const val TLS_ALERT_RECOVERY_CODE = 86101

    /** Only a server alert about our client certificate earns credential recovery. */
    fun tlsAlertRecovery(alert: String): Boolean =
        alert == "unknown_ca" || alert == "certificate_expired"

    /** Wraps [body] in a 4-byte big-endian length prefix. Rejects empty or oversize bodies. */
    fun encodeFrame(body: ByteArray): ByteArray {
        if (body.isEmpty() || body.size > MAX_FRAME) throw ProtonFailure(REASON_PROTOCOL)
        val n = body.size
        val frame = ByteArray(4 + n)
        frame[0] = (n ushr 24).toByte()
        frame[1] = (n ushr 16).toByte()
        frame[2] = (n ushr 8).toByte()
        frame[3] = n.toByte()
        body.copyInto(frame, 4)
        return frame
    }

    /** Decodes a 4-byte header into the body length. Rejects 0 and anything above [MAX_FRAME]. */
    fun frameLength(header: ByteArray): Int {
        if (header.size != 4) throw ProtonFailure(REASON_PROTOCOL)
        val length = ((header[0].toLong() and 0xff) shl 24) or
            ((header[1].toLong() and 0xff) shl 16) or
            ((header[2].toLong() and 0xff) shl 8) or
            (header[3].toLong() and 0xff)
        if (length == 0L || length > MAX_FRAME) throw ProtonFailure(REASON_PROTOCOL)
        return length.toInt()
    }

    /** Parses a frame body as a JSON object. Anything else is a protocol error. */
    fun decodeBody(body: ByteArray): JSONObject =
        try {
            JSONObject(String(body, Charsets.UTF_8))
        } catch (_: org.json.JSONException) {
            throw ProtonFailure(REASON_PROTOCOL)
        }

    fun requestStatusGet(): JSONObject =
        JSONObject().put("status-get", JSONObject().put("features-statistics", false))

    /** Preferences sent after connect. [label] adds the "bouncing" key only when non-null. */
    fun requestFeaturesSet(label: String?): JSONObject =
        JSONObject().put("features-set", features(label))

    private fun features(label: String?): JSONObject {
        val features = JSONObject()
            .put("netshield-level", 0)
            .put("randomized-nat", false)
            .put("split-tcp", false)
        if (label != null) features.put("bouncing", label)
        return features
    }

    /**
     * Returns true for state "connected", false for "jailed" or an ignored reason.
     * Throws on any reason that must reject, on "hard-jailed" without a reason (code 0),
     * and on any malformed or unknown status.
     */
    fun status(json: JSONObject): Boolean {
        val error = json.opt("error")
        if (error != null && error != JSONObject.NULL) {
            reasonStatus(error, hasFinal = false)
            return false
        }
        val status = json.optJSONObject("status") ?: throw ProtonFailure(REASON_PROTOCOL)
        val reason = status.opt("reason")
        if (reason != null && reason != JSONObject.NULL) {
            reasonStatus(reason, hasFinal = true)
            return false
        }
        return when (status.opt("state")) {
            "connected" -> true
            "jailed" -> false
            "hard-jailed" -> throw ProtonFailure(REASON_REJECTED, code = 0)
            else -> throw ProtonFailure(REASON_PROTOCOL)
        }
    }

    private fun reasonStatus(reason: Any, hasFinal: Boolean) {
        val obj = reason as? JSONObject ?: throw ProtonFailure(REASON_PROTOCOL)
        val code = uint32(obj.opt("code")) ?: throw ProtonFailure(REASON_PROTOCOL)
        val finalError = when (val flag = obj.opt("final")) {
            null -> false
            is Boolean -> flag
            else -> throw ProtonFailure(REASON_PROTOCOL)
        }
        if (code == RESTRICTED_CODE.toLong()) return
        if (code == 0L || isRejectedCode(code) || (hasFinal && finalError)) {
            // Codes above Int.MAX_VALUE wrap to a negative Int here; no caller branches on them.
            throw ProtonFailure(REASON_REJECTED, code = code.toInt())
        }
    }

    private fun isRejectedCode(code: Long): Boolean =
        code in 86100L..86106L || code in 86110L..86115L || code in 86120L..86122L || code in 86150L..86154L

    private fun uint32(value: Any?): Long? = when (value) {
        is Int -> value.toLong().takeIf { it >= 0 }
        is Long -> value.takeIf { it in 0..MAX_UINT32 }
        else -> null
    }

    fun failureKind(code: Int): AgentFailureKind = when (code) {
        86100, 86106, 86120, 86121, 86122 -> AgentFailureKind.Authentication
        86101, 86102, 86105 -> AgentFailureKind.Certificate
        86103 -> AgentFailureKind.KeyReused
        RESTRICTED_CODE -> AgentFailureKind.Restricted
        in 86110..86115 -> AgentFailureKind.MaxSessions
        in 86151..86154 -> AgentFailureKind.Policy
        else -> AgentFailureKind.Server
    }

    /**
     * Authorization from the echoed features. Missing or null features authorize only
     * when no label is required. "jail": true blocks. With [label], "bouncing" must
     * be a valid label equal to it; absent or null bouncing does not authorize.
     */
    fun authorizationFeatures(json: JSONObject, label: String?): Boolean {
        val status = json.optJSONObject("status")
        val received = when (val features = status?.opt("features")) {
            null, JSONObject.NULL -> return label == null
            is JSONObject -> features
            else -> throw ProtonFailure(REASON_PROTOCOL)
        }
        when (val jail = received.opt("jail")) {
            null -> Unit
            is Boolean -> if (jail) return false
            else -> throw ProtonFailure(REASON_PROTOCOL)
        }
        if (label == null) return true
        return when (val bouncing = received.opt("bouncing")) {
            null, JSONObject.NULL -> false
            is String -> {
                if (!validLabel(bouncing)) throw ProtonFailure(REASON_PROTOCOL)
                bouncing == label
            }
            else -> throw ProtonFailure(REASON_PROTOCOL)
        }
    }

    /** The gate opens only when status is connected and the echoed features authorize. */
    fun gateOpens(json: JSONObject, label: String?): Boolean =
        status(json) && authorizationFeatures(json, label)

    /** Non-empty, at most 64 characters, ASCII letters, digits, '-', '_' or '.'. */
    fun validLabel(label: String): Boolean =
        label.isNotEmpty() && label.length <= MAX_LABEL_LENGTH && label.all {
            it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' || it == '.'
        }

    /** One recovery attempt per connect for the three certificate codes, from the protocol loop. */
    fun certificateRecoveryAllowed(code: Int, alreadyRecovered: Boolean): Boolean =
        !alreadyRecovered && code in CERTIFICATE_CODES
}
