package com.msnguard.vpn.proton

import java.security.GeneralSecurityException
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Wire format of the Proton UDP availability ping used by automatic selection.
 *
 * Pure codec: no sockets, no randomness. The caller supplies the timestamp
 * (whole Unix seconds) and the monotonic times for the round trip.
 *
 * Packet, 38 bytes:
 *  - [0] magic 0xfe, [1] version 1
 *  - [2, 6) timestamp as an unsigned 32-bit little-endian integer
 *  - [6, 38) HMAC-SHA256 keyed by [HMAC_KEY] over (32-byte server key || the 4 timestamp bytes)
 *
 * Reply: exactly [RESPONSE], 3 bytes, with no nonce to echo. Any other datagram
 * is ignored by the caller, which keeps waiting until [EXCHANGE_TIMEOUT_MILLIS].
 * The ping layer owns no retry: each sample is one packet.
 */
object ProtonPing {
    const val PACKET_BYTES = 38
    const val MAGIC = 0xfe
    const val VERSION = 1

    /** Public protocol constant. It is not an account credential or an authentication key. */
    private const val HMAC_KEY = "lci6UYRryo5rcQVpxfJ0fCs6UBY5eGyV"
    private const val HMAC_ALGORITHM = "HmacSHA256"
    private const val SERVER_KEY_BYTES = 32
    private const val MAX_TIMESTAMP = 0xFFFF_FFFFL

    val RESPONSE: ByteArray = byteArrayOf(0xfe.toByte(), 1, 1)

    /** Pacing gap between two sends from the same probe. */
    const val SEND_SPACING_MILLIS = 10L

    /** Timeout around one send-and-wait exchange. Equal to the selector's probe timeout. */
    const val EXCHANGE_TIMEOUT_MILLIS = 1_000L

    /**
     * Builds the 38-byte ping packet for [serverKeyBase64] (standard base64 of 32 bytes)
     * at [timestampSeconds]. Throws [ProtonFailure] when the timestamp is outside the
     * unsigned 32-bit range (`api_transport_failed`) or the key is not canonical base64
     * of 32 bytes (`invalid_server_directory`).
     */
    fun packet(serverKeyBase64: String, timestampSeconds: Long): ByteArray {
        if (timestampSeconds !in 0L..MAX_TIMESTAMP) throw ProtonFailure("api_transport_failed")
        val serverKey = decodeServerKey(serverKeyBase64)
        val timestamp = ByteArray(4) { i -> (timestampSeconds ushr (8 * i)).toByte() }
        val mac = try {
            Mac.getInstance(HMAC_ALGORITHM).run {
                init(SecretKeySpec(HMAC_KEY.toByteArray(Charsets.US_ASCII), HMAC_ALGORITHM))
                doFinal(serverKey + timestamp)
            }
        } catch (_: GeneralSecurityException) {
            throw ProtonFailure("cryptographic_validation_failed")
        }
        val data = ByteArray(PACKET_BYTES)
        data[0] = MAGIC.toByte()
        data[1] = VERSION.toByte()
        timestamp.copyInto(data, 2)
        mac.copyInto(data, 6)
        return data
    }

    /** True only when [reply] is exactly [RESPONSE]. Every other datagram is ignored, not an error. */
    fun isResponse(reply: ByteArray): Boolean = reply.contentEquals(RESPONSE)

    /** Round trip from the send instant to the instant the matching reply arrived, in nanoseconds. */
    fun roundTripNanos(sentNanos: Long, repliedNanos: Long): Long {
        require(repliedNanos >= sentNanos) { "reply time precedes send time" }
        return repliedNanos - sentNanos
    }

    private fun decodeServerKey(text: String): ByteArray {
        val decoded = try {
            Base64.getDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            throw ProtonFailure("invalid_server_directory")
        }
        if (decoded.size != SERVER_KEY_BYTES || Base64.getEncoder().encodeToString(decoded) != text) {
            throw ProtonFailure("invalid_server_directory")
        }
        return decoded
    }
}
