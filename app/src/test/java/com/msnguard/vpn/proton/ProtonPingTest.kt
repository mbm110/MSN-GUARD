package com.msnguard.vpn.proton

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ProtonPingTest {
    private val keyZeroToThirtyOne = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun failureReason(block: () -> Unit): String {
        try {
            block()
        } catch (e: ProtonFailure) {
            return e.reason
        }
        fail("expected ProtonFailure")
        return ""
    }

    @Test
    fun packetMatchesFixedVectorForKeyZeroToThirtyOneAndTimestamp() {
        // Vector checked independently with Python hmac/hashlib: HMAC-SHA256 keyed by the
        // public constant over (32 key bytes || little-endian u32 timestamp).
        val packet = ProtonPing.packet(keyZeroToThirtyOne, 1_700_000_000L)
        assertEquals(
            "fe0100f15365550931ae2f45a9e9aea79e93fac32bddf12fc0b41562423906a779a63b5412ab",
            hex(packet),
        )
    }

    @Test
    fun packetIsThirtyEightBytesWithHeaderAndLittleEndianTimestamp() {
        val zero = ProtonPing.packet(keyZeroToThirtyOne, 0L)
        assertEquals(ProtonPing.PACKET_BYTES, zero.size)
        assertEquals(38, zero.size)
        assertEquals(0xfe.toByte(), zero[0])
        assertEquals(1.toByte(), zero[1])
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), zero.copyOfRange(2, 6))

        val max = ProtonPing.packet(keyZeroToThirtyOne, 0xFFFF_FFFFL)
        assertArrayEquals(byteArrayOf(-1, -1, -1, -1), max.copyOfRange(2, 6))

        val ordered = ProtonPing.packet(keyZeroToThirtyOne, 0x01020304L)
        assertArrayEquals(byteArrayOf(4, 3, 2, 1), ordered.copyOfRange(2, 6))
    }

    @Test
    fun macChangesWithTimestampAndUsesTheWholeKey() {
        val a = ProtonPing.packet(keyZeroToThirtyOne, 1_700_000_000L)
        val b = ProtonPing.packet(keyZeroToThirtyOne, 1_700_000_001L)
        assertFalse(a.copyOfRange(6, 38).contentEquals(b.copyOfRange(6, 38)))
        val otherKey = ProtonPing.packet("AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", 1_700_000_000L)
        assertFalse(a.copyOfRange(6, 38).contentEquals(otherKey.copyOfRange(6, 38)))
    }

    @Test
    fun invalidServerKeysAreRejectedAsInvalidServerDirectory() {
        assertEquals("invalid_server_directory", failureReason { ProtonPing.packet("malformed", 0L) })
        assertEquals(
            "invalid_server_directory",
            failureReason { ProtonPing.packet(java.util.Base64.getEncoder().encodeToString(ByteArray(31)), 0L) },
        )
        assertEquals(
            "invalid_server_directory",
            failureReason { ProtonPing.packet(java.util.Base64.getEncoder().encodeToString(ByteArray(33)), 0L) },
        )
        assertEquals("invalid_server_directory", failureReason { ProtonPing.packet("", 0L) })
    }

    @Test
    fun timestampOutsideUnsignedThirtyTwoBitsIsRejected() {
        assertEquals("api_transport_failed", failureReason { ProtonPing.packet(keyZeroToThirtyOne, -1L) })
        assertEquals(
            "api_transport_failed",
            failureReason { ProtonPing.packet(keyZeroToThirtyOne, 0x1_0000_0000L) },
        )
    }

    @Test
    fun exactThreeByteResponseIsTheOnlyAcceptedReply() {
        assertTrue(ProtonPing.isResponse(byteArrayOf(0xfe.toByte(), 1, 1)))
    }

    @Test
    fun shortLongOrDifferentRepliesAreIgnored() {
        assertFalse(ProtonPing.isResponse(ByteArray(0)))
        assertFalse(ProtonPing.isResponse(byteArrayOf(0xfe.toByte())))
        assertFalse(ProtonPing.isResponse(byteArrayOf(0xfe.toByte(), 1)))
        assertFalse(ProtonPing.isResponse(byteArrayOf(0xfe.toByte(), 1, 1, 0)))
        assertFalse(ProtonPing.isResponse(byteArrayOf(0xfe.toByte(), 1, 0)))
        assertFalse(ProtonPing.isResponse(byteArrayOf(1, 1, 0xfe.toByte())))
        assertFalse(ProtonPing.isResponse(ByteArray(38)))
    }

    @Test
    fun roundTripIsReplyTimeMinusSendTimeInNanoseconds() {
        assertEquals(1_249_000L, ProtonPing.roundTripNanos(1_000L, 1_250_000L))
        assertEquals(0L, ProtonPing.roundTripNanos(5_000L, 5_000L))
    }

    @Test
    fun pingOwnConstantsMatchTheAgreedValues() {
        assertEquals(10L, ProtonPing.SEND_SPACING_MILLIS)
        assertEquals(1_000L, ProtonPing.EXCHANGE_TIMEOUT_MILLIS)
    }
}
