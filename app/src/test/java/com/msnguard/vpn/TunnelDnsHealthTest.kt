package com.msnguard.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The DNS liveness probe has to build a real wire-format query — a malformed
 * one would make every resolver look dead and demote a perfectly good custom DNS
 * for the whole connection. These run in CI (testReleaseUnitTest).
 */
class TunnelDnsHealthTest {
    private fun byteAt(data: ByteArray, index: Int): Int = data[index].toInt() and 0xFF

    private fun u16At(data: ByteArray, index: Int): Int = (byteAt(data, index) shl 8) or byteAt(data, index + 1)

    @Test
    fun queryHasOneQuestionAndRecursionDesired() {
        val query = TunnelDnsHealth.buildQuery("irnic.ir")
        assertTrue("RD flag not set", byteAt(query, 2) == 0x01)
        assertTrue("reserved flag byte must be zero", byteAt(query, 3) == 0x00)
        assertTrue("QDCOUNT must be 1", u16At(query, 4) == 1)
        assertTrue("ANCOUNT must be 0", u16At(query, 6) == 0)
        assertTrue("NSCOUNT must be 0", u16At(query, 8) == 0)
        assertTrue("ARCOUNT must be 0", u16At(query, 10) == 0)
    }

    @Test
    fun queryEncodesLabelsAndTrailingTypeClass() {
        val query = TunnelDnsHealth.buildQuery("irnic.ir")
        val text = String(query, Charsets.ISO_8859_1)
        assertTrue("label length prefix for 'irnic' missing", text.contains("\u0005irnic"))
        assertTrue("label length prefix for 'ir' missing", text.contains("\u0002ir"))
        val size = query.size
        assertTrue("root label missing", byteAt(query, size - 5) == 0x00)
        assertTrue("QTYPE must be A", byteAt(query, size - 4) == 0x00 && byteAt(query, size - 3) == 0x01)
        assertTrue("QCLASS must be IN", byteAt(query, size - 2) == 0x00 && byteAt(query, size - 1) == 0x01)
    }

    @Test
    fun transactionIdMustMatch() {
        val query = TunnelDnsHealth.buildQuery("irnic.ir")
        val reply = ByteArray(32)
        reply[0] = query[0]
        reply[1] = query[1]
        assertTrue(TunnelDnsHealth.matchesTransactionId(query, reply))
        reply[1] = (reply[1].toInt() xor 0xFF).toByte()
        assertFalse(TunnelDnsHealth.matchesTransactionId(query, reply))
        assertFalse("a runt reply is not an answer", TunnelDnsHealth.matchesTransactionId(query, ByteArray(4)))
    }

    @Test
    fun budgetStaysUnderOneSecond() {
        assertTrue("the whole batch must fit the 1 s connect budget", TunnelDnsHealth.TOTAL_BUDGET_MS <= 1_000L)
        assertTrue("one dropped datagram must not be a death sentence", TunnelDnsHealth.ATTEMPTS >= 2)
    }

    @Test
    fun emptyCustomListCostsNothing() {
        val assessment = TunnelDnsHealth.assess(emptyList())
        assertTrue(assessment.results.isEmpty())
        assertFalse(assessment.fallbackAlive)
        assertTrue(assessment.dead.isEmpty())
    }
}
