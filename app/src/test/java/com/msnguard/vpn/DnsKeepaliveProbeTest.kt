package com.msnguard.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * 3.4.74: the app-side keepalive probe, pinned byte for byte.
 *
 * WhiteDNS's warm-up is: SOCKS5 greet, CONNECT 1.1.1.1:80, send a HEAD, and
 * accept ONLY an HTTP status line back. All four facts are asserted here, and
 * the whole probe is exercised against a real loopback SOCKS5 server — so this
 * is a test of the network code, not of a mock.
 */
class DnsKeepaliveProbeTest {

    @Test
    fun the_greeting_offers_no_authentication() {
        assertArrayEquals(byteArrayOf(0x05, 0x01, 0x00), DnsKeepaliveProbe.GREETING)
    }

    @Test
    fun the_connect_asks_the_proxy_for_1_1_1_1_port_80() {
        assertArrayEquals(
            byteArrayOf(0x05, 0x01, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x50),
            DnsKeepaliveProbe.CONNECT_IPV4_80,
        )
    }

    @Test
    fun the_head_request_is_exactly_these_bytes() {
        assertEquals(
            "HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\nUser-Agent: MSN-GUARD/1\r\n\r\n",
            String(DnsKeepaliveProbe.HEAD_REQUEST, Charsets.US_ASCII),
        )
    }

    @Test
    fun only_an_http_status_line_at_the_front_counts() {
        assertTrue(DnsKeepaliveProbe.statusLineOk("HTTP/1.1 200 OK\r\n"))
        assertTrue(DnsKeepaliveProbe.statusLineOk("HTTP/1.0 204"))
        assertTrue(DnsKeepaliveProbe.statusLineOk("HTTP/1.1 503 Service Unavailable"))
        assertFalse(DnsKeepaliveProbe.statusLineOk("HELLO"))
        assertFalse(DnsKeepaliveProbe.statusLineOk(""))
        assertFalse(DnsKeepaliveProbe.statusLineOk(" HTTP/1.1 200 OK"))
        assertFalse(DnsKeepaliveProbe.statusLineOk("HTTP/2 200"))
        assertFalse(DnsKeepaliveProbe.statusLineOk("HTTP/1.1 700 Nope"))
    }

    @Test
    fun a_real_socks_proxy_that_answers_is_a_pass() {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            runCatching {
                server.accept().use { client ->
                    val input = client.getInputStream()
                    val out = client.getOutputStream()
                    val greeting = ByteArray(3)
                    readFully(input, greeting)
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                    val connect = ByteArray(10)
                    readFully(input, connect)
                    // CONNECT accepted; BND.ADDR/BND.PORT zeroed.
                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                    readUntilBlankLine(input)
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".toByteArray())
                    out.flush()
                }
            }
        }.apply { isDaemon = true; start() }
        try {
            assertTrue(DnsKeepaliveProbe.probe(server.localPort, 2_000))
        } finally {
            server.close()
            t.join(1_000)
        }
    }

    @Test
    fun a_listener_that_never_answers_is_a_false_not_an_exception() {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val t = Thread {
            runCatching { server.accept().use { it.getInputStream().read(ByteArray(3)) } }
        }.apply { isDaemon = true; start() }
        try {
            // The silence must be a `false`, inside the socket timeout.
            val started = System.currentTimeMillis()
            assertFalse(DnsKeepaliveProbe.probe(server.localPort, 600))
            assertTrue(System.currentTimeMillis() - started < 4_000)
        } finally {
            server.close()
            t.join(1_000)
        }
    }

    @Test
    fun a_closed_port_is_a_false() {
        val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).let {
            val p = it.localPort
            it.close()
            p
        }
        assertFalse(DnsKeepaliveProbe.probe(port, 500))
    }

    private fun readFully(input: java.io.InputStream, into: ByteArray) {
        var offset = 0
        while (offset < into.size) {
            val n = input.read(into, offset, into.size - offset)
            if (n <= 0) return
            offset += n
        }
    }

    private fun readUntilBlankLine(input: java.io.InputStream): String {
        val sb = StringBuilder()
        var last4 = ""
        val buffer = ByteArray(1)
        while (true) {
            if (input.read(buffer) <= 0) break
            sb.append(buffer[0].toInt().toChar())
            last4 = (last4 + buffer[0].toInt().toChar()).takeLast(4)
            if (last4 == "\r\n\r\n") break
        }
        return sb.toString()
    }
}
