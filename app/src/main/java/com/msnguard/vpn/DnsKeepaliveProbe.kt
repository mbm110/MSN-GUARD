package com.msnguard.vpn

import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * 3.4.74: the one probe WhiteDNS's app-side warm-up uses, byte for byte.
 *
 * WhiteDNS keeps a DNS session warm from the APP, not from its engine: a small
 * job dials the session's own SOCKS5 listener, asks it to CONNECT to 1.1.1.1:80,
 * sends a HEAD request over that stream and waits for the HTTP status line to
 * come back. That is the only honest proof that the whole path — local SOCKS,
 * the DNS tunnel, the server's egress — is carrying traffic, and it is what
 * this release adds to MSN.
 *
 * Everything here is pure JVM and network-only to 127.0.0.1, so it is unit
 * tested for real (see DnsKeepaliveProbeTest): the byte sequences are pinned,
 * the status-line rule is pinned, and a loopback server answers a whole probe.
 *
 * It NEVER throws. A probe is an observation; a failure is a `false` and a log
 * line elsewhere. Nothing in this file can end, stop or fail a session.
 */
object DnsKeepaliveProbe {

    /** SOCKS5 greeting: version 5, one method offered, "no authentication". */
    val GREETING: ByteArray = byteArrayOf(0x05, 0x01, 0x00)

    /**
     * SOCKS5 CONNECT to 1.1.1.1:80.
     * `05 01 00 01` then IPv4 1.1.1.1 then port 0x0050 (80).
     */
    val CONNECT_IPV4_80: ByteArray = byteArrayOf(
        0x05, 0x01, 0x00, 0x01,
        0x01, 0x01, 0x01, 0x01,
        0x00, 0x50,
    )

    /** The HEAD request, exactly these bytes, US-ASCII. */
    val HEAD_REQUEST: ByteArray = (
        "HEAD / HTTP/1.1\r\n" +
            "Host: 1.1.1.1\r\n" +
            "Connection: close\r\n" +
            "User-Agent: MSN-GUARD/1\r\n" +
            "\r\n"
        ).toByteArray(Charsets.US_ASCII)

    /** `HTTP/1.[01] [1-5][0-9]{2}( .*)?` — the only accepted answer. */
    private val STATUS_LINE = Regex("""HTTP/1\.[01] [1-5][0-9]{2}( .*)?""")

    /**
     * True when [text] starts with an HTTP status line: `HTTP/1.1 200 OK`,
     * `HTTP/1.0 204`, … — and false for `HELLO`, an empty read, or a status
     * line that is not at the front of what came back.
     */
    fun statusLineOk(text: String): Boolean {
        val match = STATUS_LINE.find(text) ?: return false
        return match.range.first == 0
    }

    /**
     * One probe against the session's local SOCKS5 listener. Timeouts are the
     * same 4 s on connect, per-read and on the read that must reach the status
     * line; any error, EOF or timeout is `false`.
     */
    fun probe(port: Int, timeoutMs: Int = 4_000): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            socket.soTimeout = timeoutMs
            val out = socket.getOutputStream()
            val input = socket.getInputStream()

            out.write(GREETING)
            out.flush()
            val greeting = ByteArray(2)
            if (!readFully(input, greeting)) false
            else if (greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) false
            else {
                out.write(CONNECT_IPV4_80)
                out.flush()
                val reply = ByteArray(4)
                if (!readFully(input, reply)) false
                else if (reply[0] != 0x05.toByte() || reply[1] != 0x00.toByte()) false
                else if (!skipBoundAddress(input, reply[3].toInt() and 0xFF)) false
                else {
                    out.write(HEAD_REQUEST)
                    out.flush()
                    val buffer = ByteArray(512)
                    val read = input.read(buffer)
                    read > 0 && statusLineOk(String(buffer, 0, read, Charsets.ISO_8859_1))
                }
            }
        }
    } catch (_: Throwable) {
        // A probe that cannot answer is a false, never an exception.
        false
    }

    /** The BND.ADDR/BND.PORT tail of a CONNECT reply, per address type. */
    private fun skipBoundAddress(input: InputStream, atyp: Int): Boolean = when (atyp) {
        0x01 -> readFully(input, ByteArray(4 + 2))
        0x04 -> readFully(input, ByteArray(16 + 2))
        0x03 -> {
            val length = ByteArray(1)
            readFully(input, length) &&
                readFully(input, ByteArray((length[0].toInt() and 0xFF) + 2))
        }
        else -> false
    }

    private fun readFully(input: InputStream, into: ByteArray): Boolean {
        var offset = 0
        while (offset < into.size) {
            val n = input.read(into, offset, into.size - offset)
            if (n <= 0) return false
            offset += n
        }
        return true
    }
}
