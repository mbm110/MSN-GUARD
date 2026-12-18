package com.msnguard.vpn

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * One real request through a loopback SOCKS5 port: TLS to
 * `https://www.gstatic.com/generate_204`, the same URL the delay test uses.
 *
 * ## Why not `java.net.Proxy`
 *
 * `HttpURLConnection` with a SOCKS proxy hands name resolution to the JVM, which
 * resolves the probe host on the carrier link before connecting. On a network
 * where DNS is poisoned that fails and a perfectly good node scores as dead. The
 * SOCKS5 handshake is written by hand so the host name travels inside the
 * tunnel as an ATYP=3 request — the way the app's real traffic goes — and the
 * TLS session is opened on top of that socket with the same name (SNI and the
 * certificate check included).
 *
 * ## What counts as a pass
 *
 * HTTP 200 or 204, body read to the end. The pinned delay probe accepts both and
 * nothing else, so a captive portal's redirect is a failure.
 */
object ShardProbe {

    private const val HOST = "www.gstatic.com"
    private const val PATH = "/generate_204"
    private const val PORT = 443

    /** The hostname, for the routing rule that must send the probe through the node. */
    val RULE_HOSTS: List<String> = listOf(HOST)

    /** The port the probe is sent to, as an xray port list. */
    val RULE_PORTS: String = PORT.toString()

    /** TLS handshake budget, as the pinned probe sets its transport's. */
    const val TLS_HANDSHAKE_TIMEOUT_MS = 6_000

    /** The one request the reference delay test makes, as a URL. */
    const val PROBE_URL = "https://$HOST$PATH"

    /** Milliseconds the exchange took, or -1 with the reason it failed. */
    data class Timed(val ms: Long, val reason: String) {
        val ok: Boolean get() = ms >= 0
    }

    /** @param socksPort loopback SOCKS5 port. @param timeoutMs budget for the whole exchange. */
    fun check(socksPort: Int, timeoutMs: Int): Boolean =
        checkDetailed(socksPort, timeoutMs).first

    /** @return Pair(passed, reason) — "ok" on pass, otherwise the stage that failed. */
    fun checkDetailed(socksPort: Int, timeoutMs: Int): Pair<Boolean, String> {
        val r = timed(socksPort, System.currentTimeMillis() + timeoutMs)
        return if (r.ok) true to "ok" else false to r.reason
    }

    /**
     * One timed attempt, from the first SOCKS byte to the last of the body read.
     * @param deadline absolute wall-clock deadline the attempt must not pass.
     */
    fun timed(socksPort: Int, deadline: Long): Timed {
        val remaining = (deadline - System.currentTimeMillis()).toInt()
        if (remaining <= 0) return Timed(-1, "timeout")
        val start = System.nanoTime()
        var ssl: SSLSocket? = null
        var raw: Socket? = null
        try {
            raw = Socket()
            raw.tcpNoDelay = true
            raw.soTimeout = remaining
            try {
                raw.connect(InetSocketAddress("127.0.0.1", socksPort), remaining)
            } catch (e: SocketTimeoutException) {
                return Timed(-1, "tcp connect timeout to lo:$socksPort")
            } catch (e: java.net.ConnectException) {
                return Timed(-1, "tcp connect refused lo:$socksPort")
            } catch (e: Exception) {
                return Timed(-1, "tcp connect failed: ${e.javaClass.simpleName}")
            }

            val out = raw.getOutputStream()
            val inp = raw.getInputStream()
            val socks = socksConnect(out, inp, deadline)
            if (!socks.first) return Timed(-1, socks.second)

            val handshakeMs = minOf(TLS_HANDSHAKE_TIMEOUT_MS.toLong(), deadline - System.currentTimeMillis()).toInt()
            if (handshakeMs <= 0) return Timed(-1, "timeout")
            raw.soTimeout = handshakeMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            ssl = factory.createSocket(raw, HOST, PORT, true) as SSLSocket
            ssl.soTimeout = handshakeMs
            try {
                val params = ssl.sslParameters
                params.applicationProtocols = arrayOf("http/1.1")
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
            } catch (e: SocketTimeoutException) {
                return Timed(-1, "tls handshake timeout")
            } catch (e: javax.net.ssl.SSLException) {
                return Timed(-1, "tls handshake failed: ${e.message?.take(60) ?: e.javaClass.simpleName}")
            }

            val readLeft = (deadline - System.currentTimeMillis()).toInt()
            if (readLeft <= 0) return Timed(-1, "timeout")
            ssl.soTimeout = readLeft
            val req = "GET $PATH HTTP/1.1\r\n" +
                "Host: $HOST\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Accept: */*\r\n" +
                "Connection: close\r\n\r\n"
            val sslOut: OutputStream = ssl.outputStream
            val sslIn: InputStream = ssl.inputStream
            sslOut.write(req.toByteArray(Charsets.US_ASCII))
            sslOut.flush()

            val statusLine = readStatusLine(sslIn) ?: return Timed(-1, "no http status from $HOST")
            val code = statusLine.substringAfter(" ", "").substringBefore(" ", "").toIntOrNull()
            if (code != 200 && code != 204) return Timed(-1, "http ${statusLine.take(48)}")
            // Headers, then the body exactly as an HTTP/1.1 client frames it —
            // Go's io.Copy(io.Discard, resp.Body) in measureInstDelay: no body
            // for 204, Content-Length bytes, chunked frames, or to EOF.
            val headers = readHeaders(sslIn)
            try {
                readBody(sslIn, code, headers)
            } catch (e: SocketTimeoutException) {
                return Timed(-1, "read timeout")
            }
            if (System.currentTimeMillis() > deadline) return Timed(-1, "timeout")
            val ms = ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(0L)
            return Timed(ms, "ok")
        } catch (e: SocketTimeoutException) {
            return Timed(-1, "read timeout")
        } catch (e: Exception) {
            return Timed(-1, "error: ${e.javaClass.simpleName}: ${e.message?.take(60) ?: ""}")
        } finally {
            try { ssl?.close() } catch (_: Exception) {}
            try { raw?.close() } catch (_: Exception) {}
        }
    }

    private fun socksConnect(
        output: OutputStream,
        input: InputStream,
        deadline: Long,
    ): Pair<Boolean, String> {
        try {
            output.write(byteArrayOf(0x05, 0x01, 0x00)); output.flush()
        } catch (_: Exception) { return false to "socks greeting write failed" }
        val greeting = readExactly(input, 2) ?: return false to "socks greeting no reply"
        if (greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) {
            return false to "socks greeting rejected 0x${greeting[1].toInt().and(0xFF).toString(16)}"
        }
        val hostBytes = HOST.toByteArray(Charsets.US_ASCII)
        val request = ByteArray(7 + hostBytes.size)
        request[0] = 0x05
        request[1] = 0x01 // CONNECT
        request[2] = 0x00
        request[3] = 0x03 // ATYP domain: the node resolves it, not us
        request[4] = hostBytes.size.toByte()
        System.arraycopy(hostBytes, 0, request, 5, hostBytes.size)
        request[5 + hostBytes.size] = ((PORT shr 8) and 0xFF).toByte()
        request[6 + hostBytes.size] = (PORT and 0xFF).toByte()
        try {
            output.write(request); output.flush()
        } catch (_: Exception) { return false to "socks connect write failed" }

        val reply = readExactly(input, 4) ?: return false to "socks connect no reply"
        if (reply[1] != 0x00.toByte()) {
            return false to "socks reply 0x${reply[1].toInt().and(0xFF).toString(16)} for $HOST"
        }
        val addressLength = when (reply[3].toInt() and 0xFF) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> (readExactly(input, 1)?.get(0)?.toInt()?.and(0xFF)) ?: return false to "socks bnd addr len missing"
            else -> return false to "socks bnd atyp 0x${reply[3].toInt().and(0xFF).toString(16)}"
        }
        readExactly(input, addressLength + 2) ?: return false to "socks bnd addr truncated"
        if (System.currentTimeMillis() > deadline) return false to "timeout"
        return true to "ok"
    }

    private fun readStatusLine(input: InputStream): String? {
        val builder = StringBuilder(64)
        while (builder.length < 4096) {
            val byte = input.read()
            if (byte < 0) return builder.takeIf { it.isNotEmpty() }?.toString()
            if (byte == '\n'.code) return builder.toString()
            if (byte != '\r'.code) builder.append(byte.toChar())
        }
        return builder.toString()
    }

    /** Header lines up to the blank one; names lower-cased, repeated names kept last. */
    private fun readHeaders(input: InputStream): Map<String, String> {
        val headers = HashMap<String, String>()
        while (true) {
            val line = readStatusLine(input) ?: return headers
            if (line.isEmpty()) return headers
            val colon = line.indexOf(':')
            if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
        }
    }

    /**
     * The response body as HTTP/1.1 frames it: nothing for 204/304, a
     * Content-Length byte count, chunked frames, else everything to EOF. This is
     * what Go's io.Copy(io.Discard, resp.Body) consumes; a 204 therefore passes
     * as soon as its headers are in, without waiting for the peer to close.
     */
    private fun readBody(input: InputStream, code: Int, headers: Map<String, String>) {
        if (code == 204 || code == 304) return
        if ((headers["transfer-encoding"] ?: "").lowercase().contains("chunked")) {
            while (true) {
                val sizeLine = readStatusLine(input) ?: return
                val size = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: return
                if (size == 0) {
                    while (true) {
                        val trailer = readStatusLine(input) ?: return
                        if (trailer.isEmpty()) return
                    }
                }
                skipExactly(input, size.toLong())
                readStatusLine(input)
            }
        }
        val length = headers["content-length"]?.toLongOrNull()
        if (length != null) {
            skipExactly(input, length)
            return
        }
        val buf = ByteArray(4096)
        while (input.read(buf) >= 0) { /* drain to EOF */ }
    }

    private fun skipExactly(input: InputStream, count: Long) {
        var left = count
        val buf = ByteArray(4096)
        while (left > 0) {
            val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n < 0) return
            left -= n
        }
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray? {
        val buffer = ByteArray(count)
        var read = 0
        while (read < count) {
            val n = input.read(buffer, read, count - read)
            if (n < 0) return null
            read += n
        }
        return buffer
    }
}
