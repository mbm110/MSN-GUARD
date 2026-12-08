package com.msnguard.vpn

import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.75: the DNS proxy's HTTP face, on port 10887.
 *
 * In proxy mode the engine's own SOCKS5 listener is published directly — the
 * extra SOCKS front is gone, so the engine's UDP ASSOCIATE (DNS only) reaches
 * the user like it does in WhiteDNS. Windows takes an HTTP proxy system-wide
 * while SOCKS has to be configured per application, so the same session also
 * offers the port a browser and a Windows box expect. Nothing here is a second
 * tunnel: every request is dialled through the engine's SOCKS5 listener, so the
 * byte path is identical to a SOCKS client's.
 *
 * Two request forms are handled, because they are the two an HTTP proxy
 * receives:
 *   - `CONNECT host:port HTTP/1.1` — the TLS case. Answer 200 and relay bytes.
 *   - `GET http://host/path HTTP/1.1` — the absolute-form case. Rewrite the
 *     request line to origin form and relay the response untouched.
 *
 * Anything else gets a short 4xx. This object owns no state beyond its
 * listener, and every connection is its own daemon thread: a client that stalls
 * costs one thread, never the session.
 */
object MasterDnsHttpBridge {

    /** The port every HTTP-proxy client is told to use. */
    const val PORT = 10887

    /** Headers are read in one go; this is the ceiling that keeps it bounded. */
    private const val MAX_HEADER_BYTES = 16 * 1024

    /** A client that opens a connection and then says nothing is not a client. */
    private const val HEADER_TIMEOUT_MS = 5_000

    /** The engine's SOCKS greeting and CONNECT replies. */
    private const val SOCKS_GREETING_BYTES = 3

    private val running = AtomicBoolean(false)

    /** Established client sockets, so [stop] can end tunnels that are still open. */
    private val live = java.util.concurrent.ConcurrentHashMap.newKeySet<Socket>()

    @Volatile private var server: ServerSocket? = null
    @Volatile private var acceptor: Thread? = null
    @Volatile private var upstreamPort: Int = MasterDnsEngine.PORT

    /** How long [stop] waits for the accept loop before leaving it to die. */
    private const val STOP_JOIN_MS = 500L

    val isRunning: Boolean get() = running.get()

    /**
     * Binds [host]:10887 and relays through the engine on [socksPort].
     *
     * Returns false when the port cannot be bound — the caller treats that as a
     * failed connect rather than a session without its HTTP face.
     */
    fun start(host: String, socksPort: Int): Boolean {
        stop()
        upstreamPort = socksPort
        val socket = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(host, PORT), 16)
            }
        } catch (t: Throwable) {
            ConnectionLog.record("HTTP proxy: cannot bind $host:$PORT — ${t.message}")
            return false
        }
        server = socket
        running.set(true)
        acceptor = Thread({
            while (running.get()) {
                val client = try {
                    socket.accept()
                } catch (_: Throwable) {
                    // Closed by stop(), or a transient accept error; either way
                    // the loop's own condition decides whether to go on.
                    if (running.get()) continue else break
                }
                Thread({ serve(client) }, "HttpProxyClient").apply { isDaemon = true }.start()
            }
        }, "HttpProxyAccept").apply { isDaemon = true }
        acceptor?.start()
        ConnectionLog.record("HTTP proxy: listening on $host:$PORT → SOCKS 127.0.0.1:$socksPort")
        return true
    }

    fun stop() {
        running.set(false)
        live.forEach { runCatching { it.close() } }
        live.clear()
        val socket = server
        server = null
        runCatching { socket?.close() }
        runCatching { acceptor?.join(STOP_JOIN_MS) }
        acceptor = null
    }

    private fun serve(client: Socket) {
        var upstream: Socket? = null
        live.add(client)
        try {
            client.soTimeout = HEADER_TIMEOUT_MS
            val input = client.getInputStream()
            val head = readHead(input) ?: return
            val requestLine = head.substringBefore("\r\n")
            val parts = requestLine.split(' ')
            if (parts.size < 3) {
                refuse(client, "400 Bad Request")
                return
            }
            val method = parts[0].uppercase()
            val target = parts[1]
            val version = parts[2]

            if (method == "CONNECT") {
                val hostPort = splitHostPort(target, 443) ?: run {
                    refuse(client, "400 Bad Request")
                    return
                }
                upstream = dial(hostPort.first, hostPort.second) ?: run {
                    refuse(client, "502 Bad Gateway")
                    return
                }
                client.getOutputStream().apply {
                    write("HTTP/1.1 200 Connection established\r\n\r\n".toByteArray())
                    flush()
                }
                client.soTimeout = 0
                relay(client, upstream)
                return
            }

            if (!target.startsWith("http://", ignoreCase = true)) {
                refuse(client, "400 Bad Request")
                return
            }
            // http://host[:port]/path → host, port and origin-form path.
            val rest = target.substring("http://".length)
            val slash = rest.indexOf('/')
            val authority = if (slash < 0) rest else rest.substring(0, slash)
            val path = if (slash < 0) "/" else rest.substring(slash)
            val hostPort = splitHostPort(authority, 80) ?: run {
                refuse(client, "400 Bad Request")
                return
            }
            upstream = dial(hostPort.first, hostPort.second) ?: run {
                refuse(client, "502 Bad Gateway")
                return
            }
            val headers = head.substringAfter("\r\n", "")
            val rewritten = buildString {
                append(method).append(' ').append(path).append(' ').append(version).append("\r\n")
                // Proxy-Connection is hop-by-hop and the origin does not know it.
                headers.lineSequence().forEach { line ->
                    if (line.isNotBlank() &&
                        !line.startsWith("Proxy-Connection:", ignoreCase = true)
                    ) {
                        append(line).append("\r\n")
                    }
                }
                append("\r\n")
            }
            upstream.getOutputStream().apply {
                write(rewritten.toByteArray())
                flush()
            }
            client.soTimeout = 0
            relay(client, upstream)
        } catch (_: Throwable) {
            // A broken client is not a broken session.
        } finally {
            live.remove(client)
            runCatching { upstream?.close() }
            runCatching { client.close() }
        }
    }

    /** Reads up to and including the blank line that ends the request head. */
    private fun readHead(input: InputStream): String? {
        val buffer = StringBuilder()
        var total = 0
        while (true) {
            val b = input.read()
            if (b < 0) return if (buffer.isEmpty()) null else buffer.toString()
            total++
            if (total > MAX_HEADER_BYTES) return null
            buffer.append(b.toChar())
            if (buffer.endsWith("\r\n\r\n")) return buffer.toString()
        }
    }

    /** "host:port" or "host" → (host, defaultPort). IPv6 literals keep their brackets off. */
    private fun splitHostPort(value: String, defaultPort: Int): Pair<String, Int>? {
        if (value.isBlank()) return null
        if (value.startsWith("[")) {
            val end = value.indexOf(']')
            if (end < 0) return null
            val host = value.substring(1, end)
            val port = value.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            return host to port
        }
        val colon = value.lastIndexOf(':')
        if (colon < 0) return value to defaultPort
        val host = value.substring(0, colon)
        val port = value.substring(colon + 1).toIntOrNull() ?: return null
        if (host.isBlank()) return null
        return host to port
    }

    /** SOCKS5 CONNECT through the engine; null when it refuses. */
    private fun dial(host: String, port: Int): Socket? {
        val socket = Socket()
        return try {
            socket.connect(InetSocketAddress("127.0.0.1", upstreamPort), HEADER_TIMEOUT_MS)
            socket.soTimeout = HEADER_TIMEOUT_MS
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val greeting = ByteArray(2)
            if (!readFully(input, greeting) || greeting[0] != 0x05.toByte() || greeting[1] != 0x00.toByte()) {
                runCatching { socket.close() }
                return null
            }
            val request = buildList<Byte> {
                add(0x05); add(0x01); add(0x00)
                if (isIpv4(host)) {
                    add(0x01)
                    host.split('.').forEach { part -> add((part.toIntOrNull() ?: 0).toByte()) }
                } else {
                    add(0x03)
                    val name = host.toByteArray()
                    add(name.size.toByte())
                    name.forEach { add(it) }
                }
                add((port shr 8).toByte())
                add((port and 0xff).toByte())
            }.toByteArray()
            out.write(request)
            out.flush()
            val reply = ByteArray(4)
            if (!readFully(input, reply) || reply[1] != 0x00.toByte()) {
                runCatching { socket.close() }
                return null
            }
            // Drain the bound address so the stream starts at the payload.
            val skip = when (reply[3].toInt()) {
                0x01 -> 4 + 2
                0x04 -> 16 + 2
                0x03 -> {
                    val len = ByteArray(1)
                    if (!readFully(input, len)) {
                        runCatching { socket.close() }
                        return null
                    }
                    len[0].toInt() + 2
                }
                else -> 6
            }
            if (!readFully(input, ByteArray(skip))) {
                runCatching { socket.close() }
                return null
            }
            socket.soTimeout = 0
            socket
        } catch (_: Throwable) {
            runCatching { socket.close() }
            null
        }
    }

    private fun isIpv4(host: String): Boolean {
        val parts = host.split('.')
        return parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }
    }

    private fun readFully(input: InputStream, buffer: ByteArray): Boolean {
        var read = 0
        while (read < buffer.size) {
            val n = input.read(buffer, read, buffer.size - read)
            if (n < 0) return false
            read += n
        }
        return true
    }

    private fun refuse(client: Socket, status: String) {
        runCatching {
            client.getOutputStream().apply {
                write("HTTP/1.1 $status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                flush()
            }
        }
    }

    /** Copies both directions until either side closes; returns when both stop. */
    private fun relay(client: Socket, upstream: Socket) {
        val up = Thread({
            copy(client.getInputStream(), upstream.getOutputStream())
            runCatching { upstream.shutdownOutput() }
        }, "HttpProxyUp").apply { isDaemon = true }
        val down = Thread({
            copy(upstream.getInputStream(), client.getOutputStream())
            runCatching { client.shutdownOutput() }
        }, "HttpProxyDown").apply { isDaemon = true }
        up.start()
        down.start()
        up.join()
        down.join()
    }

    private fun copy(input: InputStream, output: OutputStream) {
        val buffer = ByteArray(16 * 1024)
        try {
            while (true) {
                val n = input.read(buffer)
                if (n < 0) return
                output.write(buffer, 0, n)
                output.flush()
            }
        } catch (_: Throwable) {
            // Normal end: one side went away.
        }
    }
}
