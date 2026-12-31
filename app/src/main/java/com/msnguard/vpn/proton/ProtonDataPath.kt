package com.msnguard.vpn.proton

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit

/**
 * The data-path proof: one real HTTP/1.1 request over the socket under test,
 * and only its 204 answer counts. A live job and a bound listener are not a
 * tunnel; a round trip that comes back is.
 *
 * The host, the path, the request shape, the answer deadline, the budget a
 * caller gives the whole proof and the expected status are the reference's.
 * Nothing here retries, and nothing here is guessed.
 */
object ProtonDataPath {
    const val PROBE_HOST = "www.gstatic.com"
    const val PROBE_PATH = "/generate_204"
    const val PROBE_PORT = 80
    const val EXPECTED_STATUS = 204

    /** How long the answer's first line may take once the request is written. */
    const val RESPONSE_TIMEOUT_MILLIS = 6_000L

    /** The budget a caller gives the whole proof, dial included. */
    const val VERIFY_TIMEOUT_MILLIS = 10_000L

    private const val USER_AGENT = "MSN-GUARD"
    private const val MAX_HEAD_BYTES = 128
    private const val CRLF = "\r\n"

    /** The reference's request line and headers, byte for byte. */
    fun request(): ByteArray =
        ("GET $PROBE_PATH HTTP/1.1$CRLF" +
            "Host: $PROBE_HOST$CRLF" +
            "Connection: close$CRLF" +
            "User-Agent: $USER_AGENT$CRLF$CRLF").toByteArray(Charsets.US_ASCII)

    /** The status of an HTTP status line, or null for anything that is not one. */
    fun statusCode(head: String): Int? {
        val line = head.lineSequence().firstOrNull()?.trim().orEmpty()
        val parts = line.split(' ')
        if (parts.size < 2 || !parts[0].startsWith("HTTP/")) return null
        return parts[1].toIntOrNull()
    }

    /**
     * Writes [request] on [socket] and reads the answer's head, waiting no
     * longer than [responseTimeoutMillis]. Returns the round trip in
     * milliseconds only for [EXPECTED_STATUS]; a refused, silent or foreign
     * answer is null. The socket is left open for the caller.
     */
    fun exchange(socket: Socket, responseTimeoutMillis: Long = RESPONSE_TIMEOUT_MILLIS): Long? {
        val started = System.nanoTime()
        return try {
            val output = socket.getOutputStream()
            output.write(request())
            output.flush()
            val head = readHead(socket, socket.getInputStream(), started, responseTimeoutMillis)
            if (head == null || statusCode(head) != EXPECTED_STATUS) {
                null
            } else {
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
            }
        } catch (_: IOException) {
            null
        }
    }

    /**
     * Dials [dial] and proves the data path over it, closing the socket either
     * way. Returns the round trip in milliseconds, or null when the door
     * refused the call or nothing answered 204 before the deadline.
     */
    fun probe(dial: () -> Socket, responseTimeoutMillis: Long = RESPONSE_TIMEOUT_MILLIS): Long? {
        val socket = try {
            dial()
        } catch (_: Throwable) {
            return null
        }
        return try {
            exchange(socket, responseTimeoutMillis)
        } finally {
            runCatching { socket.close() }
        }
    }

    /**
     * The answer's first line, stopping at its CRLF, at the head cap or at the
     * deadline. Every read gets only the time that is left, so a server that
     * trickles bytes cannot stretch the proof.
     */
    private fun readHead(
        socket: Socket,
        input: InputStream,
        started: Long,
        responseTimeoutMillis: Long,
    ): String? {
        val deadline = started + TimeUnit.MILLISECONDS.toNanos(responseTimeoutMillis)
        val head = ByteArrayOutputStream()
        val buffer = ByteArray(MAX_HEAD_BYTES)
        while (head.size() < MAX_HEAD_BYTES) {
            val left = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (left <= 0L) return null
            socket.soTimeout = left.toInt()
            val read = try {
                input.read(buffer)
            } catch (_: SocketTimeoutException) {
                return null
            } catch (_: IOException) {
                return null
            }
            if (read < 0) break
            if (read == 0) continue
            head.write(buffer, 0, read)
            val text = head.toString("ISO-8859-1")
            if (text.contains(CRLF) || head.size() >= MAX_HEAD_BYTES) return text
        }
        val text = head.toString("ISO-8859-1")
        return if (text.isEmpty()) null else text
    }
}
