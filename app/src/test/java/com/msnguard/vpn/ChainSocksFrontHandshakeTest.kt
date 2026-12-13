package com.msnguard.vpn

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * 3.5.5: the chained front's SOCKS5 handshake, checked on the wire.
 *
 * ## Why this file exists
 *
 * The 3.5.2 front wrote its greeting and the CONNECT request into one buffer and
 * flushed them together. The listener read the three greeting bytes, found ten
 * more — a 4-byte header plus an IPv4 address and port — already in its buffer,
 * answered "socks5NegotiateAuth: Failed to flush buffers: 10 bytes left after s0
 * message" and closed. 563 flows died that way in one session while the tunnel
 * itself was healthy: connected, carrying nothing.
 *
 * No test could see it. The contract tests read the source and asserted that a
 * greeting was written before a request — true, and useless: both left in the same
 * flush, so on the wire there was no order at all.
 *
 * These checks run the real object against real sockets and ask the listener what
 * it actually received, and when. That is the property, and it is the one that was
 * broken.
 *
 * ## How arrival time is observed
 *
 * [FakeListener] reads the greeting, then *waits* for a byte that should not exist
 * before it answers: a blocking read with a short timeout. A pipelined request
 * returns at once; a correct implementation returns nothing. Whatever the probe
 * does collect is pushed back through [WireReader.adopt] so a failure reports both
 * facts instead of derailing the rest of the parse.
 */
class ChainSocksFrontHandshakeTest {

    private var frontStarted = false
    private var listener: FakeListener? = null

    @After
    fun tearDown() {
        if (frontStarted) ChainSocksFront.stop()
        frontStarted = false
        listener?.close()
        listener = null
    }

    // --------------------------------------------------------------- ordering

    @Test
    fun the_request_cannot_reach_the_listener_before_its_greeting_reply() {
        val fake = serveListener()
        val port = startFront(fake)

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            assertArrayEquals(byteArrayOf(5, 0), readExactly(client.getInputStream(), 2))

            client.getOutputStream().apply { write(CONNECT_REQUEST); flush() }
            assertEquals(REP_SUCCESS, readExactly(client.getInputStream(), 10)[1].toInt())

            assertTrue("listener never finished", fake.done.await(5, TimeUnit.SECONDS))

            // The whole point of this file.
            assertArrayEquals(
                "the listener received ${fake.earlyBytes.size} byte(s) before answering the " +
                    "greeting: the request and the greeting left in one flush",
                ByteArray(0), fake.earlyBytes,
            )
            assertArrayEquals("the greeting itself", GREETING, fake.greeting)
        }
    }

    @Test
    fun the_request_is_forwarded_verbatim_after_the_handshake() {
        val fake = serveListener()
        val port = startFront(fake)

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            readExactly(client.getInputStream(), 2)
            client.getOutputStream().apply { write(CONNECT_REQUEST); flush() }
            readExactly(client.getInputStream(), 10)
            assertTrue("listener never finished", fake.done.await(5, TimeUnit.SECONDS))
            assertArrayEquals(
                "the CONNECT request must arrive byte for byte, not re-encoded",
                CONNECT_REQUEST, fake.request,
            )
        }
    }

    @Test
    fun a_named_target_is_forwarded_as_a_name() {
        val fake = serveListener()
        val port = startFront(fake)

        val name = "example.com"
        val request = byteArrayOf(5, 1, 0, 3, name.length.toByte()) +
            name.toByteArray(Charsets.US_ASCII) + byteArrayOf(0x01, 0xBB.toByte())

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            readExactly(client.getInputStream(), 2)
            client.getOutputStream().apply { write(request); flush() }
            readExactly(client.getInputStream(), 10)
            assertTrue("listener never finished", fake.done.await(5, TimeUnit.SECONDS))
            assertArrayEquals("a domain request goes upstream as a domain", request, fake.request)
        }
    }

    // -------------------------------------------------------- buffered bytes

    @Test
    fun payload_sent_with_the_request_is_not_lost() {
        // A TUN engine can replay an app's first write in the same segment as the
        // handshake. Those bytes land in the front's BufferedInputStream and not on
        // the socket, so a pump reading the raw stream returns zero, closes the
        // flow, and the app's first bytes never leave the phone.
        val fake = serveListener()
        val port = startFront(fake)
        val payload = "hello-from-the-app".toByteArray(Charsets.US_ASCII)

        connect(port).use { client ->
            // Greeting, request and payload in one single write.
            client.getOutputStream().apply {
                write(GREETING + CONNECT_REQUEST + payload)
                flush()
            }
            assertArrayEquals(byteArrayOf(5, 0), readExactly(client.getInputStream(), 2))
            assertEquals(REP_SUCCESS, readExactly(client.getInputStream(), 10)[1].toInt())

            // The listener echoes what it receives, so this returns only if the
            // payload crossed.
            assertArrayEquals(
                "payload written with the handshake",
                payload, readExactly(client.getInputStream(), payload.size),
            )
            assertArrayEquals("payload seen upstream", payload, fake.payload)
        }
    }

    @Test
    fun a_normal_flow_carries_data_both_ways() {
        val fake = serveListener()
        val port = startFront(fake)
        val out = "ping".toByteArray(Charsets.US_ASCII)

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            readExactly(client.getInputStream(), 2)
            client.getOutputStream().apply { write(CONNECT_REQUEST); flush() }
            readExactly(client.getInputStream(), 10)

            client.getOutputStream().apply { write(out); flush() }
            assertArrayEquals(out, readExactly(client.getInputStream(), out.size))
            assertArrayEquals(ByteArray(0), fake.earlyBytes)
        }
    }

    // ------------------------------------------------------------- refusals

    @Test
    fun udp_associate_is_still_refused_at_once_and_counted_once() {
        val fake = serveListener()
        val port = startFront(fake)
        val before = ChainSocksFront.rejectedCount
        val logBefore = ConnectionLog.snapshot().size

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            readExactly(client.getInputStream(), 2)
            client.getOutputStream().apply {
                write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
                flush()
            }
            assertEquals(
                "UDP ASSOCIATE must be answered at once, not ignored",
                REP_CMD_NOT_SUPPORTED, readExactly(client.getInputStream(), 10)[1].toInt(),
            )
        }

        // One rejection per request, and still one log line for the first.
        assertEquals(before + 1, ChainSocksFront.rejectedCount)
        assertEquals(1, ConnectionLog.snapshot().size - logBefore)
        // Refused means never forwarded: the listener is never dialled.
        assertTrue(
            "a refused request must not open an upstream connection",
            !fake.done.await(300, TimeUnit.MILLISECONDS),
        )
    }

    @Test
    fun bind_is_still_refused_and_counted_once() {
        val fake = serveListener()
        val port = startFront(fake)
        val before = ChainSocksFront.rejectedCount

        connect(port).use { client ->
            client.getOutputStream().apply { write(GREETING); flush() }
            readExactly(client.getInputStream(), 2)
            client.getOutputStream().apply {
                write(byteArrayOf(5, 2, 0, 1, 0, 0, 0, 0, 0, 0))
                flush()
            }
            assertEquals(
                REP_CMD_NOT_SUPPORTED, readExactly(client.getInputStream(), 10)[1].toInt(),
            )
        }
        assertEquals(before + 1, ChainSocksFront.rejectedCount)
    }

    @Test
    fun a_client_that_offers_only_a_method_we_do_not_speak_is_told_so() {
        val fake = serveListener()
        val port = startFront(fake)

        connect(port).use { client ->
            client.getOutputStream().apply { write(byteArrayOf(5, 1, 2)); flush() }
            assertArrayEquals(byteArrayOf(5, 0xFF.toByte()), readExactly(client.getInputStream(), 2))
        }
        assertTrue(
            "a rejected method must not open an upstream connection",
            !fake.done.await(300, TimeUnit.MILLISECONDS),
        )
    }

    // ------------------------------------------------------------- utilities

    private fun serveListener(): FakeListener {
        val fake = FakeListener()
        listener = fake
        fake.serve()
        return fake
    }

    private fun startFront(fake: FakeListener): Int {
        val port = freePort()
        assertTrue("front did not start", ChainSocksFront.start(port, fake.port))
        frontStarted = true
        return port
    }

    private fun freePort(): Int =
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    private fun connect(port: Int): Socket = Socket().apply {
        tcpNoDelay = true
        soTimeout = 5_000
        connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 3_000)
    }

    private fun readExactly(input: InputStream, count: Int): ByteArray {
        val out = ByteArray(count)
        var filled = 0
        while (filled < count) {
            val read = input.read(out, filled, count - filled)
            if (read < 0) throw IllegalStateException("stream closed after $filled of $count bytes")
            filled += read
        }
        return out
    }

    /**
     * The listener the front talks to, reduced to what has to be observed: what
     * arrived, in which order, and when.
     */
    private class FakeListener {
        private val server = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = server.localPort
        val done = CountDownLatch(1)

        @Volatile var greeting: ByteArray = ByteArray(0)
        @Volatile var earlyBytes: ByteArray = ByteArray(0)
        @Volatile var request: ByteArray = ByteArray(0)
        @Volatile var payload: ByteArray = ByteArray(0)

        fun serve() {
            Thread({
                try {
                    server.accept().use { socket ->
                        socket.tcpNoDelay = true
                        socket.soTimeout = HANDSHAKE_TIMEOUT_MS
                        val input = socket.getInputStream()
                        val output = socket.getOutputStream()
                        val reader = WireReader(input)

                        greeting = reader.readFully(3)

                        // Anything arriving before the reply below was pipelined. A
                        // blocking read with a short timeout is the measurement: a
                        // byte already in flight returns at once; a correct
                        // implementation returns nothing.
                        socket.soTimeout = EARLY_PROBE_MS
                        val probe = ByteArray(64)
                        val early = try {
                            input.read(probe)
                        } catch (_: SocketTimeoutException) {
                            0
                        }
                        socket.soTimeout = HANDSHAKE_TIMEOUT_MS
                        if (early > 0) {
                            earlyBytes = probe.copyOf(early)
                            reader.adopt(earlyBytes)
                        }

                        output.write(byteArrayOf(5, 0))
                        output.flush()

                        val header = reader.readFully(4)
                        val block = when (header[3].toInt() and 0xFF) {
                            ATYP_IPV4 -> reader.readFully(6)
                            ATYP_IPV6 -> reader.readFully(18)
                            ATYP_DOMAIN -> {
                                // The length byte has to go back at the head of the
                                // block: on the wire a domain request is
                                // header + length + name + port, so a block built
                                // without it is one byte short against what the
                                // client actually sent.
                                val length = reader.readFully(1)[0].toInt() and 0xFF
                                byteArrayOf(length.toByte()) + reader.readFully(length + 2)
                            }
                            else -> ByteArray(0)
                        }
                        request = header + block

                        output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                        output.flush()

                        if ((header[1].toInt() and 0xFF) == CMD_CONNECT) {
                            // Short, and distinct from the handshake timeout: a test
                            // that sends no payload waits this out before the socket
                            // closes, and the tests above await that close.
                            socket.soTimeout = PAYLOAD_PROBE_MS
                            val buffer = ByteArray(256)
                            val read = try {
                                input.read(buffer)
                            } catch (_: SocketTimeoutException) {
                                0
                            }
                            if (read > 0) {
                                payload = buffer.copyOf(read)
                                output.write(payload)
                                output.flush()
                            }
                        }
                    }
                } catch (_: Throwable) {
                    // accept() throws when the server is closed at tear-down.
                } finally {
                    done.countDown()
                }
            }, "fake-listener").apply { isDaemon = true }.start()
        }

        fun close() {
            try { server.close() } catch (_: Throwable) {}
        }

        private companion object {
            /** Long enough for a pipelined byte on loopback to be in hand. */
            const val EARLY_PROBE_MS = 250
            /** How long the listener waits for payload before closing a quiet flow. */
            const val PAYLOAD_PROBE_MS = 400
            const val HANDSHAKE_TIMEOUT_MS = 5_000
            const val CMD_CONNECT = 1
            const val ATYP_IPV4 = 1
            const val ATYP_DOMAIN = 3
            const val ATYP_IPV6 = 4
        }
    }

    /**
     * Reads from a socket, with room for bytes the probe read first.
     *
     * Without this the probe would consume the very bytes it is measuring, and the
     * rest of the parse would read a stream that had lost them — turning a clear
     * failure ("the listener got 10 bytes early") into a confusing one.
     */
    private class WireReader(private val input: InputStream) {
        private var pending = ByteArray(0)
        private var position = 0

        fun adopt(bytes: ByteArray) {
            pending = bytes
            position = 0
        }

        fun readFully(count: Int): ByteArray {
            val out = ByteArray(count)
            var filled = 0
            while (filled < count) {
                if (position < pending.size) {
                    out[filled++] = pending[position++]
                } else {
                    val byte = input.read()
                    if (byte < 0) throw IllegalStateException(
                        "stream ended after $filled of $count bytes"
                    )
                    out[filled++] = byte.toByte()
                }
            }
            return out
        }
    }

    private companion object {
        val GREETING = byteArrayOf(5, 1, 0)

        /** CONNECT to 127.0.0.1:443 — header plus ATYP_IPV4 address and port. */
        val CONNECT_REQUEST = byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, 0x01, 0xBB.toByte())

        const val REP_SUCCESS = 0
        const val REP_CMD_NOT_SUPPORTED = 7
    }
}

/**
 * Direct-execution guard:
 * `java -cp <test classpath> com.msnguard.vpn.ChainSocksFrontHandshakeKt`
 * runs every check and prints the count, with no JUnit runner involved.
 *
 * Kept because the failure these checks guard against reached a phone while every
 * source-level test was green; being able to run it by hand, and read the number,
 * is worth the twenty lines.
 */
fun main() {
    val test = ChainSocksFrontHandshakeTest()
    val checks: List<Pair<String, () -> Unit>> = listOf(
        "the_request_cannot_reach_the_listener_before_its_greeting_reply"
            to test::the_request_cannot_reach_the_listener_before_its_greeting_reply,
        "the_request_is_forwarded_verbatim_after_the_handshake"
            to test::the_request_is_forwarded_verbatim_after_the_handshake,
        "a_named_target_is_forwarded_as_a_name"
            to test::a_named_target_is_forwarded_as_a_name,
        "payload_sent_with_the_request_is_not_lost"
            to test::payload_sent_with_the_request_is_not_lost,
        "a_normal_flow_carries_data_both_ways"
            to test::a_normal_flow_carries_data_both_ways,
        "udp_associate_is_still_refused_at_once_and_counted_once"
            to test::udp_associate_is_still_refused_at_once_and_counted_once,
        "bind_is_still_refused_and_counted_once"
            to test::bind_is_still_refused_and_counted_once,
        "a_client_that_offers_only_a_method_we_do_not_speak_is_told_so"
            to test::a_client_that_offers_only_a_method_we_do_not_speak_is_told_so,
    )
    var passed = 0
    var failed = 0
    for ((name, check) in checks) {
        try {
            check()
            passed++
            println("PASS  $name")
        } catch (t: Throwable) {
            failed++
            println("FAIL  $name — ${t.message}")
        } finally {
            test.tearDown()
        }
    }
    println("$passed/${checks.size} checks passed, $failed failed")
    if (failed > 0) kotlin.system.exitProcess(1)
}
