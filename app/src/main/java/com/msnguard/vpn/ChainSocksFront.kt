package com.msnguard.vpn

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicLong

/**
 * The SOCKS5 front the chained Psiphon path puts in front of Psiphon's own
 * listener, so that a UDP ASSOCIATE is answered once and dropped instead of
 * being retried forever.
 *
 * ## What the field log showed
 *
 * On a chained session the TUN engine (Hev, with its UDP mode on) sends a SOCKS5
 * UDP ASSOCIATE — command 0x03 — to Psiphon's listener for every UDP flow the
 * device opens. Psiphon's listener is CONNECT-only and rejects each one, and the
 * engine retries per flow, so the session log filled with a stream of 0x03
 * rejections while every app's UDP attempt waited out a timeout before falling
 * back to TCP.
 *
 * ## What this does instead
 *
 * It terminates the engine's SOCKS connection and speaks SOCKS5 back to it:
 *
 *   - CONNECT (0x01) is forwarded to Psiphon byte for byte, and the reply is
 *     relayed back. The request is never re-encoded here — the safest possible
 *     relay is one that does not parse and rebuild what it was given.
 *   - UDP ASSOCIATE (0x03) and BIND (0x02) are answered immediately with
 *     "command not supported" and the connection is closed. A reply the engine
 *     can read in one packet is what makes it give up at once and use TCP,
 *     instead of waiting on a socket that will never carry a datagram.
 *   - The rejections are counted, and logged on the first one and then sparsely.
 *     One line per rejected flow would put back the log flood this exists to
 *     remove.
 *
 * ## Scope
 *
 * Every Psiphon path starts this — chained and Psiphon-only alike. It was
 * chained-only until 3.5.9, and the device log then showed the cost of leaving
 * the Psiphon-only path without it: the same UDP commands that this front
 * answers in one packet reached Psiphon's listener instead (122 times in one
 * Zeptun session, 17 in one Hev session) and no tunnel survived. Every other
 * transport keeps its own listener and its own behaviour: Tor has [TorSocksFront]
 * (which owns an in-process udpgw server and must keep UDP routed to it), and
 * SHARD has [ShardSocksFront].
 */
object ChainSocksFront {
    private const val TAG = "ChainSocksFront"

    /**
     * Local port for this front. The block 1819–1827 is taken (Psiphon 1819,
     * chain xray 1820, Tor 1821–1823, SHARD 1825, WARP exit 1826, the UDP front
     * 1827), so the front takes the next one and stays off every one of them.
     */
    const val LISTEN_PORT = 1828

    private const val SOCKS_VERSION = 5
    private const val CMD_CONNECT = 1
    private const val CMD_BIND = 2
    private const val CMD_UDP_ASSOCIATE = 3

    private const val ATYP_IPV4 = 1
    private const val ATYP_DOMAIN = 3
    private const val ATYP_IPV6 = 4

    private const val METHOD_NO_AUTH = 0
    private const val METHOD_NONE_ACCEPTABLE = 0xFF

    private const val REP_SUCCESS = 0
    private const val REP_GENERAL_FAILURE = 1
    private const val REP_CMD_NOT_SUPPORTED = 7

    private const val UPSTREAM_TIMEOUT_MS = 30_000

    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var upstreamPort: Int = 0

    @Volatile private var running = false

    /** Rejected non-CONNECT requests this session. */
    private val rejected = AtomicLong(0)

    /**
     * CONNECTs whose target was a literal address inside the engine's own
     * fake-IP range — 100.64.0.0/10 for Hev's mapped DNS ([HevEngine] writes
     * `network: 100.64.0.0`, `netmask: 255.192.0.0`), 198.18.0.0/15 for
     * Zeptun's fake_ip table ([ZeptunEngine]).
     *
     * A real app never dials those ranges; the engine is supposed to turn the
     * fake address back into the name it stands for before it asks for a
     * CONNECT. When it does not, Psiphon is handed an address that only exists
     * inside the engine, dials it through the exit, and waits out the SSH
     * channel timeout — a tunnel that is up and answers nothing. Counting them
     * is what separates that from a plain slow exit in the next device log,
     * without a line per flow.
     */
    private val fakeAddressTargets = AtomicLong(0)

    /** CONNECTs carried at all this session, the denominator for the counter. */
    private val connects = AtomicLong(0)

    val isRunning: Boolean get() = running

    /**
     * How many UDP/BIND requests were refused. Exposed for the session log line
     * and for the watchdog's health summary.
     */
    val rejectedCount: Long get() = rejected.get()

    fun start(listenPort: Int = LISTEN_PORT, socksPort: Int): Boolean {
        if (running) return true
        upstreamPort = socksPort
        rejected.set(0)
        fakeAddressTargets.set(0)
        connects.set(0)
        val server = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), listenPort))
            }
        } catch (e: Exception) {
            ConnectionLog.record("$TAG: bind 127.0.0.1:$listenPort failed: ${e.message}")
            return false
        }
        serverSocket = server
        running = true
        acceptThread = Thread({
            while (running) {
                val client = try {
                    server.accept()
                } catch (_: Throwable) {
                    // accept() throws on stop(); the loop condition ends it.
                    null
                } ?: break
                Thread({ handleClient(client) }, "$TAG-flow").apply { isDaemon = true }.start()
            }
        }, "$TAG-accept").apply { isDaemon = true }
        acceptThread?.start()
        ConnectionLog.record("$TAG started → 127.0.0.1:$listenPort → Psiphon SOCKS :$socksPort")
        return true
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
        acceptThread = null
        val refused = rejected.get()
        val fake = fakeAddressTargets.get()
        val total = connects.get()
        when {
            fake > 0 -> ConnectionLog.record(
                "$TAG stopped — $refused UDP/BIND refused, $fake of $total CONNECT(s) " +
                    "carried an engine fake address (only the engine can resolve those)"
            )
            refused > 0 -> ConnectionLog.record(
                "$TAG stopped — $refused UDP/BIND request(s) refused this session"
            )
            else -> ConnectionLog.record("$TAG stopped")
        }
    }

    // ------------------------------------------------------------------ SOCKS5

    private fun handleClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            val input = DataInputStream(BufferedInputStream(client.getInputStream()))
            val output = BufferedOutputStream(client.getOutputStream())

            // Greeting: the engine offers "no authentication" only.
            if (input.read() != SOCKS_VERSION) {
                closeQuietly(client)
                return
            }
            val methodCount = input.read()
            if (methodCount <= 0) {
                closeQuietly(client)
                return
            }
            val methods = ByteArray(methodCount).also { input.readFully(it) }
            if (methods.none { (it.toInt() and 0xFF) == METHOD_NO_AUTH }) {
                output.write(byteArrayOf(SOCKS_VERSION.toByte(), METHOD_NONE_ACCEPTABLE.toByte()))
                output.flush()
                closeQuietly(client)
                return
            }
            output.write(byteArrayOf(SOCKS_VERSION.toByte(), METHOD_NO_AUTH.toByte()))
            output.flush()

            // Request header, kept as raw bytes so CONNECT can be forwarded
            // verbatim: version, command, reserved, address type.
            val header = ByteArray(4).also { input.readFully(it) }
            if ((header[0].toInt() and 0xFF) != SOCKS_VERSION) {
                closeQuietly(client)
                return
            }
            val command = header[1].toInt() and 0xFF

            // The address block has to be consumed either way, or the stream is
            // left mid-request.
            val addressBlock = readAddressBlock(input, header[3].toInt() and 0xFF)
            if (addressBlock == null) {
                reply(output, REP_GENERAL_FAILURE)
                closeQuietly(client)
                return
            }

            if (command != CMD_CONNECT) {
                refuseNonConnect(command, output)
                closeQuietly(client)
                return
            }

            // A CONNECT addressed by name tells us a name the device actually
            // asked for. When the engine sends IP literals — its usual shape for
            // a transparent TUN — there is nothing to learn and this is skipped.
            if ((header[3].toInt() and 0xFF) == ATYP_DOMAIN && addressBlock.size > 3) {
                val length = addressBlock[0].toInt() and 0xFF
                if (length > 0 && addressBlock.size >= 1 + length) {
                    ExitWarmup.rememberHostname(
                        String(addressBlock, 1, length, Charsets.US_ASCII)
                    )
                }
            }

            relay(client, input, output, header, addressBlock)
        } catch (_: Throwable) {
            closeQuietly(client)
        }
    }

    /**
     * True when a CONNECT target is a literal address inside an engine's own
     * fake-IP range: 100.64.0.0/10 (Hev's mapped DNS) or 198.18.0.0/15
     * (Zeptun's fake_ip table).
     *
     * Read-only. The bytes forwarded upstream are the ones the engine sent; this
     * only classifies them for the session counter.
     */
    private fun isEngineFakeTarget(header: ByteArray, addressBlock: ByteArray): Boolean {
        if ((header[3].toInt() and 0xFF) != ATYP_IPV4) return false
        if (addressBlock.size < 4) return false
        val a = addressBlock[0].toInt() and 0xFF
        val b = addressBlock[1].toInt() and 0xFF
        val hevMappedDns = a == 100 && (b and 0xC0) == 64   // 100.64.0.0/10
        val zeptunFakeIp = a == 198 && (b and 0xFE) == 18   // 198.18.0.0/15
        return hevMappedDns || zeptunFakeIp
    }

    /**
     * Read ATYP + address + port as raw bytes, or null when the address type is
     * not one we can carry.
     */
    private fun readAddressBlock(input: DataInputStream, addressType: Int): ByteArray? {
        return try {
            when (addressType) {
                ATYP_IPV4 -> ByteArray(4 + 2).also { input.readFully(it) }
                ATYP_IPV6 -> ByteArray(16 + 2).also { input.readFully(it) }
                ATYP_DOMAIN -> {
                    val length = input.read()
                    if (length <= 0) return null
                    // The length byte was consumed above and has to come back at
                    // the head of the block: the request goes upstream verbatim,
                    // and its ATYP_DOMAIN form is header + length + name + port.
                    //
                    // Reading 1 + length + 2 more bytes here asked for one byte
                    // that does not exist, so readFully blocked until the peer
                    // gave up: a CONNECT addressed by name never completed on this
                    // path. With payload pipelined behind the handshake it was
                    // worse — the extra byte came from the payload, silently
                    // shifted the stream, and the request went upstream with a
                    // data byte appended.
                    ByteArray(1 + length + 2).also {
                        it[0] = length.toByte()
                        input.readFully(it, 1, length + 2)
                    }
                }
                else -> null
            }
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Answer a request we do not carry with "command not supported" and no delay.
     *
     * UDP ASSOCIATE is the one that matters: the engine sends it per UDP flow,
     * and a reply it can read immediately is what tells it to stop asking and
     * use TCP. Silence would leave it waiting on a socket that can never carry
     * the datagram, which is the timeout the field log showed.
     */
    private fun refuseNonConnect(command: Int, output: OutputStream) {
        val count = rejected.incrementAndGet()
        // First one is worth a line; after that one per hundred, and the total is
        // printed at stop(). The whole point is to not flood the log again.
        if (count == 1L || count % 100L == 0L) {
            val name = when (command) {
                CMD_UDP_ASSOCIATE -> "UDP ASSOCIATE"
                CMD_BIND -> "BIND"
                else -> "command $command"
            }
            ConnectionLog.record(
                "$TAG: $name refused (no UDP path on this transport) — total $count this session"
            )
        }
        reply(output, REP_CMD_NOT_SUPPORTED)
    }

    // ------------------------------------------------------------ TCP relay

    private fun relay(
        client: Socket,
        clientIn: DataInputStream,
        clientOut: OutputStream,
        header: ByteArray,
        addressBlock: ByteArray,
    ) {
        connects.incrementAndGet()
        if (isEngineFakeTarget(header, addressBlock)) fakeAddressTargets.incrementAndGet()
        val upstream = try {
            Socket().apply {
                tcpNoDelay = true
                connect(InetSocketAddress(InetAddress.getByName("127.0.0.1"), upstreamPort), UPSTREAM_TIMEOUT_MS)
            }
        } catch (e: Exception) {
            reply(clientOut, REP_GENERAL_FAILURE)
            closeQuietly(client)
            return
        }

        try {
            val upIn = DataInputStream(BufferedInputStream(upstream.getInputStream()))
            val upOut = BufferedOutputStream(upstream.getOutputStream())

            // The greeting goes out on its own, and nothing else may follow it
            // before the listener has answered.
            //
            // What went wrong the first time this shipped: the greeting and the
            // CONNECT request were written into the same buffer and flushed
            // together, so the listener received thirteen bytes, read the three
            // that are the greeting, and found the remaining ten — a 4-byte header
            // plus an IPv4 address and port — sitting where it expected a reply of
            // its own. It answered "socks5NegotiateAuth: Failed to flush buffers: 10
            // bytes left after s0 message" and closed, once per flow, 563 times in
            // one session: a tunnel that is up and carries nothing.
            //
            // The listener's SOCKS greeting reader consumes exactly the greeting and
            // nothing past it, so a pipelined request is not a slow path or a
            // tolerated case there — it is the whole connection failing. One flush
            // per step is what makes the two steps two steps.
            upOut.write(byteArrayOf(SOCKS_VERSION.toByte(), 1, METHOD_NO_AUTH.toByte()))
            upOut.flush()

            if (upIn.read() != SOCKS_VERSION || upIn.read() != METHOD_NO_AUTH) {
                reply(clientOut, REP_GENERAL_FAILURE)
                closeQuietly(upstream)
                closeQuietly(client)
                return
            }

            // Answered, so the request may go: version, command, reserved, ATYP,
            // address and port, byte for byte as the engine sent them.
            upOut.write(header)
            upOut.write(addressBlock)
            upOut.flush()

            // Relay the reply as-is: version, reply code, reserved, ATYP, address,
            // port. Reading it exactly is what positions the stream at payload.
            val replyHeader = ByteArray(4).also { upIn.readFully(it) }
            val replyBlock = readAddressBlock(upIn, replyHeader[3].toInt() and 0xFF)
            clientOut.write(replyHeader)
            if (replyBlock != null) clientOut.write(replyBlock)
            clientOut.flush()

            if ((replyHeader[1].toInt() and 0xFF) != REP_SUCCESS) {
                closeQuietly(upstream)
                closeQuietly(client)
                return
            }

            // Downstream on this thread, upstream on one more; whichever ends
            // closes both, so half-open sockets cannot accumulate on a phone.
            //
            // The client side of the pump reads [clientIn] — the very stream the
            // handshake above read from — and not client.getInputStream(). This is
            // the second half of the same failure: the greeting and request are
            // read through a BufferedInputStream, so a client that sent any payload
            // along with them (a TUN engine replaying an app's first write inside
            // the same segment) has those bytes sitting in that buffer, not on the
            // socket. Pumping the raw stream would read from an empty socket, return
            // zero, and close the flow with the app's first bytes thrown away.
            //
            // The upstream side has the same property and is already right: the
            // pump's other direction reads [upIn], the buffered stream the reply was
            // read from, so no byte of an early upstream payload is left behind
            // either.
            Thread({
                try {
                    pipe(clientIn, upOut)
                } catch (_: Throwable) {
                } finally {
                    closeQuietly(upstream)
                    closeQuietly(client)
                }
            }, "$TAG-up").apply { isDaemon = true }.start()

            pipe(upIn, clientOut)
        } catch (_: Exception) {
            // Per flow, and lwIP resets that one stream.
        } finally {
            closeQuietly(upstream)
            closeQuietly(client)
        }
    }

    private fun pipe(from: InputStream, to: OutputStream) {
        val buffer = ByteArray(RELAY_BUFFER)
        while (true) {
            val read = from.read(buffer)
            if (read <= 0) return
            to.write(buffer, 0, read)
            to.flush()
        }
    }

    private const val RELAY_BUFFER = 32 * 1024

    private fun reply(output: OutputStream, code: Int) {
        try {
            output.write(
                byteArrayOf(
                    SOCKS_VERSION.toByte(), code.toByte(), 0, ATYP_IPV4.toByte(),
                    0, 0, 0, 0, 0, 0,
                )
            )
            output.flush()
        } catch (_: Exception) {
        }
    }

    private fun closeQuietly(socket: Socket) {
        try { socket.close() } catch (_: Throwable) {}
    }
}
