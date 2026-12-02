package com.msnguard.vpn

import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.51: the SOCKS5 front tun2socks dials for the SlipNet engines.
 *
 * Why a bridge at all:
 *  - DNSTT / NoizDNS / VayDNS open a RAW TCP endpoint. A raw byte pipe is not a
 *    SOCKS5 server, so Hev has nothing to talk to. This class adds the
 *    handshake and, per CONNECT, dials that raw endpoint and performs an
 *    AUTHENTICATED SOCKS5 CONNECT to the server-side Dante proxy the tunnel
 *    terminates at.
 *  - Soar is already a SOCKS5 server (CONNECT only, no auth). For it the socket
 *    upstream is a pass-through: Hev's greeting is answered locally and the same
 *    request is relayed.
 *  - The *_ssh modes replace the upstream entirely: [startWithFactory] takes an
 *    opener (see [SlipNetSsh]) that hands back a byte pipe, so the same SOCKS5
 *    front serves an SSH direct-tcpip channel instead of a socket.
 *
 * UDP: Hev runs with mapdns (198.18.0.2), which answers app DNS locally and puts
 * the HOSTNAME into CONNECT. That is the contract MasterDNS already runs on, and
 * it is why no UDP relay exists here — SOCKS5 UDP ASSOCIATE is refused (0x07)
 * rather than pretending to work.
 *
 * Bind address is always 127.0.0.1.
 */
object SlipNetSocksBridge {

    /** One established byte pipe: a socket pair, or an SSH channel. */
    class Link(val input: InputStream, val output: OutputStream, val close: () -> Unit)

    private const val BUFFER = 32 * 1024
    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val RELAY_IDLE_TIMEOUT_MS = 300_000

    @Volatile private var upstreamIsSocks5 = false
    @Volatile private var upstreamPort = 0
    @Volatile private var username = ""
    @Volatile private var password = ""

    /** Non-null in the *_ssh modes; takes (host, port) and returns a pipe. */
    @Volatile private var factory: ((String, Int) -> Link?)? = null

    private var server: ServerSocket? = null
    private var acceptor: Thread? = null
    private val running = AtomicBoolean(false)
    private val workers = CopyOnWriteArrayList<Thread>()
    private val live = CopyOnWriteArrayList<Socket>()

    val isRunning: Boolean get() = running.get()

    /** Socket upstream: Dante-over-tunnel (raw engines) or Soar's own SOCKS5. */
    fun start(
        upstreamIsSocks5: Boolean,
        upstreamPort: Int,
        username: String,
        password: String,
    ): Boolean = run(upstreamIsSocks5, upstreamPort, username, password, null)

    /** SSH upstream: every CONNECT becomes an SSH direct-tcpip channel. */
    fun startWithFactory(opener: (String, Int) -> Link?): Boolean =
        run(false, 0, "", "", opener)

    private fun run(
        socksUpstream: Boolean,
        port: Int,
        user: String,
        pass: String,
        opener: ((String, Int) -> Link?)?,
    ): Boolean {
        stop()
        upstreamIsSocks5 = socksUpstream
        upstreamPort = port
        username = user
        password = pass
        factory = opener
        return try {
            val s = ServerSocket()
            s.reuseAddress = true
            s.bind(InetSocketAddress("127.0.0.1", SlipNetEngine.BRIDGE_PORT))
            server = s
            running.set(true)
            acceptor = Thread({ acceptLoop(s) }, "slipnet-bridge").apply {
                isDaemon = true
                start()
            }
            true
        } catch (e: Exception) {
            ConnectionLog.record("SlipNet bridge: bind failed on ${SlipNetEngine.BRIDGE_PORT}: ${e.message}")
            stop()
            false
        }
    }

    fun stop() {
        running.set(false)
        factory = null
        try {
            server?.close()
        } catch (_: Exception) {
        }
        server = null
        for (s in live) try { s.close() } catch (_: Exception) {}
        live.clear()
        for (t in workers) try { t.interrupt() } catch (_: Exception) {}
        workers.clear()
        acceptor = null
    }

    private fun acceptLoop(s: ServerSocket) {
        while (running.get() && !s.isClosed) {
            val client = try {
                s.accept()
            } catch (_: Exception) {
                break
            }
            val t = Thread({ serve(client) }, "slipnet-bridge-conn").apply {
                isDaemon = true
                start()
            }
            workers.add(t)
        }
    }

    private fun serve(client: Socket) {
        live.add(client)
        var link: Link? = null
        try {
            client.soTimeout = CONNECT_TIMEOUT_MS
            client.tcpNoDelay = true
            val cin = DataInputStream(client.getInputStream())
            val cout = client.getOutputStream()

            if (!readGreeting(cin, cout)) return
            val target = readRequest(cin, cout) ?: return

            // Held in a val so the relay's null-check is a plain smart cast.
            val opened = factory?.invoke(target.host, target.port) ?: socketLink(target)
            if (opened == null) {
                reply(cout, 0x05) // connection refused upstream
                return
            }
            link = opened
            reply(cout, 0x00)
            client.soTimeout = RELAY_IDLE_TIMEOUT_MS
            relay(client.getInputStream(), client.getOutputStream(), opened)
        } catch (e: Exception) {
            ConnectionLog.record("SlipNet bridge: ${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try { link?.close() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
            live.remove(client)
        }
    }

    // ---- SOCKS5 on the client side (Hev) ----

    private fun readGreeting(cin: DataInputStream, cout: OutputStream): Boolean {
        if (cin.readUnsignedByte() != 0x05) return false
        val n = cin.readUnsignedByte()
        repeat(n) { cin.readUnsignedByte() }
        // No local auth: loopback only, inside the app's own TUN.
        cout.write(byteArrayOf(0x05, 0x00))
        cout.flush()
        return true
    }

    private fun readRequest(cin: DataInputStream, cout: OutputStream): Target? {
        val ver = cin.readUnsignedByte()
        val cmd = cin.readUnsignedByte()
        cin.readUnsignedByte() // reserved
        val atyp = cin.readUnsignedByte()
        if (ver != 0x05) return null
        val host = when (atyp) {
            0x01 -> {
                val b = ByteArray(4)
                cin.readFully(b)
                b.joinToString(".") { (it.toInt() and 0xFF).toString() }
            }
            0x03 -> {
                val len = cin.readUnsignedByte()
                val b = ByteArray(len)
                cin.readFully(b)
                String(b, Charsets.UTF_8)
            }
            0x04 -> {
                val b = ByteArray(16)
                cin.readFully(b)
                b.joinToString(":") { (it.toInt() and 0xFF).toString() }
            }
            else -> {
                reply(cout, 0x08) // address type not supported
                return null
            }
        }
        val port = cin.readUnsignedShort()
        if (cmd != 0x01) {
            // BIND / UDP ASSOCIATE cannot ride a DNS tunnel; Hev's mapdns
            // answers the app's DNS locally, so this is never on the hot path.
            reply(cout, 0x07)
            return null
        }
        return Target(atyp, host, port)
    }

    private fun reply(cout: OutputStream, code: Int) {
        cout.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        cout.flush()
    }

    // ---- socket upstream ----

    /** A CONNECT target; the address type is preserved so hostnames stay names. */
    private data class Target(val atyp: Int, val host: String, val port: Int)

    private fun socketLink(t: Target): Link? {
        val up = Socket()
        return try {
            up.tcpNoDelay = true
            up.connect(InetSocketAddress("127.0.0.1", upstreamPort), CONNECT_TIMEOUT_MS)
            up.soTimeout = RELAY_IDLE_TIMEOUT_MS
            live.add(up)
            val uin = DataInputStream(up.getInputStream())
            val uout = up.getOutputStream()
            val ok = if (upstreamIsSocks5) {
                openOnSocksUpstream(uin, uout, t)
            } else {
                openOnRawUpstream(uin, uout, t)
            }
            if (!ok) {
                try { up.close() } catch (_: Exception) {}
                live.remove(up)
                return null
            }
            Link(uin, uout) {
                try { up.close() } catch (_: Exception) {}
                live.remove(up)
            }
        } catch (e: Exception) {
            try { up.close() } catch (_: Exception) {}
            null
        }
    }

    /**
     * The tunnel endpoint is raw TCP and the far side is a Dante proxy that
     * wants user/pass. Greet, authenticate, then CONNECT with the same hostname
     * Hev sent — the tunnel's server resolves it.
     */
    private fun openOnRawUpstream(uin: DataInputStream, uout: OutputStream, t: Target): Boolean {
        uout.write(byteArrayOf(0x05, 0x01, if (username.isNotBlank()) 0x02 else 0x00))
        uout.flush()
        if (uin.readUnsignedByte() != 0x05) return false
        val method = uin.readUnsignedByte()
        if (method == 0x02) {
            val u = username.toByteArray(Charsets.UTF_8)
            val p = password.toByteArray(Charsets.UTF_8)
            val buf = ByteArray(3 + u.size + p.size)
            buf[0] = 0x01
            buf[1] = u.size.toByte()
            System.arraycopy(u, 0, buf, 2, u.size)
            buf[2 + u.size] = p.size.toByte()
            System.arraycopy(p, 0, buf, 3 + u.size, p.size)
            uout.write(buf)
            uout.flush()
            val av = uin.readUnsignedByte()
            val status = uin.readUnsignedByte()
            if (av != 0x01 || status != 0x00) return false
        } else if (method != 0x00) {
            return false
        }
        writeConnect(uout, t)
        return readConnectReply(uin)
    }

    /** Soar answers SOCKS5 itself (no auth); the request is relayed verbatim. */
    private fun openOnSocksUpstream(uin: DataInputStream, uout: OutputStream, t: Target): Boolean {
        uout.write(byteArrayOf(0x05, 0x01, 0x00))
        uout.flush()
        if (uin.readUnsignedByte() != 0x05) return false
        if (uin.readUnsignedByte() != 0x00) return false
        writeConnect(uout, t)
        return readConnectReply(uin)
    }

    private fun writeConnect(out: OutputStream, t: Target) {
        val head = java.io.ByteArrayOutputStream()
        head.write(0x05)
        head.write(0x01)
        head.write(0x00)
        when (t.atyp) {
            0x01 -> {
                head.write(0x01)
                for (part in t.host.split('.')) {
                    head.write(part.toIntOrNull()?.toByte()?.toInt() ?: 0)
                }
            }
            0x04 -> {
                head.write(0x04)
                head.write(ipv6Bytes(t.host))
            }
            else -> {
                val b = t.host.toByteArray(Charsets.UTF_8)
                head.write(0x03)
                head.write(b.size)
                head.write(b)
            }
        }
        head.write((t.port ushr 8) and 0xFF)
        head.write(t.port and 0xFF)
        out.write(head.toByteArray())
        out.flush()
    }

    private fun ipv6Bytes(host: String): ByteArray {
        val out = ByteArray(16)
        val groups = host.split(':')
        for (i in 0 until minOf(8, groups.size)) {
            val v = groups[i].toIntOrNull(16) ?: 0
            out[i * 2] = ((v ushr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (v and 0xFF).toByte()
        }
        return out
    }

    private fun readConnectReply(uin: DataInputStream): Boolean {
        if (uin.readUnsignedByte() != 0x05) return false
        val rep = uin.readUnsignedByte()
        uin.readUnsignedByte()
        val atyp = uin.readUnsignedByte()
        val skip = when (atyp) {
            0x01 -> 4
            0x04 -> 16
            0x03 -> uin.readUnsignedByte()
            else -> return false
        }
        repeat(skip) { uin.readUnsignedByte() }
        uin.readUnsignedShort()
        return rep == 0x00
    }

    // ---- byte pumps ----

    private fun relay(clientIn: InputStream, clientOut: OutputStream, link: Link) {
        val up = Thread({
            pump(clientIn, link.output, closeTarget = null)
        }, "slipnet-relay-up").apply { isDaemon = true; start() }
        pump(link.input, clientOut, closeTarget = link)
        try { up.join(1_000) } catch (_: Exception) {}
    }

    private fun pump(from: InputStream, to: OutputStream, closeTarget: Link?) {
        val buf = ByteArray(BUFFER)
        try {
            while (true) {
                val n = try {
                    from.read(buf)
                } catch (_: IOException) {
                    break
                }
                if (n <= 0) break
                to.write(buf, 0, n)
                to.flush()
            }
        } catch (_: IOException) {
        } finally {
            try { to.flush() } catch (_: Exception) {}
            // Half-close what we can; the Link/socket owner closes the rest.
            if (closeTarget != null) try { closeTarget.close() } catch (_: Exception) {}
        }
    }
}
