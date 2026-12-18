package com.msnguard.vpn

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.io.Closeable
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * The SOCKS5 server tun2socks talks to in SHARD mode.
 *
 * ## Why a front-end is needed at all
 *
 * tun2socks does not speak plain SOCKS for UDP. It carries every UDP flow — DNS
 * included, because `udpgw_transparent_dns = 1` — over badvpn's udpgw protocol,
 * tunnelled inside a CONNECT to `127.0.0.1:7300`. Psiphon gets away with pointing
 * tun2socks straight at its own listener only because the Psiphon *server*
 * intercepts that exact address (`UDPInterceptUdpgwServerAddress`) and does the
 * forwarding remotely.
 *
 * An xray node does no such thing. Aimed at it directly, tun2socks would ask the
 * node to CONNECT to `127.0.0.1:7300` — the node's own loopback — and every UDP
 * flow plus all DNS would die, which looks exactly like a broken tunnel.
 *
 * ```
 *   tun2socks ──CONNECT <ip:port>─────► relay ──► xray SOCKS 1824 ──► node
 *             └─CONNECT 127.0.0.1:7300─► udpgw server
 *                                          └─ per-conid SOCKS5 UDP ASSOCIATE
 *                                             ──► xray SOCKS 1824 ──► node
 * ```
 *
 * With `shardSession = true`, Hev/Zeptun use native SOCKS UDP ASSOCIATE on
 * a loopback relay. DNS datagrams (including opaque AAAA/HTTPS questions) use
 * DNS-over-TCP through the core; other UDP envelopes pass through unchanged.
 * The default false path remains the shared DNS-stream proxy/legacy behaviour.
 *
 * ## How this differs from [TorSocksFront]
 *
 * The wire protocol handling is the same, and deliberately so — it is proven in
 * the field. The difference is what happens to non-DNS UDP: Tor is TCP-only, so
 * that class of traffic is dropped there. xray's SOCKS inbound implements UDP
 * ASSOCIATE properly, verified against the real binary on live nodes (associate
 * granted, DNS answers returned through it), so here it is forwarded. QUIC,
 * Telegram calls and games therefore work in SHARD mode, and DNS needs no special
 * case at all — it is just UDP to port 53.
 *
 * That is also why SHARD does NOT pass `dnsOnlyUdpgw`: the flag exists because
 * Tor could only ever answer DNS, and setting it here would throw away the one
 * capability this transport has that Tor does not.
 */
object ShardSocksFront {

    private const val TAG = "ShardSocksFront"

    /** badvpn's udpgw flags, from `protocol/udpgw_proto.h`. */
    private const val FLAG_KEEPALIVE = 1 shl 0
    private const val FLAG_REBIND = 1 shl 1
    private const val FLAG_DNS = 1 shl 2
    private const val FLAG_IPV6 = 1 shl 3

    /**
     * Where tun2socks dials this front-end.
     *
     * Clear of every other port in the app: 1819 core, 1820 chain, 1821 Tor front,
     * 1822/1823 Tor SOCKS+DNS, 1824 xray's own listener.
     */
    const val LISTEN_PORT = 1825

    /** The udpgw address, the same convention Psiphon and Tor use. */
    private const val UDPGW_HOST = "127.0.0.1"
    private const val UDPGW_PORT = 7300

    /**
     * Where a transparent-DNS query is actually sent.
     *
     * udpgw's `FLAG_DNS` means "route this to your own resolver, not to the address
     * in the header". tun2socks sets it for every datagram aimed at the TUN's own
     * resolver address (10.0.0.2), and that address is what lands in the header.
     *
     * Forwarding it verbatim is what broke browsing in 1.7.1: xray dutifully asked
     * the node to reach `10.0.0.2:53`, a private address that exists only on the
     * phone, so every lookup died. Apps with hardcoded server IPs (Telegram) were
     * unaffected, which is exactly the symptom that was reported — Telegram fine,
     * Chrome unable to open even unfiltered sites. The dead flows also consumed the
     * association table: 256 of them in one 100-second window.
     *
     * A public resolver reached *through the node* is the correct destination: the
     * query leaves from the exit, so it is neither visible to nor answerable by the
     * carrier. 1.1.1.1 with 8.8.8.8 behind it, the same pair the rest of the app
     * forces.
     */
    private val DNS_UPSTREAMS = listOf("1.1.1.1", "8.8.8.8")

    private const val SOCKS_VERSION = 5
    private const val CMD_CONNECT = 1
    private const val CMD_UDP_ASSOCIATE = 3
    private const val ATYP_IPV4 = 1
    private const val ATYP_DOMAIN = 3
    private const val ATYP_IPV6 = 4

    private const val REP_SUCCESS = 0
    private const val REP_GENERAL_FAILURE = 1

    private const val RELAY_BUFFER = 32 * 1024
    private const val UPSTREAM_CONNECT_TIMEOUT_MS = 15_000

    /** Largest datagram we will relay. Above the Ethernet MTU, below jumbo. */
    private const val UDP_BUFFER = 4096

    /**
     * How long an idle UDP association is kept.
     *
     * Associations are per-conid and each holds one TCP control socket plus one
     * UDP socket, so they cannot be immortal — that is precisely the failure the
     * Tor path hit from the other direction, where never-expiring conids
     * saturated badvpn's 256-slot table and killed DNS mid-session. Expiring them
     * here keeps the slot table turning over.
     */
    private const val UDP_IDLE_TIMEOUT_MS = 60_000L

    /**
     * Ceiling on live associations.
     *
     * badvpn's own table is 256 entries; staying under it means we run out of
     * conids at the same time it does, rather than holding sockets for slots the
     * client has already recycled.
     */
    private const val MAX_ASSOCIATIONS = 192

    /**
     * How long a DNS query waits before it is retried on the other resolver.
     *
     * Measured against the live pool from a server: which public resolver a node
     * can reach is not a property of the pool, it is per node and it changes.
     * `update.asshole.eu.cc` answered through 8.8.8.8 and timed out on 1.1.1.1 in
     * the same minute; `www.calmlunch.com` did the exact opposite. Picking one
     * resolver per flow and waiting 5 s for it therefore stalls a page load
     * roughly half the time on an otherwise healthy node.
     *
     * 1.2 s is above the measured good case (237–802 ms through a shared channel)
     * and far below anything a user would call a stall.
     */
    private const val DNS_RETRY_MS = 1_200L

    /** After this, a query is abandoned and its slot released. */
    private const val DNS_PENDING_TTL_MS = 5_000L

    /**
     * The largest UDP payload the SHARD node can actually carry.
     *
     * Measured against the live pool from the VPS, one node end to end: datagrams
     * of 60 and 300 bytes come back, 550 and above never do, and the cutoff is
     * the same on port 53 as on 443. That makes it a size limit on the
     * Cloudflare WebSocket leg, not a port policy. The true line sits between the
     * two, so 500 is a safe working ceiling with a little slack for the response.
     *
     * Above it the packet is not slowed or retried — it is dropped on purpose, so
     * the app sees a dead flow and falls back to TCP instead of hanging on a
     * probe that can never be answered.
     */
    // The WebSocket leg of a SHARD node (VLESS/ws/TLS through Cloudflare) has a
    // hard ceiling on the UDP payload it will carry. Measured from the VPS
    // against the live pool with real DNS queries padded to exact sizes: 512
    // bytes answers, 513 never does. See [Tun2SocksManager.SHARD_TUNNEL_MTU].
    private const val UDP_MAX_PAYLOAD = 500

    /** How often the oversized-UDP diagnosis is written. See [reportOversizedUdp]. */
    private const val UDP_OVERSIZED_REPORT_INTERVAL_MS = 3_000L

    private val running = AtomicBoolean(false)

    /**
     * Throttles the "UDP too big for this node" log.
     *
     * Chrome sends a burst of oversized datagrams at once — one per QUIC flow —
     * and every one of them would otherwise write a line. The first line is the
     * diagnosis; the next thirty in the same second are noise that pushes the
     * user's own connect log out of the ring buffer.
     */
    @Volatile private var lastOversizedReport = 0L
    private fun reportOversizedUdp(payloadSize: Int, destination: String, port: Int) {
        val now = System.currentTimeMillis()
        if (now - lastOversizedReport < UDP_OVERSIZED_REPORT_INTERVAL_MS) return
        lastOversizedReport = now
        ConnectionLog.record(
            "$TAG UDP $payloadSize B > $UDP_MAX_PAYLOAD B to $destination:$port — the node's WebSocket leg drops datagrams this big; refusing so the app falls back to TCP"
        )
    }

    /**
     * 3.4.59: says out loud that a UDP flow cannot be served here.
     *
     * Throttled like [reportOversizedUdp]: a browser opens several QUIC flows at
     * once and every one of them would otherwise write a line, pushing the
     * user's own connect log out of the ring buffer.
     */
    @Volatile private var lastUdpRefusalReport = 0L

    private fun reportUdpRefusal(destination: String, port: Int) {
        val now = System.currentTimeMillis()
        if (now - lastUdpRefusalReport < UDP_REFUSAL_REPORT_INTERVAL_MS) return
        lastUdpRefusalReport = now
        ConnectionLog.record(
            "$TAG UDP ASSOCIATE $destination:$port refused — this transport carries a TCP stream " +
                "over DNS queries and has no UDP path to the exit, so the app must fall back to TCP"
        )
    }

    /** How often the UDP refusal diagnosis is written. One line per minute. */
    private const val UDP_REFUSAL_REPORT_INTERVAL_MS = 60_000L

    /**
     * The live udpgw stream, so the DNS channel can answer on it.
     *
     * There is exactly one at a time — tun2socks opens a single CONNECT to
     * 127.0.0.1:7300 for the whole session — so a field is honest here, and it
     * saves threading the stream through every DNS call.
     */
    @Volatile
    private var udpgwOut: OutputStream? = null

    @Volatile
    private var udpgwLock: Any? = null

    /**
     * One shared UDP relay per resolver, instead of one per DNS flow.
     *
     * Measured against a live node from a server, five sequential lookups:
     *
     * ```
     *   fresh associate per query : timeout, 4805, 2816, 717, 758 ms
     *   one shared associate      :     802,  253,  259, 291, 237 ms
     * ```
     *
     * Every `UDP ASSOCIATE` on xray's SOCKS inbound opens its own outbound
     * connection to the node — confirmed by counting the process's sockets while
     * issuing associates: 1, 2, 3, 4, 5, 6. So the old per-conid model paid a full
     * WebSocket+TLS handshake for each DNS query, and a phone resolving names at
     * the rate this log shows (96 queries/minute) was rebuilding roughly that many
     * tunnels a minute. That is both the stutter and a large part of the battery.
     */
    private val dnsChannels = ConcurrentHashMap<Int, Association>()

    /** In-flight queries, keyed by the id we rewrote into them. */
    private val dnsPending = ConcurrentHashMap<Int, DnsPending>()

    private val dnsSeq = java.util.concurrent.atomic.AtomicInteger(0)

    @Volatile
    private var dnsRetryThread: Thread? = null

    /**
     * Which resolver to ask first.
     *
     * Learned, because reachability is per node and neither resolver is reliably
     * better. Measured on one live node: 1.1.1.1 answered nothing while 8.8.8.8
     * answered every query — and on another node in the same minute it was the
     * other way round. Without this the first query of every flow goes to a
     * resolver that may be dead for this node and eats the full [DNS_RETRY_MS]
     * before the working one is tried; with it, only the first query of the
     * session pays that.
     */
    @Volatile
    private var dnsPreferred = 0

    /** Monitor the retry thread parks on while no query is in flight. */
    private val dnsPendingGate = Object()

    /**
     * A query waiting for an answer.
     *
     * [originalId] is restored before the reply reaches tun2socks: the resolver
     * echoes the id we sent, and the app that asked is matching on its own.
     */
    private class DnsPending(
        val conid: Int,
        val isIpv6: Boolean,
        val clientAddress: ByteArray,
        val originalId: Int,
        val query: ByteArray,
        @Volatile var sentAt: Long,
        @Volatile var tried: Int,
    ) {
        /** Index of the resolver this query was sent to first. */
        @Volatile
        var order: Int = 0
    }

    /**
     * Session byte counters.
     *
     * The same reason [TorSocksFront] counts: no Go callback and no Rust core in
     * the data path, so without counting here a working tunnel would report 0 B
     * and the app's own RX verification gate would fail a healthy session.
     *
     * TCP relay bytes only. UDP is excluded so that DNS chatter alone cannot make
     * a tunnel that resolves names but carries nothing look alive.
     */
    private val txBytes = AtomicLong(0)
    private val rxBytes = AtomicLong(0)

    val sessionTx: Long get() = txBytes.get()
    val sessionRx: Long get() = rxBytes.get()

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var upstreamPort: Int = 0

    @Volatile
    private var connPool: ExecutorService? = null

    /** Opt-in owner: every new socket/task belongs to this exact SHARD start. */
    private class ShardSession(val socksPort: Int) : Closeable {
        val active = AtomicBoolean(true)
        val resources = ConcurrentHashMap.newKeySet<Closeable>()
        val slots = Semaphore(MAX_ASSOCIATIONS)
        val associations = ConcurrentHashMap<Int, Association>()
        val dnsWorkers = ThreadPoolExecutor(
            DNS_UPSTREAMS.size, DNS_UPSTREAMS.size, 0L, TimeUnit.MILLISECONDS,
            ArrayBlockingQueue<Runnable>(MAX_ASSOCIATIONS),
            java.util.concurrent.ThreadFactory { task ->
                Thread(task, "shard-front-dns-tcp").apply { isDaemon = true }
            },
        )

        fun own(resource: Closeable): Boolean {
            resources.add(resource)
            if (!active.get()) {
                resources.remove(resource)
                closeQuietly(resource)
                return false
            }
            return true
        }

        fun release(resource: Closeable) {
            resources.remove(resource)
            closeQuietly(resource)
        }

        fun dns(task: () -> Unit) {
            if (!active.get()) return
            try { dnsWorkers.execute {
                try { if (active.get()) task() } catch (_: Throwable) {}
            } } catch (_: Exception) {}
        }

        override fun close() {
            active.set(false)
            dnsWorkers.shutdownNow()
            resources.forEach { closeQuietly(it) }
            resources.clear()
            associations.clear()
        }
    }

    @Volatile private var shardOwner: ShardSession? = null

    val isRunning: Boolean
        get() = running.get()

    /**
     * @param socksPort the upstream SOCKS listener — xray's
     *   [ShardManager.SOCKS_PORT] on the SHARD path, or the DNS engine's own
     *   listener ([DnsProxyPlan.upstreamPort]) on the 3.4.59 proxy path.
     * @param listenHost where to publish. Defaults to loopback; the proxy path
     *   passes the user's LAN/chosen interface so the published port is
     *   reachable from where they expect it, and a bad host fails the start
     *   instead of silently binding somewhere else.
     * @param listenPort where to publish. Defaults to [LISTEN_PORT] so every
     *   existing caller keeps the old behaviour.
     * @param shardSession enables native RFC1928 UDP and TCP-backed DNS only for
     *   SHARD. Slipnet/DNS stream proxy callers deliberately leave it false.
     */
    @Synchronized
    fun start(
        socksPort: Int,
        listenHost: String = "127.0.0.1",
        listenPort: Int = LISTEN_PORT,
        shardSession: Boolean = false,
    ): Boolean {
        if (running.get()) {
            ConnectionLog.record("$TAG already running")
            return true
        }
        upstreamPort = socksPort

        val server = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName(listenHost), listenPort))
            }
        } catch (e: Exception) {
            ConnectionLog.record("$TAG could not bind $listenHost:$listenPort: ${e.message}")
            return false
        }

        ConnectionLog.record("$TAG publishing SOCKS5 on $listenHost:$listenPort → $socksPort")

        val owner = if (shardSession) ShardSession(socksPort) else null
        shardOwner = owner
        serverSocket = server
        connPool = Executors.newCachedThreadPool()
        txBytes.set(0)
        rxBytes.set(0)
        running.set(true)

        Thread({
            try {
                while (running.get() && !server.isClosed) {
                    val client = try {
                        server.accept()
                    } catch (e: Exception) {
                        if (running.get()) ConnectionLog.record("$TAG accept failed: ${e.message}")
                        break
                    }
                    if (owner != null && !owner.own(client)) break
                    val pool = connPool
                    if (pool == null) {
                        closeQuietly(client)
                        break
                    }
                    try {
                        pool.execute {
                            // A pool task's uncaught exception reaches the worker's
                            // default handler and kills the process. One dead flow
                            // must never do that.
                            try {
                                handleClient(client, owner)
                            } catch (_: Throwable) {
                                closeQuietly(client)
                            } finally {
                                owner?.release(client)
                            }
                        }
                    } catch (e: Exception) {
                        closeQuietly(client)
                    }
                }
            } catch (t: Throwable) {
                ConnectionLog.record("$TAG accept loop ended: ${t.message}")
            }
        }, "shard-front-accept").apply { isDaemon = true }.start()

        ConnectionLog.record("$TAG listening on 127.0.0.1:$LISTEN_PORT → xray SOCKS $socksPort")
        return true
    }

    @Synchronized
    fun stop() {
        if (!running.getAndSet(false)) return
        shardOwner?.close()
        shardOwner = null
        closeQuietly(serverSocket)
        serverSocket = null
        connPool?.shutdownNow()
        connPool = null
        dnsRetryThread?.interrupt()
        dnsRetryThread = null
        dnsPending.clear()
        dnsChannels.values.forEach { it.close() }
        dnsChannels.clear()
        ConnectionLog.record("$TAG stopped")
    }

    // ---------------------------------------------------------------- SOCKS5

    private fun handleClient(client: Socket, owner: ShardSession?) {
        try {
            client.tcpNoDelay = true
            if (owner != null) client.soTimeout = UPSTREAM_CONNECT_TIMEOUT_MS
            val input = DataInputStream(BufferedInputStream(client.getInputStream()))
            val output = BufferedOutputStream(client.getOutputStream())

            // Greeting. tun2socks offers "no authentication" only.
            if (input.read() != SOCKS_VERSION) {
                closeQuietly(client)
                return
            }
            val methodCount = input.read()
            if (methodCount < 0) {
                closeQuietly(client)
                return
            }
            val methods = ByteArray(methodCount)
            input.readFully(methods)
            if (owner != null && methods.none { it == 0.toByte() }) {
                output.write(byteArrayOf(5, 0xFF.toByte()))
                output.flush()
                return
            }
            output.write(byteArrayOf(SOCKS_VERSION.toByte(), 0x00))
            output.flush()

            // Request.
            if (input.read() != SOCKS_VERSION) {
                closeQuietly(client)
                return
            }
            val command = input.read()
            val reserved = input.read()
            if (owner != null && reserved != 0) { replyFailure(output, REP_GENERAL_FAILURE); return }
            val addressType = input.read()
            val host = when (addressType) {
                ATYP_IPV4 -> {
                    val bytes = ByteArray(4)
                    input.readFully(bytes)
                    InetAddress.getByAddress(bytes).hostAddress.orEmpty()
                }
                ATYP_IPV6 -> {
                    val bytes = ByteArray(16)
                    input.readFully(bytes)
                    InetAddress.getByAddress(bytes).hostAddress.orEmpty()
                }
                ATYP_DOMAIN -> {
                    val length = input.read()
                    if (length <= 0) {
                        closeQuietly(client)
                        return
                    }
                    val bytes = ByteArray(length)
                    input.readFully(bytes)
                    String(bytes, Charsets.US_ASCII)
                }
                else -> {
                    replyFailure(output, REP_GENERAL_FAILURE)
                    closeQuietly(client)
                    return
                }
            }
            val port = ((input.read() and 0xFF) shl 8) or (input.read() and 0xFF)

            if (owner != null) client.soTimeout = 0
            if (command == CMD_UDP_ASSOCIATE && owner != null) {
                serveNativeUdp(client, input, output, owner, host, port)
                return
            }

            if (command != CMD_CONNECT) {
                // tun2socks never issues UDP ASSOCIATE itself — it uses udpgw for
                // UDP — so on the SHARD path this is a client we do not serve.
                //
                // On the 3.4.59 DNS proxy path the caller is an ordinary app, and
                // an app DOES try UDP ASSOCIATE. Refusing it quietly is what the
                // release contract forbids ("no silent TCP-only proxy"), so say
                // so once per session: the DNS transports carry a TCP stream over
                // DNS queries and have no UDP path to the exit at all, and no
                // udpgw server sits behind them for the rendezvous to reach.
                if (command == CMD_UDP_ASSOCIATE) reportUdpRefusal(host, port)
                replyFailure(output, REP_GENERAL_FAILURE)
                closeQuietly(client)
                return
            }

            // The udpgw rendezvous. Answering it ourselves is the whole point of
            // this class; relaying it to the node would send it to the node's own
            // loopback.
            if (host == UDPGW_HOST && port == UDPGW_PORT) {
                replySuccess(output)
                serveUdpgw(client, input, output, owner)
                return
            }

            val target = if (owner != null && port == 53 && host == "198.18.0.2") DNS_UPSTREAMS.first() else host
            relayThroughNode(client, target, port, output, if (owner != null) input else null, owner)
        } catch (e: Exception) {
            closeQuietly(client)
        }
    }

    // ------------------------------------- SHARD-only RFC 1928 UDP bridge

    private class UdpEnvelope(val headerSize: Int, val port: Int)

    /** Validate without resolving domain destinations on the carrier network. */
    private fun udpEnvelope(bytes: ByteArray): UdpEnvelope? {
        if (bytes.size < 7 || bytes[0] != 0.toByte() || bytes[1] != 0.toByte() || bytes[2] != 0.toByte()) return null
        val header = when (bytes[3].toInt() and 255) {
            ATYP_IPV4 -> 10
            ATYP_IPV6 -> 22
            ATYP_DOMAIN -> {
                val length = bytes[4].toInt() and 255
                if (length == 0) return null
                7 + length
            }
            else -> return null
        }
        if (bytes.size < header) return null
        val port = ((bytes[header - 2].toInt() and 255) shl 8) or (bytes[header - 1].toInt() and 255)
        return UdpEnvelope(header, port)
    }

    /**
     * Respect the classic DNS UDP limit or the caller's EDNS0 advertised size.
     * When the complete TCP answer will not fit, return a question-preserving TC
     * answer. Closing a UDP socket is NOT an instruction to a browser to use TCP.
     */
    private fun dnsUdpAnswer(query: ByteArray, answer: ByteArray, udpLimit: Int = 65_485): ByteArray {
        var limit = 512
        var questionEnd = 12
        fun u16(at: Int): Int = ((query[at].toInt() and 255) shl 8) or (query[at + 1].toInt() and 255)
        fun nameEnd(start: Int): Int {
            var at = start
            while (at < query.size) {
                val size = query[at].toInt() and 255
                if (size == 0) return at + 1
                if (size and 0xC0 == 0xC0) return (at + 2).takeIf { it <= query.size } ?: -1
                if (size > 63 || at + size + 1 > query.size) return -1
                at += size + 1
            }
            return -1
        }
        if (query.size >= 12) runCatching {
            var at = 12
            repeat(u16(4)) {
                at = nameEnd(at)
                require(at >= 0 && at + 4 <= query.size)
                at += 4
            }
            questionEnd = at
            val records = u16(6) + u16(8) + u16(10)
            repeat(records) {
                at = nameEnd(at)
                require(at >= 0 && at + 10 <= query.size)
                if (u16(at) == 41) limit = u16(at + 2).coerceIn(512, 65_485)
                val length = u16(at + 8)
                at += 10 + length
                require(at <= query.size)
            }
        }
        limit = minOf(limit, udpLimit)
        if (answer.size <= limit) return answer
        if (answer.size < 12) return answer
        val end = questionEnd.takeIf { it in 12..minOf(query.size, limit) } ?: 12
        return (answer.copyOf(12) + query.copyOfRange(12, end)).apply {
            this[2] = (this[2].toInt() or 0x82).toByte() // QR + TC
            this[4] = if (end > 12) query[4] else 0
            this[5] = if (end > 12) query[5] else 0
            for (at in 6..11) this[at] = 0 // no partial RR
        }
    }

    private fun serveNativeUdp(
        client: Socket, input: DataInputStream, output: OutputStream,
        owner: ShardSession, requestedHost: String, requestedPort: Int,
    ) {
        if (!client.inetAddress.isLoopbackAddress || !owner.slots.tryAcquire()) {
            replyFailure(output, REP_GENERAL_FAILURE)
            return
        }
        var local: DatagramSocket? = null
        var upstream: Association? = null
        try {
            val udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            local = udp
            if (!owner.own(udp)) return
            udp.soTimeout = UDP_IDLE_TIMEOUT_MS.toInt()
            val boundPort = udp.localPort
            output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (boundPort shr 8).toByte(), boundPort.toByte()))
            output.flush()
            // A nonzero requested source must match the loopback TCP peer.
            // Hev sends 0.0.0.0:0 and is pinned to its first UDP source port.
            var peer: InetSocketAddress? = null
            val expectedHost = if (requestedHost == "0.0.0.0" || requestedHost == "0:0:0:0:0:0:0:0" || requestedHost == "::") {
                client.inetAddress
            } else if (isIpLiteral(requestedHost)) {
                InetAddress.getByName(requestedHost)
            } else return
            if (!expectedHost.isLoopbackAddress || expectedHost != client.inetAddress) return
            Thread({
                try { while (owner.active.get() && input.read() >= 0) {} } catch (_: Exception) {
                } finally { udp.close() }
            }, "shard-front-native-control").apply { isDaemon = true }.start()
            val buffer = ByteArray(65_535)
            while (owner.active.get() && !udp.isClosed) {
                val packet = DatagramPacket(buffer, buffer.size)
                try { udp.receive(packet) } catch (_: SocketTimeoutException) { break }
                if (packet.address != expectedHost || (requestedPort != 0 && packet.port != requestedPort)) continue
                val sender = InetSocketAddress(packet.address, packet.port)
                if (peer != null && peer != sender) continue
                val bytes = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val envelope = udpEnvelope(bytes) ?: continue
                if (peer == null) peer = sender
                val destination = sender
                if (envelope.port == 53) {
                    val query = bytes.copyOfRange(envelope.headerSize, bytes.size)
                    if (query.size < 12) continue
                    val header = bytes.copyOf(envelope.headerSize)
                    owner.dns {
                        val answer = ShardDnsTcp.exchange(owner.socksPort, query, ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS)
                            ?: return@dns
                        if (owner.active.get() && !udp.isClosed) runCatching {
                            val response = header + dnsUdpAnswer(query, answer, 65_507 - header.size)
                            udp.send(DatagramPacket(response, response.size, destination))
                        }
                    }
                } else {
                    val association = upstream ?: openAssociation(
                        -1, false, output, Any(), ByteArray(0), owner,
                        nativeReply = { response ->
                            if (owner.active.get() && !udp.isClosed && udpEnvelope(response) != null) {
                                udp.send(DatagramPacket(response, response.size, destination))
                            }
                        },
                        nativeClosed = { udp.close() },
                    )?.also { upstream = it } ?: break
                    // No node-specific 500-byte guess: forward complete RFC1928
                    // datagrams. The transport/core owns its actual capability.
                    association.udp.send(DatagramPacket(bytes, bytes.size, association.relayHost, association.relayPort))
                }
            }
        } catch (_: Exception) {
        } finally {
            upstream?.let { it.close(); owner.resources.remove(it.control); owner.resources.remove(it.udp) }
            local?.let { owner.release(it) }
            closeQuietly(client)
            owner.slots.release()
        }
    }

    private fun replySuccess(output: OutputStream) {
        try {
            // Bound address 0.0.0.0:0 — tun2socks does not read it.
            output.write(
                byteArrayOf(
                    SOCKS_VERSION.toByte(), REP_SUCCESS.toByte(), 0,
                    ATYP_IPV4.toByte(), 0, 0, 0, 0, 0, 0,
                )
            )
            output.flush()
        } catch (_: Exception) {
        }
    }

    private fun replyFailure(output: OutputStream, code: Int) {
        try {
            output.write(
                byteArrayOf(
                    SOCKS_VERSION.toByte(), code.toByte(), 0,
                    ATYP_IPV4.toByte(), 0, 0, 0, 0, 0, 0,
                )
            )
            output.flush()
        } catch (_: Exception) {
        }
    }

    // ------------------------------------------------------------ TCP relay

    /**
     * Open a SOCKS5 CONNECT on xray's listener and hand it the target verbatim.
     *
     * tun2socks only ever asks for IP literals (it is a transparent TUN and has no
     * names), and those addresses came out of DNS answers that already resolved
     * through the node — so passing them straight through is correct and leaks
     * nothing.
     */
    private fun relayThroughNode(
        client: Socket, host: String, port: Int, clientOut: OutputStream,
        bufferedClientIn: InputStream? = null, owner: ShardSession? = null,
    ) {
        val connectTimeout = if (owner != null && port == 53) ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS else UPSTREAM_CONNECT_TIMEOUT_MS
        val upstreamSocket = Socket()
        val upstream = try {
            upstreamSocket.apply {
                tcpNoDelay = true
                if (owner != null && !owner.own(this)) throw java.io.IOException("session stopped")
                connect(InetSocketAddress("127.0.0.1", owner?.socksPort ?: upstreamPort), connectTimeout)
            }
        } catch (e: Exception) {
            if (owner != null) owner.release(upstreamSocket) else closeQuietly(upstreamSocket)
            replyFailure(clientOut, REP_GENERAL_FAILURE)
            closeQuietly(client)
            return
        }

        try {
            if (owner != null) upstream.soTimeout = connectTimeout
            val upIn = DataInputStream(BufferedInputStream(upstream.getInputStream()))
            val upOut = BufferedOutputStream(upstream.getOutputStream())

            upOut.write(byteArrayOf(SOCKS_VERSION.toByte(), 1, 0x00))
            upOut.flush()
            if (upIn.read() != SOCKS_VERSION || upIn.read() != 0x00) {
                replyFailure(clientOut, REP_GENERAL_FAILURE)
                closeQuietly(upstream)
                closeQuietly(client)
                return
            }

            upOut.write(buildRequest(CMD_CONNECT, host, port, remoteNames = owner != null))
            upOut.flush()

            if (upIn.read() != SOCKS_VERSION) {
                replyFailure(clientOut, REP_GENERAL_FAILURE)
                closeQuietly(upstream)
                closeQuietly(client)
                return
            }
            val reply = upIn.read()
            upIn.read() // reserved
            skipBoundAddress(upIn)

            if (reply != REP_SUCCESS) {
                // Pass xray's own code back so lwIP resets this one flow rather
                // than retrying a dead destination forever.
                replyFailure(clientOut, reply)
                closeQuietly(upstream)
                closeQuietly(client)
                return
            }

            replySuccess(clientOut)

            // Resolved on THIS thread, not inside the pump lambda: a closed socket
            // makes getInputStream() throw, and as the first statement of a bare
            // thread body that throw reaches the default handler and kills the
            // process. That exact crash was seen in the field on the Tor front.
            if (owner != null) upstream.soTimeout = 0
            val clientIn = bufferedClientIn ?: client.getInputStream()
            Thread({
                try {
                    pipe(clientIn, upOut, txBytes)
                } catch (_: Throwable) {
                } finally {
                    closeQuietly(upstream)
                    closeQuietly(client)
                }
            }, "shard-front-up").apply { isDaemon = true }.start()

            pipe(upIn, clientOut, rxBytes)
        } catch (e: Exception) {
            // Per-flow; lwIP resets the stream.
        } finally {
            if (owner != null) owner.release(upstream) else closeQuietly(upstream)
            closeQuietly(client)
        }
    }

    /** SOCKS5 request bytes for [command] toward [host]:[port]. */
    private fun buildRequest(command: Int, host: String, port: Int, remoteNames: Boolean = false): ByteArray {
        val literal = if (!remoteNames || isIpLiteral(host)) {
            runCatching { InetAddress.getByName(host) }.getOrNull()?.takeIf { isIpLiteral(host) }
        } else null
        return if (literal != null) {
            val bytes = literal.address
            ByteArray(4 + bytes.size + 2).apply {
                this[0] = SOCKS_VERSION.toByte()
                this[1] = command.toByte()
                this[2] = 0
                this[3] = (if (bytes.size == 16) ATYP_IPV6 else ATYP_IPV4).toByte()
                System.arraycopy(bytes, 0, this, 4, bytes.size)
                this[4 + bytes.size] = ((port shr 8) and 0xFF).toByte()
                this[5 + bytes.size] = (port and 0xFF).toByte()
            }
        } else {
            val name = host.toByteArray(Charsets.US_ASCII)
            ByteArray(5 + name.size + 2).apply {
                this[0] = SOCKS_VERSION.toByte()
                this[1] = command.toByte()
                this[2] = 0
                this[3] = ATYP_DOMAIN.toByte()
                this[4] = name.size.toByte()
                System.arraycopy(name, 0, this, 5, name.size)
                this[5 + name.size] = ((port shr 8) and 0xFF).toByte()
                this[6 + name.size] = (port and 0xFF).toByte()
            }
        }
    }

    /**
     * Which public resolver a DNS flow uses, chosen from its conid.
     *
     * Deterministic per flow so a query and its retransmissions go to one place,
     * while a fresh conid can land on the other resolver — cheap redundancy when
     * one of them is having a bad minute at the exit.
     */
    private fun dnsUpstream(index: Int): InetAddress =
        InetAddress.getByName(DNS_UPSTREAMS[index % DNS_UPSTREAMS.size])

    // -------------------------------------------------------------- DNS channel

    /**
     * Send one query down the shared relay, and race it across resolvers.
     *
     * The query's transaction id is rewritten to a token of ours so that replies
     * arriving on a channel shared by every flow can be matched back to the conid
     * that asked. The original id is restored on the way out; the asking app never
     * sees the substitution.
     *
     * Sent to the first resolver immediately, and to the next one after
     * [DNS_RETRY_MS] if that has not answered — which is what the measurements
     * demand, because reachability of a given resolver is per node and unstable.
     */
    private fun submitDnsQuery(
        conid: Int,
        isIpv6: Boolean,
        clientAddress: ByteArray,
        payload: ByteArray,
        owner: ShardSession?,
        replyOut: OutputStream,
        replyLock: Any,
    ) {
        if (payload.size < 12) return
        if (owner != null) {
            owner.dns {
                val answer = ShardDnsTcp.exchange(owner.socksPort, payload, ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS)
                    ?: return@dns
                if (owner.active.get()) writeUdpgwTo(replyOut, replyLock, conid, isIpv6, clientAddress, dnsUdpAnswer(payload, answer))
            }
            return
        }
        val originalId = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        val token = dnsSeq.incrementAndGet() and 0xFFFF
        val query = payload.copyOf()
        query[0] = ((token shr 8) and 0xFF).toByte()
        query[1] = (token and 0xFF).toByte()

        val pending = DnsPending(
            conid = conid,
            isIpv6 = isIpv6,
            clientAddress = clientAddress.copyOf(),
            originalId = originalId,
            query = query,
            sentAt = System.currentTimeMillis(),
            tried = 1,
        )
        // Bounded by the same ceiling as associations: a flood of unanswerable
        // queries must not grow this map without limit.
        if (dnsPending.size >= MAX_ASSOCIATIONS) {
            dnsPending.entries.minByOrNull { it.value.sentAt }?.let { dnsPending.remove(it.key) }
        }
        dnsPending[token] = pending
        pending.order = dnsPreferred
        sendDnsQuery(pending, pending.order)
        ensureDnsRetryThread()
        synchronized(dnsPendingGate) { dnsPendingGate.notifyAll() }
    }

    private fun sendDnsQuery(pending: DnsPending, upstreamIndex: Int) {
        val channel = dnsChannel(upstreamIndex) ?: return
        // Same 500-byte ceiling as the general UDP path: a query padded past it by
        // EDNS0 (Chrome does this) would enter the WebSocket leg and vanish, and
        // the retry thread would send it to the other resolver with the same
        // result. Dropping it here lets the app re-ask over TCP, which works.
        if (pending.query.size > UDP_MAX_PAYLOAD) {
            reportOversizedUdp(pending.query.size, "dns", 53)
            return
        }
        val resolver = try {
            dnsUpstream(upstreamIndex)
        } catch (e: Exception) {
            return
        }
        val datagram = encapsulate(resolver, 53, pending.query)
        try {
            channel.udp.send(
                DatagramPacket(datagram, datagram.size, channel.relayHost, channel.relayPort)
            )
            channel.lastUsed = System.currentTimeMillis()
        } catch (e: Exception) {
            // The relay died; drop it so the next query rebuilds one.
            dnsChannels.remove(upstreamIndex)?.close()
        }
    }

    /**
     * The shared relay for one resolver, opened on first use.
     *
     * Deliberately not expired by the reaper: this is one socket pair per resolver
     * for the whole session, and rebuilding it costs the handshake the old code was
     * paying per query. It is closed with the session, or when a send fails.
     */
    private fun dnsChannel(upstreamIndex: Int): Association? {
        dnsChannels[upstreamIndex]?.let { if (!it.udp.isClosed) return it }
        synchronized(dnsChannels) {
            dnsChannels[upstreamIndex]?.let { if (!it.udp.isClosed) return it }
            val fresh = openDnsChannel(upstreamIndex) ?: return null
            dnsChannels[upstreamIndex] = fresh
            return fresh
        }
    }

    private fun openDnsChannel(upstreamIndex: Int): Association? {
        val control = try {
            Socket().apply {
                tcpNoDelay = true
                connect(InetSocketAddress("127.0.0.1", upstreamPort), UPSTREAM_CONNECT_TIMEOUT_MS)
            }
        } catch (e: Exception) {
            return null
        }
        return try {
            val upIn = DataInputStream(BufferedInputStream(control.getInputStream()))
            val upOut = BufferedOutputStream(control.getOutputStream())

            upOut.write(byteArrayOf(SOCKS_VERSION.toByte(), 1, 0x00))
            upOut.flush()
            if (upIn.read() != SOCKS_VERSION || upIn.read() != 0x00) {
                closeQuietly(control)
                return null
            }
            upOut.write(buildRequest(CMD_UDP_ASSOCIATE, "0.0.0.0", 0))
            upOut.flush()
            if (upIn.read() != SOCKS_VERSION) {
                closeQuietly(control)
                return null
            }
            val reply = upIn.read()
            upIn.read()
            if (reply != REP_SUCCESS) {
                closeQuietly(control)
                return null
            }
            var relayHost = InetAddress.getByName("127.0.0.1")
            when (upIn.read()) {
                ATYP_IPV4 -> {
                    val bytes = ByteArray(4)
                    upIn.readFully(bytes)
                    if (bytes.any { it != 0.toByte() }) relayHost = InetAddress.getByAddress(bytes)
                }
                ATYP_IPV6 -> {
                    val bytes = ByteArray(16)
                    upIn.readFully(bytes)
                    if (bytes.any { it != 0.toByte() }) relayHost = InetAddress.getByAddress(bytes)
                }
                ATYP_DOMAIN -> {
                    val length = upIn.read()
                    if (length > 0) {
                        val bytes = ByteArray(length)
                        upIn.readFully(bytes)
                        relayHost = runCatching {
                            InetAddress.getByName(String(bytes, Charsets.US_ASCII))
                        }.getOrDefault(relayHost)
                    }
                }
                else -> {
                    closeQuietly(control)
                    return null
                }
            }
            val relayPort = ((upIn.read() and 0xFF) shl 8) or (upIn.read() and 0xFF)
            if (relayPort <= 0) {
                closeQuietly(control)
                return null
            }
            val udp = DatagramSocket()
            udp.soTimeout = 0
            val channel = Association(control, udp, relayHost, relayPort)

            Thread({
                try {
                    pumpDnsChannel(channel, upstreamIndex)
                } catch (_: Throwable) {
                } finally {
                    dnsChannels.remove(upstreamIndex, channel)
                    channel.close()
                }
            }, "shard-front-dns-$upstreamIndex").apply { isDaemon = true }.start()

            Thread({
                try {
                    while (upIn.read() >= 0) {
                        // No payload expected on the control socket.
                    }
                } catch (_: Throwable) {
                } finally {
                    dnsChannels.remove(upstreamIndex, channel)
                    channel.close()
                }
            }, "shard-front-dns-ctl-$upstreamIndex").apply { isDaemon = true }.start()

            channel
        } catch (e: Exception) {
            closeQuietly(control)
            null
        }
    }

    /**
     * One throwaway query down [upstreamIndex]'s channel.
     *
     * Its reply is matched by [pumpDnsChannel] like any other and simply finds no
     * pending entry, which is the point: the side effect wanted here is the
     * [dnsPreferred] update and the warmed outbound, not the answer.
     */
    private fun probeDnsChannel(upstreamIndex: Int) {
        val channel = dnsChannels[upstreamIndex] ?: return
        val token = dnsSeq.incrementAndGet() and 0xFFFF
        // A name that certainly exists and is cheap for any resolver to answer.
        val query = buildDnsQuery(token, "cloudflare.com")
        val resolver = runCatching { dnsUpstream(upstreamIndex) }.getOrNull() ?: return
        val datagram = encapsulate(resolver, 53, query)
        runCatching {
            channel.udp.send(
                DatagramPacket(datagram, datagram.size, channel.relayHost, channel.relayPort)
            )
        }
    }

    /** A minimal A query for [name], so the warm-up does not need a caller's packet. */
    private fun buildDnsQuery(token: Int, name: String): ByteArray {
        val labels = name.split('.').filter { it.isNotEmpty() }
        val size = 12 + labels.sumOf { it.length + 1 } + 1 + 4
        val out = ByteArray(size)
        out[0] = ((token shr 8) and 0xFF).toByte()
        out[1] = (token and 0xFF).toByte()
        out[2] = 0x01 // standard query, recursion desired
        out[5] = 0x01 // one question
        var at = 12
        labels.forEach { label ->
            out[at++] = label.length.toByte()
            label.forEach { out[at++] = it.code.toByte() }
        }
        out[at++] = 0
        out[at++] = 0
        out[at++] = 1 // A
        out[at++] = 0
        out[at] = 1 // IN
        return out
    }

    /** Match replies back to the flow that asked and write them to tun2socks. */
    private fun pumpDnsChannel(channel: Association, upstreamIndex: Int) {
        val buffer = ByteArray(UDP_BUFFER)
        while (running.get() && !channel.udp.isClosed) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                channel.udp.receive(packet)
            } catch (e: Exception) {
                return
            }
            val payload = decapsulate(buffer, packet.length) ?: continue
            if (payload.size < 12) continue
            val token = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
            // remove, not get: the first resolver to answer owns the reply, and the
            // loser's late answer is dropped instead of reaching the app twice.
            val pending = dnsPending.remove(token) ?: continue
            // Whoever answered is the resolver this node can actually reach; ask it
            // first next time. One volatile write, and it converges after one query.
            if (upstreamIndex != dnsPreferred) dnsPreferred = upstreamIndex
            payload[0] = ((pending.originalId shr 8) and 0xFF).toByte()
            payload[1] = (pending.originalId and 0xFF).toByte()
            writeUdpgw(pending.conid, pending.isIpv6, pending.clientAddress, payload)
        }
    }

    /**
     * Retry unanswered queries on the next resolver, and expire dead ones.
     *
     * One thread for the whole session, started on first DNS use. It wakes 3× per
     * second and does nothing at all when the map is empty, which is the common
     * case between page loads.
     */
    private fun ensureDnsRetryThread() {
        if (dnsRetryThread?.isAlive == true) {
            // Something is pending now, so wake the thread if it parked.
            synchronized(dnsPendingGate) { dnsPendingGate.notifyAll() }
            return
        }
        synchronized(this) {
            if (dnsRetryThread?.isAlive == true) return
            val thread = Thread({
                while (running.get()) {
                    try {
                        // Parked, not polled, while nothing is in flight — which is
                        // the state between page loads, i.e. most of the time. A
                        // fixed 3-per-second tick would keep the CPU out of deep
                        // idle for the whole session for no work.
                        synchronized(dnsPendingGate) {
                            if (dnsPending.isEmpty()) dnsPendingGate.wait(30_000)
                        }
                        if (dnsPending.isEmpty()) continue
                        Thread.sleep(150)
                    } catch (e: InterruptedException) {
                        return@Thread
                    }
                    val now = System.currentTimeMillis()
                    dnsPending.entries.forEach { entry ->
                        val pending = entry.value
                        val age = now - pending.sentAt
                        when {
                            age > DNS_PENDING_TTL_MS -> dnsPending.remove(entry.key)
                            age > DNS_RETRY_MS && pending.tried < DNS_UPSTREAMS.size -> {
                                // Relative to where this query started, so a learned
                                // preference of 8.8.8.8 retries on 1.1.1.1 and not
                                // on itself.
                                val next = (pending.order + pending.tried) % DNS_UPSTREAMS.size
                                pending.tried += 1
                                pending.sentAt = now
                                sendDnsQuery(pending, next)
                            }
                        }
                    }
                }
            }, "shard-front-dns-retry").apply { isDaemon = true }
            dnsRetryThread = thread
            thread.start()
        }
    }

    /** Frame one datagram back to tun2socks on the shared udpgw stream. */
    private fun writeUdpgw(
        conid: Int,
        isIpv6: Boolean,
        clientAddress: ByteArray,
        payload: ByteArray,
    ) {
        val output = udpgwOut ?: return
        val lock = udpgwLock ?: return
        writeUdpgwTo(output, lock, conid, isIpv6, clientAddress, payload)
    }

    private fun writeUdpgwTo(
        output: OutputStream, lock: Any, conid: Int, isIpv6: Boolean,
        clientAddress: ByteArray, payload: ByteArray,
    ) {
        val body = ByteArray(3 + clientAddress.size + payload.size)
        body[0] = (if (isIpv6) FLAG_IPV6 else 0).toByte()
        body[1] = (conid and 0xFF).toByte()
        body[2] = ((conid shr 8) and 0xFF).toByte()
        System.arraycopy(clientAddress, 0, body, 3, clientAddress.size)
        System.arraycopy(payload, 0, body, 3 + clientAddress.size, payload.size)
        synchronized(lock) {
            try {
                output.write(body.size and 0xFF)
                output.write((body.size shr 8) and 0xFF)
                output.write(body)
                output.flush()
            } catch (e: Exception) {
                // Stream gone; the udpgw read loop will notice and tear down.
            }
        }
    }

    private fun isIpLiteral(host: String): Boolean =
        host.indexOf(':') >= 0 || Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host)

    /** Consume a SOCKS5 reply's bound address so the stream sits at the payload. */
    private fun skipBoundAddress(input: DataInputStream) {
        when (input.read()) {
            ATYP_IPV4 -> input.readFully(ByteArray(4))
            ATYP_IPV6 -> input.readFully(ByteArray(16))
            ATYP_DOMAIN -> {
                val length = input.read()
                if (length > 0) input.readFully(ByteArray(length))
            }
        }
        input.readFully(ByteArray(2))
    }

    private fun pipe(from: InputStream, to: OutputStream, counter: AtomicLong) {
        val buffer = ByteArray(RELAY_BUFFER)
        try {
            while (true) {
                val read = from.read(buffer)
                if (read < 0) break
                to.write(buffer, 0, read)
                to.flush()
                counter.addAndGet(read.toLong())
            }
        } catch (_: Exception) {
        }
    }

    // ----------------------------------------------------------------- udpgw

    /**
     * One live UDP flow, keyed by the conid tun2socks assigned it.
     *
     * Holds both sockets an association needs: the TCP control connection (xray
     * tears the association down when it closes) and the UDP socket that carries
     * datagrams to the relay address xray handed back.
     */
    private class Association(
        val control: Socket,
        val udp: DatagramSocket,
        val relayHost: InetAddress,
        val relayPort: Int,
    ) {
        @Volatile
        var lastUsed: Long = System.currentTimeMillis()

        fun close() {
            try {
                udp.close()
            } catch (_: Exception) {
            }
            try {
                control.close()
            } catch (_: Exception) {
            }
        }
    }

    private val associations = ConcurrentHashMap<Int, Association>()

    /**
     * Serve badvpn's udpgw protocol on the stream tun2socks just opened.
     *
     * Framing, little-endian length prefix and header layout are badvpn's
     * (`protocol/udpgw_proto.h`):
     *
     * ```
     *   uint16     length of everything after this field (little-endian)
     *   uint8      flags
     *   uint16     conid (little-endian)
     *   uint8[4|16] address
     *   uint16     port (network order)
     *   uint8[]    UDP payload
     * ```
     *
     * The address and port bytes stay in network order: badvpn copies them out of
     * the IP/UDP headers and compares the echo with `BAddr_CompareOrder`, so
     * byte-swapping them would make it reject every reply.
     */
    private fun serveUdpgw(socket: Socket, input: DataInputStream, output: OutputStream, owner: ShardSession?) {
        ConnectionLog.record("$TAG udpgw stream up — full UDP via xray SOCKS $upstreamPort")
        // Serialises replies from every association onto the one shared stream.
        val writeLock = Any()
        val associations = owner?.associations ?: this.associations
        associations.values.forEach { it.close() }
        associations.clear()
        // The DNS channel writes on this same stream, from its own threads.
        if (owner == null) {
            udpgwOut = output
            udpgwLock = writeLock
            dnsPending.clear()
        }

        // Warm the DNS relays now, not on the user's first lookup. Measured against
        // a live node: the first datagram down a fresh channel takes 669–905 ms
        // because xray builds the outbound lazily, while later ones take 202–249 ms.
        // Paying that once here, while the connect animation is still on screen,
        // is the difference between a first page that opens and one that hangs.
        Thread({
            DNS_UPSTREAMS.indices.forEach { index ->
                runCatching { dnsChannel(index) }
            }
            // A real query down each channel, not just the associate. This both
            // pays the lazy-outbound cost up front and lets the reply set
            // [dnsPreferred] — so the user's first lookup already goes to the
            // resolver this node can reach.
            DNS_UPSTREAMS.indices.forEach { index ->
                runCatching { probeDnsChannel(index) }
            }
        }, "shard-front-dns-warm").apply { isDaemon = true }.let { if (owner == null) it.start() }

        val reaper = Thread({
            while ((owner?.active?.get() ?: running.get()) && !socket.isClosed) {
                try {
                    // 20 s, not 5 s. The table it walks is bounded at
                    // [MAX_ASSOCIATIONS] and entries expire on a 60 s timer, so a
                    // 5 s tick did the same work four times before anything could
                    // possibly have changed — and DNS no longer creates entries
                    // here at all, so in a typical session the table is nearly
                    // empty.
                    Thread.sleep(20_000)
                } catch (e: InterruptedException) {
                    return@Thread
                }
                if (associations.isEmpty()) continue
                val now = System.currentTimeMillis()
                associations.entries.removeAll { entry ->
                    val stale = now - entry.value.lastUsed > UDP_IDLE_TIMEOUT_MS
                    if (stale) entry.value.close()
                    stale
                }
            }
        }, "shard-front-udp-reap").apply { isDaemon = true }
        reaper.start()

        try {
            while (owner?.active?.get() ?: running.get()) {
                val low = input.read()
                if (low < 0) break
                val high = input.read()
                if (high < 0) break
                val length = (high shl 8) or low
                if (length < 0 || length > 65535) break
                val body = ByteArray(length)
                input.readFully(body)

                if (body.size < 3) continue
                val flags = body[0].toInt() and 0xFF
                val conid = ((body[2].toInt() and 0xFF) shl 8) or (body[1].toInt() and 0xFF)

                if (flags and FLAG_KEEPALIVE != 0) {
                    // Header-only, exists purely to keep the stream warm.
                    continue
                }

                if (flags and FLAG_REBIND != 0) {
                    // The client is reusing this conid for a different flow. The old
                    // association's relay binding is wrong now, so drop it and let
                    // the code below build a fresh one.
                    associations.remove(conid)?.close()
                }

                val isIpv6 = flags and FLAG_IPV6 != 0
                val addressLength = if (isIpv6) 18 else 6
                if (body.size < 3 + addressLength) continue
                val address = body.copyOfRange(3, 3 + addressLength)
                val payload = body.copyOfRange(3 + addressLength, body.size)
                if (payload.isEmpty()) continue

                val destination = try {
                    InetAddress.getByAddress(address.copyOfRange(0, addressLength - 2))
                } catch (e: Exception) {
                    continue
                }
                val destinationPort = ((address[addressLength - 2].toInt() and 0xFF) shl 8) or
                    (address[addressLength - 1].toInt() and 0xFF)

                // Transparent DNS: the header address is the TUN's own resolver, a
                // private address the node cannot reach. Substitute a public
                // resolver — reached through the node, so it is neither visible to
                // nor answerable by the carrier. See [DNS_UPSTREAMS].
                //
                // Port 53 alone also qualifies, for apps that hardcode 8.8.8.8 and
                // therefore never trip the flag; sending those through the same
                // path costs nothing and keeps them off the carrier resolver.
                //
                // Which of the two resolvers is picked from the conid, so a flow is
                // stable while a retry (new conid) can land on the other one.
                val isDns = (flags and FLAG_DNS != 0) || destinationPort == 53
                if (isDns) {
                    // Not an association at all: DNS goes down a shared, long-lived
                    // relay per resolver, and is raced across resolvers rather than
                    // pinned to one. See [dnsChannels] and [submitDnsQuery].
                    submitDnsQuery(conid, isIpv6, address, payload, owner, output, writeLock)
                    continue
                }
                val sendTo = destination
                val sendToPort = destinationPort

                val association = associations[conid] ?: run {
                    if (associations.size >= MAX_ASSOCIATIONS) {
                        // Evict the least recently used rather than refusing: a
                        // refusal is a silently dead flow to the app.
                        associations.entries.minByOrNull { it.value.lastUsed }?.let {
                            associations.remove(it.key)?.close()
                        }
                    }
                    val fresh = openAssociation(conid, isIpv6, output, writeLock, address, owner) ?: return@run null
                    associations[conid] = fresh
                    fresh
                } ?: continue

                association.lastUsed = System.currentTimeMillis()
                val datagram = encapsulate(sendTo, sendToPort, payload)
                // Preserve the historical size policy only for default callers.
                // SHARD forwards the full datagram; UDP closure/drop cannot
                // guarantee a QUIC client switches to TCP. Native TUN reject
                // policy is owned separately by the selected engine.
                if (owner == null && payload.size > UDP_MAX_PAYLOAD) {
                    reportOversizedUdp(payload.size, sendTo.hostAddress, sendToPort)
                    // Legacy cleanup only, not a protocol-level TCP fallback.
                    runCatching { association.close() }
                    associations.remove(conid)
                    continue
                }
                try {
                    association.udp.send(
                        DatagramPacket(
                            datagram, datagram.size,
                            association.relayHost, association.relayPort,
                        )
                    )
                } catch (e: Exception) {
                    associations.remove(conid)?.close()
                }
            }
        } catch (e: Exception) {
            // Stream closed by tun2socks, or we are stopping.
        } finally {
            reaper.interrupt()
            associations.values.forEach { it.close() }
            associations.clear()
            if (owner == null) {
                udpgwOut = null
                udpgwLock = null
                dnsPending.clear()
                dnsChannels.values.forEach { it.close() }
                dnsChannels.clear()
            }
            closeQuietly(socket)
            ConnectionLog.record("$TAG udpgw stream closed")
        }
    }

    /**
     * Ask xray for a UDP ASSOCIATE and start pumping replies back as udpgw frames.
     *
     * Returns null when the node refuses UDP — some do — in which case that flow
     * is simply dropped. A dropped flow is recoverable (apps retry, and DNS falls
     * back to TCP); a wrong association would corrupt every later datagram on the
     * same conid.
     */
    private fun openAssociation(
        conid: Int,
        isIpv6: Boolean,
        output: OutputStream,
        writeLock: Any,
        clientAddress: ByteArray,
        owner: ShardSession? = null,
        nativeReply: ((ByteArray) -> Unit)? = null,
        nativeClosed: (() -> Unit)? = null,
    ): Association? {
        val controlSocket = Socket()
        val control = try {
            controlSocket.apply {
                tcpNoDelay = true
                if (owner != null) {
                    if (!owner.own(this)) throw java.io.IOException("session stopped")
                    soTimeout = UPSTREAM_CONNECT_TIMEOUT_MS
                }
                connect(InetSocketAddress("127.0.0.1", owner?.socksPort ?: upstreamPort), UPSTREAM_CONNECT_TIMEOUT_MS)
            }
        } catch (e: Exception) {
            if (owner != null) owner.release(controlSocket) else closeQuietly(controlSocket)
            return null
        }
        fun abandonControl() {
            if (owner != null) owner.release(control) else closeQuietly(control)
        }

        return try {
            val upIn = DataInputStream(BufferedInputStream(control.getInputStream()))
            val upOut = BufferedOutputStream(control.getOutputStream())

            upOut.write(byteArrayOf(SOCKS_VERSION.toByte(), 1, 0x00))
            upOut.flush()
            if (upIn.read() != SOCKS_VERSION || upIn.read() != 0x00) {
                abandonControl()
                return null
            }

            // 0.0.0.0:0 as the bind address: we do not know which local port our
            // datagrams will leave from, and xray does not require us to.
            upOut.write(buildRequest(CMD_UDP_ASSOCIATE, "0.0.0.0", 0))
            upOut.flush()

            if (upIn.read() != SOCKS_VERSION) {
                abandonControl()
                return null
            }
            val reply = upIn.read()
            upIn.read() // reserved
            if (reply != REP_SUCCESS) {
                abandonControl()
                return null
            }

            // The relay address is the reply's bound address, and unlike CONNECT it
            // matters here — this is where datagrams have to be sent.
            var relayHost = InetAddress.getByName("127.0.0.1")
            when (upIn.read()) {
                ATYP_IPV4 -> {
                    val bytes = ByteArray(4)
                    upIn.readFully(bytes)
                    // xray answers 0.0.0.0, meaning "same host as the control
                    // connection". Sending there would go nowhere.
                    if (bytes.any { it != 0.toByte() }) relayHost = InetAddress.getByAddress(bytes)
                }
                ATYP_IPV6 -> {
                    val bytes = ByteArray(16)
                    upIn.readFully(bytes)
                    if (bytes.any { it != 0.toByte() }) relayHost = InetAddress.getByAddress(bytes)
                }
                ATYP_DOMAIN -> {
                    val length = upIn.read()
                    if (length > 0) {
                        val bytes = ByteArray(length)
                        upIn.readFully(bytes)
                        relayHost = runCatching {
                            val name = String(bytes, Charsets.US_ASCII)
                            if (owner != null && !isIpLiteral(name) && name != "localhost") throw java.io.IOException("nonlocal relay")
                            InetAddress.getByName(name)
                        }.getOrElse { if (owner != null) throw it else relayHost }
                    }
                }
                else -> {
                    abandonControl()
                    return null
                }
            }
            val relayPort = ((upIn.read() and 0xFF) shl 8) or (upIn.read() and 0xFF)
            if (relayPort <= 0) {
                abandonControl()
                return null
            }

            if (owner != null && !relayHost.isLoopbackAddress) { abandonControl(); return null }
            val udp = if (owner != null) DatagramSocket(0, relayHost) else DatagramSocket()
            if (owner != null && !owner.own(udp)) { owner.release(control); return null }
            if (owner != null) {
                // Only accept UDP from the relay named by the local core.
                udp.connect(relayHost, relayPort)
                control.soTimeout = 0
            }
            udp.soTimeout = 0
            val association = Association(control, udp, relayHost, relayPort)

            fun retire() {
                (owner?.associations ?: associations).remove(conid, association)
                association.close()
                owner?.resources?.remove(control)
                owner?.resources?.remove(udp)
                nativeClosed?.invoke()
            }
            Thread({
                try {
                    if (nativeReply == null) {
                        pumpAssociation(association, conid, isIpv6, clientAddress, output, writeLock, owner)
                    } else {
                        val buffer = ByteArray(65_535)
                        while (owner?.active?.get() == true && !udp.isClosed) {
                            val packet = DatagramPacket(buffer, buffer.size)
                            udp.receive(packet)
                            nativeReply(packet.data.copyOfRange(packet.offset, packet.offset + packet.length))
                        }
                    }
                } catch (_: Throwable) {
                } finally {
                    retire()
                }
            }, "shard-front-udp-$conid").apply { isDaemon = true }.start()

            // Draining the control socket too: xray closes it to signal teardown,
            // and without a reader we would keep feeding a dead association.
            Thread({
                try {
                    while (upIn.read() >= 0) {
                        // No payload is expected on this socket.
                    }
                } catch (_: Throwable) {
                } finally {
                    retire()
                }
            }, "shard-front-udp-ctl-$conid").apply { isDaemon = true }.start()

            association
        } catch (e: Exception) {
            if (owner != null) owner.release(control) else closeQuietly(control)
            null
        }
    }

    /** Read SOCKS5 UDP replies for one association and frame them back as udpgw. */
    private fun pumpAssociation(
        association: Association,
        conid: Int,
        isIpv6: Boolean,
        clientAddress: ByteArray,
        output: OutputStream,
        writeLock: Any,
        owner: ShardSession? = null,
    ) {
        val buffer = ByteArray(if (owner == null) UDP_BUFFER else 65_535)
        while ((owner?.active?.get() ?: running.get()) && !association.udp.isClosed) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                association.udp.receive(packet)
            } catch (e: Exception) {
                return
            }
            association.lastUsed = System.currentTimeMillis()

            val payload = decapsulate(buffer, packet.length) ?: continue

            // The echoed address must be the one the client asked about, not the
            // datagram's real source — badvpn matches on it.
            val body = ByteArray(3 + clientAddress.size + payload.size)
            body[0] = (if (isIpv6) FLAG_IPV6 else 0).toByte()
            body[1] = (conid and 0xFF).toByte()
            body[2] = ((conid shr 8) and 0xFF).toByte()
            System.arraycopy(clientAddress, 0, body, 3, clientAddress.size)
            System.arraycopy(payload, 0, body, 3 + clientAddress.size, payload.size)

            synchronized(writeLock) {
                try {
                    output.write(body.size and 0xFF)
                    output.write((body.size shr 8) and 0xFF)
                    output.write(body)
                    output.flush()
                } catch (e: Exception) {
                    // Stream gone; the read loop will notice and exit.
                    return
                }
            }
        }
    }

    /** Wrap a payload in a SOCKS5 UDP request header (RFC 1928 §7). */
    private fun encapsulate(destination: InetAddress, port: Int, payload: ByteArray): ByteArray {
        val address = destination.address
        val header = 4 + address.size + 2
        return ByteArray(header + payload.size).apply {
            // RSV RSV FRAG
            this[0] = 0
            this[1] = 0
            this[2] = 0
            this[3] = (if (address.size == 16) ATYP_IPV6 else ATYP_IPV4).toByte()
            System.arraycopy(address, 0, this, 4, address.size)
            this[4 + address.size] = ((port shr 8) and 0xFF).toByte()
            this[5 + address.size] = (port and 0xFF).toByte()
            System.arraycopy(payload, 0, this, header, payload.size)
        }
    }

    /**
     * Strip the SOCKS5 UDP reply header.
     *
     * Fragmented replies (FRAG != 0) are dropped: nothing in this path emits them,
     * and reassembling them wrongly is worse than losing a datagram.
     */
    private fun decapsulate(buffer: ByteArray, length: Int): ByteArray? {
        if (length < 10) return null
        if (buffer[2] != 0.toByte()) return null
        val header = when (buffer[3].toInt() and 0xFF) {
            ATYP_IPV4 -> 10
            ATYP_IPV6 -> 22
            ATYP_DOMAIN -> {
                val nameLength = buffer[4].toInt() and 0xFF
                5 + nameLength + 2
            }
            else -> return null
        }
        if (length <= header) return null
        return buffer.copyOfRange(header, length)
    }

    private fun closeQuietly(closeable: java.io.Closeable?) {
        try {
            closeable?.close()
        } catch (_: Exception) {
        }
    }
}