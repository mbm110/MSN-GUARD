package com.msnguard.vpn

import java.io.EOFException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** DNS-over-TCP goes through the node, never Android/carrier DNS or xray's dns-out. */
object ShardDnsTcp {
    const val DNS_RESOLVER_TIMEOUT_MS = ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS
    private val RESOLVERS = listOf(byteArrayOf(1, 1, 1, 1), byteArrayOf(8, 8, 8, 8))

    /** First matching response wins; no answer cache, even across successive calls. */
    fun exchange(socksPort: Int, query: ByteArray, timeoutMs: Int): ByteArray? =
        exchangeWithLog(socksPort, query, timeoutMs) { }

    internal fun exchangeWithLog(
        socksPort: Int, query: ByteArray, timeoutMs: Int, log: (String) -> Unit,
    ): ByteArray? {
        if (timeoutMs <= 0 || socksPort !in 1..65535 || question(query) == null ||
            SmartDnsMessage.isResponse(query) || query.size > 65535) return null
        val scope = Deadline(timeoutMs)
        val pool = Executors.newFixedThreadPool(RESOLVERS.size) { task ->
            Thread(task, "shard-tcp-dns").apply { isDaemon = true }
        }
        val completed = ExecutorCompletionService<Pair<String, ByteArray?>>(pool)
        var negative: ByteArray? = null
        try {
            RESOLVERS.forEach { address ->
                completed.submit(Callable {
                    val resolver = address.joinToString(".") { (it.toInt() and 255).toString() }
                    val answer = try {
                        scope.tunnel(socksPort, address, 53).use { socket ->
                            val output = socket.getOutputStream()
                            scope.remaining()
                            output.write(byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()))
                            output.write(query)
                            output.flush()
                            val length = scope.read(socket, 2).let { u16(it, 0) }
                            val response = if (length < 12) null else scope.read(socket, length).takeIf { matches(query, it) }
                            if (response == null) log("resolver=$resolver failed: malformed/mismatched DNS reply")
                            else if (SmartDnsMessage.rcode(response) != 0) log("resolver=$resolver failed: rcode=${SmartDnsMessage.rcode(response)}")
                            response
                        }
                    } catch (e: Exception) {
                        log("resolver=$resolver failed: ${e.javaClass.simpleName}")
                        null
                    }
                    resolver to answer
                })
            }
            repeat(RESOLVERS.size) {
                val result = completed.poll(scope.remaining().toLong(), TimeUnit.MILLISECONDS)?.get()
                val response = result?.second
                if (response != null) {
                    if (SmartDnsMessage.rcode(response) == 0) {
                        log("winner resolver=${result?.first}")
                        return response
                    }
                    negative = response
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // The caller receives failure, never a fabricated DNS response.
        } finally {
            scope.close()
            pool.shutdownNow()
        }
        return negative
    }

    internal fun matches(query: ByteArray, response: ByteArray): Boolean =
        response.size >= 12 && SmartDnsMessage.isResponse(response) &&
            !SmartDnsMessage.isTruncated(response) &&
            (response[2].toInt() and 0x78) == (query[2].toInt() and 0x78) &&
            SmartDnsMessage.transactionId(response) == SmartDnsMessage.transactionId(query) &&
            question(query)?.let { it == question(response) } == true

    /** IN-class A/AAAA answers for the question or its CNAME chain only. */
    fun extractAddresses(packet: ByteArray): List<InetAddress> {
        if (!SmartDnsMessage.isResponse(packet) || SmartDnsMessage.isTruncated(packet) ||
            SmartDnsMessage.rcode(packet) != 0) return emptyList()
        val q = question(packet) ?: return emptyList()
        var pos = name(packet, 12)?.second?.plus(4) ?: return emptyList()
        data class Record(val owner: String, val type: Int, val data: Int, val length: Int)
        val records = ArrayList<Record>()
        val aliases = HashMap<String, String>()
        repeat(u16(packet, 6)) {
            val owner = name(packet, pos) ?: return emptyList()
            val n = owner.second
            if (n + 10 > packet.size) return emptyList()
            val length = u16(packet, n + 8)
            val data = n + 10
            if (data + length > packet.size) return emptyList()
            if (u16(packet, n + 2) == 1) {
                val type = u16(packet, n)
                if (type == 5) {
                    val target = name(packet, data) ?: return emptyList()
                    if (target.second != data + length) return emptyList()
                    aliases[owner.first] = target.first
                }
                records.add(Record(owner.first, type, data, length))
            }
            pos = data + length
        }
        val allowed = HashSet<String>()
        var current = q.first
        while (allowed.add(current)) current = aliases[current] ?: break
        return records.filter {
            it.owner in allowed && it.type == q.second &&
                ((it.type == 1 && it.length == 4) || (it.type == 28 && it.length == 16))
        }.map { InetAddress.getByAddress(packet.copyOfRange(it.data, it.data + it.length)) }
            .distinctBy { it.hostAddress }
    }

    private fun question(packet: ByteArray): Pair<String, Int>? {
        if (packet.size < 12 || u16(packet, 4) != 1) return null
        val parsed = name(packet, 12) ?: return null
        if (parsed.second + 4 > packet.size || u16(packet, parsed.second + 2) != 1) return null
        return parsed.first to u16(packet, parsed.second)
    }

    /** Decode compressed names, rejecting cycles, reserved labels and oversized names. */
    private fun name(packet: ByteArray, start: Int): Pair<String, Int>? {
        var pos = start
        var end = -1
        val visited = HashSet<Int>()
        val labels = ArrayList<String>()
        var size = 0
        while (pos in packet.indices && visited.add(pos)) {
            val len = packet[pos].toInt() and 255
            if (len and 0xC0 == 0xC0) {
                if (pos + 1 >= packet.size) return null
                if (end < 0) end = pos + 2
                pos = ((len and 63) shl 8) or (packet[pos + 1].toInt() and 255)
                continue
            }
            if (len > 63 || pos + len + 1 > packet.size) return null
            if (len == 0) return labels.joinToString(".") to (if (end < 0) pos + 1 else end)
            val label = packet.copyOfRange(pos + 1, pos + 1 + len)
            if (label.any { (it.toInt() and 255) !in 33..126 || it == '.'.code.toByte() }) return null
            labels.add(String(label, Charsets.US_ASCII).lowercase(java.util.Locale.ROOT))
            size += len + 1
            if (size > 254) return null
            pos += len + 1
        }
        return null
    }

    private fun u16(b: ByteArray, i: Int): Int =
        ((b[i].toInt() and 255) shl 8) or (b[i + 1].toInt() and 255)

    /** One monotonic deadline and cancellable sockets shared by all racing phases. */
    internal class Deadline(timeoutMs: Int) : AutoCloseable {
        private val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        private val sockets = ArrayList<Socket>()
        private var closed = false
        // soTimeout is per read, not a whole TLS/write deadline. Closing the tracked
        // sockets also bounds TLS trickles and a blocked write; no periodic timer.
        private val expiry = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "shard-probe-deadline").apply { isDaemon = true }
        }
        init { expiry.schedule({ close() }, timeoutMs.toLong(), TimeUnit.MILLISECONDS) }

        fun remaining(): Int {
            val nanos = deadline - System.nanoTime()
            if (nanos <= 0 || Thread.currentThread().isInterrupted) throw SocketTimeoutException("deadline")
            return TimeUnit.NANOSECONDS.toMillis(nanos).coerceAtLeast(1).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        }

        @Synchronized fun track(socket: Socket): Socket {
            if (closed) { socket.close(); throw SocketTimeoutException("cancelled") }
            sockets.add(socket)
            return socket
        }

        fun tunnel(socksPort: Int, address: ByteArray, port: Int): Socket {
            require(address.size == 4 || address.size == 16)
            val socket = track(Socket())
            try {
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), socksPort), remaining())
                val output = socket.getOutputStream()
                output.write(byteArrayOf(5, 1, 0)); output.flush()
                val greeting = read(socket, 2)
                require(greeting.contentEquals(byteArrayOf(5, 0))) { "SOCKS authentication rejected" }
                remaining()
                output.write(byteArrayOf(5, 1, 0, if (address.size == 4) 1 else 4))
                output.write(address)
                output.write(byteArrayOf((port ushr 8).toByte(), port.toByte())); output.flush()
                val reply = read(socket, 4)
                require(reply[0] == 5.toByte() && reply[1] == 0.toByte() && reply[2] == 0.toByte()) { "SOCKS CONNECT rejected" }
                val length = when (reply[3].toInt() and 255) {
                    1 -> 4
                    4 -> 16
                    3 -> read(socket, 1)[0].toInt() and 255
                    else -> throw java.io.IOException("SOCKS address type")
                }
                read(socket, length + 2)
                return socket
            } catch (e: Exception) { socket.close(); throw e }
        }

        fun read(socket: Socket, size: Int): ByteArray {
            val bytes = ByteArray(size)
            var pos = 0
            val input = socket.getInputStream()
            while (pos < size) {
                socket.soTimeout = remaining()
                val count = input.read(bytes, pos, size - pos)
                if (count < 0) throw EOFException("truncated reply")
                pos += count
            }
            return bytes
        }

        @Synchronized override fun close() {
            closed = true
            expiry.shutdownNow()
            sockets.forEach { try { it.close() } catch (_: Exception) {} }
            sockets.clear()
        }
    }
}
