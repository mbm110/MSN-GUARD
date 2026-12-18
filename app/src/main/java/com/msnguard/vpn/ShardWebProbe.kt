package com.msnguard.vpn

import java.net.InetAddress
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Browsing requires real DNS AND authenticated HTTPS; Telegram bytes are not a pass. */
object ShardWebProbe {
    private const val HOST = "github.com"
    private const val PATH = "/robots.txt"

    fun check(socksPort: Int, timeoutMs: Int): Pair<Boolean, String> =
        checkWith(socksPort, timeoutMs, SSLSocketFactory.getDefault() as SSLSocketFactory) {
            ConnectionLog.record(it)
        }

    /** Injectable trust roots/log sink for loopback-only JVM wire tests, not a production bypass. */
    internal fun checkWith(
        socksPort: Int,
        timeoutMs: Int,
        factory: SSLSocketFactory,
        log: (String) -> Unit,
    ): Pair<Boolean, String> {
        if (timeoutMs <= 0 || socksPort !in 1..65535) return false to "web: invalid budget or SOCKS port"
        val scope = ShardDnsTcp.Deadline(timeoutMs)
        // Two DNS tasks and both address families can make progress at once.
        val workers = Executors.newCachedThreadPool { task ->
            Thread(task, "shard-web-probe").apply { isDaemon = true }
        }
        data class Event(val dns: Boolean, val family: Int, val addresses: List<InetAddress>, val reason: String, val ok: Boolean = false)
        val events = ExecutorCompletionService<Event>(workers)
        var pendingDns = 2
        var pendingHttps = 0
        val seen = HashSet<String>()
        val errors = ArrayList<String>()
        try {
            listOf(1, 28).forEach { type ->
                events.submit(Callable {
                    try {
                        val query = SmartDnsMessage.buildQuery(HOST, type)
                        val family = if (type == 1) "A" else "AAAA"
                        val response = ShardDnsTcp.exchangeWithLog(socksPort, query,
                            minOf(ShardDnsTcp.DNS_RESOLVER_TIMEOUT_MS, scope.remaining())) {
                            log("SHARD web DNS $HOST $family: $it")
                        }
                        val addresses = response?.let { ShardDnsTcp.extractAddresses(it) } ?: emptyList()
                        val reason = if (response == null) "timeout/no matching response" else
                            "rcode=${SmartDnsMessage.rcode(response)} addresses=${addresses.joinToString { it.hostAddress ?: "?" }}"
                        Event(true, type, addresses, reason)
                    } catch (e: Exception) { Event(true, type, emptyList(), e.javaClass.simpleName) }
                })
            }
            while (pendingDns > 0 || pendingHttps > 0) {
                val event = events.poll(scope.remaining().toLong(), TimeUnit.MILLISECONDS)?.get()
                    ?: return false to "web: deadline"
                if (event.dns) {
                    pendingDns--
                    val family = if (event.family == 1) "A" else "AAAA"
                    log("SHARD web DNS $HOST $family: ${event.reason}")
                    errors.add("$family ${event.reason}")
                    // Start HTTPS as soon as either family resolves. Missing AAAA is nonfatal.
                    // Race addresses immediately: a stalled IPv6 route never holds IPv4 behind it.
                    event.addresses.filter { seen.add(it.hostAddress ?: "") }.take(4).forEach { address ->
                        pendingHttps++
                        events.submit(Callable {
                            val result = https(socksPort, address, scope, factory)
                            Event(false, event.family, emptyList(), result.second, result.first)
                        })
                    }
                } else {
                    pendingHttps--
                    log("SHARD web HTTPS $HOST: ${event.reason}")
                    if (event.ok) return true to "ok: DNS + https://$HOST$PATH · ${event.reason}"
                    errors.add(event.reason)
                }
            }
            return false to "web: ${errors.joinToString("; ").take(500)}"
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return false to "web: interrupted"
        } catch (e: Exception) {
            return false to "web: ${e.javaClass.simpleName}: ${e.message?.take(120) ?: "deadline"}"
        } finally {
            scope.close()
            workers.shutdownNow()
        }
    }

    private fun https(
        socksPort: Int,
        address: InetAddress,
        scope: ShardDnsTcp.Deadline,
        factory: SSLSocketFactory,
    ): Pair<Boolean, String> {
        val family = if (address.address.size == 16) "IPv6" else "IPv4"
        val target = "$family ${address.hostAddress ?: "?"}"
        try {
            scope.tunnel(socksPort, address.address, 443).use { raw ->
                val ssl = factory.createSocket(raw, HOST, 443, true) as SSLSocket
                scope.track(ssl)
                ssl.use {
                    ssl.useClientMode = true
                    ssl.sslParameters = ssl.sslParameters.apply {
                        endpointIdentificationAlgorithm = "HTTPS"
                        serverNames = listOf(SNIHostName(HOST))
                    }
                    ssl.soTimeout = minOf(ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS, scope.remaining())
                    ssl.startHandshake()
                    ssl.soTimeout = scope.remaining()
                    val output = ssl.outputStream
                    output.write(("GET $PATH HTTP/1.1\r\nHost: $HOST\r\n" +
                        "User-Agent: Mozilla/5.0\r\nAccept: text/plain\r\nConnection: close\r\n\r\n")
                        .toByteArray(Charsets.US_ASCII))
                    output.flush()
                    val status = line(ssl, scope, 128)
                    // No redirect following, so an arbitrary portal location cannot count.
                    if (!Regex("HTTP/1\\.[01] 200(?: .*)?").matches(status)) return false to "$target $status"
                    var headerBytes = 0
                    var contentLength: Long? = null
                    var chunked = false
                    while (true) {
                        val header = line(ssl, scope, 8192)
                        headerBytes += header.length + 2
                        if (headerBytes > 32768) return false to "$target headers too large"
                        if (header.isEmpty()) break
                        val colon = header.indexOf(':')
                        if (colon <= 0) return false to "$target malformed header"
                        val value = header.substring(colon + 1).trim()
                        when {
                            header.substring(0, colon).equals("Content-Length", ignoreCase = true) -> {
                                if (contentLength != null || !value.matches(Regex("[0-9]+")))
                                    return false to "$target invalid Content-Length"
                                contentLength = value.toLongOrNull()
                                    ?: return false to "$target invalid Content-Length"
                            }
                            header.substring(0, colon).equals("Transfer-Encoding", ignoreCase = true) -> {
                                if (chunked || !value.equals("chunked", ignoreCase = true))
                                    return false to "$target unsupported Transfer-Encoding"
                                chunked = true
                            }
                        }
                    }
                    // Read entity data, never mistake the terminal chunk's '0' for content.
                    if (chunked) {
                        if (contentLength != null) return false to "$target ambiguous body framing"
                        val size = line(ssl, scope, 128).substringBefore(';')
                        if (!size.matches(Regex("[0-9a-fA-F]+"))) return false to "$target invalid chunk size"
                        val length = size.toLongOrNull(16) ?: return false to "$target invalid chunk size"
                        if (length == 0L) return false to "$target empty body"
                    } else if (contentLength == 0L) {
                        return false to "$target empty body"
                    }
                    // robots.txt is nonempty. A status-only/truncated response is not success.
                    scope.read(ssl, 1)
                    scope.remaining()
                    return true to "$target HTTP 200"
                }
            }
        } catch (e: Exception) {
            return false to "$target ${e.javaClass.simpleName}: ${e.message?.take(80) ?: "failed"}"
        }
    }

    private fun line(socket: SSLSocket, scope: ShardDnsTcp.Deadline, limit: Int): String {
        val text = StringBuilder()
        while (text.length < limit) {
            val b = scope.read(socket, 1)[0].toInt() and 255
            if (b == 10) {
                if (text.isEmpty() || text.last() != '\r') throw java.io.IOException("HTTP line without CRLF")
                return text.dropLast(1).toString()
            }
            text.append(b.toChar())
        }
        throw java.io.IOException("HTTP line too long")
    }
}
