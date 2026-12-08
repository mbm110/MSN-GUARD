package com.msnguard.vpn

import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Whether a TLS name survives the network between this device and a Cloudflare
 * edge.
 *
 * The test is the thing Iranian filtering actually breaks: a TCP connection to
 * the edge with a ClientHello carrying [sni]. Nothing else is measured — no
 * tunnel, no HTTP request, no certificate check — because the question is only
 * "does the name reach the server", and the answer is the ServerHello.
 *
 * A blocked name is reset (or silently dropped) before the edge ever sees it, so
 * a completed handshake at all is the healthy verdict. The certificate the edge
 * presents is Cloudflare's own for its edge name, not one for the SNI under
 * test, which is why it cannot be verified here: verifying would fail every
 * candidate and measure nothing. Nothing in this class touches a running
 * session; each call opens its own socket and closes it.
 */
object MasqueSniProbe {

    /** Both the TCP connect and the handshake get this long. */
    const val TIMEOUT_MS = 8_000

    /**
     * Where the test dials when the device has no recorded MASQUE gateway.
     *
     * An address inside the WARP edge range the app already scans
     * ([CoreConfig.PTECH_PREFIXES_V4]) on the edge's TLS port: the same anycast
     * edge terminates TLS for every Cloudflare-fronted name, so it answers
     * whether or not this device has run MASQUE yet.
     */
    const val FALLBACK_EDGE = "162.159.192.1"
    const val FALLBACK_PORT = 443

    /**
     * The core's own record of the gateway that last carried a MASQUE session
     * (`lastconn::save` writes it before the data plane starts).
     */
    const val LASTCONN_FILE = "aether-masque-lastconn.toml"

    /** An address to dial. */
    data class Target(val host: String, val port: Int)

    /** [healthy] is "a ServerHello came back"; [detail] says what happened. */
    data class Outcome(val healthy: Boolean, val millis: Long, val detail: String)

    /**
     * The gateway to test against: the last one this device used, else
     * [FALLBACK_EDGE].
     */
    fun target(filesDir: File): Target =
        peerOf(runCatching { File(filesDir, LASTCONN_FILE).readText() }.getOrDefault(""))
            ?: Target(FALLBACK_EDGE, FALLBACK_PORT)

    /**
     * `peer = "host:port"` from a lastconn TOML, or null when there is none.
     *
     * Same shape the service reads for its endpoint display, and the same
     * tolerance: a bare host takes [FALLBACK_PORT], an IPv6 peer may come
     * bracketed, and a nonsense port falls back instead of failing the test.
     */
    fun peerOf(toml: String): Target? {
        val raw = Regex("peer\\s*=\\s*\"([^\"]+)\"").find(toml)?.groupValues?.get(1)?.trim().orEmpty()
        if (raw.isEmpty()) return null
        if (raw.startsWith("[")) {
            val close = raw.indexOf(']')
            if (close < 0) return null
            val host = raw.substring(1, close)
            val port = raw.substring(close + 1).removePrefix(":").toIntOrNull()
            return Target(host, port.usable())
        }
        val colons = raw.count { it == ':' }
        if (colons == 1) {
            val host = raw.substringBefore(':').trim()
            val port = raw.substringAfter(':').toIntOrNull()
            if (host.isEmpty()) return null
            return Target(host, port.usable())
        }
        // No port at all, or a bare IPv6 literal whose colons belong to the address.
        return Target(raw, FALLBACK_PORT)
    }

    private fun Int?.usable(): Int = if (this != null && this in 1..65535) this else FALLBACK_PORT

    /**
     * One handshake with [sni] at [target]. Never throws: a failure is the
     * "blocked" verdict, with the reason kept short for the log.
     */
    fun probe(target: Target, sni: String): Outcome {
        val started = System.currentTimeMillis()
        var socket: Socket? = null
        return try {
            val raw = Socket()
            socket = raw
            raw.connect(InetSocketAddress(target.host, target.port), TIMEOUT_MS)
            raw.soTimeout = TIMEOUT_MS
            val context = SSLContext.getInstance("TLS")
            context.init(null, arrayOf(TRUST_ANY), null)
            val tls = context.socketFactory.createSocket(raw, target.host, target.port, true) as SSLSocket
            tls.soTimeout = TIMEOUT_MS
            tls.sslParameters = tls.sslParameters.apply {
                // The MASQUE handshake itself negotiates h2, so a server that
                // speaks TLS but not h2 is not carrying this transport.
                applicationProtocols = arrayOf("h2")
                serverNames = listOf(SNIHostName(sni))
            }
            tls.startHandshake()
            val protocol = "h2".takeIf { tls.applicationProtocol == "h2" } ?: tls.session.protocol
            Outcome(true, System.currentTimeMillis() - started, protocol)
        } catch (e: Exception) {
            Outcome(false, System.currentTimeMillis() - started, describe(e))
        } finally {
            runCatching { socket?.close() }
        }
    }

    /** `Name: message` — enough for the log, never a stack trace. */
    private fun describe(e: Exception): String {
        val message = (e.message ?: "").replace('\n', ' ').trim().take(80)
        return if (message.isEmpty()) e.javaClass.simpleName else e.javaClass.simpleName + ": " + message
    }

    /**
     * Accepts whatever the edge presents.
     *
     * Not laziness: the edge's certificate names the edge, and a candidate SNI
     * that reaches it gets Cloudflare's certificate for that name — a check
     * would reject a name that survived the network, which is exactly the answer
     * being asked for. The handshake is the measurement; the identity is not.
     */
    private val TRUST_ANY = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
