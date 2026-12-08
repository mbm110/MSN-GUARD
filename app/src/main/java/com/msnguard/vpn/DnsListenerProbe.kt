package com.msnguard.vpn

import java.net.InetSocketAddress
import java.net.Socket

/**
 * 3.4.71: the one sensor the DNS gate has, kept out of the activity so it can be
 * proven on the JVM instead of only on a phone.
 *
 * The gate asks a single question — does the engine's own local SOCKS port
 * accept a TCP connection? — and nothing else. WhiteDNS's rule, adopted here:
 * that answer, and only that answer, decides whether a DNS session is up. An
 * HTTP probe is a latency sample this build never lets end a session.
 */
object DnsListenerProbe {

    /** One accept test. True only if the listener answered within [timeoutMs]. */
    fun answers(port: Int, timeoutMs: Int = 800): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            true
        }
    } catch (_: Throwable) {
        false
    }
}
