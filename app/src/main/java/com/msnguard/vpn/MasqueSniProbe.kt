package com.msnguard.vpn

import java.io.File

/**
 * Whether a TLS name survives the network between this device and a Cloudflare
 * edge — as the engine itself answers it, not as a bare handshake does.
 *
 * The verdict is a real masque-h2 check: the same `api::verify_endpoint` with
 * `Transport::Masque` a connect uses to accept a gateway, which runs
 * `quick_verify_masque_peer` → `masque_h2::verify_h2` — a full H2 CONNECT-IP
 * exchange carrying [probe]'s name in the ClientHello, with the engine's own
 * five-second timeout. A plain TLS handshake used to be the test, and on a real
 * carrier it called `www.cloudflare.com` healthy while the MASQUE session with
 * that name could not come up: this carrier filters after the handshake, in the
 * masque layer, which a ServerHello never reaches.
 *
 * Nothing in this class opens a socket itself, touches the saved SNI, or starts,
 * stops or reconnects a tunnel: the name travels inside the engine's job.
 */
object MasqueSniProbe {

    /** The engine's own handshake timeout (`quick_verify_masque_peer`). */
    const val TIMEOUT_MS = 5_000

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

    /**
     * [healthy] is "the engine's masque-h2 check came up with this name";
     * [detail] names the check, and the reason when it did not.
     */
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
     * One real masque-h2 check with [sni] at [target], run by the engine.
     * Never throws: a failure is the "blocked" verdict, with the reason kept
     * short for the log.
     */
    fun probe(target: Target, sni: String, identityConfig: File): Outcome {
        val started = System.currentTimeMillis()
        val reply = runCatching {
            NativeCore.verifyMasque(peerText(target), sni, identityConfig.absolutePath)
        }.getOrElse { "{\"ok\":false,\"error\":\"" + it.javaClass.simpleName + "\"}" }
        val millis = System.currentTimeMillis() - started
        val healthy = reply.contains("\"reachable\":true")
        return Outcome(healthy, millis, if (healthy) DETAIL else DETAIL + ": " + reason(reply))
    }

    /**
     * The verdict the log names, so a ✓ from the old TLS-only test can never be
     * read as this one.
     */
    const val DETAIL = "masque-h2"

    /**
     * `host:port` as the engine parses it into a SocketAddr: an IPv6 host is
     * only an address when bracketed — the same shape [peerOf] reads back out
     * of the lastconn record.
     */
    fun peerText(target: Target): String =
        if (target.host.count { it == ':' } > 1) "[" + target.host + "]:" + target.port
        else target.host + ":" + target.port

    /** The `error` field of the job's payload, else what the payload says. */
    private fun reason(reply: String): String {
        val at = reply.indexOf("\"error\":\"")
        if (at >= 0) {
            val from = at + "\"error\":\"".length
            val to = reply.indexOf('"', from)
            if (to > from) return reply.substring(from, to).replace('\n', ' ').trim().take(80)
        }
        if (reply.contains("\"reachable\":false")) return "the masque check did not come up"
        return reply.replace('\n', ' ').trim().take(80)
    }
}
