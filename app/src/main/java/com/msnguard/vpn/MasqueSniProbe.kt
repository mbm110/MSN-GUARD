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
 *
 * 3.4.70 walks the gateway ring instead of one gateway. A single gateway is not
 * what a connect uses — the core keeps the last eight it proved and moves on when
 * one goes silent — and when that one gateway died, 3.4.69 marked every name
 * blocked while the connect itself came up on the next entry. A name is now only
 * blocked when a live gateway refuses it; a ring where nothing answers is
 * [Verdict.NO_GATEWAY], which is not a statement about the name at all.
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
     * How many gateways one test may dial out of the record (3.4.70).
     *
     * A ring entry costs the engine's full five seconds when it is dead, and the
     * worst case is a candidate plus a control over the whole ring: five keeps
     * that bounded at a minute. The real connect walks the same record and stops
     * at the first gateway that answers, so one live gateway is all it takes.
     */
    const val RING_CAP = 5

    /** The two carrier names [LASTCONN_FILE] may hold for a MASQUE ring. */
    const val CARRIER_H2 = "masque-h2"
    const val CARRIER_H3 = "masque-h3"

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
     * The gateways to dial, in the order the core's own connect walks them
     * (3.4.70): the record's `peer`, then `recent` as written, deduplicated,
     * capped at [RING_CAP], with [FALLBACK_EDGE] last when it is not already in
     * the ring.
     *
     * This is the same walk `lastconn::usable_peers` gives the connect: a name
     * is not blocked because the one gateway this device last used went silent,
     * and 3.4.69 said exactly that, marking every name blocked after a dead
     * gateway while the connect itself moved to the next entry and came up.
     */
    fun ring(filesDir: File): List<Target> =
        ringOf(runCatching { File(filesDir, LASTCONN_FILE).readText() }.getOrDefault(""))

    /**
     * The ring a lastconn TOML describes.
     *
     * A record written for WireGuard holds WireGuard gateways, which answer a
     * different handshake — the engine's own reader ignores such a record and so
     * does this one. An empty or unreadable record leaves the fallback edge,
     * which is the address a device that has never connected tests against.
     */
    fun ringOf(toml: String): List<Target> {
        val carrier = carrierOf(toml)
        val masqueRecord = carrier.isEmpty() || carrier == CARRIER_H2 || carrier == CARRIER_H3
        val entries = ArrayList<String>()
        if (masqueRecord) {
            // The raw text, not peerOf's repaired shape: a peer written without a
            // port never becomes a SocketAddr in the core, so the ring drops it.
            peerRaw(toml)?.let { entries.add(it) }
            entries.addAll(recentOf(toml))
        }
        val ring = ArrayList<Target>()
        val seen = HashSet<String>()
        for (raw in entries) {
            if (ring.size >= RING_CAP) break
            val entry = entryOf(raw) ?: continue
            if (seen.add(peerText(entry))) ring.add(entry)
        }
        val fallback = Target(FALLBACK_EDGE, FALLBACK_PORT)
        if (ring.none { it == fallback }) ring.add(fallback)
        return ring
    }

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

    /** `peer = "..."` as written, with no port invented for it. */
    fun peerRaw(toml: String): String? =
        Regex("(?m)^\\s*peer\\s*=\\s*\"([^\"]*)\"")
            .find(toml)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }

    /** `carrier = "..."`, or empty when the record predates the field. */
    fun carrierOf(toml: String): String =
        Regex("(?m)^\\s*carrier\\s*=\\s*\"([^\"]*)\"")
            .find(toml)?.groupValues?.get(1)?.trim().orEmpty()

    /** The `recent` array, in the order the core wrote it. */
    fun recentOf(toml: String): List<String> {
        val block = Regex("(?s)\\brecent\\s*=\\s*\\[(.*?)\\]")
            .find(toml)?.groupValues?.get(1) ?: return emptyList()
        return Regex("\"([^\"]*)\"").findAll(block).map { it.groupValues[1].trim() }.toList()
    }

    /**
     * One ring entry, exactly as the engine's own reader would take it.
     *
     * `lastconn::usable_peers` parses each entry as a `SocketAddr`: an entry with
     * no port, a nonsense port, or a host that is not an address is dropped
     * there, so it is dropped here too. The test must dial what the connect
     * would dial — a lenient reader here would report on a gateway the connect
     * never tries.
     */
    fun entryOf(raw: String): Target? {
        val text = raw.trim()
        if (text.isEmpty()) return null
        if (text.startsWith("[")) {
            val close = text.indexOf(']')
            if (close < 0) return null
            val host = text.substring(1, close)
            val port = text.substring(close + 1).removePrefix(":").toIntOrNull() ?: return null
            return if (isAddress(host) && port in 1..65535) Target(host, port) else null
        }
        if (text.count { it == ':' } != 1) return null
        val host = text.substringBefore(':').trim()
        val port = text.substringAfter(':').toIntOrNull() ?: return null
        return if (isAddress(host) && port in 1..65535) Target(host, port) else null
    }

    /** An IPv4 literal, or anything that carries a bare IPv6 literal. */
    private fun isAddress(host: String): Boolean {
        if (host.isEmpty()) return false
        if (host.count { it == ':' } >= 2) return true
        val parts = host.split('.')
        return parts.size == 4 &&
            parts.all { part -> part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } }
    }

    /** What a test concluded (3.4.70). */
    enum class Verdict {
        /** The name came up on at least one gateway in the ring. */
        HEALTHY,

        /** A live gateway answered the default name, so the ring works and this name does not. */
        BLOCKED,

        /** Nothing in the ring answered — with the candidate or with the default. */
        NO_GATEWAY,
    }

    /**
     * [witness] is the gateway that answered: the one the name came up on for
     * [Verdict.HEALTHY], the one the default name came up on for
     * [Verdict.BLOCKED] (which is what proves the ring alive). [tried] counts
     * every dial, candidate and control together.
     */
    data class Report(val verdict: Verdict, val witness: Target?, val tried: Int, val millis: Long)

    /**
     * The rule that turns dial results into a verdict (3.4.70).
     *
     * A name is only "blocked" when some gateway in the ring is alive and refuses
     * that name: dead gateways say nothing about a name, and saying "blocked" for
     * them marked all thirty red on a device whose connect then came up on the
     * next gateway. So a full miss is re-tested with [CoreConfig.MASQUE_SNI_DEFAULT]
     * — a name this build ships as known-good — and only a control that comes up
     * somewhere turns the candidate red. Two misses are [Verdict.NO_GATEWAY]: the
     * device has no working gateway, which is a different problem and a different
     * row state. The control is skipped when the candidate is the default itself:
     * testing it twice cannot tell more than once.
     *
     * [check] answers "did this name come up on this gateway", so the rule is
     * unit-testable without a network.
     */
    fun judge(sni: String, ring: List<Target>, check: (String, Target) -> Boolean): Report {
        val started = System.currentTimeMillis()
        var tried = 0
        for (target in ring) {
            tried++
            if (check(sni, target)) {
                return Report(Verdict.HEALTHY, target, tried, System.currentTimeMillis() - started)
            }
        }
        if (sni.equals(CoreConfig.MASQUE_SNI_DEFAULT, ignoreCase = true)) {
            return Report(Verdict.NO_GATEWAY, null, tried, System.currentTimeMillis() - started)
        }
        for (target in ring) {
            tried++
            if (check(CoreConfig.MASQUE_SNI_DEFAULT, target)) {
                return Report(Verdict.BLOCKED, target, tried, System.currentTimeMillis() - started)
            }
        }
        return Report(Verdict.NO_GATEWAY, null, tried, System.currentTimeMillis() - started)
    }

    /** [judge] over the device's ring, each dial the engine's own check. */
    fun check(filesDir: File, sni: String, identityConfig: File): Report =
        judge(sni, ring(filesDir)) { name, target -> probe(target, name, identityConfig).healthy }

    /**
     * The log's half of the verdict: names the check, and the gateway the answer
     * came on, so a reader can tell "this name is filtered" from "this gateway is
     * gone" without guessing.
     */
    fun detail(report: Report): String {
        val at = report.witness?.let { peerText(it) } ?: "?"
        return when (report.verdict) {
            Verdict.HEALTHY -> DETAIL + " @ " + at
            Verdict.BLOCKED -> DETAIL + ": " + CoreConfig.MASQUE_SNI_DEFAULT + " came up on " + at +
                ", " + report.tried + " dialled"
            Verdict.NO_GATEWAY -> DETAIL + ": " + report.tried + " dialled, no gateway answered"
        }
    }

    /**
     * One real masque-h2 check with [sni] at [target], run by the engine.
     * Never throws: a miss is [Outcome.healthy] false, with the reason kept
     * short for the log — a miss is not a verdict, [judge] turns dials into one.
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
