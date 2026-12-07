package com.msnguard.vpn

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom

/**
 * 3.4.51, stage 2: the auto-tune prober behind [SlipNetSettings.dnsAutoTune].
 *
 * What it measures: the largest QNAME WIRE LENGTH (64..253 bytes, root
 * terminator included) that a resolver still answers through this network.
 * That is the number conservative profiles get wrong — the ceiling is a
 * property of the resolver path, not of the engine.
 *
 * What it does NOT do: guess. Only a real reply counts, so a blocked or
 * truncated path reports the smaller size instead of a number that later fails
 * at connect time. A reply of ANY rcode counts, including NXDOMAIN — the point
 * is whether the query survived the path, not whether the name exists.
 *
 * RCODE is read but payload is never touched: this probe is a plain UDP DNS
 * query to the user's own resolvers, done before the engine starts.
 */
object SlipNetProbe {

    private const val TIMEOUT_MS = 1_200
    private const val MIN_WIRE = 64
    private const val MAX_WIRE = 253

    /** Wire lengths tried, largest first — the first answer wins. */
    private val CANDIDATES = listOf(253, 220, 200, 180, 160, 140, 120, 101, 80)

    /**
     * Largest answering wire length, or 0 when nothing answered at all.
     * [resolvers] are `ip` or `ip:port` tokens, already IP literals.
     */
    fun maxQnameLen(resolvers: List<String>, domain: String): Int {
        val targets = resolvers.take(6).mapNotNull { parseTarget(it) }
        if (targets.isEmpty() || domain.isBlank()) return 0
        val random = SecureRandom()
        for (wire in CANDIDATES) {
            for ((addr, port) in targets) {
                val name = buildName(wire, domain, random) ?: continue
                if (ask(addr, port, name, random)) {
                    return wire
                }
            }
        }
        return 0
    }

    /**
     * Largest payload preset that still fits [ceiling] once base32-encoded and
     * labelled. `dnsPayloadSize` is the only size knob the DNSTT family
     * exposes, so this is the honest translation of a measured QNAME ceiling.
     *
     * base32 is the engine's own encoding: 8 bits → 5 bits, labels split at 63.
     */
    fun payloadForQname(ceiling: Int, domain: String): Int {
        if (ceiling <= 0) return SlipNetSettings.PAYLOAD_PRESETS.last()
        val domainWire = domainWireLen(domain)
        for (payload in listOf(100, 80, 60, 50)) {
            val encoded = (payload * 8 + 4) / 5
            val labels = (encoded + 62) / 63
            val wire = encoded + labels + domainWire
            if (wire <= ceiling) return payload
        }
        return SlipNetSettings.PAYLOAD_PRESETS.last()
    }

    // ---- query construction ----

    /** Wire length of `a.b.c` as labels plus the root terminator. */
    private fun domainWireLen(domain: String): Int =
        domain.trim('.').split('.').filter { it.isNotEmpty() }.sumOf { it.length + 1 } + 1

    /**
     * A random prefix sized so the whole QNAME has exactly [wire] bytes on the
     * wire. Null when the domain alone leaves no room for the prefix.
     */
    private fun buildName(wire: Int, domain: String, random: SecureRandom): String? {
        val domainClean = domain.trim('.').lowercase()
        val fixed = domainWireLen(domainClean)
        val prefixWire = wire - fixed
        if (prefixWire < 2) return null
        // Each label costs 1 length byte, so N labels give N bytes of overhead.
        var labels = 1
        while (labels < prefixWire) {
            val capacity = labels * 63
            if (capacity >= prefixWire - labels) break
            labels++
        }
        var remaining = prefixWire - labels
        if (remaining <= 0) return null
        val sb = StringBuilder()
        for (i in 0 until labels) {
            if (remaining <= 0) break
            val take = minOf(63, remaining)
            for (j in 0 until take) {
                sb.append(ALPHABET[random.nextInt(ALPHABET.length)])
            }
            if (i != labels - 1) sb.append('.')
            remaining -= take
        }
        if (remaining > 0) return null
        return "$sb.$domainClean"
    }

    private const val ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"

    // ---- shared query builders (3.4.62) ----

    /**
     * A standard query: RD set, one question, [qtype] for [name]. The same
     * bytes for every caller — auto-tune builds TXT through here too.
     */
    internal fun buildTypedQuery(id: Int, name: String, qtype: Int, ednsPayload: Int = 0): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        out.write((id ushr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01) // RD
        out.write(0x00)
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(if (ednsPayload > 0) 0x01 else 0x00) // ARCOUNT
        var total = 12
        for (label in name.trim('.').split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            if (b.isEmpty() || b.size > 63) return null
            out.write(b.size)
            out.write(b, 0, b.size)
            total += 1 + b.size
            if (total > 250) return null
        }
        out.write(0x00) // root
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS IN
        if (ednsPayload > 0) {
            // OPT pseudo-RR (RFC 6891): root name, TYPE=41, CLASS=payload size,
            // then extended-rcode, version, flags (2) and RDATA length (2).
            out.write(0x00)
            out.write(0x00); out.write(0x29)
            out.write((ednsPayload ushr 8) and 0xFF); out.write(ednsPayload and 0xFF)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
        }
        return out.toByteArray()
    }

    /** A plain query for [name] with no EDNS record. */
    internal fun buildQuery(id: Int, name: String, qtype: Int): ByteArray? =
        buildTypedQuery(id, name, qtype, 0)

    // ---- one query ----

    /**
     * One UDP DNS query and its raw reply, or null when nothing usable came
     * back. The single socket primitive every probe in this file goes through.
     *
     * With [requireHealthy] a reply of ANY rcode counts except SERVFAIL and
     * REFUSED — the auto-tune meaning, kept exactly: there the path failed.
     * Without it, any reply at all counts (the scan's phase-1 meaning).
     */
    internal fun exchange(
        addr: InetAddress,
        port: Int,
        query: ByteArray,
        id: Int,
        timeoutMs: Int,
        requireHealthy: Boolean,
        bufferSize: Int = 1500,
    ): ByteArray? {
        val sock = DatagramSocket()
        return try {
            sock.soTimeout = timeoutMs
            sock.send(DatagramPacket(query, query.size, InetSocketAddress(addr, port)))
            val buf = ByteArray(bufferSize)
            val resp = DatagramPacket(buf, buf.size)
            sock.receive(resp)
            if (resp.length < 12) return null
            val rid = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
            val flags = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
            val isResponse = (flags and 0x8000) != 0
            val rcode = flags and 0x000F
            if (rid != id || !isResponse) return null
            // 2 = SERVFAIL, 5 = REFUSED: the path failed, keep looking smaller.
            if (requireHealthy && (rcode == 2 || rcode == 5)) return null
            buf.copyOf(resp.length)
        } catch (_: Exception) {
            null
        } finally {
            try { sock.close() } catch (_: Exception) {}
        }
    }

    private fun ask(addr: InetAddress, port: Int, name: String, random: SecureRandom): Boolean {
        val id = random.nextInt(0xFFFF)
        val query = buildTypedQuery(id, name, QTYPE_TXT) ?: return false
        return exchange(addr, port, query, id, TIMEOUT_MS, requireHealthy = true) != null
    }

    private const val QTYPE_TXT = 16

    /** One query handed to a resolver; the raw reply, or null when none came. */
    fun interface DnsTransport {
        fun query(query: ByteArray): ByteArray?
    }

    /** `ip`, `ip:port` and `[v6]:port` to a socket target; port defaults to 53. */
    internal fun parseTarget(token: String): Pair<InetAddress, Int>? {
        val (host, port) = if (token.startsWith("[")) {
            val close = token.indexOf(']')
            if (close < 0) return null
            token.substring(1, close) to token.substring(close + 1).trimStart(':').toIntOrNull()
        } else if (token.count { it == ':' } == 1) {
            token.substringBefore(':') to token.substringAfter(':').toIntOrNull()
        } else {
            token to null
        }
        return try {
            val ip = InetAddress.getByName(host)
            ip to (port ?: 53)
        } catch (_: Exception) {
            null
        }
    }
}
