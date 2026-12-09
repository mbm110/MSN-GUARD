package com.msnguard.vpn

import java.security.SecureRandom

/**
 * 3.4.62: the resolver scan behind the editor's "Scan resolvers" button for
 * the eight SlipNet modes, built the way SlipNet's own scanner is built
 * (anonvector/SlipNet @ 2ed00fd0: `ResolverScannerRepositoryImpl.kt` for the
 * six checks, `tunnel/DnsPoolScanner.kt` for the two phases).
 *
 * Why not the Storm/Cotten probe: that one (`EngineScanner`) runs the engine
 * with `--scan-only` and its verdict is an MTU/session-init exchange. The
 * SlipNet service binary has no scan mode, and what a DNS tunnel needs from a
 * resolver is a different question — so this asks THAT question, in SlipNet's
 * own terms.
 *
 *  **Phase 1 — alive.** One A query for a random label under the parent zone.
 *  A reply that is NOERROR or NXDOMAIN, or that carries an address, means
 *  the resolver is alive (SlipNet's `performDnsQuery(...).success`). High
 *  parallelism and a 3 s timeout, so the dead ones drop out in seconds.
 *
 *  **Phase 2 — tunnel-compatible.** For the alive ones only, six checks in
 *  parallel: NS delegation (NS of the parent zone, then A for the first NS),
 *  TXT support, a nested random subdomain under the tunnel domain (asked
 *  twice, the first success is enough), tunnel realism (a long base32 TXT
 *  query in the dnstt shape), the largest EDNS0 payload that is honoured
 *  (512 / 900 / 1232), and NXDOMAIN correctness (a non-existent name must not
 *  be hijacked). A resolver is healthy only at 6 of 6.
 *
 * The verdict of the button IS those six checks. A real end-to-end tunnel per
 * resolver belongs to connect time, not here: it costs 10–18 s per resolver
 * and Slipstream is a singleton, so it cannot be parallelised in a scan.
 *
 * Every query goes through [SlipNetProbe]'s existing UDP primitive — there is
 * no second socket stack. [SlipNetProbe.DnsTransport] is the seam the unit
 * tests use to answer without a network.
 */
object SlipNetResolverScan {

    private const val QTYPE_A = 1
    private const val QTYPE_NS = 2
    private const val QTYPE_TXT = 16

    /** Full-capacity tunnel-realism payload, SlipNet's own cap (bytes). */
    internal const val REALISM_MAX_BYTES = 130
    /** EDNS0 payload sizes probed, smallest first; the largest that works wins. */
    internal val EDNS_SIZES = intArrayOf(512, 900, 1232)
    /** NXDOMAIN is asked this many times; this many correct answers pass. */
    internal const val NXDOMAIN_ATTEMPTS = 3
    internal const val NXDOMAIN_PASS = 2

    /** A reply the checks can read. Null means no reply at all. */
    private fun rcode(reply: ByteArray): Int = reply[3].toInt() and 0x0F

    /**
     * The six tunnel-compatibility checks, in SlipNet's order. [score] counts
     * the passing ones; only [MAX_SCORE] of [MAX_SCORE] is compatible.
     */
    data class TunnelChecks(
        val nsSupport: Boolean = false,
        val txtSupport: Boolean = false,
        val randomSubdomain: Boolean = false,
        val tunnelRealism: Boolean = false,
        val edns0Support: Boolean = false,
        /** Largest EDNS payload size that worked (512, 900 or 1232); 0 = none. */
        val ednsMaxPayload: Int = 0,
        val nxdomainCorrect: Boolean = false,
    ) {
        val score: Int
            get() = listOf(nsSupport, txtSupport, randomSubdomain, tunnelRealism, edns0Support, nxdomainCorrect)
                .count { it }

        val isCompatible: Boolean get() = score == MAX_SCORE
    }

    const val MAX_SCORE = 6

    /** SlipNet's getParentDomain: the zone above the tunnel name. */
    internal fun parentDomain(domain: String): String {
        val labels = domain.split(".")
        return if (labels.size > 2) labels.drop(1).joinToString(".") else domain
    }

    /** SlipNet's generateRandomSubdomain: 8 lowercase alphanumeric characters. */
    internal fun randomLabel(random: SecureRandom): String {
        val chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        return (1..8).map { chars[random.nextInt(chars.length)] }.joinToString("")
    }

    /**
     * Phase 1 — is the resolver alive at all? One A query for a random label
     * under the parent zone. SlipNet's isResolverAlive takes `performDnsQuery
     * (...).success`, and `success` there means: a reply whose rcode is
     * NOERROR or NXDOMAIN, or one that carries an A record. SERVFAIL and
     * REFUSED are a reply, but not a live resolver.
     */
    internal fun isAlive(transport: SlipNetProbe.DnsTransport, domain: String, random: SecureRandom): Boolean {
        val query = SlipNetProbe.buildQuery(
            random.nextInt(0xFFFF), "${randomLabel(random)}.${parentDomain(domain)}", QTYPE_A,
        ) ?: return false
        val reply = transport.query(query) ?: return false
        return isAliveReply(reply, QTYPE_A)
    }

    /**
     * SlipNet's `DnsQueryResult.success` for one reply: NOERROR or NXDOMAIN,
     * or (for an A query) an actual address in the answer.
     */
    internal fun isAliveReply(reply: ByteArray, qtype: Int): Boolean {
        if (reply.size < 12) return false
        val code = rcode(reply)
        if (qtype == QTYPE_A && firstAddress(reply) != null) return true
        return code == 0 || code == 3
    }

    /**
     * SlipNet's parseDnsResponse: the first A record's address, or null. Only
     * a NOERROR reply with answers is read; anything else is "no address".
     */
    internal fun firstAddress(reply: ByteArray): String? {
        val length = reply.size
        if (length < 12) return null
        if (rcode(reply) != 0) return null
        val answerCount = ((reply[6].toInt() and 0xFF) shl 8) or (reply[7].toInt() and 0xFF)
        if (answerCount == 0) return null
        var offset = 12
        // Question section.
        while (offset < length && reply[offset].toInt() != 0) {
            val labelLength = reply[offset].toInt() and 0xFF
            if (labelLength >= 0xC0) {
                offset += 2
                break
            }
            offset += labelLength + 1
        }
        if (offset < length && reply[offset].toInt() == 0) offset++
        if (offset + 4 > length) return null
        offset += 4 // QTYPE + QCLASS
        for (i in 0 until answerCount) {
            if (offset >= length) break
            if ((reply[offset].toInt() and 0xC0) == 0xC0) {
                offset += 2
            } else {
                while (offset < length && reply[offset].toInt() != 0) {
                    val labelLength = reply[offset].toInt() and 0xFF
                    if (labelLength >= 0xC0) {
                        offset += 2
                        break
                    }
                    offset += labelLength + 1
                }
                if (offset < length && reply[offset].toInt() == 0) offset++
            }
            if (offset + 10 > length) break
            val recordType = ((reply[offset].toInt() and 0xFF) shl 8) or (reply[offset + 1].toInt() and 0xFF)
            offset += 2 + 2 + 4 // type, class, TTL
            val dataLength = ((reply[offset].toInt() and 0xFF) shl 8) or (reply[offset + 1].toInt() and 0xFF)
            offset += 2
            if (recordType == QTYPE_A && dataLength == 4 && offset + 4 <= length) {
                return "${reply[offset].toInt() and 0xFF}.${reply[offset + 1].toInt() and 0xFF}." +
                    "${reply[offset + 2].toInt() and 0xFF}.${reply[offset + 3].toInt() and 0xFF}"
            }
            offset += dataLength
        }
        return null
    }

    // ---- wire-format helpers, SlipNet's own ----

    /** Skip a wire-format name (labels or a compression pointer); offset after it, or null. */
    private fun skipName(data: ByteArray, start: Int): Int? {
        var offset = start
        while (offset < data.size) {
            val labelLen = data[offset].toInt() and 0xFF
            if (labelLen == 0) return offset + 1
            if ((labelLen and 0xC0) == 0xC0) return offset + 2
            offset += 1 + labelLen
        }
        return null
    }

    /** True when the reply's additional section carries an OPT record (type 41). */
    internal fun hasOptRecord(reply: ByteArray): Boolean {
        val length = reply.size
        if (length < 12) return false
        val qd = u16(reply, 4)
        val an = u16(reply, 6)
        val ns = u16(reply, 8)
        val ar = u16(reply, 10)
        if (ar == 0) return false
        var offset = 12
        for (i in 0 until qd) {
            offset = skipName(reply, offset) ?: return false
            offset += 4
            if (offset > length) return false
        }
        for (i in 0 until (an + ns)) {
            offset = skipName(reply, offset) ?: return false
            if (offset + 10 > length) return false
            offset += 10 + u16(reply, offset + 8)
            if (offset > length) return false
        }
        for (i in 0 until ar) {
            offset = skipName(reply, offset) ?: return false
            if (offset + 10 > length) return false
            if (u16(reply, offset) == 41) return true
            offset += 10 + u16(reply, offset + 8)
            if (offset > length) return false
        }
        return false
    }

    private fun u16(data: ByteArray, at: Int): Int =
        ((data[at].toInt() and 0xFF) shl 8) or (data[at + 1].toInt() and 0xFF)

    /**
     * Read a wire-format name from [start], following compression pointers.
     * Returns the name (no trailing dot) and the offset after the name as it
     * was written at [start].
     */
    private fun readName(reply: ByteArray, start: Int): Pair<String, Int> {
        val parts = ArrayList<String>()
        var offset = start
        var jumped = false
        var returnOffset = -1
        var safety = 0
        while (offset < reply.size && safety++ < 128) {
            val labelLen = reply[offset].toInt() and 0xFF
            if (labelLen == 0) {
                offset++
                break
            }
            if ((labelLen and 0xC0) == 0xC0) {
                if (offset + 1 >= reply.size) break
                if (!jumped) returnOffset = offset + 2
                offset = ((labelLen and 0x3F) shl 8) or (reply[offset + 1].toInt() and 0xFF)
                jumped = true
                continue
            }
            offset++
            if (offset + labelLen > reply.size) break
            parts.add(String(reply, offset, labelLen, Charsets.ISO_8859_1))
            offset += labelLen
        }
        return parts.joinToString(".") to (if (jumped) returnOffset else offset)
    }

    /**
     * First NS hostname in a reply — the answer section first, then the
     * authority section (SlipNet's parseDnsNsResponse). Null when there is none.
     */
    internal fun firstNsHost(reply: ByteArray): String? {
        val length = reply.size
        if (length < 12) return null
        val qd = u16(reply, 4)
        val an = u16(reply, 6)
        val ns = u16(reply, 8)
        var offset = 12
        for (i in 0 until qd) {
            if (offset >= length) break
            while (offset < length) {
                val labelLen = reply[offset].toInt() and 0xFF
                if (labelLen == 0) {
                    offset++
                    break
                }
                if ((labelLen and 0xC0) == 0xC0) {
                    offset += 2
                    break
                }
                offset += labelLen + 1
            }
            offset += 4
        }
        for (count in intArrayOf(an, ns)) {
            for (i in 0 until count) {
                if (offset >= length) break
                val (_, afterName) = readName(reply, offset)
                offset = afterName
                if (offset + 10 > length) break
                val rrType = u16(reply, offset)
                val rdLength = u16(reply, offset + 8)
                if (rrType == QTYPE_NS && offset + 10 + rdLength <= length) {
                    val (nsName, _) = readName(reply, offset + 10)
                    if (nsName.isNotEmpty()) return nsName
                }
                offset += 10 + rdLength
            }
        }
        return null
    }

    /** RFC 4648 base32, no padding — the dnstt/Slipstream alphabet. */
    internal fun base32(data: ByteArray): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (byte in data) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                bitsLeft -= 5
                sb.append(alphabet[(buffer shr bitsLeft) and 0x1F])
            }
        }
        if (bitsLeft > 0) sb.append(alphabet[(buffer shl (5 - bitsLeft)) and 0x1F])
        return sb.toString()
    }

    /** Dots every 57 characters from the right, so no label exceeds 57. */
    internal fun dotify(encoded: String): String {
        if (encoded.length <= 57) return encoded
        val sb = StringBuilder(encoded.length + encoded.length / 57)
        var remaining = encoded.length
        var pos = 0
        val firstLabelLen = remaining % 57
        if (firstLabelLen > 0) {
            sb.append(encoded, 0, firstLabelLen)
            pos = firstLabelLen
            remaining -= firstLabelLen
            if (remaining > 0) sb.append('.')
        }
        while (remaining > 0) {
            val end = pos + minOf(57, remaining)
            sb.append(encoded, pos, end)
            remaining -= (end - pos)
            pos = end
            if (remaining > 0) sb.append('.')
        }
        return sb.toString()
    }

    // ---- phase 2: the six checks, each SlipNet's own ----

    /** A plain query; the raw reply, or null when nothing came back. */
    private fun ask(transport: SlipNetProbe.DnsTransport, name: String, qtype: Int, random: SecureRandom): ByteArray? =
        transport.query(SlipNetProbe.buildQuery(random.nextInt(0xFFFF), name, qtype) ?: return null)

    /**
     * NS delegation: NS for the parent zone (where the tunnel name's
     * delegation lives), then A for the first NS host — that proves the
     * delegation chain resolves. SlipNet's testNsDelegation.
     */
    internal fun nsSupport(transport: SlipNetProbe.DnsTransport, domain: String, random: SecureRandom): Boolean {
        val parent = parentDomain(domain)
        val nsReply = ask(transport, parent, QTYPE_NS, random) ?: return false
        if (!isAliveReply(nsReply, QTYPE_NS)) return false
        val nsHost = firstNsHost(nsReply)?.trimEnd('.') ?: return false
        val glue = ask(transport, nsHost, QTYPE_A, random) ?: return false
        return isAliveReply(glue, QTYPE_A) && firstAddress(glue) != null
    }

    /** TXT for a random label under the parent zone; any reply passes. */
    internal fun txtSupport(transport: SlipNetProbe.DnsTransport, domain: String, random: SecureRandom): Boolean =
        ask(transport, "${randomLabel(random)}.${parentDomain(domain)}", QTYPE_TXT, random) != null

    /**
     * A nested random name under the TUNNEL domain — this is what proves the
     * delegation reaches the tunnel server. Asked twice; one reply is enough.
     */
    internal fun randomSubdomain(transport: SlipNetProbe.DnsTransport, domain: String, random: SecureRandom): Boolean {
        fun once() = ask(transport, "${randomLabel(random)}.${randomLabel(random)}.$domain", QTYPE_A, random) != null
        return once() || once()
    }

    /**
     * Tunnel realism: a long base32 TXT query in the dnstt shape, split into
     * 57-character labels. DPI that fingerprint DNS tunnels drops this while
     * letting the short probes through; any reply means it survived.
     * [querySize] caps the payload the way SlipNet's `querySize` does; 0 is
     * full capacity.
     */
    internal fun tunnelRealism(
        transport: SlipNetProbe.DnsTransport,
        domain: String,
        querySize: Int,
        random: SecureRandom,
    ): Boolean {
        val maxRandLen = REALISM_MAX_BYTES
        val randLen = if (querySize > 0) {
            val suffixLen = domain.length + 2 // "." separator + root label
            val overhead = 12 + 4 + suffixLen
            val available = (querySize - overhead).coerceAtLeast(10)
            (available * 5 / 9).coerceIn(8, maxRandLen)
        } else {
            maxRandLen
        }
        val payload = ByteArray(randLen).also { random.nextBytes(it) }
        val name = dotify(base32(payload)) + "." + domain
        return ask(transport, name, QTYPE_TXT, random) != null
    }

    /**
     * Largest EDNS0 payload size the resolver honours, of 512 / 900 / 1232.
     * A size counts when the reply is not FORMERR and carries an OPT record.
     * 0 when none did.
     */
    internal fun ednsMaxPayload(transport: SlipNetProbe.DnsTransport, domain: String, random: SecureRandom): Int {
        var maxWorking = 0
        for (size in EDNS_SIZES) {
            val query = SlipNetProbe.buildTypedQuery(
                random.nextInt(0xFFFF), "${randomLabel(random)}.$domain", QTYPE_TXT, size,
            ) ?: continue
            val reply = transport.query(query) ?: continue
            if (reply.size < 12) continue
            if (rcode(reply) != 1 && hasOptRecord(reply)) maxWorking = size
        }
        return maxWorking
    }

    /**
     * NXDOMAIN correctness: a name under `.invalid` must come back NXDOMAIN.
     * A hijacking resolver answers NOERROR with a forged address. Passes at
     * [NXDOMAIN_PASS] correct answers out of [NXDOMAIN_ATTEMPTS].
     */
    internal fun nxdomainCorrect(transport: SlipNetProbe.DnsTransport, random: SecureRandom): Boolean {
        var correct = 0
        repeat(NXDOMAIN_ATTEMPTS) {
            val reply = ask(transport, "nxd-${randomLabel(random)}.invalid", QTYPE_A, random) ?: return@repeat
            if (rcode(reply) == 3) correct++
        }
        return correct >= NXDOMAIN_PASS
    }

    /**
     * The six checks for one alive resolver, run in parallel exactly as
     * SlipNet's scanResolverDnsTunnel runs its six `async` blocks. Each check
     * is independent, so the score is the same either way — parallel is what
     * keeps a six-check probe close to one timeout instead of six.
     */
    internal fun tunnelChecks(
        transport: SlipNetProbe.DnsTransport,
        domain: String,
        querySize: Int,
        random: SecureRandom,
    ): TunnelChecks {
        val pool = java.util.concurrent.Executors.newFixedThreadPool(MAX_SCORE)
        try {
            val ns = pool.submit<Boolean> { nsSupport(transport, domain, random) }
            val txt = pool.submit<Boolean> { txtSupport(transport, domain, random) }
            val rnd = pool.submit<Boolean> { randomSubdomain(transport, domain, random) }
            val realism = pool.submit<Boolean> { tunnelRealism(transport, domain, querySize, random) }
            val edns = pool.submit<Int> { ednsMaxPayload(transport, domain, random) }
            val nxd = pool.submit<Boolean> { nxdomainCorrect(transport, random) }
            val ednsMax = runCatching { edns.get() }.getOrDefault(0)
            return TunnelChecks(
                nsSupport = runCatching { ns.get() }.getOrDefault(false),
                txtSupport = runCatching { txt.get() }.getOrDefault(false),
                randomSubdomain = runCatching { rnd.get() }.getOrDefault(false),
                tunnelRealism = runCatching { realism.get() }.getOrDefault(false),
                edns0Support = ednsMax > 0,
                ednsMaxPayload = ednsMax,
                nxdomainCorrect = runCatching { nxd.get() }.getOrDefault(false),
            )
        } finally {
            pool.shutdownNow()
        }
    }


    /**
     * The real UDP transport for one resolver: every query goes through
     * [SlipNetProbe.exchange], the socket primitive the auto-tune probe
     * already uses. [timeoutMs] is the per-query timeout.
     */
    fun udpTransport(addr: java.net.InetAddress, port: Int, timeoutMs: Int): SlipNetProbe.DnsTransport =
        SlipNetProbe.DnsTransport { query ->
            val id = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
            SlipNetProbe.exchange(addr, port, query, id, timeoutMs, requireHealthy = false, bufferSize = 4096)
        }

    // ---- the two-phase scan ----

    /** Progress of one scan, as the editor's status line prints it. */
    data class Progress(
        /** Phase-1 candidates finished so far. */
        val probed: Int,
        /** Candidates the scan was started with. */
        val total: Int,
        /**
         * 3.4.66: the resolvers that hold a FINAL verdict so far — dead in
         * phase 1, or run through phase 2. This is the "done" the status line
         * and the notification count, so it climbs in BOTH phases and only
         * reaches [total] when the scan has really finished. Counting phase-1
         * probes instead made the number jump to the total at the start of
         * phase 2 and sit there for the minutes phase 2 takes.
         */
        val settled: Int,
        /**
         * Phase 1: the survivors found so far. Phase 2: the alive resolvers
         * still waiting for their six checks, so it falls from the phase-1
         * total to zero as phase 2 finishes them.
         */
        val alive: Int,
        /** Phase-2 successes so far. */
        val healthy: Int,
    )

    data class Outcome(
        /** The 6/6 resolvers, in the order they were probed. */
        val healthy: List<String>,
        val total: Int,
        val alive: Int,
        /** False when the scan was cancelled before both phases ran out. */
        val completed: Boolean,
        /**
         * Why the scan ended: [StopReason.COMPLETE] when [completed] is true,
         * [StopReason.CANCELLED] otherwise.
         */
        val stopReason: StopReason,
        /**
         * Every resolver phase 1 passed a verdict on, in the caller's own
         * spelling — whether it answered or not. What is not here was never
         * reached, which is what a Resume continues from.
         */
        val scanned: List<String>,
    )

    /** How one scan ended, for the log and the status line. */
    enum class StopReason {
        /** Both phases ran over every candidate. */
        COMPLETE,
        /** Stopped by the caller's cancel flag: Stop, or the page closed. */
        CANCELLED,
    }

    /** Phase 1 (alive): the parallelism used when the caller names none. */
    const val PHASE1_CONCURRENCY = 70
    /** Phase 2 (the six checks): parallelism. A DNS-tunnel session is never
     *  opened here, so this many six-check probes cost UDP sockets only. */
    const val PHASE2_CONCURRENCY = 20

    /** One resolver to scan: the caller's token and its socket address. */
    class Target(val token: String, val addr: java.net.InetAddress, val port: Int)

    /** SlipNet uses one 3 s timeout for both phases' queries. */
    private val PROBE_TIMEOUT_MS = 3_000

    /**
     * Runs both phases over [resolvers] (`ip` or `ip:port` tokens, already IP
     * literals — the caller resolves hostnames first, exactly as the engine
     * does). Blocking: call from a background thread. [cancelled] is polled
     * between candidates and stops the scan promptly; a cancelled scan
     * returns `completed = false` and whatever it had found until then.
     *
     * [phase1Workers] (3.4.64) is how many candidates phase 1 tests at once —
     * the editor's Workers setting, so both probes answer to the one value
     * ([ResolverScanTuning.slipnetPhase1For]). Phase 2 keeps its own smaller
     * figure: its six checks are the heavy half and are not what that setting
     * is about. The default is the figure every scan used before the setting
     * existed.
     */
    fun scan(
        resolvers: List<String>,
        domain: String,
        querySize: Int = 0,
        onProgress: (Progress) -> Unit = {},
        cancelled: () -> Boolean = { false },
        /** Seam for the unit tests: answer without a network. */
        transportOf: (Target) -> SlipNetProbe.DnsTransport = { udpTransport(it.addr, it.port, PROBE_TIMEOUT_MS) },
        logLabel: String = LOG_LABEL,
        phase1Workers: Int = PHASE1_CONCURRENCY,
    ): Outcome {
        // Keep the caller's spelling (`ip` or `ip:port`) in the output.
        val targets = resolvers.mapNotNull { token ->
            SlipNetProbe.parseTarget(token)?.let { (addr, port) -> Target(token, addr, port) }
        }
        val total = targets.size
        if (total == 0 || domain.isBlank()) {
            ConnectionLog.record("$logLabel: not started — no resolvers or no domain")
            return Outcome(emptyList(), total, 0, completed = true, StopReason.COMPLETE, emptyList())
        }

        val random = SecureRandom()
        val probed = java.util.concurrent.atomic.AtomicInteger(0)
        val aliveCount = java.util.concurrent.atomic.AtomicInteger(0)
        val healthyCount = java.util.concurrent.atomic.AtomicInteger(0)
        // 3.4.84: every counter update AND its onProgress emission happen under
        // this one lock.
        //
        // Without it the two are independent reads: the probe that makes
        // `probed` reach the total can be the FIRST of its batch to increment
        // `aliveCount`, so a listener may never see (probed=2, alive=2) — the
        // numbers on screen then contradict each other and
        // SlipNetResolverScanTest.progress_reports_probed_alive_and_healthy
        // fails on a coin flip. The same race in phase 2 lets the last callback
        // carry healthy=1 while the scan finished with 2.
        val progressLock = Any()
        // Insertion-ordered under one lock, so the output keeps probe order.
        val alive = java.util.Collections.synchronizedList(ArrayList<Target>())
        val healthy = java.util.Collections.synchronizedList(ArrayList<String>())
        // Every resolver that got its FINAL verdict: dead in phase 1, or run
        // through phase 2. A resolver that was alive but never reached phase 2
        // is not here, so a Resume tests it again from phase 1.
        val scanned = java.util.Collections.synchronizedList(ArrayList<String>())

        ConnectionLog.record(
            "$logLabel: started — SlipNet two-phase scan, domain $domain, $total resolvers"
        )

        // ---- Phase 1: alive, every candidate, in parallel ----
        var completed = true
        var stopReason = StopReason.COMPLETE
        val phase1 = phase1Workers.coerceAtLeast(1)
        runPool(phase1) { pool ->
            for (target in targets) {
                pool.submit {
                    if (cancelled()) return@submit
                    val live = isAlive(transportOf(target), domain, random)
                    val snapshot = synchronized(progressLock) {
                        if (!live) scanned.add(target.token)
                        val p = probed.incrementAndGet()
                        val a = if (live) aliveCount.incrementAndGet() else aliveCount.get()
                        if (live) alive.add(target)
                        val progress = Progress(p, total, scanned.size, a, healthyCount.get())
                        onProgress(progress)
                        progress
                    }
                    if (snapshot.probed % PROGRESS_LOG_EVERY == 0) {
                        ConnectionLog.record(
                            "$logLabel: ${snapshot.probed} / $total probed, ${snapshot.alive} alive, " +
                                "${snapshot.healthy} healthy so far"
                        )
                    }
                }
            }
        }
        if (cancelled()) {
            completed = false
            stopReason = StopReason.CANCELLED
        }

        // ---- Phase 2: the six checks, for the alive ones, in parallel ----
        val survivors = ArrayList<Target>(alive)
        // 3.4.66: how many survivors have been run through the six checks, so
        // the report can say how many alive resolvers are still waiting.
        val phase2Finished = java.util.concurrent.atomic.AtomicInteger(0)
        runPool(PHASE2_CONCURRENCY) { pool ->
            for (target in survivors) {
                pool.submit {
                    if (cancelled()) return@submit
                    val checks = tunnelChecks(transportOf(target), domain, querySize, random)
                    // 3.4.84: the verdict, its counters and the emission are one
                    // step under the shared lock (see progressLock), so the last
                    // callback always carries the scan's final healthy count and
                    // the alive figure never disagrees with the settled one.
                    synchronized(progressLock) {
                        scanned.add(target.token)
                        if (checks.isCompatible) {
                            healthy.add(target.token)
                            healthyCount.incrementAndGet()
                        }
                        // The final-verdict count keeps climbing here, and the
                        // alive count falls by the same step: a resolver leaves
                        // the alive set exactly when it takes its verdict.
                        val finished = phase2Finished.incrementAndGet()
                        onProgress(
                            Progress(
                                probed = total,
                                total = total,
                                settled = scanned.size,
                                alive = (aliveCount.get() - finished).coerceAtLeast(0),
                                healthy = healthyCount.get(),
                            )
                        )
                    }
                }
            }
        }
        if (cancelled()) {
            completed = false
            stopReason = StopReason.CANCELLED
        }
        // The threads finish in network order; the list the user gets keeps
        // the order the resolvers were probed in (and so the order of the list
        // they were scanned from).
        val probeOrder = targets.map { it.token }
        val scannedList = ArrayList<String>(scanned)
        if (completed) {
            ConnectionLog.record(
                "$logLabel: complete — $total probed, ${aliveCount.get()} alive, ${healthy.size} healthy"
            )
        } else {
            ConnectionLog.record(
                "$logLabel: stopped — cancelled ($scannedList.size / $total scanned, " +
                    "${healthy.size} healthy, ${aliveCount.get()} alive)"
            )
        }
        return Outcome(
            healthy = healthy.sortedBy { probeOrder.indexOf(it) },
            total,
            aliveCount.get(),
            completed,
            stopReason,
            scannedList,
        )
    }

    /** A scan logs its progress once per this many probes, never per probe. */
    internal const val PROGRESS_LOG_EVERY = 500

    /** The name every SlipNet scan logs under. */
    const val LOG_LABEL = "SlipNet resolver scan"

    /** Runs [block] with a fixed pool of [size] threads and waits for every task. */
    private inline fun runPool(size: Int, block: (java.util.concurrent.ExecutorService) -> Unit) {
        val pool = java.util.concurrent.Executors.newFixedThreadPool(size)
        try {
            block(pool)
        } finally {
            pool.shutdown()
            pool.awaitTermination(Long.MAX_VALUE, java.util.concurrent.TimeUnit.MILLISECONDS)
        }
    }
}
