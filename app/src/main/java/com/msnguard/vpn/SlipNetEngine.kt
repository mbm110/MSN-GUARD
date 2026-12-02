package com.msnguard.vpn

import android.content.Context
import android.os.Build
import java.net.Inet4Address
import java.net.InetAddress

/**
 * 3.4.51: runs the SlipNet DNS engines in-process.
 *
 * Unlike [MasterDnsEngine], nothing is exec'd: `golibs-lite.aar` binds the Go
 * clients through JNI, so each engine is a local listener opened inside this
 * process. The TUN is still built by the VpnService and still routed by Hev,
 * exactly like MasterDNS — the engine only replaces what listens on the far
 * end of the SOCKS5 dial.
 *
 * Address plan (both bound to 127.0.0.1 only):
 *  - [ENGINE_PORT] 10885 — the engine's own endpoint. For DNSTT / NoizDNS /
 *    VayDNS this is a RAW TCP endpoint that carries streams to the server's
 *    Dante proxy; for Soar it is a real SOCKS5 server (CONNECT only).
 *  - [BRIDGE_PORT] 10886 — what tun2socks dials. Only one DNS engine is ever
 *    up, so this single port is safe to reuse across engines.
 */
object SlipNetEngine {

    const val ENGINE_PORT = 10885
    const val BRIDGE_PORT = 10886

    @Volatile
    private var running = false

    @Volatile
    private var errorText = ""

    /** The live gomobile client; typed as Any to keep the three bindings apart. */
    @Volatile
    private var client: Any? = null

    val isRunning: Boolean get() = running

    fun lastError(): String = errorText

    /** Resolver lines a config actually reaches: its box, or a built-in list. */
    fun resolverText(context: Context, config: MasterDnsConfigs.Config): String =
        if (config.resolverSource == MasterDnsResolvers.SOURCE_CUSTOM) {
            config.resolvers
        } else {
            MasterDnsResolvers.read(context, config.resolverSource)
        }

    fun start(context: Context, config: MasterDnsConfigs.Config): Boolean {
        stop()
        errorText = ""
        val engine = config.engine
        if (!MasterDnsConfigs.isSlipNet(engine)) {
            errorText = "SlipNet: ${config.engine} is not a SlipNet engine"
            return false
        }
        val base = config.slipnet.normalized()
        val key = base.publicKey.trim()
        val domain = config.domain.trim()
        if (domain.isEmpty()) {
            errorText = "SlipNet: the tunnel domain is empty"
            return false
        }
        if (!SlipNetSettings.isValidPublicKey(engine, key)) {
            errorText = "SlipNet: public key is not valid for " + MasterDnsConfigs.engineLabelFor(engine)
            return false
        }
        val soar = MasterDnsConfigs.isSoar(engine)
        return try {
            val addrs = addresses(context, config)
            if (addrs.isEmpty() && !(soar && base.soarDiscovery)) {
                errorText = "SlipNet: no usable resolver"
                return false
            }
            // Stage 2: auto-tune measures a real ceiling, then the engine
            // starts with the measured value instead of the manual one.
            val settings = tuned(base, addrs, domain, engine)
            val listen = "127.0.0.1:$ENGINE_PORT"

            val c: Any = when {
                soar -> startSoar(addrs, domain, key, listen, settings)
                MasterDnsConfigs.isVaydns(engine) ->
                    startVaydns(dnsAddress(settings, addrs), domain, key, listen, settings)
                else -> startDnstt(
                    dnsAddress(settings, addrs),
                    domain,
                    key,
                    listen,
                    settings,
                    noiz = engine == MasterDnsConfigs.ENGINE_SAYEDNS,
                )
            }
            client = c
            if (!awaitRunning(c)) {
                errorText = "SlipNet: ${MasterDnsConfigs.engineLabelFor(engine)} did not report running"
                stopClientOnly(c)
                return false
            }

            val bridged = if (MasterDnsConfigs.isSshMode(engine)) {
                SlipNetSsh.start(config, settings, upstreamIsSocks5 = soar)
            } else {
                SlipNetSocksBridge.start(
                    upstreamIsSocks5 = soar,
                    upstreamPort = ENGINE_PORT,
                    username = settings.socksUsername,
                    password = settings.socksPassword,
                )
            }
            if (!bridged) {
                errorText = "SlipNet: could not open the local SOCKS5 front"
                stopClientOnly(c)
                return false
            }
            running = true
            ConnectionLog.record(
                "SlipNet: $engine up — engine 127.0.0.1:$ENGINE_PORT, " +
                    "front 127.0.0.1:$BRIDGE_PORT, mtu ${settings.tunMtu}"
            )
            true
        } catch (t: Throwable) {
            errorText = "SlipNet: " + (t.message ?: t.javaClass.simpleName)
            ConnectionLog.record(errorText)
            stop()
            false
        }
    }

    fun stop() {
        running = false
        try {
            SlipNetSsh.stop()
        } catch (_: Throwable) {
        }
        try {
            SlipNetSocksBridge.stop()
        } catch (_: Throwable) {
        }
        client?.let { stopClientOnly(it) }
        client = null
    }

    private fun stopClientOnly(c: Any) {
        try {
            when (c) {
                is mobile.DnsttClient -> c.stop()
                is vaydns.VaydnsClient -> c.stop()
                is soar.SoarClient -> c.stop()
            }
        } catch (_: Throwable) {
        }
    }

    // ---- engine construction (setters BEFORE start(), always) ----

    private fun startDnstt(
        dnsAddr: String,
        domain: String,
        key: String,
        listen: String,
        s: SlipNetSettings,
        noiz: Boolean,
    ): mobile.DnsttClient {
        val c = mobile.Mobile.newClient(dnsAddr, domain, key, listen)
        c.setAuthoritativeMode(s.dnsttAuthoritative)
        // KCP MTU ceiling — the payload knob of this family.
        if (s.dnsPayloadSize > 0) c.setMaxPayload(s.dnsPayloadSize.toLong())
        if (noiz) {
            // NoizMode ships cover traffic and shortens the QNAME; stealth adds
            // variable label lengths and random padding on top of it.
            c.setNoizMode(true)
            c.setDeviceManufacturer(Build.MANUFACTURER ?: "")
            if (s.noizdnsStealth) c.setStealthMode(true)
        }
        c.setResolverMode(s.resolverMode)
        c.setRRSpreadCount(s.rrSpreadCount.toLong())
        c.start()
        return c
    }

    private fun startVaydns(
        dnsAddr: String,
        domain: String,
        key: String,
        listen: String,
        s: SlipNetSettings,
    ): vaydns.VaydnsClient {
        val c = vaydns.Vaydns.newClient(dnsAddr, domain, key, listen)
        c.setDnsttCompat(s.vaydnsDnsttCompat)
        c.setRecordType(s.vaydnsRecordType)
        if (s.vaydnsMaxQnameLen > 0) c.setMaxQnameLen(s.vaydnsMaxQnameLen.toLong())
        // The gap SlipNet leaves open: it hardcodes maxPayload = 0 for VayDNS
        // even though the setter exists, so a user-chosen ceiling was ignored.
        if (s.dnsPayloadSize > 0) c.setMaxPayload(s.dnsPayloadSize.toLong())
        if (s.vaydnsRps > 0) c.setRPS(s.vaydnsRps.toDouble())
        if (s.vaydnsIdleTimeout > 0) c.setIdleTimeout(s.vaydnsIdleTimeout.toLong())
        if (s.vaydnsKeepalive > 0) c.setKeepAlive(s.vaydnsKeepalive.toLong())
        if (s.vaydnsUdpTimeout > 0) c.setUDPTimeout(s.vaydnsUdpTimeout.toLong())
        if (s.vaydnsMaxNumLabels > 0) c.setMaxNumLabels(s.vaydnsMaxNumLabels.toLong())
        if (s.vaydnsClientIdSize > 0) c.setClientIDSize(s.vaydnsClientIdSize.toLong())
        c.setResolverMode(s.resolverMode)
        c.setRRSpreadCount(s.rrSpreadCount.toLong())
        c.start()
        return c
    }

    private fun startSoar(
        addrs: List<String>,
        zone: String,
        key: String,
        listen: String,
        s: SlipNetSettings,
    ): soar.SoarClient {
        // Same order as SlipNet's SoarBridge: discovery, candidates, tcp mode.
        // The profile's own resolvers are always the base list; candidates only
        // augment discovery.
        val base = if (addrs.isEmpty()) soarCandidates(s) else addrs
        val c = soar.Soar.newClient(base.joinToString(","), zone, key, listen)
        c.setDiscovery(s.soarDiscovery, s.soarCountry)
        if (s.soarDiscovery) {
            val candidates = when (s.soarDiscoveryList) {
                SlipNetSettings.LIST_CUSTOM -> soarCandidates(s)
                SlipNetSettings.LIST_APP -> addrs
                else -> emptyList()
            }
            if (candidates.isNotEmpty()) c.setDiscoveryCandidates(candidates.joinToString(","))
        }
        c.setTCPMode(s.soarTcpMode)
        // Soar probes every path itself; this is the only manual size handle.
        if (s.soarQuerySize > 0) c.setSafeQName(s.soarQuerySize.toLong())
        c.start()
        return c
    }

    private fun soarCandidates(s: SlipNetSettings): List<String> {
        // Hostnames are refused here by contract: Go cannot resolve them on
        // Android, and Soar's candidate list must be addresses.
        return SlipNetSettings.resolverTokens(s.soarDiscoveryCustom)
            .mapNotNull { token -> tokenToAddress(token) }
    }

    private fun awaitRunning(c: Any): Boolean {
        repeat(25) {
            Thread.sleep(100)
            val ok = when (c) {
                is mobile.DnsttClient -> c.isRunning
                is vaydns.VaydnsClient -> c.isRunning
                is soar.SoarClient -> c.isRunning
                else -> false
            }
            if (ok) return true
        }
        return false
    }

    // ---- addresses ----

    /**
     * A config's resolvers, as `ip` or `ip:port`, with hostnames resolved in
     * Kotlin first — the Go side has no resolver on Android.
     */
    private fun addresses(context: Context, config: MasterDnsConfigs.Config): List<String> =
        SlipNetSettings.resolverTokens(resolverText(context, config))
            .mapNotNull { token -> tokenToAddress(token) }

    private fun tokenToAddress(token: String): String? {
        val (host, port) = splitHostPort(token)
        val ip = literalOrResolve(host) ?: return null
        return if (port == null) ip else hostPort(ip, port)
    }

    /** `host`, `host:port`, `host:port:auth` and `[v6]:port` all split here. */
    private fun splitHostPort(token: String): Pair<String, Int?> {
        if (token.startsWith("[")) {
            val close = token.indexOf(']')
            if (close < 0) return token to null
            val host = token.substring(1, close)
            val rest = token.substring(close + 1).trimStart(':')
            return host to rest.substringBefore(':').toIntOrNull()
        }
        val parts = token.split(':')
        return when {
            parts.size == 2 -> parts[0] to parts[1].toIntOrNull()
            // host:port:auth — the third field is Dante's per-resolver auth,
            // which this app carries globally in socksUsername/socksPassword.
            parts.size == 3 && parts[2].toIntOrNull() == null ->
                parts[0] to parts[1].toIntOrNull()
            parts.size > 1 -> token to null // bare IPv6 literal
            else -> token to null
        }
    }

    private fun literalOrResolve(host: String): String? {
        val h = host.trim()
        if (h.isEmpty()) return null
        val literal = h.contains(':') || h.all { it.isDigit() || it == '.' }
        if (literal) return h
        return try {
            val all = InetAddress.getAllByName(h)
            (all.firstOrNull { it is Inet4Address } ?: all.firstOrNull())?.hostAddress
        } catch (_: Throwable) {
            null
        }
    }

    private fun hostPort(ip: String, port: Int): String =
        if (ip.contains(':')) "[$ip]:$port" else "$ip:$port"

    private fun hasPort(addr: String): Boolean =
        if (addr.startsWith("[")) addr.substringAfter(']').startsWith(":")
        else addr.count { it == ':' } == 1

    /**
     * The address string the DNSTT family expects. Transport is encoded in the
     * string itself, which is the only way these bindings take it:
     * `https://…` DoH, `tls://host:port` DoT, `tcp://host:port` TCP DNS, and a
     * bare `host:port` for plain UDP.
     */
    private fun dnsAddress(s: SlipNetSettings, addrs: List<String>): String {
        fun withDefault(addr: String, port: Int) = if (hasPort(addr)) addr else hostPort(addr, port)
        return when (s.dnsTransport) {
            SlipNetSettings.TRANSPORT_DOH ->
                s.dohUrl.trim().ifBlank { SlipNetSettings.DEFAULT_DOH_URL }
            SlipNetSettings.TRANSPORT_TCP ->
                addrs.joinToString(",") { "tcp://" + withDefault(it, 53) }
            SlipNetSettings.TRANSPORT_DOT ->
                addrs.joinToString(",") { "tls://" + withDefault(it, 853) }
            else -> addrs.joinToString(",") { withDefault(it, 53) }
        }
    }

    /**
     * Stage 2: when [SlipNetSettings.dnsAutoTune] is on, probe a real QNAME
     * ceiling and adopt it. VayDNS takes the measured length directly (it HAS
     * a QNAME-length field); the DNSTT family only takes a payload ceiling, so
     * the largest preset that fits the measured name is chosen.
     *
     * Soar is skipped: it probes every path itself. Authoritative mode is
     * skipped too — its whole point is to ignore conservative sizing.
     */
    private fun tuned(
        s: SlipNetSettings,
        addrs: List<String>,
        domain: String,
        engine: String,
    ): SlipNetSettings {
        if (!s.dnsAutoTune) return s
        if (MasterDnsConfigs.isSoar(engine)) return s
        if (s.dnsttAuthoritative) return s
        val ceiling = SlipNetProbe.maxQnameLen(addrs, domain)
        if (ceiling <= 0) {
            ConnectionLog.record("SlipNet: auto-tune found no answer — keeping the manual size")
            return s
        }
        return if (MasterDnsConfigs.isVaydns(engine)) {
            ConnectionLog.record("SlipNet: auto-tune qname ceiling $ceiling (VayDNS)")
            s.copy(vaydnsMaxQnameLen = ceiling)
        } else {
            val payload = SlipNetProbe.payloadForQname(ceiling, domain)
            ConnectionLog.record("SlipNet: auto-tune qname ceiling $ceiling -> payload $payload")
            s.copy(dnsPayloadSize = payload)
        }
    }
}
