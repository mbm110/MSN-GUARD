package com.msnguard.vpn

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress

/**
 * 3.4.51: runs the SlipNet DNS engines as a child process.
 *
 * Same shape as [MasterDnsEngine]: the engine is a PIE executable shipped as
 * `jniLibs/<abi>/libslipnetsvc.so` (renamed `lib*.so` so the APK packager gives
 * it the execute bit and `nativeLibraryDir` can launch it), driven by a JSON
 * config file and a `ready:` handshake on stdout.
 *
 * Why a process and not the gomobile AAR: `psiphon.aar` already ships
 * `libgojni.so` and the `go/Seq` glue, so a second gomobile AAR fails
 * `:app:mergeReleaseNativeLibs` ("2 files found with path
 * 'lib/arm64-v8a/libgojni.so'") and would collide on the `go.Seq` classes even
 * if it merged. The repo's answer for extra Go code is a sidecar executable —
 * this is that.
 *
 * The TUN is still built by the VpnService and still routed by Hev, exactly
 * like MasterDNS; the engine only replaces what listens on the far end of the
 * SOCKS5 dial. Address plan (both bound to 127.0.0.1 only):
 *  - [ENGINE_PORT] 10885 — the engine's own endpoint. For DNSTT / NoizDNS /
 *    VayDNS this is a RAW TCP endpoint that carries streams to the server's
 *    Dante proxy; for Soar it is a real SOCKS5 server (CONNECT only).
 *  - [BRIDGE_PORT] 10886 — what tun2socks dials. Only one DNS engine is ever
 *    up, so this single port is safe to reuse across engines.
 */
object SlipNetEngine {

    const val ENGINE_PORT = 10885
    const val BRIDGE_PORT = 10886

    /** How long the child gets to print `ready:` before we call it dead. */
    private const val READY_TIMEOUT_MS = 12_000L

    @Volatile
    private var running = false

    @Volatile
    private var errorText = ""

    @Volatile
    private var process: Process? = null

    @Volatile
    private var configFile: File? = null

    val isRunning: Boolean get() = running

    /**
     * 3.4.72: the child itself, not the flag. [running] is set at start and
     * cleared only by [stop], so a sidecar that dies on its own reads as
     * running forever; the connect gate checks this when it asks whether the
     * engine is still there to answer.
     */
    val isAlive: Boolean get() = process?.isAlive == true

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
            val binary = File(context.applicationInfo.nativeLibraryDir, "libslipnetsvc.so")
            if (!binary.isFile) {
                errorText = "SlipNet: the engine binary is missing from this build"
                return false
            }
            val cfgFile = writeConfig(context, engine, settings, domain, key, listen, addrs)
            configFile = cfgFile
            val child = ProcessBuilder(binary.absolutePath, "--config", cfgFile.absolutePath)
                .redirectErrorStream(false)
                .apply {
                    environment()["LD_LIBRARY_PATH"] = context.applicationInfo.nativeLibraryDir
                }
                .start()
            process = child
            drain(child.errorStream, "SlipNet")
            val ready = awaitReady(child)
            if (!ready) {
                val tail = lastErrorText(child)
                errorText = "SlipNet: ${MasterDnsConfigs.engineLabelFor(engine)} did not start" +
                    if (tail.isBlank()) "" else " — $tail"
                stop()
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
                stop()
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
        // The scan numbers belonged to the session being torn down.
        DnsScanProgress.reset()
        try {
            SlipNetSsh.stop()
        } catch (_: Throwable) {
        }
        try {
            SlipNetSocksBridge.stop()
        } catch (_: Throwable) {
        }
        val child = process
        process = null
        if (child != null) {
            try {
                // SIGTERM lets the sidecar stop its listeners cleanly; destroy()
                // is the fallback for a wedged child.
                child.destroy()
                if (!child.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)) child.destroyForcibly()
            } catch (_: Throwable) {
            }
        }
        configFile?.delete()
        configFile = null
    }

    // ---- the JSON contract with core/slipnetsvc/main.go ----

    private fun writeConfig(
        context: Context,
        engine: String,
        s: SlipNetSettings,
        domain: String,
        key: String,
        listen: String,
        addrs: List<String>,
    ): File {
        val json = JSONObject()
        json.put("engine", engine)
        json.put("domain", domain)
        json.put("publicKey", key)
        json.put("listen", listen)
        json.put("resolverMode", s.resolverMode)
        json.put("rrSpread", s.rrSpreadCount)
        json.put("authoritative", s.dnsttAuthoritative)
        json.put("payloadSize", s.dnsPayloadSize)
        json.put("socksUser", s.socksUsername)
        json.put("socksPass", s.socksPassword)
        if (MasterDnsConfigs.isSoar(engine)) {
            val base = if (addrs.isEmpty()) soarCandidates(s) else addrs
            json.put("resolvers", base.joinToString(","))
            json.put("discovery", s.soarDiscovery)
            json.put("country", s.soarCountry)
            json.put("tcpMode", s.soarTcpMode)
            json.put("safeQName", s.soarQuerySize)
            if (s.soarDiscovery) {
                val candidates = when (s.soarDiscoveryList) {
                    SlipNetSettings.LIST_CUSTOM -> soarCandidates(s)
                    SlipNetSettings.LIST_APP -> addrs
                    else -> emptyList()
                }
                if (candidates.isNotEmpty()) json.put("candidates", candidates.joinToString(","))
            }
        } else {
            json.put("dnsAddr", dnsAddress(s, addrs))
            if (engine == MasterDnsConfigs.ENGINE_SAYEDNS || engine == MasterDnsConfigs.ENGINE_SAYEDNS_SSH) {
                json.put("noiz", true)
                json.put("stealth", s.noizdnsStealth)
                json.put("manufacturer", android.os.Build.MANUFACTURER ?: "")
            }
            if (MasterDnsConfigs.isVaydns(engine)) {
                json.put("dnsttCompat", s.vaydnsDnsttCompat)
                json.put("recordType", s.vaydnsRecordType)
                json.put("maxQnameLen", s.vaydnsMaxQnameLen)
                json.put("rps", s.vaydnsRps)
                json.put("idleTimeout", s.vaydnsIdleTimeout)
                json.put("keepalive", s.vaydnsKeepalive)
                json.put("udpTimeout", s.vaydnsUdpTimeout)
                json.put("maxNumLabels", s.vaydnsMaxNumLabels)
                json.put("clientIdSize", s.vaydnsClientIdSize)
            }
        }
        val dir = File(context.cacheDir, "slipnet")
        dir.mkdirs()
        val file = File(dir, "engine-$engine.json")
        file.writeText(json.toString())
        return file
    }

    private fun drain(stream: java.io.InputStream, tag: String) {
        Thread {
            try {
                stream.bufferedReader().forEachLine { line ->
                    if (line.isNotBlank()) ConnectionLog.record("$tag: $line")
                    // 3.4.71: a SlipNet connect feeds the same live scan state as
                    // the MasterDNS engines. Its multi-resolver stage reports
                    // through these lines; a line without counts changes nothing,
                    // so the row keeps its plain "Connecting…" when the engine
                    // prints none.
                    if (line.isNotBlank()) DnsScanProgress.offer(line)
                }
            } catch (_: Throwable) {
            }
        }.apply { isDaemon = true }.start()
    }

    @Volatile
    private var readyLine = false

    /**
     * One reader thread owns the child's stdout for the process lifetime: the
     * `ready:` line flips [readyLine] and every other line goes to the log.
     * Reading inline instead would park on a blocking read and swallow the
     * engine's own diagnostics.
     */
    private fun awaitReady(child: Process): Boolean {
        readyLine = false
        Thread {
            try {
                child.inputStream.bufferedReader().forEachLine { line ->
                    if (line.isNotBlank()) ConnectionLog.record("SlipNet: $line")
                    if (line.isNotBlank()) DnsScanProgress.offer(line)
                    if (line.startsWith("ready:")) readyLine = true
                }
            } catch (_: Throwable) {
            }
        }.apply { isDaemon = true }.start()
        val deadline = System.currentTimeMillis() + READY_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (readyLine) return true
            if (!child.isAlive) return false
            Thread.sleep(100)
        }
        return false
    }

    private fun lastErrorText(child: Process): String =
        try {
            val text = child.errorStream.bufferedReader().readText().trim()
            text.lines().lastOrNull { it.isNotBlank() }?.take(300) ?: ""
        } catch (_: Throwable) {
            ""
        }

    private fun soarCandidates(s: SlipNetSettings): List<String> {
        // Hostnames are refused here by contract: Go cannot resolve them on
        // Android, and Soar's candidate list must be addresses.
        return SlipNetSettings.resolverTokens(s.soarDiscoveryCustom)
            .mapNotNull { token -> tokenToAddress(token) }
    }

    // ---- addresses ----

    /**
     * A config's resolvers, as `ip` or `ip:port`, with hostnames resolved in
     * Kotlin first — the Go side has no resolver on Android.
     */
    private fun addresses(context: Context, config: MasterDnsConfigs.Config): List<String> =
        SlipNetSettings.resolverTokens(resolverText(context, config))
            .mapNotNull { token -> tokenToAddress(token) }

    /**
     * A resolver token as the engine dials it: `ip` or `ip:port`, with a
     * hostname resolved here first (the Go side has no resolver on Android).
     * Null for a token that is neither an address nor a resolvable name.
     */
    fun resolverAddress(token: String): String? = tokenToAddress(token)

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
            // `host:port:auth` — auth is NUMERIC in SlipNet's export (0 or 1),
            // so it must be dropped here, not treated as a marker that the
            // token is something else. Leaving it attached produced
            // "[8.8.8.8:53:0]:53", which the engine cannot dial.
            parts.size == 3 -> parts[0] to parts[1].toIntOrNull()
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
