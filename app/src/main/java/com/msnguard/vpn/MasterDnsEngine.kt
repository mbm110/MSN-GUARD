package com.msnguard.vpn

import android.content.Context
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * MasterDNS engine bridge (3.4.31, header-toggle step 2).
 *
 * Spawns the bundled Go client (libstormdns.so — MasterDnsVPN, MIT, built as a
 * PIE Android executable exactly like libtor/libxray) as a child process, in a
 * per-config work directory, and waits until BOTH are true:
 *   1. the local SOCKS5 listener accepts a connection on 127.0.0.1:18000, and
 *   2. the engine has printed "Session Initialized Successfully" — the core
 *      opens its listener before a remote session exists (PingNG's own finding,
 *      mirrored deliberately).
 *
 * The TUN side (Hev mapdns → this SOCKS port) is wired by MsnGuardVpnService's
 * MasterDNS branch; this object owns only the child process and its logs.
 *
 * The engine's resolver sockets must leave through the carrier link: the VPN
 * Builder excludes our own package (applySplitTunneling), so the child process
 * — same UID — is off the TUN by construction. No protect socket needed.
 */
object MasterDnsEngine {

    /** Local SOCKS5 the engine opens; the tun2socks front dials this. */
    const val PORT = 18000

    /** How long a connect may take: resolver scan + session init. */
    private const val START_TIMEOUT_MS = 180_000L

    private const val SESSION_READY_LINE = "Session Initialized Successfully"

    @Volatile private var process: Process? = null
    @Volatile private var activeId: String? = null
    private val cancelled = AtomicBoolean(false)
    /** Log tail for the UI's Log tab; bounded ring. */
    private val logLines = ArrayDeque<String>()
    private val logLock = Any()

    val isRunning: Boolean get() = process?.isAlive == true

    fun isActive(id: String): Boolean = process?.isAlive == true && activeId == id

    fun logTail(): String = synchronized(logLock) {
        logLines.joinToString("\n")
    }

    fun clearLog() = synchronized(logLock) { logLines.clear() }

    private fun record(line: String) {
        ConnectionLog.record("MasterDNS: $line")
        synchronized(logLock) {
            logLines.addLast(line)
            while (logLines.size > 400) logLines.removeFirst()
        }
    }

    /** Stop an in-flight startup immediately (user cancelled the connect). */
    fun cancelStartup() {
        cancelled.set(true)
        stop()
    }

    /**
     * Start the engine for [config]. Blocking — call from the service worker.
     * Throws with the last log lines appended on any failure.
     */
    @Synchronized
    fun start(context: Context, config: MasterDnsConfigs.Config, key: String) {
        if (isActive(config.id)) return
        stop()
        cancelled.set(false)
        require(config.domain.isNotBlank()) { "MasterDNS domain is empty" }
        require(key.isNotBlank()) { "MasterDNS encryption key is empty" }
        require(config.method in 0..5) { "Invalid MasterDNS method" }

        val binary = File(context.applicationInfo.nativeLibraryDir, "libstormdns.so")
        check(binary.isFile && binary.canExecute()) {
            "MasterDNS core is missing for this APK ABI (libstormdns.so)"
        }

        val root = File(context.filesDir, "masterdns/${config.id}").apply { mkdirs() }

        // Resolvers: the config's list, or the bundled default file.
        val resolvers = config.resolvers.takeIf { it.isNotBlank() }
            ?: context.assets.open("masterdns_client_resolvers.txt")
                .bufferedReader().use { it.readText() }
        require(resolvers.lineSequence().any { it.trim().isNotEmpty() && !it.trim().startsWith("#") }) {
            "MasterDNS needs at least one resolver"
        }
        val resolversFile = File(root, "client_resolvers.txt").apply { writeText(resolvers) }

        // Config TOML: identity from the profile, advanced keys filtered of
        // everything the app owns (DOMAINS/KEY/METHOD/LISTEN/AUTH/LOCAL_DNS).
        // 3.4.32: the tuning base rides between them — stock engine defaults
        // starved the resolver scan in the field. Advanced TOML still wins.
        // 3.4.34: the engine is StormDNS (MasterDnsVPN fork). Its default
        // STARTUP_MODE is "ask" — an interactive 10s prompt that a spawned
        // child with /dev/null stdin answers only by timing out, delaying
        // every connect. Pin "resolvers" (the stock behavior) as an identity
        // key so neither the base nor user TOML can flip it back.
        val advanced = filterReserved(config.advanced)
        val tuningBase = runCatching {
            context.assets.open("masterdns_tuning_base.toml").bufferedReader().use { it.readText() }
        }.getOrDefault("")
        val toml = buildString {
            appendLine("DOMAINS = [\"${config.domain}\"]")
            appendLine("ENCRYPTION_KEY = ${tomlString(key)}")
            appendLine("DATA_ENCRYPTION_METHOD = ${config.method}")
            appendLine("PROTOCOL_TYPE = \"SOCKS5\"")
            appendLine("LISTEN_IP = \"127.0.0.1\"")
            appendLine("LISTEN_PORT = $PORT")
            appendLine("SOCKS5_AUTH = false")
            appendLine("LOCAL_DNS_ENABLED = false")
            appendLine("STARTUP_MODE = \"resolvers\"")
            append(tuningBase)
            append(advanced)
        }
        val configFile = File(root, "client_config.toml").apply { writeText(toml) }

        record("Starting engine: domain=${config.domain}, method=${config.method}")

        val proc = ProcessBuilder(
            binary.absolutePath,
            "--config", configFile.absolutePath,
            "--resolvers", resolversFile.absolutePath,
        ).apply {
            directory(root)
            redirectErrorStream(true)
            redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
        }.start()
        process = proc
        activeId = config.id

        // Reader thread: mirror output into the bounded log and watch for the
        // session-ready marker.
        Thread({
            try {
                proc.inputStream.bufferedReader().forEachLine { line ->
                    record(line)
                }
            } catch (_: Exception) {
                // The pipe closes on stop(); that is the normal exit.
            }
        }, "MasterDnsLogReader").apply { isDaemon = true; start() }

        // Wait for listener + session, with liveness and cancel checks.
        val deadline = System.currentTimeMillis() + START_TIMEOUT_MS
        var listenerReady = false
        var sessionReady = false
        while (System.currentTimeMillis() < deadline) {
            if (cancelled.get()) { stop(); error("MasterDNS startup cancelled") }
            if (!proc.isAlive) {
                val tail = synchronized(logLock) { logLines.takeLast(6).joinToString(" ") }
                stop()
                error("MasterDNS engine exited: $tail")
            }
            if (!listenerReady) {
                listenerReady = runCatching {
                    Socket().use { it.connect(InetSocketAddress("127.0.0.1", PORT), 200) }
                }.isSuccess
            }
            if (!sessionReady) {
                sessionReady = synchronized(logLock) { logLines.any { it.contains(SESSION_READY_LINE) } }
            }
            if (listenerReady && sessionReady) {
                record("Session ready — SOCKS listener on 127.0.0.1:$PORT")
                return
            }
            Thread.sleep(150)
        }
        val tail = synchronized(logLock) { logLines.takeLast(6).joinToString(" ") }
        stop()
        error("MasterDNS session did not initialize in ${START_TIMEOUT_MS / 1000}s: $tail")
    }

    @Synchronized
    fun stop() {
        process?.let { running ->
            running.destroy()
            runCatching { running.waitFor(700, TimeUnit.MILLISECONDS) }
            if (running.isAlive) running.destroyForcibly()
        }
        process = null
        activeId = null
    }

    // ---- TOML helpers ----

    private val RESERVED_KEYS = setOf(
        "DOMAINS", "ENCRYPTION_KEY", "DATA_ENCRYPTION_METHOD",
        "PROTOCOL_TYPE", "LISTEN_IP", "LISTEN_PORT",
        "SOCKS5_AUTH", "SOCKS5_USER", "SOCKS5_PASS", "LOCAL_DNS_ENABLED",
        "STARTUP_MODE",
    )

    /** Drop lines the app owns, so user TOML can never override identity. */
    fun filterReserved(advanced: String): String =
        advanced.lineSequence().filter { line ->
            val name = line.substringBefore('=').trim()
            name !in RESERVED_KEYS
        }.joinToString("\n")

    private fun tomlString(value: String): String = buildString {
        append('"')
        value.forEach { char -> when (char) {
            '\\' -> append("\\\\")
            '"' -> append("\\\"")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            else -> append(char)
        } }
        append('"')
    }
}
