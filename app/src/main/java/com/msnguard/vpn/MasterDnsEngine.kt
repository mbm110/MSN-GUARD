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
    /** Engine behind [activeId]; picks the stop grace in [stop]. */
    @Volatile private var activeEngine: String? = null
    private val cancelled = AtomicBoolean(false)
    /** Log tail for the UI's Log tab; bounded ring. */
    private val logLines = ArrayDeque<String>()
    private val logLock = Any()

    val isRunning: Boolean get() = process?.isAlive == true

    fun isActive(id: String): Boolean = process?.isAlive == true && activeId == id

    fun logTail(): String = synchronized(logLock) {
        logLines.joinToString("\n")
    }

    /**
     * The engine's own last lines, for the service's failure snapshot.
     *
     * [MsnGuardVpnService] records these into ConnectionLog when a connect
     * fails, so the field log names the engine's actual refusal instead of
     * an empty tail (field log 11: the second connect's evidence had
     * already scrolled out of the export window). Clamped lines only —
     * see [record]'s per-line budget.
     */
    fun lastEngineLines(count: Int = 8): List<String> = synchronized(logLock) {
        if (logLines.isEmpty()) emptyList() else logLines.takeLast(count)
    }

    fun clearLog() = synchronized(logLock) { logLines.clear() }

    private fun record(line: String) {
        // 3.4.36 (field log 11): the engine's WD_RESOLVERS lines carry the
        // FULL active pool — measured at 18,000 chars on a 700-resolver
        // session, eleven of them in one log export. Fed whole into
        // ConnectionLog they pushed the log screen's render into ANR
        // territory ("MSN-GUARD isn't responding" whenever the user opened
        // Log while MasterDNS ran; every other transport was fine because
        // nothing else emits monster lines). The diagnostic value of a
        // machine list this size is ~zero — the count matters, the roster
        // does not — so clamp every engine line to a small budget before it
        // reaches either buffer. Only MasterDNS output passes through here.
        val clamped = if (line.length > MAX_LOG_LINE) {
            line.substring(0, MAX_LOG_LINE) + "…(+" + (line.length - MAX_LOG_LINE) + " chars)"
        } else line
        ConnectionLog.record("MasterDNS: $clamped")
        synchronized(logLock) {
            logLines.addLast(clamped)
            while (logLines.size > 400) logLines.removeFirst()
        }
    }

    /**
     * Per-engine-line budget for the bounded log. 2 KB keeps a full resolver
     * table header readable while the multi-thousand-char pool rosters get
     * summarized to their head + count. See [record].
     */
    internal const val MAX_LOG_LINE = 2_000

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

        // 3.4.46: the engine field picks the binary AND the runtime directory.
        // Separate roots matter: each engine keeps its own resolver cache, and a
        // profile that switched engines must not boot from the other one's
        // proven-resolver log.
        val engine = MasterDnsConfigs.engines.firstOrNull { it == config.engine }
            ?: MasterDnsConfigs.ENGINE_STORM
        val binary = binaryFor(context, engine)
        check(binary.isFile && binary.canExecute()) {
            "DNS core is missing for this APK ABI (${binary.name})"
        }

        val root = configRoot(context, config).apply { mkdirs() }

        // Resolvers: the config's own text when its source is Custom, else the
        // built-in list that source names (3.4.45). A pre-3.4.45 entry with a
        // filled box lands on Custom; one with an empty box on the default.
        val resolvers = config.resolvers.takeIf { it.isNotBlank() }
            ?: MasterDnsResolvers.read(context, config.resolverSource)
        require(resolvers.lineSequence().any { it.trim().isNotEmpty() && !it.trim().startsWith("#") }) {
            "MasterDNS needs at least one resolver"
        }
        val resolversFile = File(root, "client_resolvers.txt").apply { writeText(resolvers) }

        // Config TOML: identity from the profile, advanced keys filtered of
        // everything the app owns (DOMAINS/KEY/METHOD/LISTEN/AUTH/LOCAL_DNS).
        // 3.4.61: the builder is shared with the scan-only runs, so a probe can
        // never run on a different TOML than the session it is predicting.
        val configFile = File(root, "client_config.toml").apply {
            writeText(
                buildConfigToml(
                    context, config, key,
                    startupMode = if (config.fastMode && hasFreshResolverCache(root)) "logs" else "resolvers",
                )
            )
        }

        record("Starting engine: ${MasterDnsConfigs.engineLabelFor(engine)}, domain=${config.domain}, method=${config.method}")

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
        activeEngine = engine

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
            // The Cotten client flushes its last window on SIGTERM; a longer
            // grace lets that finish. Storm keeps the shorter stop it shipped
            // with, so a disconnect stays as quick as it was.
            val grace = if (activeEngine == MasterDnsConfigs.ENGINE_COTTEN) 1500L else 700L
            runCatching { running.waitFor(grace, TimeUnit.MILLISECONDS) }
            if (running.isAlive) running.destroyForcibly()
        }
        process = null
        activeId = null
        activeEngine = null
    }

    // ---- shared paths and the one TOML builder (3.4.61) ----

    /**
     * The per-config runtime root the engine is given via `--config`.
     *
     * Public so a scan-only probe and the cache refresh can write into the same
     * tree the session uses without re-deriving the layout — the two must agree
     * or a refreshed cache lands where the next connect never looks.
     */
    internal fun configRoot(context: Context, config: MasterDnsConfigs.Config): File {
        val cotten = config.engine == MasterDnsConfigs.ENGINE_COTTEN
        return File(context.filesDir, if (cotten) "cottendns/${config.id}" else "masterdns/${config.id}")
    }

    /** The engine binary for [engine]; Storm is the fallback for every other name. */
    internal fun binaryFor(context: Context, engine: String): File = File(
        context.applicationInfo.nativeLibraryDir,
        if (engine == MasterDnsConfigs.ENGINE_COTTEN) "libcottendns_client.so" else "libstormdns.so",
    )

    /** A config's logs directory — where the engine writes `resolver_cache_*.log`. */
    internal fun logsDir(context: Context, config: MasterDnsConfigs.Config): File =
        File(configRoot(context, config), "logs")

    /**
     * The exact TOML a session is started with.
     *
     * Extracted in 3.4.61 because the resolver Scan button and the background
     * cache refresh both run the engine in `--scan-only` mode, and a probe that
     * ran on different tuning than the connect would be a different measurement
     * wearing the same name. One builder, one behavior.
     *
     * [startupMode] is app-owned: "resolvers" for a full scan, "logs" for the
     * Fast start from a fresh cache. Scan-only ignores it (the engine skips the
     * startup prompt entirely under that flag), but it is written anyway so the
     * file stays the same shape everywhere.
     */
    internal fun buildConfigToml(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        startupMode: String,
    ): String {
        // The Cotten block is app-owned: it is rendered from the profile's own
        // settings, so a stale Advance line naming one of its keys would be a
        // second definition of the same key — which the engine's TOML parser
        // rejects outright. Dropping those lines keeps exactly one source of
        // truth (the editor) and one definition per key.
        val cotten = config.engine == MasterDnsConfigs.ENGINE_COTTEN
        val cottenBlock = if (cotten) config.cotten.normalized().tomlBlock(config.domain) else ""
        val cottenKeys = cottenBlock.lineSequence()
            .map { it.substringBefore('=').trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toSet()
        val advanced = filterReserved(config.advanced).let { text ->
            if (cottenKeys.isEmpty()) text else text.lineSequence()
                .filter { it.substringBefore('=').trim() !in cottenKeys }
                .joinToString("\n")
        }
        val tuningBase = runCatching {
            context.assets.open("masterdns_tuning_base.toml").bufferedReader().use { it.readText() }
        }.getOrDefault("")
        return buildString {
            appendLine("DOMAINS = [\"${config.domain}\"]")
            appendLine("ENCRYPTION_KEY = ${tomlString(key)}")
            appendLine("DATA_ENCRYPTION_METHOD = ${config.method}")
            appendLine("PROTOCOL_TYPE = \"SOCKS5\"")
            appendLine("LISTEN_IP = \"127.0.0.1\"")
            appendLine("LISTEN_PORT = $PORT")
            appendLine("SOCKS5_AUTH = false")
            appendLine("LOCAL_DNS_ENABLED = false")
            // 3.4.34: the stock default is "ask" — an interactive prompt a
            // spawned child answers only by timing out. 3.4.35/3.4.37 made the
            // Fast switch real through this key; both notes still hold.
            appendLine("STARTUP_MODE = \"$startupMode\"")
            // The base is filtered against BOTH override sources, so neither a
            // user line nor a Cotten key can end up defined twice.
            append(mergeTuningBase(tuningBase, advanced + "\n" + cottenBlock))
            appendLine()
            append(advanced)
            if (cottenBlock.isNotEmpty()) {
                appendLine()
                append(cottenBlock)
            }
        }
    }

    /**
     * Writes a self-contained engine tree into [dir] and returns its config
     * path, for `--scan-only`. The resolver list is written verbatim: the scan
     * must see the same lines the session would.
     */
    internal fun writeScanTree(
        context: Context,
        dir: File,
        config: MasterDnsConfigs.Config,
        key: String,
        resolversText: String,
    ): File {
        dir.mkdirs()
        File(dir, "client_resolvers.txt").writeText(resolversText)
        return File(dir, "client_config.toml").apply {
            writeText(buildConfigToml(context, config, key, startupMode = "resolvers"))
        }
    }

    // ---- TOML helpers ----

    private val RESERVED_KEYS = setOf(
        "DOMAINS", "ENCRYPTION_KEY", "DATA_ENCRYPTION_METHOD",
        "PROTOCOL_TYPE", "LISTEN_IP", "LISTEN_PORT",
        "SOCKS5_AUTH", "SOCKS5_USER", "SOCKS5_PASS", "LOCAL_DNS_ENABLED",
        "STARTUP_MODE",
    )

    /** True for the keys the app owns — they are never user-editable. */
    fun isReserved(key: String): Boolean = key in RESERVED_KEYS

    /**
     * Returns the tuning base with every key the user overrode removed.
     *
     * The engine's config parser rejects a TOML that defines one key twice. The
     * user's Advance block is appended after the base, so an override of a base
     * key would otherwise make the whole file invalid and the engine would not
     * start at all. Dropping the base copy keeps exactly one definition per key,
     * and the user's value is the one that takes effect.
     */
    fun mergeTuningBase(base: String, advanced: String): String {
        val overridden = advanced.lineSequence()
            .map { it.substringBefore('=').trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toSet()
        return base.lineSequence().filter { line ->
            val name = line.substringBefore('=').trim()
            name.isEmpty() || line.trimStart().startsWith("#") || name !in overridden
        }.joinToString("\n")
    }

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

    /**
     * True when the engine's resolver cache holds a recent entry for THIS
     * config's domain — i.e. a previous session proved resolvers here.
     *
     * The cache layout mirrors the engine's own: LOG_TO_FILE writes
     * resolver_cache_*.log under <configDir>/logs (ResolvedLogDir joins
     * ConfigDir with "logs"; the config dir is the per-config root the app
     * passes via --config). Each line: `<RFC3339> <ip:port> <domain> UP DOWN`.
     *
     * 7 days matches how stale a resolver list can be before this carrier
     * treats it as unproven — tighter than the engine's 30-day LOG_SCAN_MAX_DAYS
     * default because a cache that old would confidently boot the session on
     * resolvers the network has since dropped. When this returns false the
     * TOML pins STARTUP_MODE "resolvers" — the full scan the user asked for
     * when the tunnel has not yet proven itself.
     */
    internal fun hasFreshResolverCache(configRoot: File): Boolean {
        val logs = File(configRoot, "logs")
        val files = logs.listFiles { dir, name ->
            name.startsWith("resolver_cache_") && name.endsWith(".log")
        } ?: return false
        val cutoff = System.currentTimeMillis() - RESOLVER_CACHE_FRESH_MS
        return files.any { it.lastModified() >= cutoff && it.length() > 0 }
    }

    /** Seven days — see [hasFreshResolverCache]. */
    private const val RESOLVER_CACHE_FRESH_MS = 7L * 24 * 60 * 60 * 1000
}
