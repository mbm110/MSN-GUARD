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
 * fresh per-start runtime directory, and waits until its SOCKS5 listener
 * accepts a connection on 127.0.0.1:10886.
 *
 * 3.4.75: readiness is the LISTENER alone. The engine opens that listener only
 * after its MTU tests and its session handshake have both succeeded
 * (`StartAsyncRuntime` is called right after "Session Initialized
 * Successfully"), so a port that answers already proves the session — waiting
 * for the log line as well was two signals for one fact. What replaces the old
 * 180 s deadline is the engine's own failure output: an MTU or startup error is
 * a verdict, and the connect fails with the engine's line instead of waiting
 * out a timeout the engine would have spent retrying.
 *
 * The TUN side (tun2proxy → this SOCKS port) is wired by MsnGuardVpnService's
 * MasterDNS branch; this object owns only the child process and its logs.
 *
 * The engine's resolver sockets must leave through the carrier link: the VPN
 * Builder excludes our own package (applySplitTunneling), so the child process
 * — same UID — is off the TUN by construction. No protect socket needed.
 */
object MasterDnsEngine {

    /** Local SOCKS5 the engine opens; tun2proxy dials this. WhiteDNS's number. */
    const val PORT = 10886

    /** Where the VPN path binds it: loopback only, since tun2proxy is the client. */
    const val LISTEN_LOOPBACK = "127.0.0.1"

    /** ANSI SGR and the engine's inline colour markup, stripped for the UI. */
    private val ANSI = Regex("\u001B\\[[0-9;]*m")
    private val MARKUP = Regex("</?[a-zA-Z]+>")

    /** Poll interval while waiting for that listener to answer. */
    private const val READY_POLL_MS = 150L

    /**
     * 3.4.81: how long the full-roster attempt gets before the log fallback.
     *
     * 60 s is not a guess about scan speed — it is the deadline past which the
     * connect stops waiting to find out. The engine opens its listener after its
     * first healthy resolvers, which is seconds at 50 parallel MTU tests; a
     * sweep that has not reached that point in a minute is stalled, and the
     * cached roster is the better bet. The fallback has its own budget
     * ([LOGS_READY_WAIT_MS]) so it cannot become an open-ended wait either.
     */
    internal const val RESOLVERS_READY_WAIT_MS = 60_000L

    /**
     * 3.4.81: the fallback's own budget, so a second attempt cannot become the
     * old open-ended CONNECTING wait. "logs" tests at most
     * LOG_SCAN_MAX_RESOLVERS (128) cached resolvers at MTU_TEST_PARALLELISM_LOGS
     * (32) with a 1.5 s timeout and 3 retries — ~20 s worst case plus the
     * handshake — so a minute means the engine is stuck, not busy.
     */
    internal const val LOGS_READY_WAIT_MS = 60_000L

    /** STARTUP_MODE values; the engine's own two spellings. */
    internal const val STARTUP_RESOLVERS = "resolvers"
    internal const val STARTUP_LOGS = "logs"

    /**
     * 3.4.75: how long a start waits for a previous session's listener to let go
     * of the port. The engine's own bind failure is a one-line message buried in
     * a log nobody reads at that moment; failing here names the real cause.
     */
    private const val PORT_FREE_WAIT_MS = 3_000L

    private const val PORT_FREE_POLL_MS = 100L

    /** Stop grace for every engine (3.4.75: was 700 ms for Storm). */
    private const val STOP_GRACE_MS = 1_500L

    /** How long [stop] waits for the log reader to drain after the process ends. */
    private const val READER_JOIN_MS = 1_000L

    /**
     * Engine output that is a verdict, not a step.
     *
     * Taken verbatim from the engine's own source: `internal/client/client.go`
     * prints "MTU tests failed: …" (twice, once per failure shape) and
     * "❌ Session initialization failed: …", and `tcp_listener.go` prints
     * "❌ Failed to start %s proxy: …" when the bind is refused. All of these sit
     * in retry loops that never end, so a connect that waits for the listener
     * would wait forever — the prompt's "fail fast with the engine's message".
     */
    private val START_FAILURES = listOf(
        "MTU tests failed",
        "Session initialization failed",
        "Async Runtime failed to launch",
        "Failed to start",
        "Client startup failed",
    )

    @Volatile private var process: Process? = null
    @Volatile private var activeId: String? = null
    /** Engine behind [activeId]; picks the stop grace in [stop]. */
    @Volatile private var activeEngine: String? = null
    /** The log reader, so [stop] can drain it before the pipe is gone. */
    @Volatile private var reader: Thread? = null
    /** This session's own runtime directory; [stop] deletes exactly this one. */
    @Volatile private var runtimeDir: File? = null
    /**
     * 3.4.75 (work 7): only THIS session's engine output.
     *
     * [logLines] is the UI's ring and spans sessions, so a verdict printed by a
     * previous connect — "MTU tests failed" from ten minutes ago — would fail a
     * connect that never printed anything. The failure scan reads this instead,
     * cleared in [start].
     */
    private val sessionLines = ArrayDeque<String>()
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
        // 3.4.71: the same tap feeds the live scan numbers the DNS bar and the
        // MAIN screen show while a connect is still scanning. Offered the raw
        // line, before the clamp below — the clamp only exists for the log's
        // sake and never touches the counts. A line without counts leaves the
        // state alone, so noise cannot erase measured numbers.
        DnsScanProgress.offer(line)
        // 3.4.75: the same tap feeds the engine's own traffic and resolver
        // numbers (work 9, work 10). Offered raw, like the scan counts above.
        MasterDnsStats.offer(line)
        // 3.4.80: and the synced MTU the engine applies at session start. Read
        // only — the pair is repeated into the log so a later export carries it.
        MasterDnsSyncedMtu.offer(line)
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
        // 3.4.81 (work 2): before the clamp, and before anything is written, the
        // pool roster is reduced to its counts. The field log for 3.4.80 was 16
        // seconds of a five-minute session: each WD_RESOLVERS line carries the
        // whole pool (~2,000 chars after the clamp), the engine prints about six
        // a second while the pool churns, and the 256 KB mirror filled in ~20 s —
        // so the rotation kept the newest half and the connect's own beginning
        // was gone. IPs are coded in the export anyway and the diagnostic value
        // is the count, so the log gets counts and nothing else. The raw line has
        // already been offered to the three readers above, so no number on screen
        // or in the stats changes.
        val logged = summarizePool(line)
        val clamped = if (logged.length > MAX_LOG_LINE) {
            logged.substring(0, MAX_LOG_LINE) + "…(+" + (logged.length - MAX_LOG_LINE) + " chars)"
        } else logged
        ConnectionLog.record("MasterDNS: $clamped")
        synchronized(logLock) {
            logLines.addLast(clamped)
            while (logLines.size > 400) logLines.removeFirst()
            sessionLines.addLast(clamped)
            while (sessionLines.size > 200) sessionLines.removeFirst()
        }
    }

    /**
     * Per-engine-line budget for the bounded log. 2 KB keeps a full resolver
     * table header readable while the multi-thousand-char pool rosters get
     * summarized to their head + count. See [record].
     */
    internal const val MAX_LOG_LINE = 2_000

    /**
     * The engine's pool roster, as [MasterDnsStats] reads it.
     *
     * standby is optional here on purpose: the shipped binaries print all three
     * cells, but a build that drops standby still has counts worth logging.
     */
    private val POOL_LINE = Regex("""WD_RESOLVERS\s+active=(\S+)(?:\s+standby=(\S+))?\s+valid=(\S+)""")

    /**
     * 3.4.81 (work 2): `WD_RESOLVERS active=<ips> standby=<ips> valid=<ips>` →
     * `WD_RESOLVERS active=<n> standby=<n> valid=<n>`.
     *
     * Counts only, and counted exactly as [MasterDnsStats] counts them (markup
     * stripped, `-` and blanks are zero, commas separate), so the line in the log
     * and the numbers on the MAIN screen can never disagree. Every other line is
     * returned untouched — this is the only summary in the log.
     */
    private fun summarizePool(line: String): String {
        if (!line.contains("WD_RESOLVERS")) return line
        val text = MARKUP.replace(ANSI.replace(line, ""), "")
        val m = POOL_LINE.find(text) ?: return line
        val active = countLabels(m.groupValues[1])
        val standby = countLabels(m.groupValues[2])
        val valid = countLabels(m.groupValues[3])
        return buildString {
            append("WD_RESOLVERS active=").append(active)
            if (m.groupValues[2].isNotEmpty()) append(" standby=").append(standby)
            append(" valid=").append(valid)
        }
    }

    private fun countLabels(list: String): Int =
        list.split(',').count { it.isNotBlank() && it != "-" }

    /** Stop an in-flight startup immediately (user cancelled the connect). */
    fun cancelStartup() {
        cancelled.set(true)
        stop()
    }

    /**
     * Start the engine for [config]. Blocking — call from the service worker.
     * Throws with the last log lines appended on any failure.
     *
     * [listenHost]/[listenPort] are where the engine's SOCKS5 listener binds.
     * On the VPN path that is loopback and [PORT], because tun2proxy is its only
     * client. On the proxy path it is the USER's own bind (3.4.75, work 8): with
     * no front republishing it any more, the engine's listener is the product.
     */
    @Synchronized
    fun start(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        listenHost: String = LISTEN_LOOPBACK,
        listenPort: Int = PORT,
    ) {
        if (isActive(config.id)) return
        stop()
        // A connect starts with no numbers: whatever the previous session's scan
        // reported is not this one's progress.
        DnsScanProgress.reset()
        MasterDnsStats.reset()
        // 3.4.80: neither is the previous session's synced MTU — the 60 s beat
        // must not repeat a pair this connect has not measured.
        MasterDnsSyncedMtu.reset()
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
        File(root, "logs").mkdirs()

        // 3.4.75 (work 11): every start gets its own runtime directory, so a
        // config or resolver list left behind by a killed session can never be
        // read as this one's. Anything already in `run/` came from a session
        // that died without stop(), so it goes first. The engine's own logs do
        // NOT live here — LOG_DIR points them at <root>/logs, which is where the
        // resolver cache accumulates and what the next connect may read.
        val runRoot = File(root, "run").apply { mkdirs() }
        runRoot.listFiles()?.forEach { deleteTree(it) }
        val runDir = File(runRoot, "s-" + System.currentTimeMillis()).apply { mkdirs() }
        runtimeDir = runDir
        // The failure scan below reads only this session's lines; the ring above
        // still holds the previous session's, and a stale "MTU tests failed"
        // there would fail a connect that never printed one.
        synchronized(logLock) { sessionLines.clear() }

        // Resolvers: the config's own text when its source is Custom, else the
        // built-in list that source names (3.4.45). A pre-3.4.45 entry with a
        // filled box lands on Custom; one with an empty box on the default.
        // 3.4.75 (work 11): one entry per line, comments and blanks dropped, and
        // the result sorted — the engine ranks the list itself, and a sorted
        // file makes two sessions' logs comparable.
        val resolvers = MasterDnsResolvers.ordered(
            config.resolvers.takeIf { it.isNotBlank() }
                ?: MasterDnsResolvers.read(context, config.resolverSource)
        )
        require(resolvers.isNotBlank()) { "MasterDNS needs at least one resolver" }
        val resolversFile = File(runDir, "client_resolvers.txt").apply { writeText(resolvers) }

        // Config TOML: identity from the profile, advanced keys filtered of
        // everything the app owns (DOMAINS/KEY/METHOD/LISTEN/AUTH/LOCAL_DNS).
        // 3.4.61: the builder is shared with the scan-only runs, so a connect and
        // a scan can never drift apart in shape. 3.4.64: the editor's scan
        // deliberately judges at easier limits than this connect (see
        // buildConfigToml); a connect passes no overrides and keeps its own.
        // 3.4.81: the config TOML is written per ATTEMPT, not once here — a
        // fallback from the full scan to the log roster is a different
        // STARTUP_MODE in the same file. See attempt() below.

        // 3.4.75 (work 7): a previous session's listener must let go of the port
        // before ours can have it. 3 s at 100 ms, then this connect fails with
        // the real cause instead of the engine's own one-line bind refusal.
        val freeBy = System.currentTimeMillis() + PORT_FREE_WAIT_MS
        while (portBusy(listenHost, listenPort) && System.currentTimeMillis() < freeBy) {
            Thread.sleep(PORT_FREE_POLL_MS)
        }
        if (portBusy(listenHost, listenPort)) {
            runtimeDir = null
            deleteTree(runDir)
            error("MasterDNS: port $listenPort is still held by a previous session after ${PORT_FREE_WAIT_MS}ms")
        }

        record(
            "Starting engine: ${MasterDnsConfigs.engineLabelFor(engine)}, domain=${config.domain}, " +
                "method=${config.method}, listen=$listenHost:$listenPort"
        )

        // 3.4.82 (work 1): the boot is dynamic again — a fresh cache boots from
        // "logs", no fresh cache boots from "resolvers".
        //
        // 3.4.81 booted from the full roster on every connect, because a cached
        // 320-byte MTU could be carried into later sessions. That build's own
        // field log is the other half of the story: the 7,629-resolver sweep
        // found two or three healthy resolvers inside its 60 s, the listener
        // never opened, the pool stopped at three and downloads were zero —
        // while WhiteDNS, at the same MTU_TEST_PARALLELISM_RESOLVERS = 50, boots
        // from its cache and holds 23–27. The mode decides the connect; the
        // parallelism is not the difference.
        //
        // The cached-MTU risk is real and stays real: the engine's
        // BootstrapFromLogs (internal/client/client.go) marks any cached entry
        // with a positive MTU and positive download MTU valid, and clamps it
        // only against the MTU bounds we send (MIN_DOWNLOAD_MTU = 320). The
        // trade is accepted as the prompt asks, and 3.4.80's synced-MTU line is
        // what makes the pair a boot produced visible in the export.
        //
        // The deadlines are 3.4.81's, unchanged: each mode gets its own 60 s, a
        // stall is logged before anything is torn down, and a connect that runs
        // out of modes fails with the reason instead of sitting on CONNECTING.
        val freshCache = hasFreshResolverCache(root)
        val firstMode = if (freshCache) STARTUP_LOGS else STARTUP_RESOLVERS
        val fallbackMode = if (freshCache) STARTUP_RESOLVERS else STARTUP_LOGS
        fun waitFor(mode: String): Long =
            if (mode == STARTUP_LOGS) LOGS_READY_WAIT_MS else RESOLVERS_READY_WAIT_MS
        fun whatFor(mode: String): String =
            if (mode == STARTUP_LOGS) "cached roster" else "full scan of the roster"

        /**
         * One launch: writes this attempt's TOML, starts the engine, waits for
         * the SOCKS listener. True when it opened; false only on [waitMs]
         * running out with the engine still alive — every other ending throws.
         */
        fun attempt(mode: String, waitMs: Long?, what: String): Boolean {
            // stop() removed the previous attempt's runtime directory, so both
            // files are written here rather than reused.
            runDir.mkdirs()
            runtimeDir = runDir
            File(runDir, "client_resolvers.txt").writeText(resolvers)
            val configFile = File(runDir, "client_config.toml").apply {
                writeText(
                    buildConfigToml(
                        context, config, key,
                        startupMode = mode,
                        listenHost = listenHost,
                        listenPort = listenPort,
                        logDir = File(root, "logs").absolutePath,
                    )
                )
            }
            record("Startup mode: $mode — $what")
            val proc = ProcessBuilder(
                binary.absolutePath,
                "--config", configFile.absolutePath,
                "--resolvers", resolversFile.absolutePath,
            ).apply {
                directory(runDir)
                redirectErrorStream(true)
                redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
            }.start()
            process = proc
            activeId = config.id
            activeEngine = engine

            // Reader thread: mirror output into the bounded log. No readiness
            // marker is watched for any more — the listener is the readiness.
            val pipe = Thread({
                try {
                    proc.inputStream.bufferedReader().forEachLine { line ->
                        record(line)
                    }
                } catch (_: Exception) {
                    // The pipe closes on stop(); that is the normal exit.
                }
            }, "MasterDnsLogReader").apply { isDaemon = true }
            reader = pipe
            pipe.start()

            // 3.4.75 (work 7): wait for the listener while the engine lives. An
            // engine that prints one of START_FAILURES is done trying, so its
            // verdict ends the wait at once; only the first attempt carries a
            // deadline of its own ([waitMs]).
            val probeHost = probeHost(listenHost)
            val deadline = waitMs?.let { System.currentTimeMillis() + it }
            while (proc.isAlive) {
                if (cancelled.get()) {
                    stop()
                    error("MasterDNS startup cancelled")
                }
                startupFailure()?.let { message ->
                    val code = exitCodeOf(proc)
                    stop()
                    error("MasterDNS refused to start: $message (exit code $code)")
                }
                if (portOpen(probeHost, listenPort)) return true
                if (deadline != null && System.currentTimeMillis() >= deadline) return false
                Thread.sleep(READY_POLL_MS)
            }
            val code = exitCodeOf(proc)
            val tail = synchronized(logLock) { (if (sessionLines.isEmpty()) logLines else sessionLines).takeLast(6).joinToString(" ") }
            stop()
            error("MasterDNS engine exited before its listener opened (exit code $code): $tail")
        }

        if (attempt(firstMode, waitFor(firstMode), whatFor(firstMode))) {
            record("Session ready — SOCKS listener on $listenHost:$listenPort (startup: $firstMode)")
            return
        }

        // The first mode stalled. Say so before touching anything, so the export
        // shows both attempts even if the second one fails too.
        record(
            "Startup mode: $firstMode opened no SOCKS listener within " +
                "${waitFor(firstMode) / 1000}s"
        )
        stop()
        if (!freshCache) {
            // Nothing to fall back to: fail with the reason instead of sitting
            // on CONNECTING until the user gives up.
            error(
                "MasterDNS: the full scan opened no SOCKS listener within " +
                    "${RESOLVERS_READY_WAIT_MS / 1000}s and there is no fresh resolver cache to fall back to"
            )
        }
        val whyFallback = if (fallbackMode == STARTUP_LOGS) {
            "a fresh resolver cache this carrier already proved"
        } else {
            "the cached roster opened no listener, so the full scan runs"
        }
        record("Startup mode: falling back to $fallbackMode — $whyFallback")
        if (!attempt(fallbackMode, waitFor(fallbackMode), whatFor(fallbackMode))) {
            record(
                "Startup mode: $fallbackMode opened no SOCKS listener within " +
                    "${waitFor(fallbackMode) / 1000}s"
            )
            stop()
            error(
                "MasterDNS: neither mode opened a SOCKS listener " +
                    "($firstMode ${waitFor(firstMode) / 1000}s, " +
                    "$fallbackMode ${waitFor(fallbackMode) / 1000}s)"
            )
        }
        record("Session ready — SOCKS listener on $listenHost:$listenPort (startup: $fallbackMode)")
    }

    /**
     * Stops the engine and lets go of this session's runtime files.
     *
     * 3.4.75 (work 11): the grace is 1500 ms for every engine (it was 700 ms for
     * Storm), and after a force-kill the call waits again — a process that dies
     * while its pipe is still open leaves the reader thread writing into a dead
     * log. The reader is joined before the directory is removed, so nothing is
     * deleted from under a line that is still being recorded.
     */
    @Synchronized
    fun stop() {
        val running = process
        process = null
        val dir = runtimeDir
        runtimeDir = null
        running?.let { victim ->
            victim.destroy()
            runCatching { victim.waitFor(STOP_GRACE_MS, TimeUnit.MILLISECONDS) }
            if (victim.isAlive) victim.destroyForcibly()
            // Forced or not, wait for the exit before touching its files.
            runCatching { victim.waitFor(STOP_GRACE_MS, TimeUnit.MILLISECONDS) }
        }
        reader?.let { runCatching { it.join(READER_JOIN_MS) } }
        reader = null
        activeId = null
        activeEngine = null
        dir?.let { deleteTree(it) }
        // The session these numbers described is gone; the next connect starts
        // from nothing.
        DnsScanProgress.reset()
        MasterDnsStats.reset()
    }

    /** True when something already answers on [host]:[port] — i.e. we cannot bind. */
    private fun portBusy(host: String, port: Int): Boolean = try {
        java.net.ServerSocket().use { probe ->
            probe.reuseAddress = true
            probe.bind(InetSocketAddress(probeHost(host), port), 1)
        }
        false
    } catch (_: Exception) {
        true
    }

    /** True when a TCP connect to [host]:[port] is accepted. */
    private fun portOpen(host: String, port: Int): Boolean = runCatching {
        Socket().use { it.connect(InetSocketAddress(host, port), 200) }
    }.isSuccess

    /** A wildcard bind is probed on loopback: that is where it is reachable. */
    private fun probeHost(host: String): String =
        if (host == "0.0.0.0" || host == "::" || host.isBlank()) LISTEN_LOOPBACK else host

    /** The first verdict the engine printed this session, markup removed. */
    private fun startupFailure(): String? = synchronized(logLock) {
        sessionLines.firstOrNull { line -> START_FAILURES.any { line.contains(it) } }
    }?.let { line ->
        line.replace(ANSI, "").replace(MARKUP, "").trim()
    }

    private fun exitCodeOf(proc: Process): Int =
        if (proc.isAlive) -1 else runCatching { proc.exitValue() }.getOrDefault(-1)

    /** Removes [file] or [dir] and everything under it; never throws. */
    private fun deleteTree(file: File) {
        runCatching {
            file.listFiles()?.forEach { child -> deleteTree(child) }
            file.delete()
        }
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
     * True when this config's resolver cache holds a recent, non-empty log —
     * i.e. a previous session proved resolvers here and the engine may boot
     * from that roster instead of scanning the full list.
     *
     * The cache layout mirrors the engine's own: LOG_TO_FILE writes
     * resolver_cache_*.log under <configDir>/logs (LOG_DIR, pinned by
     * [buildConfigToml] so the file outlives the per-start runtime directory).
     * Each line: `<RFC3339> <ip:port> <domain> UP=<n> DOWN=<n>`, accepted
     * resolvers only.
     *
     * 7 days, not the engine's own 14-day window: past that age a roster is
     * unproven rather than stale, and the honest answer is the full scan. When
     * this returns false the TOML pins STARTUP_MODE "resolvers".
     *
     * 3.4.76: restored. 3.4.75 deleted the check together with the mode
     * selection, which is what turned every Fast connect into a full scan.
     */
    internal fun hasFreshResolverCache(configRoot: File): Boolean {
        val logs = File(configRoot, "logs")
        val files = logs.listFiles { _, name ->
            name.startsWith("resolver_cache_") && name.endsWith(".log")
        } ?: return false
        val cutoff = System.currentTimeMillis() - RESOLVER_CACHE_FRESH_MS
        return files.any { it.lastModified() >= cutoff && it.length() > 0 }
    }

    /** Seven days — see [hasFreshResolverCache]. */
    internal const val RESOLVER_CACHE_FRESH_MS = 7L * 24 * 60 * 60 * 1000

    /**
     * The TOML the engine is started with — one builder for both of its runs.
     *
     * A connect and the editor's resolver scan both get their TOML from here,
     * so neither can drift from the other in shape: the same identity block,
     * the same tuning base, the same Advance and Cotten overrides, each key
     * defined exactly once.
     *
     * They no longer get the same *verdict limits*, and that is deliberate
     * (3.4.64; until 3.4.63 this KDoc said "one builder, one behavior").
     *
     * The editor's scan is meant to find the resolvers the reference scanner
     * finds, and that tool accepts a resolver at a 2.5 s probe timeout, an
     * upload MTU of at least 40 and a download MTU of at least 300. The tuning
     * base a connect runs with is stricter — 1.5 s, 120 and 320 — and a scan
     * held to the connect's limits was rejecting resolvers the reference tool
     * accepts, so the two disagreed on what "healthy" means and the scan found
     * fewer resolvers for reasons that had nothing to do with the network.
     * The scan therefore passes those three limits in [scanOverrides].
     *
     * A connect keeps the stricter limits, and so does the background cache
     * refresh: its result is written into the live resolver cache, which a
     * connect then ranks and dials, so a refresh judged at the easier limits
     * would hand a connect resolvers it then measures too strictly to use.
     * Only the editor's Scan button, whose result goes to the user and is
     * never used by a connect until the user saves it, runs at the easier ones.
     *
     * [startupMode] is app-owned: "resolvers" for a full scan, "logs" for the
     * Fast start from a fresh cache. Scan-only ignores it (the engine skips the
     * startup prompt entirely under that flag), but it is written anyway so the
     * file stays the same shape everywhere.
     *
     * [scanOverrides] is empty for a connect and for the background refresh —
     * their TOML is what it always was. For the editor's scan it holds the
     * Workers value (under the engine's parallelism key) and the three limits
     * above; see [ResolverScanTuning]. Its keys are appended as one last block
     * and removed from everything before it — the base, the user's Advance
     * lines and the Cotten block — so the scan judges at those values and no
     * key is defined twice, which the engine's TOML parser rejects.
     */

    internal fun buildConfigToml(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        startupMode: String,
        scanOverrides: Map<String, String> = emptyMap(),
        listenHost: String = LISTEN_LOOPBACK,
        listenPort: Int = PORT,
        logDir: String? = null,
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
        // 3.4.75 (work 11): LOG_DIR is pinned to the stable logs directory,
        // because the runtime directory is fresh per start and the resolver
        // cache must outlive it. The base file defines this key itself, so this
        // is an OVERRIDE — mergeTuningBase drops the base line — and never a
        // second definition, which the engine's TOML parser rejects.
        val logOverride = if (logDir == null) "" else "LOG_DIR = ${tomlString(logDir)}"
        val logKeys = if (logDir == null) emptySet() else setOf("LOG_DIR")
        val advanced = filterReserved(config.advanced).let { text ->
            dropKeys(text, cottenKeys + logKeys)
        }.let { text ->
            // The scan's own values win over the profile's for the same key.
            dropKeys(text, scanOverrides.keys)
        }
        val tuningBase = runCatching {
            context.assets.open("masterdns_tuning_base.toml").bufferedReader().use { it.readText() }
        }.getOrDefault("")
        val scanBlock = if (scanOverrides.isEmpty()) "" else scanOverrides.entries.joinToString("\n") { "${it.key} = ${it.value}" }
        return buildString {
            appendLine("DOMAINS = [\"${config.domain}\"]")
            appendLine("ENCRYPTION_KEY = ${tomlString(key)}")
            appendLine("DATA_ENCRYPTION_METHOD = ${config.method}")
            appendLine("PROTOCOL_TYPE = \"SOCKS5\"")
            // 3.4.75 (work 8): the proxy path binds the USER's port as the
            // engine's own listener, so these are parameters, not constants.
            appendLine("LISTEN_IP = ${tomlString(listenHost)}")
            appendLine("LISTEN_PORT = $listenPort")
            appendLine("SOCKS5_AUTH = false")
            // 3.4.73 (WhiteDNS parity): credentials are present but unused while
            // SOCKS5_AUTH is false — the engine only checks them when auth is on.
            appendLine("SOCKS5_USER = \"master_dns_vpn\"")
            appendLine("SOCKS5_PASS = \"master_dns_vpn\"")
            appendLine("LOCAL_DNS_ENABLED = false")
            // 3.4.73: written even though local DNS is off, exactly as WhiteDNS
            // writes it; the engine ignores them while LOCAL_DNS_ENABLED is false.
            appendLine("LOCAL_DNS_IP = \"127.0.0.1\"")
            appendLine("LOCAL_DNS_PORT = 53")
            // 3.4.34: the stock default is "ask" — an interactive prompt a
            // spawned child answers only by timing out. 3.4.35/3.4.37 made the
            // Fast switch real through this key; both notes still hold.
            appendLine("STARTUP_MODE = \"$startupMode\"")
            // The base is filtered against BOTH override sources, so neither a
            // user line nor a Cotten key can end up defined twice.
            append(mergeTuningBase(tuningBase, listOf(advanced, cottenBlock, scanBlock, logOverride).joinToString("\n")))
            appendLine()
            if (logOverride.isNotEmpty()) appendLine(logOverride)
            append(advanced)
            if (cottenBlock.isNotEmpty()) {
                appendLine()
                append(cottenBlock)
            }
            if (scanBlock.isNotEmpty()) {
                // Last, so it reads as what it is: the values the scan adds.
                appendLine()
                append(scanBlock)
            }
        }
    }

    /** [text] without its `KEY = ...` lines whose key is in [keys]. Comments and blank lines stay. */
    private fun dropKeys(text: String, keys: Set<String>): String {
        if (keys.isEmpty()) return text
        return text.lineSequence().filter { line ->
            val name = line.substringBefore('=').trim()
            name.isEmpty() || line.trimStart().startsWith("#") || name !in keys
        }.joinToString("\n")
    }

    /**
     * Writes a self-contained engine tree into [dir] and returns its config
     * path, for `--scan-only`. The resolver list is written verbatim: the scan
     * must see the same lines the session would.
     *
     * [scanOverrides] is passed straight to [buildConfigToml]: non-empty for
     * the editor's scan button (the Workers value and the scan's verdict
     * thresholds), empty for the background cache refresh.
     */
    internal fun writeScanTree(
        context: Context,
        dir: File,
        config: MasterDnsConfigs.Config,
        key: String,
        resolversText: String,
        scanOverrides: Map<String, String> = emptyMap(),
    ): File {
        dir.mkdirs()
        // Same normalization a connect applies, so the scan sees the lines the
        // session would (3.4.75, work 11).
        File(dir, "client_resolvers.txt").writeText(MasterDnsResolvers.ordered(resolversText))
        return File(dir, "client_config.toml").apply {
            writeText(buildConfigToml(context, config, key, startupMode = "resolvers", scanOverrides = scanOverrides))
        }
    }

    // ---- TOML helpers ----

    private val RESERVED_KEYS = setOf(
        "DOMAINS", "ENCRYPTION_KEY", "DATA_ENCRYPTION_METHOD",
        "PROTOCOL_TYPE", "LISTEN_IP", "LISTEN_PORT",
        "SOCKS5_AUTH", "SOCKS5_USER", "SOCKS5_PASS", "LOCAL_DNS_ENABLED",
        // 3.4.73: the identity block writes these two as well, and the engine
        // rejects a TOML that defines a key twice — so an old Advance line
        // naming them must be filtered out like the rest of the block.
        "LOCAL_DNS_IP", "LOCAL_DNS_PORT",
        "STARTUP_MODE",
        // 3.4.75: app-owned like the rest of the identity block — the engine
        // rejects a key defined twice, and a stale Advance line naming it would
        // otherwise point the cache at a directory nothing reads.
        "LOG_DIR",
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
}
