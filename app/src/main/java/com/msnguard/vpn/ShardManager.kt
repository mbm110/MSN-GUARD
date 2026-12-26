package com.msnguard.vpn

import android.content.Context
import com.msnguard.vpn.shard.toShardNode
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Owns the xray process and picks the node to connect through.
 *
 * ## Shape of a SHARD session
 *
 * ```
 *   TUN ─► tun2socks ─► libxray.so SOCKS 1824 ─► VLESS/ws/TLS ─► Cloudflare ─► exit
 *              └─ UDP + DNS ──► same listener (UDP ASSOCIATE)
 * ```
 *
 * Unlike Tor, no front proxy is needed. xray's SOCKS inbound implements UDP
 * ASSOCIATE properly — verified against the real binary on the live pool: the
 * associate was granted and DNS answered over it. That is what lets this
 * transport reuse the Psiphon-shaped path (tun2socks straight at a SOCKS port)
 * and inherit VPN mode, SOCKS mode, Share over LAN, split tunnelling and the kill
 * switch with no new plumbing.
 *
 * ## Why a process and not a library
 *
 * `libv2ray.aar` cannot ship next to `app/libs/psiphontunnel-2.0.39.aar`. Both
 * are gomobile builds: both carry `jni/<abi>/libgojni.so` and 12 identical
 * `go/Seq*` classes. Gradle would keep one and the other Go runtime would break.
 * Exec'ing the binary sidesteps the collision entirely, and it is the pattern
 * already proven in this app by `libtor.so`.
 *
 * That is also why `useLegacyPackaging = true` must stay set: without it AGP 8
 * leaves native libs compressed inside the APK and never writes them to
 * `nativeLibraryDir`, so there is no executable file on disk to launch.
 */
object ShardManager {

    /**
     * 3.5.51 piece two, fix 2 (item 5): the config a connect checks is the
     * config it launches.
     *
     * The config is built ONCE from the connect's own arguments (listen host,
     * port, log level and dial flags), the core is asked about that same text,
     * and that same text is what the connect launches.
     *
     * 3.5.60 item 4: the answer is a value of its own ([Checked]) — the core's
     * words come back to the caller that asked, so no caller reads a shared
     * field and two callers can never overwrite each other's reason.
     *
     * Reference PattNG EchOutbound.kt:72-111: the ECH outbound is judged inside
     * the whole final configuration, against every tag it carries.
     */
    sealed class Checked {
        /** The core loaded it; [text] is the config the connect launches. */
        class Built(val text: String) : Checked()

        /** The core refused it — or could not be asked; [reason] is the core's own words. */
        data class Refused(val reason: String) : Checked()

        /** The refusal's reason, or null when the config was accepted. */
        val problem: String? get() = (this as? Refused)?.reason
    }

    fun checkAndBuild(
        context: Context,
        node: ShardNode,
        listenHost: String,
        port: Int,
        logLevel: String,
        smartSplit: SmartSplit.FragmentProfile? = null,
        dialViaPort: Int? = null,
        reverseChain: Boolean = false,
        reverseUdp: Boolean = false,
        browserDnsTcp: Boolean = false,
        useCustomIp: Boolean = true,
        cancel: () -> Boolean = { stopRequestedDuringStart },
    ): Checked {
        val config = try {
            ShardConfigs.tunnelConfig(
                context, node, listenHost, port, logLevel, smartSplit = smartSplit,
                dialViaPort = dialViaPort, reverseChain = reverseChain, reverseUdp = reverseUdp,
                browserDnsTcp = browserDnsTcp, useCustomIp = useCustomIp,
            )
        } catch (e: Exception) {
            return Checked.Refused(e.message ?: e.javaClass.simpleName)
        }
        val why = try {
            ShardCoreCheck.configProblem(context, config, cancel)
        } catch (e: Exception) {
            "not checked: " + (e.message ?: e.javaClass.simpleName)
        }
        if (why != null) {
            // the core's own words, verbatim: the same reason on every path
            return Checked.Refused(why)
        }
        return Checked.Built(config)
    }


    private const val TAG = "ShardManager"

    /**
     * The live tunnel's SOCKS port.
     *
     * Chosen clear of every port already claimed in this app: 1819 core, 1820
     * chain, 1821 Tor front, 1822 Tor SOCKS, 1823 Tor DNS.
     */
    const val SOCKS_PORT = 1824

    /**
     * The port the live process is actually listening on.
     *
     * [SOCKS_PORT] in VPN mode, where [ShardSocksFront] dials it on a fixed number.
     * In SOCKS-proxy mode it is the user's chosen port instead, because there the
     * listener is what the user points other apps at — so everything that dials the
     * tunnel (the health probe, the rotation check) has to read this rather than the
     * constant.
     */
    @Volatile
    var listenPort: Int = SOCKS_PORT
        private set

    /** Per-probe deadline in ms for the live tunnel's health probe. */
    private const val PROBE_TIMEOUT_MS = 5_000

    private val running = AtomicBoolean(false)

    /**
     * Signals [start] to abandon the connect at its next checkpoint, without
     * needing the lock [start] holds.
     *
     * The user can hit Disconnect while the delay test is running, and the
     * disconnect path runs on the MAIN thread — waiting for [start]'s
     * synchronized block to finish would be an ANR for as long as the test runs.
     * stop() latches this flag and kills any live process lock-free; start() and
     * the tester check it between nodes and before every launch, then exit early.
     */
    @Volatile
    private var stopRequestedDuringStart = false

    @Volatile
    private var process: Process? = null

    @Volatile
    private var logThread: Thread? = null

    /** The node the live tunnel is using, for the UI and the log. */
    @Volatile
    var activeNode: ShardNode? = null
        private set

    /**
     * Healthy configs of the last real-delay test, fastest first, and the one
     * being connected now. A failure walks to the next entry without re-testing:
     * the set was measured moments ago and only the current entry is known bad.
     */
    private var healthyQueue: List<ShardNode> = emptyList()
    private var healthyDelays: List<Long> = emptyList()
    private var queueIndex: Int = 0

    /** Last error, so the service can report something specific. */
    @Volatile
    var lastError: String = ""
        private set

    /**
     * True when the last failed start must not be retried automatically.
     *
     * A subscription that could not be fetched fresh, a list with zero healthy
     * configs and a queue where every healthy config refused are terminal for
     * that press: the screen goes back to disconnected with the error, and the
     * next start happens only when the user taps the button again. No watchdog,
     * backoff or scheduled retry may re-run them.
     */
    @Volatile
    var lastFailureTerminal: Boolean = false
        private set

    val isRunning: Boolean
        get() = running.get() && process?.isAlive == true

    private fun binary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, "libxray.so")

    @Volatile
    private var coreVersionLogged = false

    /**
     * Print the core's real version once per process, straight from the binary
     * that is about to carry traffic — not the version a release note claims.
     */
    private fun logCoreVersion(context: Context) {
        if (coreVersionLogged) return
        coreVersionLogged = true
        try {
            val bin = binary(context)
            if (!bin.exists()) {
                ConnectionLog.record("$TAG core: binary missing at ${bin.absolutePath}")
                return
            }
            val p = ProcessBuilder(bin.absolutePath, "version").redirectErrorStream(true).start()
            val finished = p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)
            val text = p.inputStream.bufferedReader().use { r ->
                val sb = StringBuilder()
                while (sb.length < 300) {
                    val line = r.readLine() ?: break
                    sb.append(line).append('\n')
                }
                sb.toString()
            }
            if (!finished) p.destroy()
            val first = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() }
            ConnectionLog.record("$TAG core: ${first?.take(120) ?: "(no version output)"}")
        } catch (e: Exception) {
            ConnectionLog.record("$TAG core version unavailable: ${e.message}")
        }
    }

    /**
     * Launch xray with [configFile].
     *
     * `-c` takes the path; the binary needs no geoip.dat or geosite.dat, which was
     * verified by running it in a directory containing nothing but itself and the
     * config. That saves ~27 MB of assets we would otherwise have had to ship.
     */
    private fun launch(context: Context, configFile: File, tag: String): Boolean {
        val binary = binary(context)
        if (!binary.exists()) {
            lastError = "xray binary missing"
            ConnectionLog.record("$TAG binary missing at ${binary.absolutePath}")
            return false
        }
        val builder = ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
        builder.directory(configFile.parentFile)
        builder.redirectErrorStream(true)
        builder.environment()["HOME"] = context.filesDir.absolutePath
        // xray writes its asset lookups relative to this; pointing it at our own
        // private dir keeps it from probing /sdcard paths it cannot read.
        builder.environment()["XRAY_LOCATION_ASSET"] = configFile.parent

        val started = try {
            builder.start()
        } catch (e: Exception) {
            lastError = "could not start xray: ${e.message}"
            ConnectionLog.record("$TAG exec failed: ${e.message}")
            return false
        }
        process = started

        // Drained on a thread whatever the log level: a process whose stdout fills
        // the pipe buffer blocks in write() and stops forwarding traffic. That is
        // a silent stall, so the reader is not optional.
        //
        // Drained is not the same as recorded. Two classes of line are read and
        // thrown away rather than logged:
        //
        //  * xray's start-up deprecation warnings, which it emits before the log
        //    level applies — one per outbound, so 45 of them per race — and which
        //    say nothing about this session.
        //  * anything left over from the access log if a future config re-enables it.
        //
        // Verified against the real binary: with `access:"none"` the only remaining
        // repeat offenders are these warnings, and a field log showed 168 of them
        // from probe processes alone.
        logThread = Thread({
            try {
                BufferedReader(InputStreamReader(started.inputStream)).forEachLine { line ->
                    if (line.isNotBlank() && !isNoise(line)) ConnectionLog.record("$tag $line")
                }
            } catch (_: Exception) {
                // Process gone; nothing to report.
            }
        }, "shard-log").apply { isDaemon = true }.also { it.start() }

        return true
    }

    /**
     * xray output that is noise by construction.
     *
     * Matched on substrings rather than log level because the deprecation warnings
     * are emitted during config parsing, before `loglevel` takes effect — so no
     * setting suppresses them and they have to be dropped on this side.
     */
    private fun isNoise(line: String): Boolean =
        line.contains("is deprecated, not recommended") ||
            line.contains("deprecated, will be removed soon") ||
            line.contains("[in >> proxy]") ||
            line.contains("A unified platform for anti-censorship") ||
            line.contains("infra/conf/serial: Reading config")

    /** Kill the process without latching the cancel flag. For internal cleanup. */
    private fun killProcess() {
        running.set(false)
        activeNode = null
        process?.let { proc ->
            try {
                proc.destroy()
                if (!proc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
                    proc.destroyForcibly()
                }
            } catch (_: Exception) {
            }
        }
        process = null
        logThread = null
    }

    /**
     * Stop the tunnel and forget the session. The latch sequence is unchanged —
     * see the original doc above.
     */
    fun stop() {
        // Latch FIRST, lock-free: a start that is mid-race sees this at its next
        // checkpoint and unwinds itself. Blocking on a lock here is what froze
        // the UI for the whole race budget when a disconnect arrived during
        // Connecting — the main thread must never wait on start()'s monitor.
        stopRequestedDuringStart = true
        // CAPTURED now, not read inside the thread: a quick Disconnect → Connect
        // can start a NEW process before this thread runs, and reading the
        // field there would tear down the fresh session's process.
        val proc = process
        // destroy() is idempotent and non-blocking; a start that already passed
        // its checkpoints sees the process die in awaitListener() and unwinds.
        try {
            proc?.destroy()
        } catch (_: Exception) {
        }
        // Off the main thread: the waitFor() grace exists so the next connect
        // does not hit "address already in use", and that wait can take 3 s —
        // the main thread has better things to do than sit through it.
        Thread({
            try {
                if (proc != null && proc.isAlive &&
                    !proc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)
                ) {
                    proc.destroyForcibly()
                }
            } catch (_: Exception) {
            }
            // Null the field ONLY if it is still the process we killed: the
            // null must not race a fresh session that already launched.
            if (process === proc) {
                process = null
                logThread = null
                running.set(false)
                activeNode = null
            }
        }, "shard-stop").start()
    }

    /**
     * The port the tunnel is serving on — the address [ShardSocksFront] must be
     * pointed at. Every SHARD node runs on xray, so there is a single listener.
     */
    val liveSocksPort: Int
        get() = listenPort

    /** True when the local SOCKS port is accepting, i.e. the tunnel is usable. */
    private fun portAccepts(port: Int, timeoutMs: Int): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), timeoutMs)
            true
        }
    } catch (_: Exception) {
        false
    }

    /**
     * Unpack the trimmed geo databases next to the config, if they are not there.
     *
     * `XRAY_LOCATION_ASSET` is set to the config's own directory by [launch], and
     * xray resolves `geosite:`/`geoip:` against files in that directory only. On
     * Android there is no fallback: the desktop search path
     * (`/usr/local/share/xray`, `/usr/share/xray`, `/opt/share/xray`) does not
     * exist, so a missing file is not a warning but a hard startup failure —
     * `failed to check code X from geosite.dat > EOF` — and every Smart Split
     * config would die at launch.
     *
     * The pair shipped in `assets/` is trimmed to exactly the categories
     * [ShardConfigs] names: 6 KB and 37 KB instead of 11 MB and 17 MB. Re-run
     * `trim-geodata.py` whenever a rule gains a new `geosite:`/`geoip:` tag,
     * because a tag that is not in the file is that same hard failure.
     *
     * Version-stamped like [TorManager]'s geoip unpack, so an upgrade that ships a
     * different trim replaces the old files instead of silently keeping them.
     *
     * @return true when both files are present and non-empty.
     */
    internal fun ensureGeoAssets(
        context: Context,
        dir: File,
        open: (String) -> java.io.InputStream = { name -> context.assets.open(name) },
    ): Boolean {
        val geosite = File(dir, "geosite.dat")
        val geoip = File(dir, "geoip.dat")
        val stamp = File(dir, "geo-version")
        val version = runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionCode.toString()
        }.getOrDefault("0")
        val current = runCatching { stamp.readText().trim() }.getOrDefault("")
        if (current == version && geosite.length() > 0 && geoip.length() > 0) return true

        for ((asset, target) in listOf("geosite.dat" to geosite, "geoip.dat" to geoip)) {
            // 3.5.60 item 6: the database is unpacked beside its target and renamed
            // over it — the reference replaces it the same way, download to a temp
            // file then renameTo (PattNG UserAssetViewModel.kt:293-299) — so a
            // failed or killed unpack leaves the database already on disk whole.
            val temp = File(dir, "$asset.tmp")
            val copied = runCatching {
                open(asset).use { input ->
                    temp.outputStream().use { output -> input.copyTo(output) }
                }
                if (!temp.renameTo(target)) throw java.io.IOException("could not replace $asset")
            }
            if (copied.isFailure) {
                temp.delete()
                ConnectionLog.record(
                    "$TAG could not unpack $asset: ${copied.exceptionOrNull()?.message}"
                )
                return false
            }
        }
        runCatching { stamp.writeText(version) }
        return geosite.length() > 0 && geoip.length() > 0
    }

    /**
     * Bring the SHARD tunnel up. Blocking; call from the service's worker thread.
     *
     * Two phases, both needed: race a slice of the pool to find a node that works
     * right now, then relaunch with only that node so the live process holds one
     * outbound instead of all of them.
     *
     * ## Why no protect() call
     *
     * xray is a child process, so its sockets cannot be handed to
     * `VpnService.protect()` — that call takes a file descriptor from this process.
     * It does not need to be: a child inherits our UID, and
     * `applySplitTunneling()` calls `addDisallowedApplication(packageName)` in
     * every mode, which excludes the whole UID from the TUN. So xray's connection
     * to the node leaves over the carrier link and there is no routing loop. This
     * is exactly how the Tor process already works in this app.
     *
     * @param verboseLog raises the tunnel process's log level for troubleshooting.
     * @return true when the local SOCKS port is up and carrying traffic.
     *
     * ## Smart Split: why the profile is decided by relaunching, not by asking
     *
     * The fragmenter's `delays` array lives in the outbound, so a profile is a
     * property of a running config, not something switchable at runtime. Measuring
     * it therefore means: write config A, bring it up, put one real HTTPS request
     * through it, and if that fails write config B and do it again. Verified against
     * the real binary — both configs parse, bind and route identically apart from
     * the delays.
     *
     * The cost is bounded and paid once per network: [SmartSplit.cachedProfile]
     * short-circuits every later connect, so the second launch only ever happens on
     * a carrier the app has not yet measured.
     *
     * If neither profile carries a blocked SNI, fragmentation does not defeat this
     * DPI, and the fallback is the historical node-only config. Enabling the split
     * regardless would send every non-sanctioned site down a direct path the censor
     * closes — a working tunnel turned into a broken one by an optimisation.
     */
    /**
     * How many Shard starts are in progress: the pool walk ([start]), the pinned
     * path ([startPinned]) and the node rotation ([rotate]).
     *
     * 3.5.57 item 3: counted, not a boolean — rotate() calls start(), and the
     * inner finally must not clear the outer one. [cancelTest] asks this so a
     * method switch reaches every path, not only the pool walk.
     */
    private val testing = AtomicInteger(0)
    val isTesting: Boolean get() = testing.get() > 0

    /** Runs [block] with the manager marked as starting; counted, see [testing]. */
    private inline fun <T> duringStart(block: () -> T): T {
        testing.incrementAndGet()
        try {
            return block()
        } finally {
            testing.decrementAndGet()
        }
    }

    /**
     * Cancel a running Shard test/connect without touching any other transport.
     *
     * Used when the user picks another method mid-test: the walk stops at its
     * next checkpoint, the probe process is killed as the tester unwinds, and
     * the other method's connect is left alone. 3.5.57 item 3: the pinned path
     * and the node rotation mark the manager too, so they stop here as well.
     */
    fun cancelTest(reason: String = "method switch") {
        if (testing.get() <= 0) return
        stopRequestedDuringStart = true
        ConnectionLog.record("$TAG Shard test cancelled ($reason)")
    }

    @Synchronized
    fun start(
        context: Context,
        verboseLog: Boolean = false,
        port: Int = SOCKS_PORT,
        onProgress: ((Int, Int) -> Unit)? = null,
        onDetail: ((String) -> Unit)? = null,
    ): Boolean = duringStart {
        startLocked(context, verboseLog, port, onProgress, onDetail)
    }

    private fun startLocked(
        context: Context,
        verboseLog: Boolean = false,
        port: Int = SOCKS_PORT,
        onProgress: ((Int, Int) -> Unit)? = null,
        onDetail: ((String) -> Unit)? = null,
    ): Boolean {
        // A stop may have latched while this start waited for the lock; it was
        // aimed at the previous session, not this fresh connect.
        stopRequestedDuringStart = false
        lastError = ""
        lastFailureTerminal = false
        listenPort = port
        logCoreVersion(context)

        // 1) A fresh publisher response is mandatory for every new connect.
        // The queue is session-only, never a fallback for a failed download.
        healthyQueue = emptyList()
        healthyDelays = emptyList()
        queueIndex = 0
        killProcess()
        try { onDetail?.invoke(Strings.t("Updating SHARD subscription…")) } catch (_: Exception) {}
        val refresh = ShardSubscription.refreshForConnect(context)
        if (stopRequestedDuringStart) {
            lastError = "connect cancelled"
            return false
        }
        if (!refresh.ok) {
            lastError = "subscription update failed: ${refresh.reason}"
            lastFailureTerminal = true
            ConnectionLog.record("$TAG $lastError — connection stopped; no previous list, no automatic retry")
            try { onDetail?.invoke(lastError) } catch (_: Exception) {}
            return false
        }
        ConnectionLog.record(
            "$TAG subscription updated — ${refresh.count} configs · ${refresh.rawLines} raw lines · ${refresh.source}"
        )
        val pool = refresh.nodes
        val counts = refresh.counts
        ConnectionLog.record(
            "$TAG pool: ${pool.size} configs read" +
                (counts?.let { " (raw ${it.rawLines}, headers ${it.headers}, exact duplicates ${it.exactDuplicates}, invalid ${it.invalid})" } ?: "")
        )
        // A parameter the pinned core cannot carry is named once per node here,
        // not dropped in silence.
        pool.forEach { node ->
            node.unsupported.forEach { note ->
                ConnectionLog.record("$TAG ${LogRedactor.nodeTag(node.key)} unsupported: $note")
            }
        }

        // 2) Real delay test of every config — the reference's one request
        // (gstatic generate_204, 12 s, 2 attempts, concurrency 16) and nothing
        // else; no TCP phase and no web gate.
        ConnectionLog.record(
            "$TAG real delay test: url ${ShardRealDelayTester.DELAY_TEST_URL} · budget ${ShardRealDelayTester.TIMEOUT_MS} ms" +
                " · attempts ${ShardRealDelayTester.ATTEMPTS} · concurrency ${ShardRealDelayTester.CONCURRENCY}" +
                " · configs ${pool.size}"
        )
        val total = pool.size
        var lastPct = -1
        var fastestSoFar = ShardRealDelayTester.UNTESTED
        var healthySoFar = 0
        val results = ShardRealDelayTester.measureAll(
            context,
            pool,
            concurrency = ShardRealDelayTester.CONCURRENCY,
            cancelFlag = { stopRequestedDuringStart },
            onProgress = { done, tot ->
                val pct = 10 + (done * 55) / tot.coerceAtLeast(1)
                if (pct != lastPct) {
                    lastPct = pct
                    try { onProgress?.invoke(pct, 100) } catch (_: Exception) {}
                }
                val fastest = if (fastestSoFar >= 0) "${fastestSoFar} ms" else "—"
                try {
                    onDetail?.invoke(
                        Strings.tf("Testing %s of %s configs… healthy %s · fastest %s", done, tot, healthySoFar, fastest)
                    )
                } catch (_: Exception) {}
            },
            onResult = { r ->
                if (r.ok) {
                    healthySoFar++
                    if (fastestSoFar < 0 || r.delayMs < fastestSoFar) fastestSoFar = r.delayMs
                    ConnectionLog.record(
                        "$TAG healthy ${LogRedactor.nodeTag(r.node.key)}: ${r.delayMs} ms · ip=${addressFamily(r.node)} · ${r.reason}"
                    )
                } else {
                    ConnectionLog.record("$TAG unhealthy ${LogRedactor.nodeTag(r.node.key)}: ${r.reason}")
                }
            },
        )
        if (stopRequestedDuringStart) {
            lastError = "connect cancelled"
            ConnectionLog.record("$TAG connect cancelled during the delay test")
            return false
        }

        // 3) Healthy configs, fastest first; a tie keeps the list order so the
        // pick does not change between two connects with the same numbers.
        val ordered = results.withIndex()
            .filter { it.value.ok }
            .sortedWith(compareBy({ it.value.delayMs }, { it.index }))
            .map { it.value }
        ConnectionLog.record(
            "$TAG test done: ${ordered.size}/$total healthy · ${total - ordered.size} unhealthy" +
                (ordered.firstOrNull()?.let { " · fastest ${it.delayMs} ms ${LogRedactor.nodeTag(it.node.key)}" } ?: " · fastest —")
        )
        if (ordered.isEmpty()) {
            lastError = "no healthy config in the list"
            lastFailureTerminal = true
            ConnectionLog.record("$TAG no healthy config among $total — connection stopped, no automatic retry")
            return false
        }

        healthyQueue = ordered.map { it.node }
        healthyDelays = ordered.map { it.delayMs }
        queueIndex = 0
        try { onProgress?.invoke(70, 100) } catch (_: Exception) {}
        return connectFromQueue(context, verboseLog, port, onDetail)
    }

    /**
     * Bring the tunnel up on ONE pinned node, without the subscription refresh
     * and without the delay test.
     *
     * This is the path a config imported into the DNS page takes: the user
     * already chose it, so there is nothing to race and nothing to re-download.
     * It uses exactly the same config builder, launch and listener contract as
     * the pool path ([connectOne]) — only steps 1 and 2 of [startLocked] are
     * skipped — so the core sees the same outbound it would see from a pool.
     */
    @Synchronized
    fun startPinned(
        context: Context,
        node: ShardNode,
        verboseLog: Boolean = false,
        port: Int = SOCKS_PORT,
        onDetail: ((String) -> Unit)? = null,
    ): Boolean = duringStart {
        stopRequestedDuringStart = false
        lastError = ""
        lastFailureTerminal = false
        listenPort = port
        logCoreVersion(context)
        healthyQueue = emptyList()
        healthyDelays = emptyList()
        queueIndex = 0
        killProcess()
        try { onDetail?.invoke(Strings.t("Starting device routing…")) } catch (_: Exception) {}

        // A parameter the pinned core cannot carry is named once here, not
        // dropped in silence (same wording as the pool path).
        node.unsupported.forEach { note ->
            ConnectionLog.record("$TAG ${LogRedactor.nodeTag(node.key)} unsupported: $note")
        }

        val listenHost = if (CoreConfig.lanSharingEnabled(context)) "0.0.0.0" else "127.0.0.1"
        val logLevel = if (verboseLog) "info" else "warning"
        // 3.5.48: the pinned path (imported V2 configs included) gets the same
        // core check the other paths run. A helper the core refuses is refused
        // here with the core's own reason, instead of surfacing as a listener
        // that never came up.
        // fix 2, item 5: one build — the config the core checked is the config
        // launched; a pinned config's address is the user's (no custom IP)
        val checked = checkAndBuild(
            context, node, listenHost, port, logLevel, browserDnsTcp = true, useCustomIp = false,
        )
        if (checked !is Checked.Built) {
            lastError = checked.problem.orEmpty()
            ConnectionLog.record("$TAG ${LogRedactor.nodeTag(node.key)} config refused: $lastError")
            return false
        }
        val config = checked.text
        val configFile = ShardConfigs.writeConfig(context, "pinned.json", config)
        if (stopRequestedDuringStart) {
            lastError = "connect cancelled"
            return false
        }
        if (!launch(context, configFile, TAG)) {
            lastError = "xray could not be started"
            return false
        }
        if (awaitListener(port)) {
            // 3.5.50 item 3: a cancel that landed while the listener was coming
            // up ends the start here instead of leaving a live core behind.
            if (stopRequestedDuringStart) {
                killProcess()
                lastError = "connect cancelled"
                return false
            }
            running.set(true)
            activeNode = node
            logLanSharing(context, listenHost, port)
            ConnectionLog.record("$TAG up on $port via ${LogRedactor.nodeTag(node.key)} · pinned config")
            return true
        }
        // 3.5.57 item 3: a cancel that ended the listener wait is named as one,
        // and the core launched for this attempt is ended here, not left alive.
        if (stopRequestedDuringStart) {
            killProcess()
            lastError = "connect cancelled"
            ConnectionLog.record("$TAG connect cancelled while the pinned listener was coming up")
            return false
        }
        lastError = "tunnel listener never came up"
        ConnectionLog.record("$TAG tunnel port $port never opened (pinned config)")
        killProcess()
        return false
    }

    /**
     * Walk [healthyQueue] from [queueIndex]: connect to the fastest still-untried
     * healthy config, and when it fails fall to the next one without re-testing
     * anything. Only a cancel or a spent queue ends the walk.
     */
    private fun connectFromQueue(
        context: Context,
        verboseLog: Boolean,
        port: Int,
        onDetail: ((String) -> Unit)? = null,
    ): Boolean {
        while (queueIndex < healthyQueue.size) {
            if (stopRequestedDuringStart) {
                lastError = "connect cancelled"
                ConnectionLog.record("$TAG connect cancelled between healthy configs")
                return false
            }
            val node = healthyQueue[queueIndex]
            val measured = healthyDelays.getOrElse(queueIndex) { -1L }
            try {
                onDetail?.invoke(
                    Strings.tf("Connecting to healthy config %s of %s…", queueIndex + 1, healthyQueue.size)
                )
            } catch (_: Exception) {}
            ConnectionLog.record(
                "$TAG connecting to ${LogRedactor.nodeTag(node.key)} (${queueIndex + 1}/${healthyQueue.size}, measured ${measured} ms)"
            )
            // 3.5.48: one node whose config cannot be built (a refused helper,
            // a duplicate helper tag) must not stop the walk to the next
            // healthy node.
            val connected = try {
                connectOne(context, node, verboseLog, port)
            } catch (e: Exception) {
                lastError = e.message ?: e.javaClass.simpleName
                false
            }
            if (connected) {
                if (stopRequestedDuringStart) {
                    killProcess()
                    lastError = "connect cancelled"
                    return false
                }
                ConnectionLog.record(
                    "$TAG up on $port via ${LogRedactor.nodeTag(node.key)}" +
                        " (healthy ${queueIndex + 1}/${healthyQueue.size}, measured $measured ms, ip=${addressFamily(node)})"
                )
                return true
            }
            // 3.5.57 item 3: a cancel that ended this node's connect is not a
            // failed node — the walk ends here, named as a cancel, instead of
            // counting the last healthy config as tried and going terminal.
            if (stopRequestedDuringStart) {
                lastError = "connect cancelled"
                ConnectionLog.record(
                    "$TAG connect cancelled after ${LogRedactor.nodeTag(node.key)} — not counted as a failure"
                )
                return false
            }
            ConnectionLog.record(
                "$TAG ${LogRedactor.nodeTag(node.key)} could not connect (${lastError.ifBlank { "unknown" }}) — next healthy config"
            )
            queueIndex++
        }
        lastError = "no healthy config could be connected"
        lastFailureTerminal = true
        ConnectionLog.record(
            "$TAG every healthy config failed (${healthyQueue.size} tried) — connection stopped, no automatic retry"
        )
        return false
    }

    /** Address family of the node the config dials: the ip= value in every log line. */
    private fun addressFamily(node: ShardNode): String = when {
        node.address.contains(':') -> "IPv6"
        com.msnguard.vpn.shard.ShardUtils.isPureIpAddress(node.address) -> "IPv4"
        else -> "domain"
    }

    /**
     * Bring the tunnel up on one node: Smart Split when it is on and works,
     * otherwise the node-only config. Leaves the process running and
     * [running]/[activeNode] set only on success.
     */
    private fun connectOne(
        context: Context,
        node: ShardNode,
        verboseLog: Boolean,
        port: Int,
    ): Boolean {
        val listenHost = if (CoreConfig.lanSharingEnabled(context)) "0.0.0.0" else "127.0.0.1"
        val logLevel = if (verboseLog) "info" else "warning"

        if (startSmartSplit(context, node, listenHost, port, logLevel)) {
            running.set(true)
            activeNode = node
            return true
        }
        if (stopRequestedDuringStart) {
            lastError = "connect cancelled"
            return false
        }
        // 3.5.50 item 4: the queue path asks the same question the pinned path
        // and the probe batch ask — the core over the node's ECH helper — so a
        // helper the core refuses is refused here too, with the same reason,
        // instead of failing later inside the launched tunnel.
        // 3.5.51 piece-two fix item 4: the same config the connect loads below,
        // and the helper answer already carries its own "echOutbound:" prefix.
        // fix 2, item 5: one build — the config the core checked (the whole
        // final configuration) is the config launched
        val checked = checkAndBuild(context, node, listenHost, port, logLevel, browserDnsTcp = true)
        if (checked !is Checked.Built) {
            lastError = checked.problem.orEmpty()
            return false
        }
        val config = checked.text
        val configFile = ShardConfigs.writeConfig(context, "tunnel.json", config)
        if (stopRequestedDuringStart) {
            lastError = "connect cancelled"
            return false
        }
        if (!launch(context, configFile, TAG)) {
            lastError = "xray could not be started"
            return false
        }
        if (awaitListener(port)) {
            running.set(true)
            activeNode = node
            logLanSharing(context, listenHost, port)
            return true
        }
        // 3.5.57 item 3: a cancel that ended the listener wait names itself and
        // ends the core of this attempt, as the pinned path does.
        if (stopRequestedDuringStart) {
            killProcess()
            lastError = "connect cancelled"
            ConnectionLog.record("$TAG connect cancelled while the listener was coming up")
            return false
        }
        lastError = "tunnel listener never came up"
        ConnectionLog.record("$TAG tunnel port $port never opened")
        killProcess()
        return false
    }

    /**
     * Try to bring the tunnel up with Smart Split. True when it is up and split.
     *
     * The candidate ladder is the mirror's order — the publisher's own fallback
     * order (fragA before fragB, and however many more the mirror carries).
     * Each candidate gets its own probe budget ([SmartSplit.FragmentProfile.probeBudgetMs],
     * derived from its masks), the same launch/listener/probe sequence, and the
     * same failure contract: one candidate that cannot carry a blocked SNI hands
     * the baton to the next, and only when every profile failed does the session
     * fall back to the node-only config — which is what the user had before
     * this feature existed.
     *
     * A cached measurement skips the loop and is trusted without re-probing —
     * that is the point of caching it.
     */
    private fun startSmartSplit(
        context: Context,
        winner: ShardNode,
        listenHost: String,
        port: Int,
        logLevel: String,
    ): Boolean {
        if (!SmartSplit.enabled(context)) return false
        if (SmartSplit.measuredUnavailable(context)) {
            ConnectionLog.record("$TAG Smart Split not effective on this network; node-only")
            return false
        }
        // The geo databases must be on disk before the first split config is
        // launched: without them xray dies at startup on the first `geosite:` rule.
        val configDir = File(context.filesDir, "shard").apply { mkdirs() }
        if (!ensureGeoAssets(context, configDir)) {
            ConnectionLog.record("$TAG Smart Split skipped: geo assets unavailable")
            return false
        }

        val cached = SmartSplit.cachedProfile(context)
        val candidates = if (cached != null) {
            listOf(cached)
        } else {
            SmartSplitSub.profiles(context)
        }
        if (candidates.isEmpty()) {
            // No profiles at all — not even the seed. Smart Split cannot run;
            // the node-only config is the honest fallback, not a silent skip.
            ConnectionLog.record("$TAG Smart Split: no fragment profiles available; node-only")
            return false
        }
        for (profile in candidates) {
            if (stopRequestedDuringStart) {
                ConnectionLog.record("$TAG connect cancelled during Smart Split")
                return false
            }
            ConnectionLog.record("$TAG Smart Split: tuning, ${profile.attempt}")
            // fix 2, item 5: the candidate's own config, built once; the core is
            // asked about that same text. A refusal — definite, or a check that
            // could not finish — drops the candidate, with the reason in
            // lastError as well as in the log.
            val checked = checkAndBuild(
                context, winner, listenHost, port, logLevel,
                smartSplit = profile, browserDnsTcp = true, useCustomIp = false,
            )
            if (checked !is Checked.Built) {
                lastError = "Smart Split ${profile.attempt}: ${checked.problem.orEmpty()}"
                ConnectionLog.record("$TAG Smart Split: ${profile.attempt}: $lastError")
                continue
            }
            val splitConfig = checked.text
            val splitFile = ShardConfigs.writeConfig(context, "tunnel.json", splitConfig)
            if (!launch(context, splitFile, TAG)) continue
            if (!awaitListener(port)) {
                killProcess()
                continue
            }
            // The measurement: a real fragmented TLS handshake to a host the censor
            // inspects. Not a latency ping — see [SmartSplit] for why a port-80 or
            // whitelisted-host probe returns a confident wrong answer.
            val ok = cached != null ||
                SmartSplit.probeThroughSocks(port, profile.probeBudgetMs)
            if (ok) {
                if (cached == null) SmartSplit.remember(context, profile)
                running.set(true)
                activeNode = winner
                ConnectionLog.record("$TAG up on $port via ${LogRedactor.nodeTag(winner.key)} · Smart Split active")
                logLanSharing(context, listenHost, port)
                return true
            }
            ConnectionLog.record("$TAG Smart Split: ${profile.attempt} did not carry a blocked site")
            killProcess()
        }
        // No profile worked: remembered, so the next connect on this network
        // does not pay every probe budget again.
        SmartSplit.recordNoProfile(context)
        ConnectionLog.record("$TAG Smart Split unavailable here; using node for everything")
        return false
    }

    /**
     * Block until [port] accepts, the process dies, or 6 s pass.
     *
     * Extracted because Smart Split launches the same process up to three times and
     * every one of them needs the same wait. Returns false rather than throwing, so
     * a caller can simply try the next candidate.
     */
    private fun awaitListener(port: Int): Boolean {
        val deadline = System.currentTimeMillis() + 6000
        while (System.currentTimeMillis() < deadline) {
            // 3.5.57 item 3: a method switch ends the wait now, not after 6 s.
            if (stopRequestedDuringStart) return false
            if (portAccepts(port, 400)) return true
            if (process?.isAlive != true) return false
            Thread.sleep(120)
        }
        return false
    }

    private fun logLanSharing(context: Context, listenHost: String, port: Int) {
        if (listenHost == "127.0.0.1") return
        ConnectionLog.record(
            "$TAG LAN sharing on: SOCKS $port and " +
                "HTTP ${CoreConfig.HTTP_PROXY_PORT} are reachable from the local network"
        )
    }

    /**
     * Switch to another node without tearing the VPN down.
     *
     * Called by the service's watchdog when the current node stops answering. The
     * TUN interface, tun2socks and the SOCKS port all stay exactly as they are —
     * only the process behind the port is replaced — so the user sees a stall of a
     * second or two rather than a disconnect. This is the "test after connecting,
     * not only before" behaviour: a race winner can die 30 seconds later when its
     * owner rotates the UUID, and that must not end the session.
     *
     * @return true when a different node is now serving the port.
     */
    @Synchronized
    fun rotate(context: Context, verboseLog: Boolean = false): Boolean = duringStart {
        val previous = activeNode
        val port = listenPort
        previous?.let { ShardHealth.recordFailure(context, it) }
        ConnectionLog.record("$TAG rotating away from ${previous?.let { LogRedactor.nodeTag(it.key) } ?: "unknown"}")
        // The node that just failed is the current queue entry; the next healthy
        // config from the same measurement is tried without testing the whole
        // list again. Only when the queue is spent does a fresh start() run.
        if (healthyQueue.isNotEmpty() && queueIndex + 1 < healthyQueue.size) {
            queueIndex++
            ConnectionLog.record(
                "$TAG rotating to next healthy config (${queueIndex + 1}/${healthyQueue.size})" +
                    " · remaining healthy ${healthyQueue.size - queueIndex}"
            )
            stopRequestedDuringStart = false
            killProcess()
            return connectFromQueue(context, verboseLog, port)
        }
        ConnectionLog.record("$TAG healthy list spent (${healthyQueue.size} configs) — testing afresh")
        return start(context, verboseLog, port)
    }

    /**
     * 3.5.57 item 4: makes [port] free for the WARP fast path's winner.
     *
     * The core this manager still holds is ended first — destroy, wait, then
     * destroyForcibly — and the port is then checked by binding it, the same
     * question the reference asks before a session's core starts
     * (PattNG AetherCoreManager.isFree / checkSessionPorts): a listener the
     * previous session left behind would answer for the new process, and the
     * new one would fail to bind behind it. True when the port is free; every
     * failure is logged with its own words, none is swallowed.
     */
    fun prepareWinnerPort(port: Int): Boolean {
        val held = process
        if (held != null) {
            try {
                held.destroy()
                if (held.isAlive && !held.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
                    held.destroyForcibly()
                    held.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)
                }
                if (held.isAlive) {
                    ConnectionLog.record("$TAG previous core still alive after the winner handoff kill — port $port may stay held")
                }
            } catch (e: Exception) {
                ConnectionLog.record("$TAG ending the previous core for the winner handoff failed: ${e.javaClass.simpleName}: ${e.message}")
            }
            if (process === held) process = null
            logThread = null
            running.set(false)
            activeNode = null
        }
        val deadline = System.currentTimeMillis() + 3000
        while (System.currentTimeMillis() < deadline) {
            if (portFree(port)) return true
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        return portFree(port)
    }

    /** True when [port] can be bound on loopback now — a listener makes this false. */
    private fun portFree(port: Int): Boolean = try {
        java.net.ServerSocket().use { s ->
            s.reuseAddress = true
            s.bind(java.net.InetSocketAddress("127.0.0.1", port))
        }
        true
    } catch (_: java.io.IOException) {
        false
    }

    /**
     * 3.5.57 item 4: hands the WARP fast path's winning process to this manager
     * so stop(), isRunning and rotate treat it as a launched core. The process
     * held before is ended first (its port must not stay occupied behind the
     * handoff). Null on success; otherwise the reason — the caller logs it and
     * ends the new process; nothing is swallowed here.
     */
    fun adoptWinner(proc: Process, node: ShardNode): String? {
        val old = process
        if (old != null && old !== proc) {
            try {
                old.destroy()
                if (old.isAlive && !old.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
                    old.destroyForcibly()
                    old.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)
                }
            } catch (e: Exception) {
                return "ending the previous core failed: ${e.javaClass.simpleName}: ${e.message}"
            }
            if (old.isAlive) return "the previous core did not end"
        }
        return try {
            process = proc
            logThread = null
            listenPort = SOCKS_PORT
            activeNode = node
            running.set(true)
            null
        } catch (e: Exception) {
            "${e.javaClass.simpleName}: ${e.message}"
        }
    }

    /**
     * Is the live tunnel still carrying traffic?
     *
     * Checked through the real SOCKS port with a real request, because a process
     * that is alive and a port that accepts prove nothing about whether the node
     * on the far side still works.
     */
    fun isHealthy(): Boolean {
        if (!isRunning) return false
        val result = ShardProbe.checkDetailed(listenPort, PROBE_TIMEOUT_MS)
        if (!result.first) {
            ConnectionLog.record("$TAG live probe failed (${result.second})")
        }
        return result.first
    }

}
