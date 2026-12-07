package com.msnguard.vpn

import android.content.Context
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.61: the one resolver scan, used by the editor's Scan button and by the
 * background refresh that keeps the Fast-start cache honest.
 *
 * The probe is the engine's own, not a Kotlin re-implementation: the same
 * binary that carries the tunnel runs with `--scan-only`, on the same TOML
 * [MasterDnsEngine.buildConfigToml] writes for a session, over the same resolver
 * lines. That is the only way a verdict here can be guaranteed to mean what a
 * connect's own MTU scan means — the parallelism (50), timeout (1.5 s) and
 * retries (3) come from the tuning base, so they can never drift apart.
 *
 * Why not a UDP DNS query: a resolver that answers port 53 can still fail the
 * tunnel's session init, and "healthy" would then be a lie. The engine's scan
 * ends in a real session-init exchange, which is the verdict this app uses.
 *
 * Output contract, verified in iampedii/StormDNS @74385bc
 * (internal/client/scan.go):
 *
 *   WD_SCAN event=valid resolver=<ip:port>
 *   WD_SCAN event=rejected resolver=<ip:port>
 *   WD_SCAN event=complete total=<n> valid=<n> rejected=<n>
 *
 * and, per accepted resolver, the engine writes its own cache line:
 *
 *   <RFC3339> <ip:port> <domain> UP=<n> DOWN=<n>
 *
 * under <config dir>/logs/resolver_cache_*.log. The refresh path moves that
 * file into the live config's logs directory, so the next Fast connect boots
 * from MTUs the engine measured — never from numbers this app invented.
 */
object EngineScanner {

    /** A parsed engine scan line. [OTHER] is every line that is not WD_SCAN. */
    internal data class ScanLine(
        val kind: Kind,
        val resolver: String = "",
        val total: Int = -1,
        val valid: Int = -1,
        val rejected: Int = -1,
    ) {
        enum class Kind { VALID, REJECTED, COMPLETE, OTHER }
    }

    data class Progress(val processed: Int, val total: Int, val healthy: Int)

    data class Outcome(
        /** Resolvers the engine called valid, in the order the engine named them. */
        val healthy: List<String>,
        val total: Int,
        /**
         * True only when the engine reached its own `complete` line and the
         * scan was not cancelled. False for every other ending; [healthy] then
         * still holds what the scan had found until that moment.
         */
        val completed: Boolean,
        /** The engine's own cache file from this run, if it wrote one. */
        val cacheLog: File?,
        /** Why the scan ended. [StopReason.COMPLETE] when [completed] is true. */
        val stopReason: StopReason,
        /**
         * Resolvers the engine has passed a verdict on (valid or rejected), in
         * its own spelling (`ip:port`). Everything in the scanned list that is
         * not here was never reached, which is what a Resume continues from.
         */
        val scanned: List<String>,
    )

    /** The default name a scan logs under; the refresh passes its own. */
    const val DEFAULT_LOG_LABEL = "Resolver scan"

    /** The refresh logs under this name, so its lines are told from the button's. */
    const val REFRESH_LOG_LABEL = "Resolver cache refresh"

    /** A scan logs its progress once per this many verdicts, never per line. */
    internal const val PROGRESS_LOG_EVERY = 500

    /** How long the engine may go silent before the scan is treated as stuck. */
    private const val STALL_TIMEOUT_MS = 90_000L

    /**
     * Why a scan ended the way it did. The log and the status line both name
     * it, so a scan that stopped is never a mystery in a forwarded log.
     */
    enum class StopReason {
        /** Ran to the engine's own `complete` line. */
        COMPLETE,
        /** The engine said nothing for [STALL_TIMEOUT_MS] after its last line. */
        STALLED,
        /** The caller's [scan] `cancelled` flag went up: Stop, or the page closed. */
        CANCELLED,
        /** The engine exited without the `complete` line. */
        ENGINE_EXITED,
        /** No engine binary, or the scan tree could not be written. */
        NOT_STARTED,
    }

    /** Strips the colour markup the engine wraps around human lines. */
    private val ANSI = Regex("\\u001B\\[[;\\d]*m")

    /**
     * Parses one engine output line. Kept pure and internal so the contract can
     * be pinned by a unit test instead of by reading a device log.
     */
    internal fun parseLine(raw: String): ScanLine {
        val line = raw.replace(ANSI, "").trim()
        val at = line.indexOf("WD_SCAN ")
        if (at < 0) return ScanLine(ScanLine.Kind.OTHER)
        val fields = line.substring(at + "WD_SCAN ".length)
            .split(' ')
            .mapNotNull { token ->
                val eq = token.indexOf('=')
                if (eq <= 0) null else token.substring(0, eq) to token.substring(eq + 1)
            }
            .toMap()
        return when (fields["event"]) {
            "valid" -> ScanLine(ScanLine.Kind.VALID, resolver = fields["resolver"].orEmpty())
            "rejected" -> ScanLine(ScanLine.Kind.REJECTED, resolver = fields["resolver"].orEmpty())
            "complete" -> ScanLine(
                ScanLine.Kind.COMPLETE,
                total = fields["total"]?.toIntOrNull() ?: -1,
                valid = fields["valid"]?.toIntOrNull() ?: -1,
                rejected = fields["rejected"]?.toIntOrNull() ?: -1,
            )
            else -> ScanLine(ScanLine.Kind.OTHER)
        }
    }

    /** How many resolver lines [text] actually carries — the scan's own total. */
    internal fun resolverCount(text: String): Int = text.lineSequence().count { line ->
        val t = line.trim()
        t.isNotEmpty() && !t.startsWith("#")
    }

    /**
     * Runs one scan-only pass over [resolversText] and returns what the engine
     * found. Blocking: call from a background thread. [cancelled] is polled
     * between lines and kills the child promptly.
     *
     * The stall budget is [STALL_TIMEOUT_MS] of *silence*, measured from the
     * engine's last line — any line, not only a `WD_SCAN` one. A scan that
     * keeps producing output may therefore run for as long as it takes; a
     * 7,629-resolver list legitimately runs for many minutes. (Before 3.4.63
     * the deadline was computed once, before the loop, so every scan longer
     * than 90 s was killed at the first quiet poll past that mark, with the
     * engine still working. The stall guard itself is unchanged: an engine
     * that goes silent is still killed 90 s after its last line.)
     *
     * Every scan writes its start, its progress every [PROGRESS_LOG_EVERY]
     * verdicts, and the exact reason it ended to [ConnectionLog], under
     * [logLabel] — so a forwarded log says which scan spoke and why it stopped.
     *
     * A run that stalls, is cancelled, or ends without the complete line
     * returns `completed = false`; the caller must then keep whatever cache it
     * already had. [Outcome.healthy] and [Outcome.scanned] still hold what the
     * scan had found and reached until that moment.
     *
     * [scanOverrides] (3.4.64) is written into the scan's TOML and nowhere
     * else — see [MasterDnsEngine.buildConfigToml]. The editor's scan button
     * passes the Workers value and the scan's verdict thresholds
     * ([ResolverScanTuning]); the background cache refresh passes nothing and
     * measures the way a connect does, because its result becomes a connect's
     * resolver cache.
     */
    fun scan(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        resolversText: String,
        workDir: File,
        onProgress: (Progress) -> Unit = {},
        cancelled: () -> Boolean = { false },
        logLabel: String = DEFAULT_LOG_LABEL,
        scanOverrides: Map<String, String> = emptyMap(),
    ): Outcome {
        val total = resolverCount(resolversText)
        val healthy = LinkedHashSet<String>()
        val scanned = LinkedHashSet<String>()
        val binary = MasterDnsEngine.binaryFor(context, config.engine)
        fun notStarted(reason: String): Outcome {
            ConnectionLog.record("$logLabel: not started — $reason")
            return Outcome(emptyList(), total, completed = false, cacheLog = null, StopReason.NOT_STARTED, emptyList())
        }
        if (!binary.isFile || !binary.canExecute()) {
            return notStarted("the engine binary is missing or not executable")
        }
        val configFile = try {
            MasterDnsEngine.writeScanTree(context, workDir, config, key, resolversText, scanOverrides)
        } catch (e: Exception) {
            return notStarted("the scan config could not be written (${e.message})")
        }

        var completed = false
        var stopReason = StopReason.ENGINE_EXITED
        var processed = 0
        val process = try {
            ProcessBuilder(binary.absolutePath, "--config", configFile.absolutePath, "--scan-only")
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            return notStarted("the engine could not be started (${e.message})")
        }
        ConnectionLog.record(
            "$logLabel: started — engine ${config.engine}, domain ${config.domain}, $total resolvers"
        )

        try {
            val queue = ArrayBlockingQueue<String>(4096)
            val reader = Thread({
                try {
                    process.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            // put(), never offer(): dropping a line could drop a
                            // valid-resolver verdict, and the whole point of this
                            // scan is that its list becomes the connect's list.
                            try {
                                queue.put(line)
                            } catch (_: InterruptedException) {
                                return@forEach
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Stream closed under us: the process ended.
                }
            }, "resolver-scan-reader").apply { isDaemon = true; start() }

            // Silence is measured from the engine's LAST LINE, so the budget is
            // renewed by every line that arrives — see the KDoc and StallWatch.
            val stall = StallWatch(STALL_TIMEOUT_MS).apply { start(System.currentTimeMillis()) }
            while (true) {
                if (cancelled()) {
                    stopReason = StopReason.CANCELLED
                    break
                }
                val line = queue.poll(500, TimeUnit.MILLISECONDS)
                if (line == null) {
                    if (!reader.isAlive && !process.isAlive) break
                    if (stall.isStalled(System.currentTimeMillis())) {
                        stopReason = StopReason.STALLED
                        break
                    }
                    continue
                }
                // Any output proves the engine is alive, so the silence budget
                // starts over here — whatever kind of line this is.
                stall.lineArrived(System.currentTimeMillis())
                val parsed = parseLine(line)
                when (parsed.kind) {
                    ScanLine.Kind.VALID -> {
                        if (parsed.resolver.isNotBlank()) {
                            healthy.add(parsed.resolver)
                            scanned.add(parsed.resolver)
                        }
                        processed++
                        onProgress(Progress(processed, total, healthy.size))
                    }
                    ScanLine.Kind.REJECTED -> {
                        if (parsed.resolver.isNotBlank()) scanned.add(parsed.resolver)
                        processed++
                        onProgress(Progress(processed, total, healthy.size))
                    }
                    ScanLine.Kind.COMPLETE -> {
                        completed = true
                        stopReason = StopReason.COMPLETE
                        if (parsed.total > 0) {
                            onProgress(Progress(parsed.total, parsed.total, healthy.size))
                        }
                        break
                    }
                    ScanLine.Kind.OTHER -> Unit
                }
                if (processed > 0 && processed % PROGRESS_LOG_EVERY == 0) {
                    ConnectionLog.record(
                        "$logLabel: $processed / $total scanned, ${healthy.size} healthy so far"
                    )
                }
            }
        } finally {
            runCatching {
                process.destroy()
                if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroyForcibly()
            }
        }
        // Cancellation after the loop only re-labels an ending that was not
        // already a verdict of its own: a stall is still a stall if Stop is
        // pressed a moment later, and a finished scan stays finished.
        if (cancelled() && stopReason == StopReason.ENGINE_EXITED) stopReason = StopReason.CANCELLED
        val scannedList = scanned.toList()
        when (stopReason) {
            StopReason.COMPLETE -> ConnectionLog.record(
                "$logLabel: complete — $total scanned, ${healthy.size} healthy"
            )
            StopReason.STALLED -> ConnectionLog.record(
                "$logLabel: stopped — stalled, no engine output for ${STALL_TIMEOUT_MS / 1000} s " +
                    "($processed / $total scanned, ${healthy.size} healthy)"
            )
            StopReason.CANCELLED -> ConnectionLog.record(
                "$logLabel: stopped — cancelled ($processed / $total scanned, ${healthy.size} healthy)"
            )
            StopReason.ENGINE_EXITED -> ConnectionLog.record(
                "$logLabel: stopped — the engine exited without its complete line " +
                    "($processed / $total scanned, ${healthy.size} healthy)"
            )
            StopReason.NOT_STARTED -> Unit
        }
        return Outcome(
            healthy = healthy.toList(),
            total = total,
            completed = completed,
            cacheLog = newestCacheLog(File(workDir, "logs")),
            stopReason = stopReason,
            scanned = scannedList,
        )
    }

    /**
     * The background refresh of a Fast-start session's cache.
     *
     * Runs the same [scan] into a scratch tree — so it never touches the live
     * engine's files while a tunnel is up — and only when it finishes does it
     * swap the result into the config's own `logs/`. Old cache files are removed
     * at that moment, because they are exactly the entries the engine would
     * otherwise keep ranking first (AppearCount) after the network dropped them.
     *
     * Returns true when the live cache was replaced.
     */
    fun refreshCache(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        resolversText: String,
        onProgress: (Progress) -> Unit = {},
        cancelled: () -> Boolean = { false },
    ): Boolean {
        val root = MasterDnsEngine.configRoot(context, config)
        val scratch = File(root, "scan-refresh")
        // A previous interrupted run leaves a tree behind; the engine truncates
        // its own cache file on open, so starting clean is the honest default.
        runCatching { scratch.deleteRecursively() }
        // The refresh's own log label, so a forwarded log tells its scan from
        // the editor button's. Its behaviour is otherwise the one scan().
        val outcome = scan(
            context, config, key, resolversText, scratch, onProgress, cancelled,
            logLabel = REFRESH_LOG_LABEL,
        )
        val fresh = outcome.cacheLog
        if (!outcome.completed || fresh == null || fresh.length() == 0L) {
            runCatching { scratch.deleteRecursively() }
            return false
        }
        val logs = MasterDnsEngine.logsDir(context, config).apply { mkdirs() }
        // Engine opened its cache with O_TRUNC, so this file holds only entries
        // this run proved. Replacing the directory's old files with it is the
        // whole refresh.
        val target = File(logs, "resolver_cache_${System.currentTimeMillis() / 1000}.log")
        val copied = runCatching { fresh.copyTo(target, overwrite = true) }.isSuccess
        if (copied) {
            logs.listFiles { _, name -> name.startsWith("resolver_cache_") && name.endsWith(".log") }
                ?.filter { it.absolutePath != target.absolutePath }
                ?.forEach { runCatching { it.delete() } }
        }
        runCatching { scratch.deleteRecursively() }
        return copied
    }

    private fun newestCacheLog(dir: File): File? = dir.listFiles { _, name ->
        name.startsWith("resolver_cache_") && name.endsWith(".log")
    }?.filter { it.length() > 0 }?.maxByOrNull { it.lastModified() }

    /** Guards against two scans running at once (button + refresh). */
    private val busy = AtomicBoolean(false)

    fun tryAcquire(): Boolean = busy.compareAndSet(false, true)

    fun release() {
        busy.set(false)
    }
}
