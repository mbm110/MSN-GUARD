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
        val healthy: List<String>,
        val total: Int,
        val completed: Boolean,
        /** The engine's own cache file from this run, if it wrote one. */
        val cacheLog: File?,
    )

    /** How long the engine may go silent before the scan is treated as stuck. */
    private const val STALL_TIMEOUT_MS = 90_000L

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
     * A run that stalls for [STALL_TIMEOUT_MS] without a single scan line, or
     * that ends without the complete line, returns `completed = false` — the
     * caller must then keep whatever cache it already had.
     */
    fun scan(
        context: Context,
        config: MasterDnsConfigs.Config,
        key: String,
        resolversText: String,
        workDir: File,
        onProgress: (Progress) -> Unit = {},
        cancelled: () -> Boolean = { false },
    ): Outcome {
        val total = resolverCount(resolversText)
        val healthy = LinkedHashSet<String>()
        val binary = MasterDnsEngine.binaryFor(context, config.engine)
        if (!binary.isFile || !binary.canExecute()) {
            return Outcome(emptyList(), total, completed = false, cacheLog = null)
        }
        val configFile = try {
            MasterDnsEngine.writeScanTree(context, workDir, config, key, resolversText)
        } catch (_: Exception) {
            return Outcome(emptyList(), total, completed = false, cacheLog = null)
        }

        var completed = false
        var failed = false
        val process = try {
            ProcessBuilder(binary.absolutePath, "--config", configFile.absolutePath, "--scan-only")
                .redirectErrorStream(true)
                .start()
        } catch (_: Exception) {
            return Outcome(emptyList(), total, completed = false, cacheLog = null)
        }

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

            var processed = 0
            val deadline = System.currentTimeMillis() + STALL_TIMEOUT_MS
            while (true) {
                if (cancelled()) {
                    failed = true
                    break
                }
                val line = queue.poll(500, TimeUnit.MILLISECONDS)
                if (line == null) {
                    if (!reader.isAlive && !process.isAlive) break
                    if (System.currentTimeMillis() > deadline) {
                        failed = true
                        break
                    }
                    continue
                }
                val parsed = parseLine(line)
                when (parsed.kind) {
                    ScanLine.Kind.VALID -> {
                        if (parsed.resolver.isNotBlank()) healthy.add(parsed.resolver)
                        processed++
                        onProgress(Progress(processed, total, healthy.size))
                    }
                    ScanLine.Kind.REJECTED -> {
                        processed++
                        onProgress(Progress(processed, total, healthy.size))
                    }
                    ScanLine.Kind.COMPLETE -> {
                        completed = true
                        if (parsed.total > 0) {
                            onProgress(Progress(parsed.total, parsed.total, healthy.size))
                        }
                        break
                    }
                    ScanLine.Kind.OTHER -> Unit
                }
            }
        } finally {
            runCatching {
                process.destroy()
                if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroyForcibly()
            }
        }
        if (cancelled()) failed = true

        val cache = newestCacheLog(File(workDir, "logs"))
        return Outcome(
            healthy = healthy.toList(),
            total = total,
            completed = completed && !failed,
            cacheLog = cache,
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
        val outcome = scan(context, config, key, resolversText, scratch, onProgress, cancelled)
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
