package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Ask the shipped core itself whether one outbound body loads.
 *
 * The delay-test batch is ONE xray config: the pinned core refuses a config as
 * a whole when any outbound in it cannot be built, so a broken ECH helper
 * outbound used to take every healthy node of the batch down with it. A shape
 * check in Kotlin cannot know what the core accepts; the core can:
 * `run -test -c <file>` loads the config without starting listeners.
 *
 * The fork's own run.go (patterniha/Xray-core main/run.go) makes the answers
 * unambiguous: a config error prints `Failed to start: failed to load config
 * files: [<file>]: <detail>` and exits 23; a good config prints
 * `Configuration OK.` and exits 0.
 *
 * 3.5.47: the verdict is a three-state value (Accepted, Refused, Unchecked),
 * not a nullable string: "accepted" and "not checked" used to be the same
 * `null`.
 *
 * 3.5.48:
 *  - Accepted ONLY when the exit code is 0, the success line is there and no
 *    error line is (a success word with a non-zero exit or beside an error
 *    line is not an accept);
 *  - Refused ONLY when the core itself rejected the config with its own words
 *    (`failed to load config…`); a crash, out-of-memory, a general error, a
 *    truncated output or any other uncertain shape is Unchecked: it is not
 *    cached and the next round checks again;
 *  - the refusal prefix is stripped for every letter case and the reason
 *    never repeats a prefix;
 *  - the check runs with the real launch environment (same HOME, same asset
 *    dir, same cwd);
 *  - a cancelled check stops at once; a timed-out check is killed forcibly,
 *    then the process exit and the drain thread are awaited;
 *  - the buffered output and the cache have caps; a truncated output is never
 *    a cacheable verdict.
 *
 * The check runs the helper alone (`{"outbounds":[…helper…]}`), cached by the
 * helper text, so a subscription whose nodes share one helper costs one
 * process rather than one per node.
 */
object ShardCoreCheck {

    /** The deadline the check has always given one core run. */
    const val CHECK_TIMEOUT_MS = 8_000L

    /**
     * 3.5.48 test seam: explicit paths so a JVM test can run the REAL check
     * (real ProcessBuilder, real cache) through [probeBatch] and
     * [ShardManager.checkAndBuild] without an Android Context. Null in the app.
     */
    internal class Paths(
        val bin: File?,
        val dir: File?,
        val home: String,
        val assetsDir: String,
    )

    internal var testPaths: Paths? = null

    /** Cap on how much of the core's output is kept for one check. */
    const val MAX_OUTPUT_CHARS = 64 * 1024

    /** Cap on how many definite verdicts the cache remembers. */
    const val CACHE_LIMIT = 256

    /**
     * What the core said about one outbound body: three states, not a nullable
     * string. [Accepted] is a definite yes, [Refused] carries the core's own
     * reason, [Unchecked] is no answer at all and is never cached.
     */
    sealed class Verdict {
        /** Exit 0, the success line, no error line. Cacheable. */
        object Accepted : Verdict()

        /** The core refused the config, with its own words. Cacheable. */
        data class Refused(val reason: String) : Verdict()

        /** No definite judgement: the node leaves the batch, nothing is cached. */
        data class Unchecked(val reason: String) : Verdict()
    }

    /** The part of [Verdict] a cache may hold: null accepted, string refused. */
    private class Decided(val problem: String?)

    private val cache = ConcurrentHashMap<String, Decided>()

    /**
     * The delay tester's entry point: ask whether one helper body loads.
     *
     * @return null when the core accepted the helper; otherwise its reason. An
     *   [Verdict.Unchecked] is reported as a reason too, so the node leaves the
     *   batch with a visible cause.
     */
    /**
     * 3.5.51 item 2: an ECH helper whose tag is one of the tunnel's own tags
     * (in, in-http, blackhole, dns-out, proxy, direct-plain, warp-upstream) is
     * refused by the tunnel; the batch helper check must refuse it with the
     * same words instead of only checking the helper body on its own.
     */
    val TUNNEL_TAGS = listOf(
        "in", "in-http", "blackhole", "dns-out", "proxy", "direct-plain", "warp-upstream",
        // 3.5.51 piece-two item 5: the fragmented-direct outbound's tag
        // (ShardConfigs.tunnelConfig) is a tunnel tag too.
        "direct-frag",
    )

    fun helperTagConflict(outbound: JSONObject, tunnelTags: Collection<String>): String? {
        val tag = outbound.optString("tag")
        if (tag.isNotBlank() && tunnelTags.contains(tag))
            return "ECH helper tag \"$tag\" is already a tunnel tag"
        return null
    }

    /**
     * 3.5.51 piece one item 2: the outbound tags the built tunnel config
     * (ShardConfigs.tunnelConfig) always carries beside the node.
     */
    val TUNNEL_OUTBOUND_TAGS = listOf(
        "proxy", "dns-out", "blackhole", "direct-plain", "warp-upstream", "direct-frag",
    )

    /** The tunnel context the core check loads the helper inside. */
    fun tunnelContextOutbounds(): JSONArray = JSONArray().apply {
        for (t in TUNNEL_OUTBOUND_TAGS) put(
            JSONObject().apply {
                put("tag", t)
                put("protocol", "blackhole")
            }
        )
    }

    fun outboundProblem(
        context: Context,
        outbound: JSONObject,
        cancel: () -> Boolean = { false },
    ): String? =
        when (val v = check(context, outbound, cancel)) {
            is Verdict.Accepted -> null
            is Verdict.Refused -> v.reason
            is Verdict.Unchecked -> "not checked: " + v.reason
        }

    fun check(
        context: Context,
        outbound: JSONObject,
        cancel: () -> Boolean = { false },
    ): Verdict = checkCached(digestKey("outbound:", outbound.toString())) {
        runProcess(context, outbound.toString(), cancel)
    }

    /**
     * 3.5.60 item 5: the cache key is a digest of the text being judged, never
     * the text itself — a config carries its credentials (the uuid, the
     * password), and a cache keyed on the text kept them in memory beside every
     * verdict. The reference digests with SHA-256 (PattNG AetherCore.kt:425).
     */
    private fun digestKey(kind: String, text: String): String {
        val sha = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
        return kind + sha.joinToString("") { "%02x".format(it) }
    }

    /** The decision half, testable without a core binary or an Android Context. */
    internal fun checkCached(
        key: String,
        probe: () -> Verdict,
    ): Verdict {
        cache[key]?.let { return if (it.problem == null) Verdict.Accepted else Verdict.Refused(it.problem) }
        val v = probe()
        when (v) {
            // 3.5.50 item 5: the cap is enforced on insert, and the newest answer
            // still gets cached — a full table is emptied rather than silently
            // refusing every new verdict until the process dies.
            is Verdict.Accepted -> putCapped(key, Decided(null))
            is Verdict.Refused -> putCapped(key, Decided(v.reason))
            is Verdict.Unchecked -> {}
        }
        return v
    }

    private fun putCapped(key: String, value: Decided) {
        if (cache.size >= CACHE_LIMIT) cache.clear()
        cache[key] = value
    }

    /** Test seam: forget every cached verdict. */
    internal fun clearCache() = cache.clear()

    /** Test seam: the keys the cache holds right now. */
    internal fun cacheKeys(): List<String> = cache.keys.toList()

    /** Test seam: how many definite verdicts the cache holds (bounded by [CACHE_LIMIT]). */
    internal fun cacheSize(): Int = cache.size

    /**
     * The core's verdict over its own `run -test` output.
     *
     * @param exit the process exit code.
     * @param output the merged stdout/stderr text.
     * @param truncated true when the output went past [MAX_OUTPUT_CHARS]: the
     *   reading is uncertain, so it is never a cacheable verdict.
     */
    fun verdictFromTestOutput(exit: Int, output: String, truncated: Boolean = false): Verdict {
        val lines = output.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val okLine = lines.any { it.contains("Configuration OK", ignoreCase = true) }
        val errors = lines.filter { isErrorLine(it) }
        val refusal = errors.firstOrNull { isConfigRefusal(it) }

        // 1. A definite accept needs all three: exit 0, the success line, and no
        //    error line. A success word with a non-zero exit or beside an error
        //    line is not an accept.
        if (!truncated && exit == 0 && okLine && errors.isEmpty()) return Verdict.Accepted

        if (truncated) return Verdict.Unchecked("the core's output was too long to read safely")

        // 2. 3.5.50 item 2: a crash / kill / out-of-memory run is never a definite
        //    refusal, even when it also printed a refusal shape on its way down.
        if (exit < 0 || exit >= 128 || errors.any { isCrashMarker(it) }) {
            return Verdict.Unchecked("the core crashed (exit $exit)")
        }

        // 3. A definite refusal only when the core itself rejected the config and
        //    printed its own words. Everything else below is Unchecked.
        if (refusal != null) {
            val clean = stripRefusalPrefixes(refusal).take(200)
            if (clean.isNotBlank()) return Verdict.Refused("the core refuses it: $clean")
            return Verdict.Unchecked("the core refused the config without giving a reason")
        }

        if (exit == 0) {
            return Verdict.Unchecked(
                if (okLine) "the core exited 0 with an error line"
                else "the core exited 0 without \"Configuration OK\""
            )
        }
        return Verdict.Unchecked("the core exited $exit without a config refusal we can trust")
    }

    /** 3.5.46 name kept: null when the core loaded [outbound]. */
    fun problemFromTestOutput(exit: Int, output: String): String? =
        when (val v = verdictFromTestOutput(exit, output)) {
            is Verdict.Accepted -> null
            is Verdict.Refused -> v.reason
            is Verdict.Unchecked -> v.reason
        }

    /** The core's own log stamp, e.g. `2026/12/22 10:00:00.123456 `. */
    private val TIMESTAMP_PREFIX = Regex("^\\d{4}/\\d{2}/\\d{2} \\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?\\s*")

    /** The core's log level tag, e.g. `[Error] `. */
    private val LOG_LEVEL_TAG = Regex("^\\[[a-zA-Z]+]\\s*")

    private fun withoutLogPrefix(line: String): String =
        LOG_LEVEL_TAG.replace(TIMESTAMP_PREFIX.replace(line.trim(), ""), "").trim()

    /** An error line: anything the core printed as a failure or a crash, in any shape. */
    private fun isErrorLine(line: String): Boolean {
        val l = withoutLogPrefix(line).lowercase()
        val tagged = line.lowercase()
        if (isCrashMarker(l)) return true
        if (l.startsWith("failed to ")) return true
        if (l.startsWith("error:") || l.startsWith("error ")) return true
        if (tagged.contains("[error]")) return true
        return false
    }

    /** Markers of a crash / runtime failure rather than a config refusal. */
    private fun isCrashMarker(line: String): Boolean {
        val l = line.lowercase()
        return l.contains("panic:") || l.contains("fatal error") || l.contains("runtime error") ||
            l.contains("out of memory") || l.contains("signal: ") || l.contains("sigsegv") ||
            l.contains("sigabrt") || l.contains("goroutine ")
    }

    /** The core's own config rejection: the only definite refusal shape. */
    private fun isConfigRefusal(line: String): Boolean =
        line.lowercase().contains("failed to load config")

    private val REFUSAL_PREFIXES = listOf(
        "failed to start:",
        "failed to load config files:",
        "failed to load config:",
    )

    private val CONFIG_PATH_PREFIX = Regex("^\\[[^\\]]*]:\\s*")

    /**
     * Strip every nested refusal prefix, in every letter case, so the reason is
     * the core's words alone — `Failed to start: failed to load config files:
     * [/path]: failed to decode …` becomes `failed to decode …`, never a
     * duplicated prefix.
     */
    private fun stripRefusalPrefixes(line: String): String {
        var s = withoutLogPrefix(line)
        var changed = true
        while (changed) {
            changed = false
            val lower = s.lowercase()
            for (p in REFUSAL_PREFIXES) {
                if (lower.startsWith(p)) {
                    s = s.substring(p.length).trim()
                    changed = true
                    break
                }
            }
        }
        return s.replaceFirst(CONFIG_PATH_PREFIX, "").trim()
    }

    /** Runs the shipped core against one helper body, with the real launch environment. */
    internal fun runProcess(
        context: Context,
        outboundText: String,
        cancel: () -> Boolean = { false },
    ): Verdict {
        testPaths?.let { p ->
            // 3.5.50 item 6: the geo databases are on disk BEFORE any check, so a
            // helper that depends on an asset is never refused and cached while
            // the asset is still missing. In the app the extraction above makes
            // this true; the JVM seam mirrors the same invariant on its folder.
            val d = p.dir
            if (d != null &&
                (!File(d, "geosite.dat").exists() || !File(d, "geoip.dat").exists())
            ) {
                return Verdict.Unchecked("geo assets are not ready")
            }
            return runProcessAt(
                bin = p.bin,
                dir = p.dir,
                home = p.home,
                outboundText = outboundText,
                timeoutMs = CHECK_TIMEOUT_MS,
                assetsDir = p.assetsDir,
                cancel = cancel,
            )
        }
        val bin = try {
            File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        } catch (_: Exception) {
            null
        }
        // 3.5.48: the same directory the real launch runs from — config files go
        // to filesDir/shard and XRAY_LOCATION_ASSET is that dir, so a helper that
        // depends on an asset is judged against the same folder.
        val dir = try {
            File(context.filesDir, "shard").apply { mkdirs() }
        } catch (_: Exception) {
            null
        }
        val home = try {
            context.filesDir.absolutePath
        } catch (_: Exception) {
            dir?.parent.orEmpty()
        }
        // 3.5.50 item 6: the same geo databases the tunnel's launch needs are
        // unpacked first — the check runs against the same folder, and a helper
        // that reads `geosite:` must not be judged while the files are absent.
        if (dir != null && !ShardManager.ensureGeoAssets(context, dir)) {
            return Verdict.Unchecked("geo assets are not ready")
        }
        return runProcessAt(
            bin = bin,
            dir = dir,
            home = home,
            outboundText = outboundText,
            timeoutMs = CHECK_TIMEOUT_MS,
            assetsDir = dir?.absolutePath.orEmpty(),
            cancel = cancel,
        )
    }

    /** 3.5.51 piece-two item 5: runs the shipped core against a whole config text. */
    internal fun runConfig(
        context: Context,
        configText: String,
        cancel: () -> Boolean = { false },
    ): Verdict {
        testPaths?.let { p ->
            val d = p.dir
            if (d != null &&
                (!File(d, "geosite.dat").exists() || !File(d, "geoip.dat").exists())
            ) {
                return Verdict.Unchecked("geo assets are not ready")
            }
            return runConfigAt(
                bin = p.bin,
                dir = p.dir,
                home = p.home,
                configText = configText,
                timeoutMs = CHECK_TIMEOUT_MS,
                assetsDir = p.assetsDir,
                cancel = cancel,
            )
        }
        val bin = try {
            File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        } catch (_: Exception) {
            null
        }
        val dir = try {
            File(context.filesDir, "shard").apply { mkdirs() }
        } catch (_: Exception) {
            null
        }
        val home = try {
            context.filesDir.absolutePath
        } catch (_: Exception) {
            dir?.parent.orEmpty()
        }
        if (dir != null && !ShardManager.ensureGeoAssets(context, dir)) {
            return Verdict.Unchecked("geo assets are not ready")
        }
        return runConfigAt(
            bin = bin,
            dir = dir,
            home = home,
            configText = configText,
            timeoutMs = CHECK_TIMEOUT_MS,
            assetsDir = dir?.absolutePath.orEmpty(),
            cancel = cancel,
        )
    }

    /**
     * 3.5.51 piece-two item 5: the core's verdict over a whole config the tunnel
     * will load. Null when the core loads it; otherwise the core's own words or
     * "not checked: …" when the check could not finish.
     */
    fun configProblem(
        context: Context,
        configText: String,
        cancel: () -> Boolean = { false },
    ): String? =
        when (val v = checkCached(digestKey("config:", configText)) { runConfig(context, configText, cancel) }) {
            is Verdict.Accepted -> null
            is Verdict.Refused -> v.reason
            is Verdict.Unchecked -> "not checked: " + v.reason
        }

    /**
     * 3.5.50 item 5: read a pipe into text under a hard character budget, both
     * overall and per line. readLine() grows its own builder until it meets a
     * newline, so one endless line from a misbehaving helper is an unbounded
     * allocation long before the output cap is ever tested; this reader cuts a
     * line at [cap] and marks the reading truncated instead.
     *
     * @return the capped text and whether anything was dropped.
     */
    internal fun readBounded(
        input: java.io.InputStream,
        cap: Int = MAX_OUTPUT_CHARS,
    ): Pair<String, Boolean> {
        val out = StringBuilder()
        var truncated = false
        val reader = input.bufferedReader()
        val buf = CharArray(4096)
        val line = StringBuilder()
        while (true) {
            val n = reader.read(buf)
            if (n < 0) break
            for (i in 0 until n) {
                val c = buf[i]
                if (c == '\n') {
                    if (out.length + line.length + 1 > cap) truncated = true
                    else out.append(line).append('\n')
                    line.setLength(0)
                } else if (line.length < cap) {
                    line.append(c)
                } else {
                    truncated = true
                }
            }
        }
        if (line.isNotEmpty()) {
            if (out.length + line.length > cap) truncated = true else out.append(line)
        }
        return out.toString() to truncated
    }

    /**
     * The process part with its paths given explicitly, so a JVM test can drive
     * the real ProcessBuilder and real temp files without an Android Context.
     *
     * Every non-definite outcome (no binary, unwritable dir or file, start
     * failure, deadline, cancellation, exception, truncated output) is
     * [Verdict.Unchecked] and none of them is cached.
     */
    internal fun runProcessAt(
        bin: File?,
        dir: File?,
        home: String,
        outboundText: String,
        timeoutMs: Long,
        assetsDir: String = dir?.absolutePath.orEmpty(),
        cancel: () -> Boolean = { false },
        contextOutbounds: JSONArray? = tunnelContextOutbounds(),
    ): Verdict {
        // 3.5.51 piece one item 2: the helper never stands alone — the core loads
        // it inside the tunnel's own outbound tags, so what the batch accepts is
        // what the tunnel accepts.
        val outs = JSONArray()
        contextOutbounds?.let { c -> for (i in 0 until c.length()) outs.put(c.get(i)) }
        outs.put(JSONObject(outboundText))
        val cfg = JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("outbounds", outs)
        return runConfigAt(bin, dir, home, cfg.toString(), timeoutMs, assetsDir, cancel)
    }

    /**
     * 3.5.51 piece-two item 5: the process part over a whole config text — the
     * tunnel's own config when the check judges a tunnel profile.
     */
    internal fun runConfigAt(
        bin: File?,
        dir: File?,
        home: String,
        configText: String,
        timeoutMs: Long,
        assetsDir: String = dir?.absolutePath.orEmpty(),
        cancel: () -> Boolean = { false },
    ): Verdict {
        if (bin == null || !bin.exists()) return Verdict.Unchecked("core binary not found")
        if (dir == null) return Verdict.Unchecked("temp dir not writable")
        if (cancel()) return Verdict.Unchecked("the check was cancelled")
        try {
            if (!dir.isDirectory && !dir.mkdirs()) {
                return Verdict.Unchecked("temp dir not writable")
            }
        } catch (_: Exception) {
            return Verdict.Unchecked("temp dir not writable")
        }
        // One unique file per run: a fresh UUID created atomically, deleted on
        // every path (success, refusal, timeout, cancel, exception).
        return try {
            val file = newTempFile(dir)
            try {
                file.writeText(configText)
                val p = ProcessBuilder(bin.absolutePath, "run", "-test", "-c", file.absolutePath)
                    .directory(dir)
                    .redirectErrorStream(true)
                    .also { pb ->
                        // exactly the environment the real launch gives the core
                        pb.environment()["HOME"] = home
                        pb.environment()["XRAY_LOCATION_ASSET"] = assetsDir
                    }
                    .start()
                // Drain the pipe while the core runs: waiting first can stall on
                // a full buffer and then report a healthy helper as unfinished.
                // The buffer has a cap; going past it marks the reading truncated.
                val out = StringBuilder()
                val truncated = AtomicBoolean(false)
                val drain = Thread({
                    try {
                        // 3.5.50 item 5: a bounded reader — see readBounded.
                        val (text, cut) = readBounded(p.inputStream)
                        synchronized(out) {
                            val room = MAX_OUTPUT_CHARS - out.length
                            if (text.length > room) {
                                if (room > 0) out.append(text, 0, room)
                                truncated.set(true)
                            } else {
                                out.append(text)
                            }
                        }
                        if (cut) truncated.set(true)
                    } catch (_: Exception) {}
                }, "core-check-log").apply { isDaemon = true; start() }

                val deadlineNanos = System.nanoTime() + timeoutMs * 1_000_000L
                var finished = false
                var cancelled = false
                var timedOut = false
                while (!finished) {
                    if (cancel()) {
                        cancelled = true
                        break
                    }
                    val remainingMs = (deadlineNanos - System.nanoTime()) / 1_000_000L
                    if (remainingMs <= 0) {
                        timedOut = true
                        break
                    }
                    finished = p.waitFor(minOf(remainingMs, 50L), TimeUnit.MILLISECONDS)
                }
                if (!finished) {
                    // Kill forcibly, then see the process end and the drain
                    // thread stop before answering.
                    p.destroyForcibly()
                    try { p.waitFor(2_000L, TimeUnit.MILLISECONDS) } catch (_: Exception) {}
                    try { drain.join(1_000L) } catch (_: Exception) {}
                    return Verdict.Unchecked(
                        when {
                            cancelled -> "the check was cancelled"
                            timedOut -> "the core did not finish checking it in time"
                            else -> "the core did not finish checking it in time"
                        }
                    )
                }
                drain.join(1_000L)
                val text = synchronized(out) { out.toString() }
                verdictFromTestOutput(p.exitValue(), text, truncated.get())
            } finally {
                try { file.delete() } catch (_: Exception) {}
            }
        } catch (e: Exception) {
            Verdict.Unchecked("the check could not run: " + (e.message ?: e.javaClass.simpleName))
        }
    }

    /** A file name no other run can share: a fresh UUID, created atomically. */
    internal fun newTempFile(dir: File): File {
        while (true) {
            val f = File(dir, "ech-" + UUID.randomUUID().toString() + ".json")
            if (f.createNewFile()) return f
        }
    }
}
