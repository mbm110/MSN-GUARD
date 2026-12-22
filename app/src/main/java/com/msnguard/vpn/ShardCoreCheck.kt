package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * 3.5.46: ask the shipped core itself whether one outbound body loads.
 *
 * The delay-test batch is ONE xray config: the pinned core refuses a config as
 * a whole when any outbound in it cannot be built (an unknown `protocol`, a
 * `settings` object the protocol's builder rejects), so a single broken ECH
 * helper outbound used to take every healthy node of the batch down with it.
 * A shape check in Kotlin cannot know what the core accepts; the core can:
 * `run -test -c <file>` loads the config and exits without starting listeners
 * ("Configuration OK." on success), and its own words are what the node's
 * result then carries.
 *
 * 3.5.47: the verdict is a four-state value, not a nullable string. Only a
 * DEFINITE judgement from the core — accepted, or refused with its own reason —
 * may be cached and may keep the node in the batch; an unfinished check (core
 * binary missing, temp file unwritable, process failed to start, the 8 s
 * deadline passed, anything thrown) is [Verdict.Unchecked] and drops just that
 * node with a visible reason. Before this, an Unchecked answer was null: the
 * node stayed in the batch on a helper nobody had checked, and a cache entry
 * remembered that non-answer until the app restarted.
 *
 * The check runs the helper alone (`{"outbounds":[…helper…]}`), cached by the
 * helper text, so a subscription whose nodes share one helper costs one
 * process rather than one per node.
 */
object ShardCoreCheck {

    /** The deadline the check has always given one core run. */
    const val CHECK_TIMEOUT_MS = 8_000L

    /**
     * What the core said about one outbound body.
     *
     * Kept as a wrapper because a plain `String?` cannot tell "accepted" from
     * "not checked" — the two answers that used to be the same `null`.
     */
    sealed class Verdict {
        /** The core loaded the config. Cacheable. */
        object Accepted : Verdict()

        /** The core refused it, with its own words. Cacheable. */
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
     *   [Verdict.Unchecked] (core missing, temp file unwritable, start failure,
     *   8 s deadline, any exception) is reported as a reason too, so the node
     *   leaves the batch with a visible cause — before 3.5.47 an unchecked
     *   helper was `null` and entered the batch anyway.
     */
    fun outboundProblem(context: Context, outbound: JSONObject): String? {
        val reason = when (val v = check(context, outbound)) {
            is Verdict.Accepted -> return null
            is Verdict.Refused -> v.reason
            is Verdict.Unchecked -> "not checked: " + v.reason
        }
        return reason
    }

    fun check(context: Context, outbound: JSONObject): Verdict =
        checkCached(outbound.toString()) { text -> runProcess(context, text) }

    /** The decision half, testable without a core binary or an Android Context. */
    internal fun checkCached(
        key: String,
        probe: (String) -> Verdict,
    ): Verdict {
        cache[key]?.let { return if (it.problem == null) Verdict.Accepted else Verdict.Refused(it.problem) }
        val v = probe(key)
        if (v is Verdict.Accepted) cache[key] = Decided(null)
        if (v is Verdict.Refused) cache[key] = Decided(v.reason)
        return v
    }

    /** Test seam: forget every cached verdict. */
    internal fun clearCache() = cache.clear()

    /**
     * The core's verdict over its own `run -test` output.
     *
     * [Verdict.Accepted] only on the core's own success line; [Verdict.Refused]
     * on a non-zero exit or a failure line it printed; anything else (killed,
     * empty output, exit 0 with no success line) is [Verdict.Unchecked] — a
     * non-answer, never a pass.
     */
    fun verdictFromTestOutput(exit: Int, output: String): Verdict {
        if (output.contains("Configuration OK")) return Verdict.Accepted
        val lines = output.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val failLine = lines.firstOrNull { it.contains("Failed to load config", ignoreCase = true) }
            ?: lines.firstOrNull { it.contains("Failed to start", ignoreCase = true) }
            ?: lines.firstOrNull { it.contains("failed to", ignoreCase = true) }
        if (failLine != null) {
            // 3.5.47: no explicit missingDelimiterValue — passing failLine as
            // the fallback made the second substringAfter return the WHOLE line
            // whenever it lacked "Failed to start: ", repeating the prefix in
            // the reason the result carried.
            val clean = failLine
                .substringAfter("Failed to load config: ")
                .substringAfter("Failed to start: ")
                .trim()
            return Verdict.Refused("the core refuses it: " + clean.take(200))
        }
        if (exit == 0) return Verdict.Unchecked("the core exited 0 without \"Configuration OK\"")
        val last = lines.lastOrNull()
        if (last != null) return Verdict.Refused("the core refuses it: " + last.take(200))
        return Verdict.Unchecked("the core exited $exit with no output")
    }

    /** 3.5.46 name kept: null when the core loaded [outbound]. */
    fun problemFromTestOutput(exit: Int, output: String): String? =
        when (val v = verdictFromTestOutput(exit, output)) {
            is Verdict.Accepted -> null
            is Verdict.Refused -> v.reason
            is Verdict.Unchecked -> v.reason
        }

    /** Runs the shipped core against one helper body. */
    internal fun runProcess(context: Context, outboundText: String): Verdict {
        val bin = try {
            File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        } catch (_: Exception) {
            null
        }
        val dir = try {
            File(context.cacheDir, "ech-check")
        } catch (_: Exception) {
            null
        }
        val home = try {
            context.filesDir.absolutePath
        } catch (_: Exception) {
            dir?.absolutePath.orEmpty()
        }
        return runProcessAt(bin, dir, home, outboundText, CHECK_TIMEOUT_MS)
    }

    /**
     * 3.5.47: the process part with its paths given explicitly, so a JVM test
     * can drive the real ProcessBuilder and the real temp file without an
     * Android Context: every non-definite outcome (no binary, unwritable dir,
     * start failure, deadline, exception) is [Verdict.Unchecked] and none of
     * them is cached.
     */
    internal fun runProcessAt(
        bin: File?,
        dir: File?,
        home: String,
        outboundText: String,
        timeoutMs: Long,
    ): Verdict {
        if (bin == null || !bin.exists()) return Verdict.Unchecked("core binary not found")
        if (dir == null) return Verdict.Unchecked("temp dir not writable")
        try {
            if (!dir.isDirectory && !dir.mkdirs()) {
                return Verdict.Unchecked("temp dir not writable")
            }
        } catch (_: Exception) {
            return Verdict.Unchecked("temp dir not writable")
        }
        // 3.5.47: one unique file per run. A hash of the helper text is not
        // enough — two hashes can collide and two concurrent checks of the same
        // helper would write the same file on top of one another. The file is
        // created here inside the try so a failed creation is an Unchecked
        // result, never an exception out of the check.
        return try {
            val file = newTempFile(dir)
            try {
                val cfg = JSONObject()
                    .put("log", JSONObject().put("loglevel", "warning"))
                    .put("outbounds", JSONArray().put(JSONObject(outboundText)))
                file.writeText(cfg.toString())
                val p = ProcessBuilder(bin.absolutePath, "run", "-test", "-c", file.absolutePath)
                    .directory(dir)
                    .redirectErrorStream(true)
                    .also { pb ->
                        // the same environment the delay tester's launch gives the
                        // core, so the check sees what a real run sees
                        pb.environment()["HOME"] = home
                        pb.environment()["XRAY_LOCATION_ASSET"] = dir.absolutePath
                    }
                    .start()
                // drain the pipe while the core runs: waiting first can stall on a
                // full buffer and then report a healthy helper as unfinished
                val out = StringBuilder()
                val drain = Thread({
                    try {
                        p.inputStream.bufferedReader().forEachLine { line ->
                            synchronized(out) { out.append(line).append('\n') }
                        }
                    } catch (_: Exception) {}
                }, "core-check-log").apply { isDaemon = true; start() }
                val finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                if (!finished) {
                    p.destroyForcibly()
                    return Verdict.Unchecked("the core did not finish checking it in time")
                }
                drain.join(1000)
                val text = synchronized(out) { out.toString() }
                verdictFromTestOutput(p.exitValue(), text)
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
