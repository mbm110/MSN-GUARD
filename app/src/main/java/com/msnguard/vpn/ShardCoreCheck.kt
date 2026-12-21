package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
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
 * The check runs the helper alone (`{"outbounds":[…helper…]}`), cached by the
 * helper text, so a subscription whose nodes share one helper costs one
 * process rather than one per node.
 */
object ShardCoreCheck {

    private val cache = ConcurrentHashMap<String, String>()

    /**
     * null when the core loads [outbound]; otherwise the core's own reason.
     * A null answer when no core binary is reachable here (a JVM unit test)
     * leaves the shape check in force rather than dropping the node.
     */
    fun outboundProblem(context: Context, outbound: JSONObject): String? {
        val key = outbound.toString()
        cache[key]?.let { return it.ifEmpty { null } }
        val answer = run(context, key)
        cache[key] = answer.orEmpty()
        return answer
    }

    /** The core's verdict over its own `run -test` output; null when it loads. */
    fun problemFromTestOutput(exit: Int, output: String): String? {
        if (output.contains("Configuration OK")) return null
        if (exit == 0) return null
        val lines = output.lines().map { it.trim() }.filter { it.isNotEmpty() }
        val line = lines.firstOrNull { it.contains("Failed to load config", ignoreCase = true) }
            ?: lines.firstOrNull { it.contains("Failed to start", ignoreCase = true) }
            ?: lines.firstOrNull { it.contains("failed to", ignoreCase = true) }
            ?: lines.lastOrNull()
        val clean = line.orEmpty()
            .substringAfter("Failed to load config: ", line.orEmpty())
            .substringAfter("Failed to start: ", line.orEmpty())
            .trim()
        return "the core refuses it: " + (clean.ifEmpty { "exit $exit" }).take(200)
    }

    private fun run(context: Context, outboundText: String): String? {
        val bin = try {
            File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        } catch (_: Exception) {
            null
        }
        if (bin == null || !bin.exists()) return null
        val dir = try {
            File(context.cacheDir, "ech-check").apply { mkdirs() }
        } catch (_: Exception) {
            return null
        }
        val file = File(dir, "ech-" + Integer.toHexString(outboundText.hashCode()) + ".json")
        return try {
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
                    pb.environment()["HOME"] = context.filesDir.absolutePath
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
            val finished = p.waitFor(8, TimeUnit.SECONDS)
            if (!finished) {
                p.destroyForcibly()
                return "the core did not finish checking it"
            }
            drain.join(1000)
            val text = synchronized(out) { out.toString() }
            problemFromTestOutput(p.exitValue(), text)
        } catch (_: Exception) {
            null
        } finally {
            try { file.delete() } catch (_: Exception) {}
        }
    }
}
