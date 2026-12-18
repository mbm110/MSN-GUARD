package com.msnguard.vpn

import android.content.Context
import com.msnguard.vpn.shard.ShardImport
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Fetches a complete publisher response for EACH SHARD connection attempt.
 *
 * Nodes belong only to the returned request result. There is no retained body,
 * node pool, conditional request, mirror, seed or previous-list fallback. Only
 * numeric display metadata survives a request; it can never supply a connection.
 */
object ShardSubscription {
    private const val TAG = "ShardSubscription"

    const val SUBSCRIPTION_URL =
        "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt"

    private const val LAST_CHECK_PREF = "shard_last_check"
    private const val LAST_COUNT_PREF = "shard_last_count"

    // Existing full-download timeouts, rather than the former cache-first fast
    // path's short budget. A complete response is mandatory before testing nodes.
    private const val CONNECT_TIMEOUT_MS = 12_000
    private const val READ_TIMEOUT_MS = 20_000

    /** One request's nodes and counts; failure never contains an older pool. */
    data class ConnectRefresh(
        val nodes: List<ShardNode> = emptyList(),
        val counts: ShardImport.Counts? = null,
        val source: String = "subscription",
        val reason: String = "",
    ) {
        val ok: Boolean get() = nodes.isNotEmpty() && reason.isEmpty()
        val count: Int get() = nodes.size
        val rawLines: Int get() = counts?.rawLines ?: 0
    }

    private fun prefs(context: Context) = context.profiled()

    /** Last successful fetch's timestamp, for display only. */
    fun lastCheckMillis(context: Context): Long = prefs(context).getLong(LAST_CHECK_PREF, 0L)

    /** Historical API name: stores only a count, never configs or credentials. */
    fun cachedCount(context: Context): Int = prefs(context).getInt(LAST_COUNT_PREF, 0)

    /** Historical display estimate only; no subscription file is read. */
    fun cachedPathCount(context: Context): Int {
        val nodes = cachedCount(context)
        if (nodes <= 0) return 0
        val perNode = ShardEdges.pathsPerNode(context)
        return if (perNode <= 0) nodes else nodes * perNode
    }

    /** Upgrade hygiene. Never read the obsolete body, even if deletion fails. */
    fun clearLegacyCache(context: Context) {
        try {
            val legacy = File(context.filesDir, "shard-configs.txt")
            if (legacy.exists() && !legacy.delete()) {
                ConnectionLog.record("$TAG could not remove obsolete subscription file; it will not be used")
            }
            prefs(context).edit().remove("shard_etag").apply()
        } catch (e: Exception) {
            ConnectionLog.record("$TAG obsolete subscription cleanup failed (${e.javaClass.simpleName}); it will not be used")
        }
    }

    /**
     * Compatibility for the identity-provisioning caller. Blocking: fetches a
     * NEW publisher body, or returns empty on failure. Connect code should use
     * refreshForConnect directly so its nodes and counts cannot diverge.
     */
    fun nodes(context: Context): List<ShardNode> = refreshForConnect(context).nodes

    /** Explicit settings-row check, not scheduled work. The result is discarded
     * after delivery; connecting always makes a separate fresh request. */
    fun checkFresh(context: Context, onDone: (ConnectRefresh) -> Unit) {
        val app = context.applicationContext
        Thread({ onDone(refreshForConnect(app)) }, "shard-check").apply { isDaemon = true }.start()
    }

    /**
     * Blocking, unconditional publisher GET. Call on the connect worker before
     * any delay tests. Failure is terminal for that attempt, including HTTP 304,
     * an incomplete body, a read exception or a body containing no usable nodes.
     */
    fun refreshForConnect(context: Context): ConnectRefresh {
        clearLegacyCache(context)
        ConnectionLog.record("$TAG subscription update started — fresh publisher body required")
        var connection: HttpURLConnection? = null
        val result = try {
            connection = URL(SUBSCRIPTION_URL).openConnection() as HttpURLConnection
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = true
            connection.useCaches = false
            connection.setRequestProperty("User-Agent", "Mozilla/5.0")
            connection.setRequestProperty("Accept", "text/plain")
            // Identity encoding makes Content-Length comparable to the bytes
            // actually read. Without a length, a clean EOF is the HTTP boundary.
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-cache, no-store, max-age=0")
            connection.setRequestProperty("Pragma", "no-cache")
            // Android 8 platform connection-pool safety: do not retain sockets.
            connection.setRequestProperty("Connection", "close")

            val status = connection.responseCode
            if (status != HttpURLConnection.HTTP_OK) {
                ConnectRefresh(reason = "HTTP $status: fresh subscription body required")
            } else {
                val expectedLength = connection.contentLengthLong
                val bytes = connection.inputStream.use { it.readBytes() }
                if (expectedLength >= 0L && bytes.size.toLong() != expectedLength) {
                    ConnectRefresh(reason = "incomplete subscription response (${bytes.size}/$expectedLength bytes)")
                } else {
                    val body = bytes.toString(Charsets.UTF_8)
                    val (parsed, counts) = ShardConfigs.parseCounted(body)
                    ConnectionLog.record(
                        "$TAG read ${counts.rawLines} raw lines: headers ${counts.headers}, exact duplicates ${counts.exactDuplicates}, " +
                            "invalid ${counts.invalid}, parsed ${counts.parsed}"
                    )
                    if (parsed.isEmpty()) {
                        ConnectRefresh(counts = counts, reason = "subscription parsed to 0 configs")
                    } else {
                        // Display metadata ONLY. Never write the body or nodes.
                        prefs(context).edit()
                            .putLong(LAST_CHECK_PREF, System.currentTimeMillis())
                            .putInt(LAST_COUNT_PREF, parsed.size)
                            .apply()
                        ConnectRefresh(nodes = parsed, counts = counts)
                    }
                }
            }
        } catch (e: Exception) {
            ConnectRefresh(reason = "${e.javaClass.simpleName}: ${e.message.orEmpty().take(160)}")
        } finally {
            connection?.disconnect()
        }
        if (result.ok) {
            ConnectionLog.record("$TAG subscription updated — ${result.count} fresh configs; ${result.rawLines} raw lines")
        } else {
            ConnectionLog.record("$TAG subscription update failed — ${result.reason}; connection must stop, no previous list")
        }
        return result
    }
}
