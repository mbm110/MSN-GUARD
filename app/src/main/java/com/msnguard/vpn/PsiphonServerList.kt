package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Keeps the server list from going stale by having the core fetch Psiphon's own
 * signed list, with everything around that fetch handled here: where it lands,
 * what is reported about it, and what happens when it fails.
 *
 * ## Who verifies what, and why this split
 *
 * The list is signed, and the signature is checked against the key already set in
 * the tunnel config ([MsnGuardVpnService]'s `RemoteServerListSignaturePublicKey`).
 * That check is left to the core on purpose: it is the only component that knows
 * the exact signed-file layout, and re-implementing that parser here to "verify"
 * it a second time would be a second implementation of a security check — one
 * more place to get it wrong, with no gain.
 *
 * So the split is:
 *   - the core fetches, verifies, merges and de-duplicates;
 *   - this object decides *where* the verified copy is written, reports what is
 *     actually in it, and proves the session still works when the fetch fails.
 *
 * ## Never in the way
 *
 * The fetch is the core's background work: it starts after the tunnel is up,
 * never blocks the connect, and a failure leaves the previous verified file —
 * and behind that, the entries compiled into the core — in place. Nothing here
 * runs on the connect path.
 *
 * ## The URL, and the key it travels in
 *
 * [CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL] holds the publisher's signed-list
 * address; empty means the feature is off and the compiled-in entries are the
 * whole list. It is written into the tunnel config as a single string, because
 * that is the key whose value is a string: the plural one takes an array of
 * objects, and an array of strings there fails the entire config before the
 * tunnel starts. See buildPsiphonConfig for the shape the core actually accepts.
 */
object PsiphonServerList {
    private const val TAG = "ServerList"

    /**
     * Where the core writes the verified list. Kept next to the other Psiphon
     * state under filesDir so a backup/restore of app data carries it too.
     */
    fun downloadFile(ctx: Context): File = File(ctx.filesDir, "psiphon_remote_server_list")

    /**
     * Where a list downloaded by an older build may be sitting. The core migrates
     * it once, so an upgrade does not throw away a verified list and refetch it.
     */
    fun legacyFile(ctx: Context): File = File(ctx.filesDir, "remote_server_list")

    fun isConfigured(): Boolean = CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL.isNotEmpty()

    /**
     * What is on disk right now, in one line, or null when there is nothing.
     *
     * Entry count, unique addresses and duplicate count are computed from the
     * file itself rather than tracked as counters: a counter can drift from the
     * file after a crash, and the point of this line is to be checkable.
     */
    fun describe(ctx: Context): String? {
        val file = downloadFile(ctx)
        if (!file.isFile || file.length() == 0L) return null
        val counts = countEntries(file)
            ?: return "package on disk (${file.length()} bytes), entries not countable, " +
                "last updated ${java.util.Date(file.lastModified())}"
        val (entries, unique) = counts
        return "entries $entries, unique addresses $unique, duplicates ${entries - unique}, " +
            "last updated ${java.util.Date(file.lastModified())}"
    }

    /**
     * One line at connect time, from the file, never from the network.
     *
     * Deliberately cheap: this runs on the connect path and must not add a
     * request, a lock or a wait there.
     */
    fun logAtConnect(ctx: Context) {
        if (!isConfigured()) {
            ConnectionLog.record(
                "$TAG: remote list off (no official URL configured) — the compiled-in entries are the list"
            )
            return
        }
        val state = describe(ctx)
        ConnectionLog.record(
            if (state == null) {
                "$TAG: no verified list on disk yet — compiled-in entries in use until the first fetch"
            } else {
                "$TAG: verified list on disk — $state"
            }
        )
    }

    /** The core reports its own fetch failures; this names the file it left alone. */
    fun logFetchFailure(ctx: Context) {
        val kept = if (downloadFile(ctx).isFile) "previous verified list kept" else "compiled-in entries still in use"
        ConnectionLog.record("$TAG: fetch failed — $kept")
    }

    /**
     * Entries out of the downloaded package, as the core stores it.
     *
     * The file is not JSON: it is the publisher's authenticated data package —
     * zlib-compressed, holding `{data, signature, signingPublicKeyDigest}`, whose
     * `data` is the hex of a length-prefixed stream of server-entry records. That
     * layout was read off a live download (2026-12-11, 420 records) rather than
     * assumed, and the authentication of it stays the core's job: this only counts.
     *
     * Returns (entries, uniqueAddresses), or null when the file cannot be read —
     * a package still being written, or one from a format this does not know.
     */
    private fun countEntries(file: File): Pair<Int, Int>? = try {
        val inflated = inflate(file.readBytes()) ?: return null
        val packageJson = JSONObject(String(inflated, Charsets.UTF_8))
        val hex = packageJson.optString("data", "")
        if (hex.isEmpty()) return null
        val stream = String(hexToBytes(hex), Charsets.US_ASCII)
        val addresses = Regex("\"ipAddress\":\"([^\"]+)\"")
            .findAll(stream)
            .map { it.groupValues[1] }
            .toList()
        if (addresses.isEmpty()) null else addresses.size to addresses.toSet().size
    } catch (e: Exception) {
        null
    }

    /** zlib inflate of the whole file; null on anything unexpected. */
    private fun inflate(compressed: ByteArray): ByteArray? {
        val inflater = java.util.zip.Inflater()
        try {
            inflater.setInput(compressed)
            val out = java.io.ByteArrayOutputStream(compressed.size * 4)
            val buffer = ByteArray(64 * 1024)
            while (!inflater.finished()) {
                val read = try {
                    inflater.inflate(buffer)
                } catch (e: java.util.zip.DataFormatException) {
                    return null
                }
                if (read == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) return null
                    continue
                }
                out.write(buffer, 0, read)
            }
            return out.toByteArray()
        } finally {
            inflater.end()
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
