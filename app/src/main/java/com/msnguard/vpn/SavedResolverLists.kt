package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * 3.4.64: the resolver lists the user saved from a scan.
 *
 * A scan's healthy resolvers used to exist only in the editor's box until
 * Save wrote them into that one config. They can now be kept under a name and
 * picked for any config from the Resolver source menu, next to the two lists
 * that ship in the APK and Custom.
 *
 * Storage is one JSON array in SharedPreferences, in the shape the app's other
 * stores use. Each entry has a stable [id] — the list's identity, which never
 * changes — and a [name], which the user can retype. A source is named by the
 * id (`saved:<id>`), never by the name: a name can repeat and can be in any
 * language, and a config must keep pointing at the same list when the name is
 * edited.
 *
 * One entry is reserved: [LAST_SCAN_ID] holds the most recent finished scan
 * and is rewritten by every finished scan instead of adding an entry each
 * time, so the menu never fills with "Last scan (7)".
 */
object SavedResolverLists {

    private const val PREFS = "saved_resolver_lists"
    private const val KEY = "lists"

    /** Source prefix for a saved list; the rest of the source is the entry's id. */
    const val SOURCE_PREFIX = "saved:"

    /** The one entry a finished scan rewrites. */
    const val LAST_SCAN_ID = "last-scan"

    /** How many named lists a user may keep, so a typo repeated in a loop cannot grow the store without bound. */
    const val MAX_NAMED = 50

    data class Entry(val id: String, val name: String, val resolvers: String) {
        val source: String get() = SOURCE_PREFIX + id
    }

    private fun storage(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Every saved list, the most recently saved first; [LAST_SCAN_ID] always first. */
    fun all(context: Context): List<Entry> {
        val text = runCatching { storage(context).getString(KEY, "[]") }.getOrNull() ?: return emptyList()
        return runCatching { decode(text) }.getOrDefault(emptyList())
    }

    /** The entry a source names, or null when it names none (was deleted, or is not a saved list). */
    fun find(context: Context, source: String): Entry? {
        if (!source.startsWith(SOURCE_PREFIX)) return null
        val id = source.removePrefix(SOURCE_PREFIX)
        return all(context).firstOrNull { it.id == id }
    }

    /** The resolvers a source names, or null when the source is not a saved list. */
    fun resolversOf(context: Context, source: String): String? = find(context, source)?.resolvers

    /**
     * Keeps [resolvers] under [name] and returns its entry. An empty list is
     * never saved: there is nothing to connect with, and an entry that holds
     * nothing would only be a source that silently connects with nothing.
     *
     * When the named list is already full ([MAX_NAMED]) the oldest named entry
     * makes room; the last scan is not counted and is never the one dropped.
     */
    fun saveNamed(context: Context, name: String, resolvers: String): Entry? {
        if (SlipNetSettings.resolverTokens(resolvers).isEmpty()) return null
        val entries = all(context).toMutableList()
        val trimmed = name.trim()
        // Reuse an entry that already carries this exact list, so saving the
        // same scan twice under two names does not store it twice.
        val existing = entries.indexOfFirst { it.id != LAST_SCAN_ID && it.resolvers == resolvers }
        val id = if (existing >= 0) entries[existing].id else newId()
        val entry = Entry(id, trimmed.ifEmpty { defaultName() }, resolvers)
        if (existing >= 0) {
            entries.removeAt(existing)
        } else {
            val named = entries.filter { it.id != LAST_SCAN_ID }
            if (named.size >= MAX_NAMED) {
                val oldest = named.last()
                entries.removeAll { it.id == oldest.id }
            }
        }
        entries.add(0, entry)
        store(context, entries)
        return entry
    }

    /** Rewrites the one last-scan entry with [resolvers]; an empty result leaves the previous one in place. */
    fun saveLastScan(context: Context, resolvers: String): Entry? {
        if (SlipNetSettings.resolverTokens(resolvers).isEmpty()) return null
        val entries = all(context).filter { it.id != LAST_SCAN_ID }.toMutableList()
        val entry = Entry(LAST_SCAN_ID, "", resolvers)
        entries.add(0, entry)
        store(context, entries)
        return entry
    }

    /** Removes a saved list. A config still naming it falls back to the default list, as any unknown source does. */
    fun delete(context: Context, id: String) {
        store(context, all(context).filter { it.id != id })
    }

    private fun newId(): String = java.util.UUID.randomUUID().toString().take(12)

    private fun defaultName(): String = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US)
        .format(java.util.Date())

    private fun decode(text: String): List<Entry> {
        val arr = JSONArray(text)
        val out = ArrayList<Entry>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val id = o.optString("id")
            val resolvers = o.optString("resolvers")
            if (id.isEmpty() || resolvers.isEmpty()) continue
            out.add(Entry(id, o.optString("name"), resolvers))
        }
        return out
    }

    private fun store(context: Context, entries: List<Entry>) {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(JSONObject().apply {
                put("id", e.id)
                put("name", e.name)
                put("resolvers", e.resolvers)
            })
        }
        storage(context).edit().putString(KEY, arr.toString()).apply()
    }
}
