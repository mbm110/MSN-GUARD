package com.msnguard.vpn

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * The settings links this device has imported.
 *
 * An entry is the link itself plus the name it was given, stored as one JSON array
 * in a preference. The link is kept verbatim — not re-derived from the live
 * settings — because it is what the user shares, edits and re-applies; re-deriving
 * would let a later settings change silently rewrite an entry the user saved.
 *
 * Duplicates are judged by the settings a link carries, not by its text: the name
 * lives in the fragment, so the same tunnel under two names is the same entry. A
 * second import of the same settings is refused and the user is pointed at the
 * entry that already exists.
 */
object AetherLinkStore {

    const val PREF = "aether_link_entries"

    data class Entry(
        val id: String,
        val label: String,
        val link: String,
        val addedAt: Long,
    )

    fun all(context: Context): List<Entry> {
        val raw = context.profiled().getString(PREF, null) ?: return emptyList()
        val array = try {
            JSONArray(raw)
        } catch (_: Exception) {
            return emptyList()
        }
        val out = mutableListOf<Entry>()
        for (at in 0 until array.length()) {
            val item = array.optJSONObject(at) ?: continue
            val link = item.optString("link").trim()
            if (link.isEmpty()) continue
            out += Entry(
                id = item.optString("id").ifBlank { link.hashCode().toString() },
                label = item.optString("label").ifBlank { AetherLink.DEFAULT_LABEL },
                link = link,
                addedAt = item.optLong("addedAt", 0L),
            )
        }
        return out
    }

    /** The entry that already carries [link]'s settings, or null. */
    fun find(context: Context, link: String): Entry? {
        val wanted = same(link)
        return all(context).firstOrNull { same(it.link) == wanted }
    }

    /** Adds [link]; null when its settings are already saved (nothing is written). */
    fun add(context: Context, link: String, label: String): Entry? {
        if (!AetherLink.isLink(link)) return null
        if (find(context, link) != null) return null
        val entry = Entry(
            id = "l" + System.currentTimeMillis().toString(36),
            label = label.trim().ifBlank { AetherLink.DEFAULT_LABEL },
            link = link.trim(),
            addedAt = System.currentTimeMillis(),
        )
        write(context, all(context) + entry)
        return entry
    }

    /** Replaces the link and name of [id]; false when the new settings belong to
     *  another entry, so an edit cannot quietly create a duplicate. */
    fun update(context: Context, id: String, link: String, label: String): Boolean {
        if (!AetherLink.isLink(link)) return false
        val entries = all(context)
        val clash = entries.firstOrNull { it.id != id && same(it.link) == same(link) }
        if (clash != null) return false
        val moved = entries.map {
            if (it.id == id) it.copy(link = link.trim(), label = label.trim().ifBlank { AetherLink.DEFAULT_LABEL })
            else it
        }
        write(context, moved)
        return true
    }

    fun remove(context: Context, id: String) {
        write(context, all(context).filterNot { it.id == id })
    }

    /** The link as it should be shared: exactly what was saved, name included. */
    fun share(entry: Entry): String = entry.link

    /**
     * The settings a link carries, as one comparable string: the scheme and
     * authority, then the query pairs sorted, with the name dropped. Two links with
     * the same tunnel and different names compare equal.
     */
    fun same(link: String): String {
        val text = link.trim()
        if (!text.startsWith(AetherLink.SCHEME)) return text
        val body = text.removePrefix(AetherLink.SCHEME)
        val authority = body.substringBefore('?').substringBefore('#')
        val query = body.substringAfter('?', "").substringBefore('#')
        val pairs = query.split('&').filter { it.contains('=') }.sorted()
        return AetherLink.SCHEME + authority + "?" + pairs.joinToString("&")
    }

    private fun write(context: Context, entries: List<Entry>) {
        val array = JSONArray()
        for (entry in entries) {
            array.put(
                JSONObject()
                    .put("id", entry.id)
                    .put("label", entry.label)
                    .put("link", entry.link)
                    .put("addedAt", entry.addedAt),
            )
        }
        context.profiled().edit().putString(PREF, array.toString()).apply()
    }
}
