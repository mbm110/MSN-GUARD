package com.msnguard.vpn

import android.content.Context

/**
 * The resolver lists a MasterDNS config can hand to the engine (3.4.45).
 *
 * Three sources, in the order the editor's dropdown shows them: the two lists
 * that ship inside the APK, and Custom — the user's own text. Exactly one of
 * them is authoritative for a config, which is what [source] records.
 *
 * The built-in lists live in assets and are read here, never inlined into
 * Kotlin: a 7629-line literal in source would be a megabyte of code to compile,
 * and the numbers would drift from the files the day either list changes.
 */
object MasterDnsResolvers {

    /** The 7629-line list; also what a config with no source of its own means. */
    const val SOURCE_7629 = "7629"
    /** The 4785-line list. */
    const val SOURCE_4785 = "4785"
    /** The config's own text, typed, pasted or imported from a TXT file. */
    const val SOURCE_CUSTOM = "custom"

    /** A new config, and every pre-3.4.45 config without its own text. */
    const val DEFAULT_SOURCE = SOURCE_7629

    /** The three sources that need nothing stored; dropdown order starts here. */
    val builtInSources: List<String> = listOf(SOURCE_7629, SOURCE_4785, SOURCE_CUSTOM)

    /**
     * Dropdown order. Index 0 is the default the editor opens on.
     *
     * 3.4.64: the lists the user saved from a scan follow the three built-ins,
     * most recently saved first ([SavedResolverLists]). Callers that hold a
     * Context pass the saved lists in; without one the three built-ins are the
     * whole answer, as they were before.
     */
    fun sources(saved: List<SavedResolverLists.Entry> = emptyList()): List<String> =
        builtInSources + saved.map { it.source }

    /**
     * True for a source string that is one of the known ones: a built-in, or a
     * saved list that still exists.
     */
    fun isKnown(source: String, saved: List<SavedResolverLists.Entry> = emptyList()): Boolean =
        source in builtInSources || saved.any { it.source == source }

    /** Strings.kt key for a built-in source's dropdown label. */
    fun labelKey(source: String): String = when (source) {
        SOURCE_4785 -> "4785 resolvers"
        SOURCE_CUSTOM -> "Custom"
        else -> "7629 resolvers"
    }

    /**
     * The label the dropdown shows for [source]: the saved list's own name for
     * a saved list, the translated key for a built-in. The reserved last-scan
     * entry has a translated label of its own.
     */
    fun label(source: String, saved: List<SavedResolverLists.Entry> = emptyList()): String =
        saved.firstOrNull { it.source == source }?.let { entry ->
            if (entry.id == SavedResolverLists.LAST_SCAN_ID || entry.name.isBlank()) "Last scan"
            else entry.name
        } ?: labelKey(source)

    /** Placeholder shown inside the empty resolver box for a built-in source. */
    fun hintKey(source: String): String? = when (source) {
        SOURCE_7629 -> "7629 built-in resolvers"
        SOURCE_4785 -> "4785 built-in resolvers"
        else -> null
    }

    /** The asset carrying [source], or null for Custom. */
    fun assetFor(source: String): String? = when (source) {
        SOURCE_7629 -> "resolvers_7629.txt"
        SOURCE_4785 -> "resolvers_4785.txt"
        else -> null
    }

    /** True for a list that ships in the APK, false for Custom and for a saved list. */
    fun isBuiltIn(source: String): Boolean = assetFor(source) != null

    /**
     * The built-in list for [source]. A config that somehow names a source with
     * no asset falls back to the default list rather than failing the connect.
     *
     * Not for a saved list: that list is not in the APK, so [read] answers it.
     */
    private fun readBuiltIn(context: Context, source: String): String {
        val asset = assetFor(source) ?: assetFor(DEFAULT_SOURCE)!!
        return context.assets.open(asset).bufferedReader().use { it.readText() }
    }

    /**
     * The list a config hands to the engine.
     *
     * A saved list is answered from what the user stored, so every reader on
     * the connect path gets it by calling here as it always did. A source that
     * is not a built-in and not a saved list that still exists falls back to
     * the default list rather than failing the connect.
     */
    fun read(context: Context, source: String): String =
        SavedResolverLists.resolversOf(context, source) ?: readBuiltIn(context, source)

    /**
     * What a stored entry means, including every entry written before this
     * feature existed and therefore carrying no source at all:
     *
     *  - a source we know wins outright, whatever the text says;
     *  - no source but a filled box = text the user typed or imported, which is
     *    Custom (their content is kept, not replaced);
     *  - no source and an empty box = nothing of its own, so the default list.
     *
     * A saved list counts as known only while it still exists; a config whose
     * list was deleted keeps its own text and reads as Custom, exactly as if
     * the user had typed it.
     */
    fun normalize(source: String?, resolvers: String, saved: List<SavedResolverLists.Entry> = emptyList()): String = when {
        !source.isNullOrBlank() && isKnown(source, saved) -> source
        !resolvers.isBlank() -> SOURCE_CUSTOM
        else -> DEFAULT_SOURCE
    }

    /**
     * 3.4.75 (work 11): the resolver list in the shape the engine is given.
     *
     * One entry per line — blank lines and `#` comments gone, an inline comment
     * cut off with its entry kept, and entries that arrived comma- or
     * semicolon-separated from a pasted or imported list split apart. Duplicates
     * are dropped and the result is sorted, so two sessions of the same profile
     * hand the engine byte-identical files and their logs can be compared.
     *
     * Sorting is plain string order on purpose: an entry is `host:port` and the
     * engine ranks the list itself, so this only has to be deterministic, not
     * meaningful. A list that is empty or all comments comes back empty, which
     * the caller refuses rather than starting an engine with nothing to scan.
     */
    fun ordered(text: String): String {
        if (text.isBlank()) return ""
        val entries = LinkedHashSet<String>()
        text.lineSequence().forEach { raw ->
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) return@forEach
            line.split(',', ';').forEach { part ->
                val entry = part.trim()
                if (entry.isNotEmpty()) entries.add(entry)
            }
        }
        return entries.sorted().joinToString("\n")
    }
}
