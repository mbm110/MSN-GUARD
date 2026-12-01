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

    /** Dropdown order. Index 0 is the default the editor opens on. */
    val sources: List<String> = listOf(SOURCE_7629, SOURCE_4785, SOURCE_CUSTOM)

    /** Strings.kt key for a source's dropdown label. */
    fun labelKey(source: String): String = when (source) {
        SOURCE_4785 -> "4785 resolvers"
        SOURCE_CUSTOM -> "Custom"
        else -> "7629 resolvers"
    }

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

    /** True for a list that ships in the APK, false for Custom. */
    fun isBuiltIn(source: String): Boolean = assetFor(source) != null

    /**
     * The built-in list for [source]. A config that somehow names a source with
     * no asset falls back to the default list rather than failing the connect.
     */
    fun read(context: Context, source: String): String {
        val asset = assetFor(source) ?: assetFor(DEFAULT_SOURCE)!!
        return context.assets.open(asset).bufferedReader().use { it.readText() }
    }

    /**
     * What a stored entry means, including every entry written before this
     * feature existed and therefore carrying no source at all:
     *
     *  - a source we know wins outright, whatever the text says;
     *  - no source but a filled box = text the user typed or imported, which is
     *    Custom (their content is kept, not replaced);
     *  - no source and an empty box = nothing of its own, so the default list.
     */
    fun normalize(source: String?, resolvers: String): String = when {
        !source.isNullOrBlank() && source in sources -> source
        !resolvers.isBlank() -> SOURCE_CUSTOM
        else -> DEFAULT_SOURCE
    }
}
