package com.msnguard.vpn

import java.util.Locale

/**
 * 3.4.63: what one editor page remembers about a resolver scan, so a scan that
 * stopped can be kept and continued instead of thrown away.
 *
 * Both scan paths — the engine's own `--scan-only` probe ([EngineScanner]) and
 * the two-phase SlipNet probe ([SlipNetResolverScan]) — answer with the same
 * two things: which resolvers were *healthy*, and which were *scanned* at all.
 * Everything else the Stop / keep / Resume behaviour needs is arithmetic on
 * those two lists, and all of it lives here as pure functions, so it can be
 * pinned by a unit test instead of being discovered on a phone.
 *
 * Identity, not spelling
 * ----------------------
 * The engine spells every resolver `ip:port` — `8.8.8.8` comes back as
 * `8.8.8.8:53` — while the list it was given may say either. A resolver is
 * therefore matched by [identity]: its host and its port, with the default
 * port made explicit and the host lower-cased. Two spellings of one endpoint
 * are one resolver everywhere here.
 */
object ResolverScanState {

    /** The port a resolver token means when it names none. */
    private const val DEFAULT_PORT = 53

    /**
     * `ip`, `ip:port`, `[v6]` or `[v6]:port` to `host:port`, or null for a
     * token that is not one of those. Lower-case and bracket-free, so `8.8.8.8`
     * and `8.8.8.8:53` are the same key, and so are `[2001:db8::1]:53` and
     * `[2001:DB8::1]`.
     *
     * Only an IP *literal* has an identity. A host name, a CIDR (`10.0.0.0/8`)
     * or any other line gets null and is known by its text instead ([key]) —
     * giving such a line a made-up identity would make the engine's own report
     * of it fail to match, and a Resume would hand it to the engine forever.
     *
     * No name lookup: this only reshapes text, so it is safe on any thread and
     * never blocks on a network that may be the very thing being diagnosed.
     */
    fun identity(token: String): String? {
        val t = token.trim()
        if (t.isEmpty() || t.startsWith("#")) return null
        if (t.startsWith("[")) {
            val close = t.indexOf(']')
            if (close < 0) return null
            val host = t.substring(1, close)
            if (!isIpv6Literal(host)) return null
            val rest = t.substring(close + 1)
            val port = when {
                rest.isEmpty() -> DEFAULT_PORT
                rest.startsWith(":") -> rest.substring(1).toIntOrNull() ?: return null
                else -> return null
            }
            if (port !in 1..65535) return null
            // The brackets stay: `2001:db8::1:53` would read as another address.
            return "[${host.lowercase(Locale.ROOT)}]:$port"
        }
        val first = t.indexOf(':')
        if (first < 0) {
            if (!isIpv4Literal(t)) return null
            return "${t.lowercase(Locale.ROOT)}:$DEFAULT_PORT"
        }
        // More than one colon is a bare IPv6, which is only valid bracketed.
        if (t.indexOf(':', first + 1) >= 0) return null
        val host = t.substring(0, first)
        val port = t.substring(first + 1).toIntOrNull() ?: return null
        if (!isIpv4Literal(host) || port !in 1..65535) return null
        return "${host.lowercase(Locale.ROOT)}:$port"
    }

    /** Dotted quad, four decimal octets of 0–255, each written without a leading zero. */
    private fun isIpv4Literal(text: String): Boolean {
        val parts = text.split('.')
        if (parts.size != 4) return false
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' }) return false
            if (part.length > 1 && part[0] == '0') return false
            if (part.toInt() > 255) return false
        }
        return true
    }

    /**
     * An IPv6 address as written between brackets: only hex digits, colons
     * and at most one `%zone`, with `::` standing for the zero groups at most
     * once.
     *
     * Checked by shape on purpose. The platform parser accepts more than an
     * address (it resolves a host name, and reads `1.2.3` as `1.2.0.3`), and a
     * lookup is the last thing a scan that diagnoses the network should do.
     */
    private fun isIpv6Literal(text: String): Boolean {
        if (text.isEmpty() || text.indexOf(':') < 0) return false
        val address = if (text.indexOf('%') >= 0) text.substring(0, text.indexOf('%')) else text
        if (address.isEmpty() || address == "::" || address.contains(":::")) return false
        val doubled = address.split("::", limit = 2)
        if (doubled.size == 2 && doubled[1].contains("::")) return false
        var groups = 0
        for (side in doubled) {
            if (side.isEmpty()) continue
            for (group in side.split(':')) {
                if (group.isEmpty() || group.length > 4 ||
                    group.any { it.lowercaseChar() !in '0'..'9' && it.lowercaseChar() !in 'a'..'f' }
                ) return false
                groups++
            }
        }
        // Eight groups at most, and fewer only where `::` stands for the rest.
        return groups <= 8 && (doubled.size == 2 || groups == 8)
    }

    /**
     * The key one resolver is known by: [identity] when it has one, otherwise
     * its trimmed, lower-cased spelling.
     *
     * The fallback matters for a line the engine rejects as malformed (a CIDR,
     * say): the engine still reports it as scanned, and without a key for it a
     * Resume would hand the same line to the engine forever.
     */
    private fun key(token: String): String = identity(token) ?: token.trim().lowercase(Locale.ROOT)

    /**
     * The resolvers of [list] a scan has not passed a verdict on yet, in the
     * order [list] names them — what a Resume continues from.
     *
     * [scanned] is whatever the scan reported as reached, in its own spelling;
     * matching is by [identity], so the engine's `8.8.8.8:53` marks the list's
     * `8.8.8.8` as scanned. A blank line or comment is never a resolver.
     */
    fun remaining(list: List<String>, scanned: List<String>): List<String> {
        val done = scanned.map(::key).toHashSet()
        return list.filter { it.isNotBlank() && key(it) !in done }
    }

    /**
     * The resolver lines of [listText], one per non-blank, non-comment line,
     * exactly as [EngineScanner.resolverCount] counts them — the engine reads
     * its list line by line, so this is the list a Resume must stay faithful to.
     *
     * Not [SlipNetSettings.resolverTokens]: that also splits on spaces and
     * commas, which would cut a line the engine treats as one.
     */
    fun engineLines(listText: String): List<String> =
        listText.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }

    /**
     * The resolvers of [listText] a scan has not passed a verdict on yet, as
     * the text the engine's `client_resolvers.txt` takes: one per line, list
     * order, nothing the scan already reached. Blank lines and comments are
     * dropped, because [engineLines] never carried them.
     */
    fun remainingText(listText: String, scanned: List<String>): String =
        remaining(engineLines(listText), scanned).joinToString("\n")

    /**
     * [fresh] resolvers added to [kept], with no resolver twice, in the order
     * of [list] — the order the user sees and the engine reads.
     *
     * Both lists may mix spellings; [identity] decides what is the same. A
     * healthy resolver whose spelling is not in [list] at all (the engine
     * normalising a host name, say) is appended after the ones that are, in
     * the order it arrived, so nothing healthy is ever lost.
     */
    fun mergeHealthy(kept: List<String>, fresh: List<String>, list: List<String>): List<String> {
        val seen = HashSet<String>()
        val all = ArrayList<String>()
        for (token in kept + fresh) {
            if (token.isBlank()) continue
            if (seen.add(key(token))) all.add(token)
        }
        // Re-order to follow [list], keeping each resolver's FIRST spelling.
        val order = HashMap<String, Int>()
        list.forEachIndexed { index, token -> order.putIfAbsent(key(token), index) }
        val known = all.filter { key(it) in order }
        val unknown = all.filter { key(it) !in order }
        return known.sortedBy { order.getValue(key(it)) } + unknown
    }

    /**
     * True when a stopped scan has something left to continue: [remaining]
     * is not empty.
     */
    fun canResume(list: List<String>, scanned: List<String>): Boolean =
        remaining(list, scanned).isNotEmpty()

    /**
     * The resolvers reached across several runs, with no resolver twice, in
     * the order they were first reached. [earlier] is what the runs before
     * this one reached, [now] what this run did.
     *
     * Matching is by [key] like everywhere here, so the engine's `8.8.8.8:53`
     * and the list's `8.8.8.8` are one resolver and are not counted twice.
     */
    fun mergeReached(earlier: List<String>, now: List<String>): List<String> {
        val seen = HashSet<String>()
        val out = ArrayList<String>(earlier.size + now.size)
        for (token in earlier + now) {
            if (token.isBlank()) continue
            if (seen.add(key(token))) out.add(token)
        }
        return out
    }
}
