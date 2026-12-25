package com.msnguard.vpn

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * A settings link: `aether://[gateway]?k=v&k=v…#label`.
 *
 * The shape is a plain query string, not a base64 or JSON envelope: every value is
 * percent-encoded, keys are written as they are, and the fragment is the entry's
 * name. The only JSON it can carry is the *value* of `fm` (a final mask), which
 * travels opaquely.
 *
 * This file reads and writes that format and nothing else: it holds no Android
 * dependency, no preference key and no UI text, so the same rules can be checked
 * by a test away from the app. Mapping a [Settings] onto the app's own settings,
 * and the preview the user confirms, live in the reader that calls this.
 *
 * Two things are deliberate:
 *
 * * A value this app has no place for is kept in [Settings.extras] instead of
 *   being thrown away, so a link comes back out as it went in.
 * * A link that says "no WARP at all" (`psiphon=only`, `tor=only`) is refused
 *   with a reason rather than applied as something it is not: this app's promise
 *   is a whole-device WARP tunnel, and connecting without one while showing the
 *   tunnel as up is exactly the failure the refusal avoids.
 */
object AetherLink {

    const val SCHEME = "aether://"

    /** What carries what. [masque] needs the MASQUE handshake, [hops] is how many
     *  addresses the shape dials, [distinctHops] when the core requires the two
     *  hops to be different addresses (AetherOption.kt:27,30). */
    enum class Method(val token: String, val masque: Boolean, val hops: Int, val distinctHops: Boolean = false) {
        MASQUE("masque", true, 1),
        WIREGUARD("wg", false, 1),
        WARP_IN_WARP("gool", false, 2, true),
        MASQUE_IN_MASQUE("mim", true, 2, true),
        WIREGUARD_IN_MASQUE("wg-over-masque", true, 2);

        companion object {
            fun of(raw: String?): Method? = values().firstOrNull { it.token == raw }
        }
    }

    enum class Transport(val token: String) {
        H3("h3"), H2("h2");

        companion object {
            fun of(raw: String?): Transport = values().firstOrNull { it.token == raw } ?: H3
        }
    }

    enum class IpMode(val token: String) {
        V4("v4"), V6("v6"), BOTH("both");

        companion object {
            fun of(raw: String?): IpMode = values().firstOrNull { it.token == raw } ?: V4
        }
    }

    enum class Scan(val token: String) {
        TURBO("turbo"), BALANCED("balanced"), THOROUGH("thorough"),
        VERIFIED("verified"), IRONCLAD("ironclad");

        companion object {
            /** The older name for [VERIFIED] is still written by older links. */
            fun of(raw: String?): Scan = when (raw) {
                "stealth" -> VERIFIED
                else -> values().firstOrNull { it.token == raw } ?: BALANCED
            }
        }
    }

    enum class Print(val token: String) {
        CHROME("chrome"), FIREFOX("firefox"), SEMI_PYTHON("semi-python"), GO("go"),
        SAFARI("safari"), ANDROID("android"), RANDOM("random"), DEFAULT("default");

        companion object {
            fun of(raw: String?): Print = values().firstOrNull { it.token == raw } ?: CHROME
        }
    }

    enum class Opener(val token: String) {
        AUTO("auto"), STUN("stun"), QUIC_V2("quic-v2"), OFF("off");

        companion object {
            fun of(raw: String?): Opener = values().firstOrNull { it.token == raw } ?: AUTO
        }
    }

    /** The settings a link carries, as this app understands them. */
    data class Settings(
        val gateway: String? = null,
        val method: Method = Method.WIREGUARD,
        val transport: Transport = Transport.H3,
        /** True when the link itself names a transport (so h3 is a real pick,
         *  not just the format default standing in for "device default"). */
        val transportStated: Boolean = false,
        val ip: IpMode = IpMode.V4,
        val scan: Scan = Scan.BALANCED,
        val sni: String? = null,
        val print: Print = Print.CHROME,
        val opener: Opener = Opener.AUTO,
        val ech: Boolean = false,
        val echDns: String? = null,
        val echDomain: String? = null,
        val fragment: Boolean = false,
        val fragmentSize: String? = null,
        val fragmentDelay: String? = null,
        val dns: String? = null,
        val exitLoc: String? = null,
        val nat64: String? = null,
        val outer: String? = null,
        val inner: String? = null,
        val noize: String? = null,
        val label: String = DEFAULT_LABEL,
        /** Keys the format carries and this app has no place for, kept verbatim
         *  and in the order they arrived. */
        val extras: Map<String, String> = emptyMap(),
        /** 3.5.33: the raw `handshake_via` value, kept for the link. A real
         *  two-letter country or an explicit Foreign reference means Foreign IP
         *  ([foreign]); "auto" is the old spelling and means Direct. */
        val handshakeVia: String? = null,
    ) {
        /** 3.5.33: Foreign IP when the link names a real country or Foreign. */
        val foreign: Boolean get() = WarpParams.isForeignRef(handshakeVia)
    }

    /** Why a value did not become a setting. Codes, so the caller owns the words. */
    enum class Note {
        /** The authority was a hostname, a portless address or an out-of-range port. */
        GATEWAY_DROPPED,
        /** A hop was not `address:port`. */
        HOP_DROPPED,
        /** A key arrived with a value this format does not accept for it. */
        VALUE_DROPPED,
        /** A key is kept in extras: the link carries it, this app has no setting. */
        NOT_APPLIED,
        /**
         * The `sni` value is refused as a whole: a name in its list is not a
         * server name (it carries a separator such as `;`, an address, or is
         * empty). The list is cut on commas only; a semicolon is not a separator.
         */
        SNI_REFUSED,
        /** Text followed the link; it was not read as part of it and is kept in the log. */
        TEXT_AFTER_LINK,
    }

    /** What parsing produced: settings, the notes worth showing, or a refusal. */
    sealed class Outcome {
        data class Ok(val settings: Settings, val notes: List<Note>) : Outcome()
        data class No(val reason: Reason) : Outcome()
    }

    enum class Reason {
        NOT_A_LINK,
        UNREADABLE,
        PSIPHON_ONLY,
        TOR_ONLY,
        NO_SETTINGS,
    }

    const val DEFAULT_LABEL = "Aether"

    /** Keys this file maps onto [Settings]; everything else is an extra. */
    private val KNOWN = setOf(
        "protocol", "transport", "ip", "scan", "noize", "sni", "fingerprint", "opener",
        "ech", "ech_dns", "ech_domain", "fragment", "fragment_size", "fragment_delay",
        "dns", "exit_loc", "nat64", "outer", "inner",
        // 3.5.31: the name's own mode and value, as another writer spells them.
        // Both map onto the app's one server-name setting, see sniFromMode.
        "masque_sni_mode", "masque_sni",
    )

    /** Keys carried in [Settings.extras]: read, kept, written back, never applied. */
    private val OPAQUE = setOf(
        "psiphon", "psiphon_mode", "psiphon_tactics", "psiphon_bundled", "cdn_ips",
        "cdn_sni", "cdn_sets", "region", "tor", "tor_bridges", "tor_relays", "bridges",
        "handshake_via", "fm", "dialMode", "tut",
    )

    /** True when [text] looks like one of these links, before any parsing. */
    fun isLink(text: String?): Boolean = text?.trim()?.startsWith(SCHEME) == true

    /**
     * The first link inside [text]: a share sheet sends the link alone, a picked
     * file can hold a header above it. Null when there is none.
     */
    fun linkIn(text: String?): String? {
        val body = text ?: return null
        val at = body.indexOf(SCHEME)
        if (at < 0) return null
        return cutAtLinkEnd(body.substring(at)).trim().takeIf { it.length > SCHEME.length }
    }

    /**
     * 3.5.51 piece-two item 3: a link glued to a comma, a semicolon or a closing
     * bracket ends at that character instead of swallowing the rest of the line.
     */
    private fun cutAtLinkEnd(tail: String): String {
        // 3.5.51 piece-two fix item 1: a comma or a semicolon inside the link's
        // own text — a bracketed IPv6 gateway, an SNI or DNS list in the query,
        // a quoted value — is part of the link. The link ends at the first
        // separator that sits at the link's top level: not inside [..] or a
        // quote, and either before the query or, inside the query, a comma or
        // semicolon that starts an empty value ("a=1,,b") or follows another
        // separator — a separator right after a value is a list the link keeps.
        var end = -1
        var depth = 0
        var inQuote = 0
        var inQuery = false
        var inFragment = false
        var lastWasSeparator = false
        var valueOpen = false
        for (i in tail.indices) {
            val c = tail[i]
            when {
                // A quote opens only inside a value (after '='), and whitespace
                // ends the link inside it too: an unmatched quote or apostrophe
                // glued to the link never swallows the rest of the line.
                // A quote opens only inside the query, right after '=' (a quoted
                // value), and whitespace ends the link inside it too — an
                // unmatched quote or apostrophe glued to the link never swallows
                // the rest of the line.
                inQuote != 0 -> when (c) {
                    inQuote.toChar() -> inQuote = 0
                    else -> if (c.isWhitespace()) { end = i; break }
                }
                c == '"' || c == '\'' -> {
                    if (inQuery && valueOpen) inQuote = c.code else { end = i; break }
                }
                depth > 0 -> if (c == ']') depth--
                inFragment -> when (c) {
                    // the name after # is a single word: the first separator
                    // that follows it ends the link
                    ',' , ';' , '>' , '"' , '\'' , ')' -> { end = i; break }
                    else -> if (c.isWhitespace()) { end = i; break }
                }
                inQuery -> when (c) {
                    '&' -> { lastWasSeparator = true; valueOpen = false }
                    '=' -> valueOpen = true
                    '#' -> { inFragment = true; inQuery = false }
                    ']' , '>' -> { end = i; break }
                    ',' , ';' -> {
                        // a separator inside the query is a list the value
                        // carries ("sni=a,b", "dns=1.1.1.1,8.8.8.8") and stays.
                        // It ends the link when what follows is a new key with a
                        // value ("x=1;y=2" — two links glued together) or another
                        // link of this app; an empty item (",,") ends it too.
                        // The lookahead is anchored: only a whole new key of the
                        // link ("key=value", the key made of name characters and
                        // nothing but) that ends at '&' or '#' is a second link.
                        // A list item such as "note=hi" inside a value that runs
                        // on to '&' is not.
                        val rest = tail.substring(i + 1).substringBefore('#')
                        val nextKey = Regex("^[A-Za-z0-9_-]+=[^&]*&").containsMatchIn(rest)
                        if (lastWasSeparator || tail.startsWith(SCHEME, i + 1) || nextKey) {
                            end = i; break
                        }
                    }
                    // anything else is part of a value — except whitespace,
                    // which ends the link inside the query too
                    else -> if (c.isWhitespace()) { end = i; break } else lastWasSeparator = false
                }
                else -> when (c) {
                    '[' -> depth++
                    '?' -> { inQuery = true; lastWasSeparator = true }
                    '#' -> { inFragment = true }
                    ']' , '>' , '"' , '\'' , ')' -> { end = i; break }
                    ',' , ';' , '،' -> { end = i; break }
                    else -> if (c.isWhitespace()) { end = i; break }
                }
            }
        }
        if (end < 0) end = tail.length
        var link = tail.substring(0, end)
        while (link.isNotEmpty() &&
            (link.last() == ',' || link.last() == ';' || link.last() == '.' || link.last() == '،')
        ) {
            link = link.dropLast(1)
        }
        return link
    }

    /**
     * 3.5.51 item 3: every aether:// link on the clipboard, also when several
     * sit on one line beside other text.
     */
    fun linksIn(text: String?): List<String> {
        val body = text ?: return emptyList()
        val out = ArrayList<String>()
        var from = 0
        while (true) {
            val at = body.indexOf(SCHEME, from)
            if (at < 0) break
            val link = cutAtLinkEnd(body.substring(at))
            if (link.length > SCHEME.length) out.add(link)
            from = at + SCHEME.length
        }
        return out.distinct()
    }

    /** One aether:// link and the text that belongs to it (3.5.54). */
    data class LinkText(val link: String, val text: String)

    /**
     * 3.5.54: every aether:// link once, in order, each with only the text
     * after it up to the next link. The card parses [LinkText.text], so a
     * second link's card carries its own words instead of the first link's.
     */
    fun linksWithTextIn(text: String?): List<LinkText> {
        val body = text ?: return emptyList()
        data class Hit(val start: Int, val link: String)
        val hits = ArrayList<Hit>()
        var from = 0
        while (true) {
            val at = body.indexOf(SCHEME, from)
            if (at < 0) break
            val link = cutAtLinkEnd(body.substring(at))
            if (link.length > SCHEME.length) hits.add(Hit(at, link))
            from = at + SCHEME.length
        }
        val out = ArrayList<LinkText>()
        val seen = HashSet<String>()
        for ((i, hit) in hits.withIndex()) {
            if (!seen.add(hit.link)) continue
            val start = if (out.isEmpty()) 0 else hit.start
            val end = if (i + 1 < hits.size) hits[i + 1].start else body.length
            val slice = body.substring(start, end).trimEnd(' ', '\t', '\n', '\r', ',', ';', '،')
            out.add(LinkText(hit.link, slice))
        }
        return out
    }

    /** Reads a link. Never throws: a link this file cannot read is a [Outcome.No]. */
    fun parse(text: String?): Outcome {
        val whole = text?.trim().orEmpty()
        val raw = (linkIn(whole) ?: whole).trim()
        if (!raw.startsWith(SCHEME)) return Outcome.No(Reason.NOT_A_LINK)
        // 3.5.51 piece two, fix 2: text that followed the link was cut away to
        // read the link; it is never dropped in silence — it is said in a note.
        val after = whole.substring(whole.indexOf(raw) + raw.length).trim()
        val trailingText = after.isNotEmpty() &&
            // not another link of a list, with whatever separator sits before it
            !after.startsWith(SCHEME) && !after.trimStart(',', ';', '،', ' ', '\n', '\t').startsWith(SCHEME)
        val uri = try {
            URI(fixIllegal(raw))
        } catch (_: Exception) {
            return Outcome.No(Reason.UNREADABLE)
        }
        val query = queryOf(uri)
        val notes = mutableListOf<Note>()
        if (trailingText) notes += Note.TEXT_AFTER_LINK

        // A link that turns the tunnel off entirely is not this app's to apply.
        when (query["psiphon"]) {
            "only" -> return Outcome.No(Reason.PSIPHON_ONLY)
        }
        when (query["tor"]) {
            "only" -> return Outcome.No(Reason.TOR_ONLY)
        }
        if (query.isEmpty() && uri.rawAuthority.isNullOrEmpty() && uri.rawFragment.isNullOrEmpty()) {
            return Outcome.No(Reason.NO_SETTINGS)
        }

        val method = Method.of(query["protocol"]) ?: Method.WIREGUARD
        if (query.containsKey("protocol") && Method.of(query["protocol"]) == null) {
            notes += Note.VALUE_DROPPED
        }
        // java.net.URI, not the platform Uri: this file stays off Android, and
        // `host` is what it offers (the platform Uri's own host field is Android-only).
        val bare = (uri.host ?: "").replace("[", "").replace("]", "")
        val gateway = endpoint(bare, uri.port)
        if (gateway == null && bare.isNotEmpty()) notes += Note.GATEWAY_DROPPED

        val outer = endpointOf(query["outer"])
        val inner = endpointOf(query["inner"])
        if (query.containsKey("outer") && outer == null) notes += Note.HOP_DROPPED
        if (query.containsKey("inner") && inner == null) notes += Note.HOP_DROPPED
        // Two hops on one address is one hop, not two — only where the core
        // asks for two different ones (AetherOption.kt:30: GOOL and MIM).
        // WireGuard over MASQUE is two hops too (AetherOption.kt:27) but keeps
        // the inner hop when it shares the outer's host (AetherFmt.kt:108).
        val dedupedInner = if (method.distinctHops && inner != null && outer != null &&
            hostOf(inner) == hostOf(outer)
        ) null else inner

        val fragmentSize = rangeOf(query["fragment_size"], 1, 4096)
        val fragmentDelay = rangeOf(query["fragment_delay"], 0, 1000)
        if (query.containsKey("fragment_size") && fragmentSize == null) notes += Note.VALUE_DROPPED
        if (query.containsKey("fragment_delay") && fragmentDelay == null) notes += Note.VALUE_DROPPED

        val ech = query["ech"] == "1"
        // 3.5.31: the server name arrives either as the format's own `sni` or as
        // the `masque_sni_mode` + `masque_sni` pair. Both are the same setting in
        // this app, so both are read here instead of landing in extras.
        val sni = if (query.containsKey("masque_sni_mode") || query.containsKey("masque_sni")) {
            sniFromMode(query["masque_sni_mode"], query["masque_sni"], notes)
        } else {
            // 3.5.51 piece two, fix 2: a refused list is said in words, never
            // dropped in silence — the whole value is refused, not one name of it.
            val raw = query["sni"]
            val value = sniOf(raw)
            if (value == null && !raw.isNullOrBlank()) notes += Note.SNI_REFUSED
            value
        }
        val dns = canonicalList(query["dns"], ",")
        val exitLoc = query["exit_loc"]?.replace(Regex("\\s+"), "")?.uppercase()?.ifEmpty { null }
        // 3.5.32: nat64 is kept whatever the method says; [WarpParams.fates]
        // reports it as not applied unless the shape is WireGuard-in-MASQUE.
        val nat64 = query["nat64"]?.ifBlank { null }

        val extras = LinkedHashMap<String, String>()
        for ((key, value) in query) {
            when (key) {
                in KNOWN -> Unit
                in OPAQUE -> extras[key] = value
                else -> extras[key] = value
            }
        }
        // 3.5.32: `handshake_via` is kept raw. A real country reference turns
        // FOREIGN on (Psiphon picks the country, nothing pinned); "auto" alone
        // is not a country reference and leaves FOREIGN off.
        val handshakeVia = extras.remove("handshake_via")?.trim()?.ifEmpty { null }
        if (extras.isNotEmpty()) notes += Note.NOT_APPLIED

        val settings = Settings(
            gateway = if (method.hops == 1) gateway else null,
            method = method,
            transport = Transport.of(query["transport"]),
            transportStated = query.containsKey("transport"),
            ip = IpMode.of(query["ip"]),
            scan = Scan.of(query["scan"]),
            sni = sni,
            print = Print.of(query["fingerprint"]),
            opener = Opener.of(query["opener"]),
            ech = ech,
            echDns = if (ech) query["ech_dns"]?.ifBlank { null } else null,
            echDomain = if (ech) query["ech_domain"]?.ifBlank { null } else null,
            fragment = query["fragment"] == "1",
            fragmentSize = fragmentSize,
            fragmentDelay = fragmentDelay,
            dns = dns,
            exitLoc = exitLoc,
            nat64 = nat64,
            outer = outer,
            inner = dedupedInner,
            noize = query["noize"]?.ifBlank { null },
            label = decode(uri.fragment.orEmpty()).ifEmpty { DEFAULT_LABEL },
            extras = extras,
            handshakeVia = handshakeVia,
        )
        return Outcome.Ok(settings, notes.distinct())
    }

    /**
     * Writes [settings] back out as a link.
     *
     * `protocol`, `scan` and `ip` are always written, as is the label; a value that
     * equals the format's default is left out, so two links that parse the same are
     * the same link. [Settings.extras] goes back out after the mapped keys.
     */
    fun build(settings: Settings): String {
        val query = LinkedHashMap<String, String>()
        query["protocol"] = settings.method.token
        query["scan"] = settings.scan.token
        // 3.5.32: a stated transport round-trips, including an explicit h3 pick.
        if (settings.method.masque && (settings.transportStated || settings.transport != Transport.H3)) {
            query["transport"] = settings.transport.token
        }
        query["ip"] = settings.ip.token
        settings.noize?.let {
            if (it != "auto") query["noize"] = it
        }
        settings.dns?.let { query["dns"] = it }
        settings.exitLoc?.let { query["exit_loc"] = it }
        if (settings.method.masque) {
            settings.sni?.let { if (it != "auto") query["sni"] = it }
            if (settings.fragment) {
                query["fragment"] = "1"
                settings.fragmentSize?.let { query["fragment_size"] = it }
                settings.fragmentDelay?.let { query["fragment_delay"] = it }
            }
            if (settings.print != Print.CHROME) query["fingerprint"] = settings.print.token
            if (settings.opener != Opener.AUTO) query["opener"] = settings.opener.token
        }
        if (settings.ech) {
            query["ech"] = "1"
            settings.echDns?.let { query["ech_dns"] = it }
            settings.echDomain?.let { query["ech_domain"] = it }
        }
        if (settings.method.hops == 2) {
            settings.outer?.let { query["outer"] = it }
            settings.inner?.let { query["inner"] = it }
        }
        settings.nat64?.let { query["nat64"] = it }
        settings.handshakeVia?.let { query["handshake_via"] = it }
        for ((key, value) in settings.extras) {
            if (!query.containsKey(key)) query[key] = value
        }
        val endpoint = if (settings.method.hops == 1) settings.gateway.orEmpty() else ""
        val queryText = query.entries.joinToString("&") { encode(it.key) + "=" + encode(it.value) }
        val label = settings.label.ifBlank { DEFAULT_LABEL }
        return SCHEME + endpoint + "?" + queryText + "#" + encode(label)
    }

    /** One line of the preview: what the link says and where it ends up. */
    data class Row(val field: String, val value: String, val applied: Boolean, val note: String = "")

    /**
     * The rows the confirm card shows, in the order the user reads them: the ones
     * this app will apply first, then — marked not applied — the ones it keeps for
     * the link's own sake.
     */
    fun preview(settings: Settings): List<Row> = WarpParams.fates(settings)

    // ---- parsing helpers ----

    /** A link may arrive with spaces or a pipe in it, which [URI] refuses. */
    private fun fixIllegal(url: String): String =
        url.replace(" ", "%20").replace("|", "%7C")

    /** `&`-separated pairs, split on the first `=`; a pair without one is dropped. */
    private fun queryOf(uri: URI): Map<String, String> {
        val raw = uri.rawQuery ?: return emptyMap()
        if (raw.isEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in raw.split("&")) {
            if (!pair.contains("=")) continue
            val at = pair.indexOf('=')
            val key = pair.substring(0, at)
            if (key.isEmpty()) continue
            out[key] = decode(pair.substring(at + 1))
        }
        return out
    }

    /** Percent-decoding where `+` is a literal plus, never a space. */
    private fun decode(value: String): String = try {
        URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
    } catch (_: Exception) {
        value
    }

    /** Percent-encoding where a space is written `%20`, never `+`. */
    private fun encode(value: String): String = try {
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")
    } catch (_: Exception) {
        value
    }

    /** `address:port` or null: the format carries an IP literal, never a name. */
    private fun endpointOf(text: String?): String? {
        val value = text?.trim().orEmpty()
        if (value.isEmpty()) return null
        val at = value.lastIndexOf(':')
        if (at <= 0 || at == value.length - 1) return null
        val host = value.substring(0, at).replace("[", "").replace("]", "")
        val port = value.substring(at + 1).toIntOrNull() ?: return null
        return endpoint(host, port)
    }

    private fun endpoint(host: String, port: Int): String? {
        if (host.isEmpty()) return null
        if (port !in 1..65535) return null
        if (!isAddress(host)) return null
        val bare = host.replace("[", "").replace("]", "")
        return if (bare.contains(':')) "[$bare]:$port" else "$bare:$port"
    }

    private fun hostOf(endpoint: String): String {
        val at = endpoint.lastIndexOf(':')
        if (at <= 0) return endpoint
        return endpoint.substring(0, at).replace("[", "").replace("]", "")
    }

    /** An IPv4 dotted quad or an IPv6 literal; a hostname is not either. */
    fun isAddress(text: String): Boolean {
        if (text.contains(':')) return text.count { it == ':' } >= 2 && isIpv6(text)
        val parts = text.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            val value = part.toIntOrNull() ?: return false
            part.isNotEmpty() && part.length <= 3 && value in 0..255 &&
                (part.length == 1 || part[0] != '0')
        }
    }

    private fun isIpv6(text: String): Boolean {
        if (text.isEmpty() || text.any { it != ':' && it != '.' && !it.isDigit() && it !in 'a'..'f' && it !in 'A'..'F' }) {
            return false
        }
        val halves = text.split("::")
        if (halves.size > 2) return false
        val groups = halves.flatMap { half -> if (half.isEmpty()) emptyList() else half.split(':') }
        if (halves.size == 1 && groups.size != 8) return false
        if (halves.size == 2 && groups.size > 7) return false
        return groups.all { it.length in 1..4 }
    }

    /** `n` or `min-max`, both bounds inside [low]..[high]; null when out of range. */
    internal fun rangeOf(text: String?, low: Int, high: Int): String? {
        val value = text?.trim().orEmpty()
        if (value.isEmpty()) return null
        val parts = value.split('-')
        if (parts.size > 2) return null
        val numbers = parts.map { it.trim().toIntOrNull() ?: return null }
        if (numbers.any { it !in low..high }) return null
        return if (numbers.size == 1) numbers[0].toString()
        else "${minOf(numbers[0], numbers[1])}-${maxOf(numbers[0], numbers[1])}"
    }

    /** A comma-separated list, re-joined with [join]; null when nothing is left. */
    internal fun canonicalList(text: String?, join: String): String? {
        val value = text?.trim().orEmpty()
        if (value.isEmpty()) return null
        val parts = value.split(',', ';', ' ', '\t', '\n').map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        return parts.distinct().joinToString(join)
    }

    /**
     * A server name the
     * core takes — a domain name, a trailing dot or not, and no IP address. A
     * label may not start or end with '-' either.
     */
    internal fun isMasqueSni(value: String): Boolean {
        val name = value.removeSuffix(".")
        return !name.endsWith('.') && !isAddress(name) && isServerName(name)
    }

    private val serverNameLabel = Regex("[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")

    private fun isServerName(name: String): Boolean =
        name.isNotEmpty() && name.length <= 253 && name.split('.').all { serverNameLabel.matches(it) }

    /** `auto`, or the names the link names, de-duplicated and comma-joined. */
    internal fun sniOf(text: String?): String? {
        val value = text?.trim().orEmpty()
        if (value.isEmpty()) return null
        if (value == "auto") return "auto"
        // The MASQUE SNI list is split on
        // commas only; a name that is empty, "auto" inside the list, or not a
        // domain name (an address, or one carrying a separator such as ';')
        // refuses the whole value. The semicolon is not a list separator here.
        val names = value.split(',').map { it.trim() }
        if (names.any { it.isEmpty() || it.equals("auto", true) || !isMasqueSni(it) }) return null
        return names.distinctBy { it.removeSuffix(".") }.joinToString(",")
    }

    /**
     * The `masque_sni_mode` + `masque_sni` pair as [Settings.sni].
     *
     * `auto` is the built-in list; a single name is Manual and a comma list is
     * List, which is what the other writer derives from these two keys. A name
     * the parser refuses — a semicolon is not a list separator, so a name
     * carrying one is no server name — is reported as [Note.SNI_REFUSED], the
     * same refusal the `sni` key gives (AetherFmt.kt:429-435, :419), never as a
     * dropped value. A manual or list mode with no name at all stays
     * [Note.VALUE_DROPPED].
     */
    internal fun sniFromMode(mode: String?, name: String?, notes: MutableList<Note>): String? {
        val m = mode?.trim()?.lowercase()
        val n = name?.trim()
        if (m == "auto") return "auto"
        if (n.isNullOrEmpty()) {
            if (m == "manual" || m == "list") notes += Note.VALUE_DROPPED
            return null
        }
        if (n.equals("auto", ignoreCase = true)) return "auto"
        val value = sniOf(n)
        if (value == null) notes += Note.SNI_REFUSED
        return value
    }

    /** The mode [sni] means, as the row token the preview and editor show. */
    fun sniModeOf(sni: String?): String = when {
        sni == null || sni == "auto" -> "auto"
        sni.contains(',') -> "list"
        else -> "manual"
    }
}
