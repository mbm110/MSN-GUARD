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
     *  addresses the shape dials. */
    enum class Method(val token: String, val masque: Boolean, val hops: Int) {
        MASQUE("masque", true, 1),
        WIREGUARD("wg", false, 1),
        WARP_IN_WARP("gool", false, 2),
        MASQUE_IN_MASQUE("mim", true, 2),
        WIREGUARD_IN_MASQUE("wg-over-masque", true, 1);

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
        /** 3.5.31: `handshake_via=auto` — the app's FOREIGN state, whose helper
         *  picks its own exit. A two-letter country lives in [extras] instead
         *  and is never applied here. */
        val handshakeAuto: Boolean = false,
    )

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
        val tail = body.substring(at)
        val end = tail.indexOfFirst { it == '\n' || it == '\r' }
        val link = if (end < 0) tail else tail.substring(0, end)
        return link.trim().takeIf { it.length > SCHEME.length }
    }

    /** Reads a link. Never throws: a link this file cannot read is a [Outcome.No]. */
    fun parse(text: String?): Outcome {
        val raw = (linkIn(text) ?: text?.trim()).orEmpty()
        if (!raw.startsWith(SCHEME)) return Outcome.No(Reason.NOT_A_LINK)
        val uri = try {
            URI(fixIllegal(raw))
        } catch (_: Exception) {
            return Outcome.No(Reason.UNREADABLE)
        }
        val query = queryOf(uri)
        val notes = mutableListOf<Note>()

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
        // Two hops on one address is one hop, not two.
        val dedupedInner = if (method.hops == 2 && inner != null && outer != null &&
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
            sniOf(query["sni"])
        }
        val dns = canonicalList(query["dns"], ",")
        val exitLoc = query["exit_loc"]?.replace(Regex("\\s+"), "")?.uppercase()?.ifEmpty { null }
        // NAT64 belongs to the WireGuard-inside-MASQUE shape only.
        val nat64 = if (method == Method.WIREGUARD_IN_MASQUE) query["nat64"]?.ifBlank { null } else {
            if (query.containsKey("nat64")) notes += Note.NOT_APPLIED
            null
        }

        val extras = LinkedHashMap<String, String>()
        for ((key, value) in query) {
            when (key) {
                in KNOWN -> Unit
                in OPAQUE -> extras[key] = value
                else -> extras[key] = value
            }
        }
        // 3.5.31: any `handshake_via` naming in the link — a country, or our own
        // Auto — is the assisted handshake: MASQUE's FOREIGN state, whose
        // helper picks its own exit. The country named is never pinned here and
        // never applied; a link that names none stays a plain connection.
        val handshakeAuto = extras.remove("handshake_via")?.trim().isNullOrEmpty().not()
        if (extras.isNotEmpty()) notes += Note.NOT_APPLIED

        val settings = Settings(
            gateway = if (method.hops == 1) gateway else null,
            method = method,
            transport = Transport.of(query["transport"]),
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
            handshakeAuto = handshakeAuto,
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
        if (settings.transport != Transport.H3 && settings.method.masque) {
            query["transport"] = settings.transport.token
        }
        query["ip"] = settings.ip.token
        settings.noize?.let {
            if (it != "auto" && !(settings.method.masque && settings.transport == Transport.H2)) {
                query["noize"] = it
            }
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
            if (settings.opener != Opener.AUTO && settings.transport != Transport.H2) {
                query["opener"] = settings.opener.token
            }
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
        if (settings.method == Method.WIREGUARD_IN_MASQUE) {
            settings.nat64?.let { query["nat64"] = it }
        }
        if (settings.handshakeAuto) query["handshake_via"] = "auto"
        for ((key, value) in settings.extras) {
            if (!query.containsKey(key)) query[key] = value
        }
        val endpoint = if (settings.method.hops == 1) settings.gateway.orEmpty() else ""
        val queryText = query.entries.joinToString("&") { encode(it.key) + "=" + encode(it.value) }
        val label = settings.label.ifBlank { DEFAULT_LABEL }
        return SCHEME + endpoint + "?" + queryText + "#" + encode(label)
    }

    /** One line of the preview: what the link says and where it ends up. */
    data class Row(val field: String, val value: String, val applied: Boolean)

    /**
     * The rows the confirm card shows, in the order the user reads them: the ones
     * this app will apply first, then — marked not applied — the ones it keeps for
     * the link's own sake.
     */
    fun preview(settings: Settings): List<Row> {
        val rows = mutableListOf<Row>()
        rows += Row("method", settings.method.token, true)
        if (settings.method.masque) rows += Row("transport", settings.transport.token, true)
        rows += Row("ip", settings.ip.token, true)
        rows += Row("scan", settings.scan.token, true)
        // 3.5.31: the name and its mode are two rows because the app applies both:
        // `auto` is the built-in list, `manual` is the typed name(s), and a comma
        // list is the format's List mode (see [sniModeOf]).
        rows += Row("masque_sni_mode", sniModeOf(settings.sni), true)
        rows += Row("sni", settings.sni ?: "auto", true)
        if (settings.method.masque) {
            rows += Row("fingerprint", settings.print.token, true)
            rows += Row("opener", settings.opener.token, true)
        }
        settings.gateway?.let { rows += Row("gateway", it, true) }
        settings.outer?.let { rows += Row("outer", it, true) }
        settings.inner?.let { rows += Row("inner", it, true) }
        if (settings.ech) rows += Row("ech", settings.echDns ?: "auto", true)
        if (settings.fragment) {
            val size = settings.fragmentSize ?: "-"
            val delay = settings.fragmentDelay ?: "-"
            rows += Row("fragment", "$size / $delay", true)
        }
        settings.dns?.let { rows += Row("dns", it, true) }
        settings.exitLoc?.let { rows += Row("exit_loc", it, true) }
        if (settings.handshakeAuto && settings.method == AetherLink.Method.MASQUE) {
            rows += Row("handshake_via", "auto", true)
        }
        for ((key, value) in settings.extras) {
            rows += Row(key, value.ifBlank { "-" }, false)
        }
        return rows
    }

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

    /** `auto`, or the names the link names, de-duplicated and comma-joined. */
    internal fun sniOf(text: String?): String? {
        val value = text?.trim().orEmpty()
        if (value.isEmpty()) return null
        if (value == "auto") return "auto"
        val names = value.split(',')
            .map { it.trim().removeSuffix(".") }
            .filter { it.isNotEmpty() && !isAddress(it) }
            .distinct()
        if (names.isEmpty()) return null
        return names.joinToString(",")
    }

    /**
     * The `masque_sni_mode` + `masque_sni` pair as [Settings.sni].
     *
     * `auto` is the built-in list; a single name is Manual and a comma list is
     * List, which is what the other writer derives from these two keys. A manual
     * or list mode with no usable name is reported as [Note.VALUE_DROPPED] rather
     * than guessed at.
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
        if (value == null) notes += Note.VALUE_DROPPED
        return value
    }

    /** The mode [sni] means, as the row token the preview and editor show. */
    fun sniModeOf(sni: String?): String = when {
        sni == null || sni == "auto" -> "auto"
        sni.contains(',') -> "list"
        else -> "manual"
    }
}
