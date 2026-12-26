package com.msnguard.vpn.shard

import org.json.JSONArray
import org.json.JSONObject

/**
 * Renders the xray outbound for one profile, in the shape the pinned core
 * (flat settings, per-outbound multiplex) accepts.
 *
 * The core refuses a legacy `settings.vnext` / `settings.servers` envelope with
 * "… has been removed", and one rejected outbound takes the whole batch down
 * with it, so every protocol here is written flat: `address`, `port` and the
 * credential directly in `settings`.
 */
internal object ShardOutboundBuilder {

    /** Keys the pinned core rejects outright, with the reason it gives. */
    class Unsupported(message: String) : Exception(message)

    fun outbound(profile: ShardProfile, tag: String): JSONObject {
        validate(profile)
        val settings = flatSettings(profile)
        // 3.5.52: mux is written only when the config turned it on, through the
        // reference's own rule (multiplexFor); SHARD never forces it.
        multiplexFor(profile)?.let { settings.put("multiplex", it) }
        val stream = JSONObject()
        val sni = populateTransportSettings(stream, profile)
        populateTlsSettings(stream, profile, sni)
        applySockopt(stream, profile)
        val out = JSONObject().apply {
            put("tag", tag)
            put("protocol", protoName(profile))
            put("settings", settings)
            put("streamSettings", stream)
        }
        profile.targetStrategy?.trim()?.takeIf { it.isNotEmpty() }?.let { out.put("targetStrategy", it) }
        return out
    }

    /**
     * 3.5.50 item 10: a value the core cannot mean is refused in words at
     * connect time instead of being silently dropped, defaulted or coerced.
     * Only values that are unknown are refused — the editor's own option
     * lists stay the single source of what is known.
     */
    private fun validate(p: ShardProfile) {
        inputProblem(p)?.let { (_, why) -> throw Unsupported("$why; connect refused") }
    }

    /**
     * 3.5.56 item «رد صریح و دلیل ورود»: the connect's own checks. Every
     * unknown value and a socks4 link are refused here by name — the link
     * itself stays importable and editable as written, and no value is
     * rewritten into another one.
     */
    fun inputProblem(p: ShardProfile): Pair<String, String>? {
        unknownValueProblem(p)?.let { return it }
        return sizeTextProblem(p)
    }

    /**
     * 3.5.56: a size box whose text is not a number. Refused wherever the
     * profile is read — import, save and connect — so the text is never
     * emptied in silence.
     */
    fun sizeTextProblem(p: ShardProfile): Pair<String, String>? {
        p.badSizes.firstOrNull()?.let { bad ->
            return bad.substringBefore("=") to "$bad: not a number"
        }
        for ((name, raw) in listOf("minPacketSize" to p.minPacketSize, "maxPacketSize" to p.maxPacketSize)) {
            val v = raw?.trim().orEmpty()
            if (v.isNotEmpty() && v.toIntOrNull() == null) return name to "$name=$v: not a number"
        }
        return null
    }

    /**
     * 3.5.56: the values the editor can hold but the pinned core cannot read.
     * They are refused at the connect alone; the import and the editor keep
     * them exactly as written.
     */
    fun unknownValueProblem(p: ShardProfile): Pair<String, String>? {
        val sec = p.security?.trim().orEmpty()
        if (sec.isNotEmpty() && !sec.equals("tls", true) && !sec.equals("reality", true) && !sec.equals("none", true)) {
            return "security" to "security=$sec: unknown security"
        }
        val flow = p.flow?.trim().orEmpty()
        if (flow.isNotEmpty() && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443") {
            return "flow" to "flow=$flow: unknown flow"
        }
        val header = p.headerType?.trim().orEmpty()
        if (header.isNotEmpty() && !KNOWN_HEADERS.contains(header.lowercase())) {
            return "headerType" to "headerType=$header: unknown header type"
        }
        val mode = p.mode?.trim().orEmpty()
        if (mode.isNotEmpty() && !KNOWN_MODES.contains(mode.lowercase())) {
            return "mode" to "mode=$mode: unknown mode"
        }
        // 3.5.60 item 1: an xhttp mode the editor never offers is one the core
        // silently reads as its default, so it is refused by name here.
        val xhttpMode = p.xhttpMode?.trim().orEmpty()
        if (xhttpMode.isNotEmpty() && !XHTTP_MODES.contains(xhttpMode.lowercase())) {
            return "xhttpMode" to "xhttpMode=$xhttpMode: unknown xhttp mode"
        }
        val obfs = p.obfs?.trim().orEmpty()
        if (obfs.isNotEmpty() && !KNOWN_OBFS.contains(obfs.lowercase())) {
            return "obfs" to "obfs=$obfs: unknown obfuscation method"
        }
        val net = p.network?.trim()?.lowercase().orEmpty()
        if (net.isNotEmpty() && !KNOWN_NETWORKS.contains(net)) {
            return "network" to "network=$net: unknown network"
        }
        // 3.5.56: VLESS encryption, by the pinned core's own rule.
        if (p.configType == ShardType.VLESS) {
            vlessEncryptionProblem(p.method)?.let { return "method" to it }
        }
        // 3.5.56: the core's socks outbound speaks SOCKS5 only (xray-core
        // proxy/socks has no version field), so a socks4 link is refused at
        // the connect instead of being dialled as socks5.
        if (p.configType == ShardType.SOCKS && p.socksVersion == 4) {
            return "socksVersion" to "socks4: the core's socks outbound speaks SOCKS5 only"
        }
        return null
    }

    /**
     * 3.5.56: the pinned core's VLESS encryption rule, word for word
     * (xray-core infra/conf/vless.go parseVLESSEncryption, isOutbound=true):
     * "none", or mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<segments>
     * where the segments shorter than 20 characters before the first key are
     * padding, and every segment from the first of 20+ characters on must be
     * raw-base64url of 32 or 1184 bytes.
     */
    private fun vlessEncryptionProblem(raw: String?): String? {
        val enc = raw?.trim().orEmpty()
        if (enc.isEmpty() || enc == "none") return null
        val s = enc.split(".")
        if (s.size < 4 || s[0] != "mlkem768x25519plus")
            return "encryption=$enc: unsupported encryption"
        if (s[1] !in setOf("native", "xorpub", "random"))
            return "encryption=$enc: unsupported encryption mode ${s[1]}"
        if (s[2] !in setOf("1rtt", "0rtt"))
            return "encryption=$enc: unsupported encryption rtt ${s[2]}"
        var first = -1
        for (i in 3 until s.size) if (s[i].length >= 20) { first = i; break }
        if (first < 0) return "encryption=$enc: missing encryption key segment"
        for (i in first until s.size) {
            val seg = s[i]
            val bytes = rawBase64UrlBytes(seg)
                ?: return "encryption=$enc: invalid encryption key segment"
            if (bytes != 32 && bytes != 1184) return "encryption=$enc: invalid encryption key segment"
        }
        return null
    }

    /** 3.5.56: the byte count Go's base64.RawURLEncoding.DecodeString gives, or null. */
    private fun rawBase64UrlBytes(seg: String): Int? {
        if (seg.isEmpty() || seg.length % 4 == 1) return null
        val ok = seg.all { c ->
            c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'
        }
        if (!ok) return null
        return try {
            java.util.Base64.getUrlDecoder().decode(seg).size
        } catch (_: Exception) {
            null
        }
    }

    private val KNOWN_HEADERS = setOf("none", "http", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns")
    private val KNOWN_MODES = setOf("gun", "multi", "auto", "packet-up", "stream-up", "stream-one")
    /**
     * 3.5.60 item 1: the xhttp modes the reference's editor offers and the core
     * reads, which are the same four (PattNG arrays.xml:171-176; the core's
     * splithttp dialer treats every other value as its default, dialer.go:347-356).
     */
    private val XHTTP_MODES = setOf("auto", "packet-up", "stream-up", "stream-one")
    private val KNOWN_OBFS = setOf("none", "salamander", "gecko")
    private val KNOWN_NETWORKS = setOf("tcp", "raw", "ws", "httpupgrade", "xhttp", "splithttp", "h2", "http", "quic", "grpc", "kcp", "mkcp", "hysteria", "xdrive", "masque", "wireguard")

    /**
     * What could not be carried into the outbound for this profile, in words.
     *
     * Every entry is a parameter the link asked for that the pinned core has no
     * equivalent for. Callers log these per node so a dropped parameter is never
     * silent.
     */
    fun notes(p: ShardProfile): List<String> {
        val out = ArrayList<String>()
        // 3.5.49 item 21: what the parser already noted (forced MASQUE values,
        // duplicate or valueless query keys) is named here too.
        p.parseNotes?.split("\n")?.forEach { if (it.isNotBlank()) out.add(it) }
        val ssPlugin = p.ssPlugin
        if (!ssPlugin.isNullOrBlank() && !ssPlugin.contains("obfs=http")) {
            out.add("plugin=$ssPlugin: only the reference's obfs=http Shadowsocks plugin is read; the plugin is not carried")
        }
        if (p.socksVersion == 4) {
            out.add("socks4: the core's socks outbound speaks SOCKS5 only — connect refused")
        }
        val alpnValue = p.alpn
        if (p.configType == ShardType.HYSTERIA2 && !alpnValue.isNullOrBlank() && alpnValue.trim() != "h3") {
            out.add("alpn=$alpnValue: hysteria2 always uses h3 (as the reference); wrote h3")
        }
        if (p.insecure == true && p.pinnedCA256.isNullOrBlank()) {
            out.add("insecure: the core removed allowInsecure; verification stays on (use pcs/vcn)")
        }
        if (p.configType == ShardType.VMESS && (p.alterId ?: 0) != 0) {
            out.add("aid=${p.alterId}: the core's VMess has no alterId; ignored")
        }
        val net = p.network?.lowercase().orEmpty()
        if (net == "h2" || net == "http" || net == "quic") {
            out.add("network=$net: the core removed the HTTP/QUIC transports")
        }
        if (!p.quicSecurity.isNullOrBlank() || !p.quicKey.isNullOrBlank()) {
            out.add("quicSecurity/quicKey: belong to the QUIC transport, which the core removed; ignored")
        }
        if (!p.browserDialerMode.isNullOrBlank() && !p.browserDialerMode.equals("Disable", true)) {
            out.add(
                "browserDialer=${p.browserDialerMode}: this build starts xray as an external process, which has no reader " +
                    "for the reference's JNI dialer address; the mode is kept but ignored"
            )
        }
        if (!p.packetEncoding.isNullOrBlank()) {
            // The pinned core (be084ade) has no packetEncoding field: its
            // MultiplexConfig carries five fields and none of them is this one
            // (infra/conf/vless.go:197-203). The value's real fate, said
            // plainly: it stays in the link, it round-trips, and the core never
            // reads it, so it frames nothing, UDP included.
            //
            // What mux off does NOT mean: that UDP stops being carried. In that
            // same core the multiplex client is built only when the config
            // turned mux on (proxy/vless/outbound/outbound.go:120-129); every
            // UDP target is still sent as an ordinary UDP request over the
            // normal connection when multiplex is absent
            // (proxy/vless/outbound/outbound.go:263-265). Multiplex is an
            // optimisation, not the carrier. When the config did turn mux on,
            // the pool size is the profile's own muxXudpMaxInnerConns, 8 when
            // left empty (PattNG AppConfig.kt:244-245).
            out.add(
                "packetEncoding=${p.packetEncoding}: the pinned core (be084ade) has no such field " +
                    "in its MultiplexConfig, so the value stays in the link only and frames nothing; " +
                    "multiplex is built only when the config turns it on, and UDP still goes over " +
                    "the ordinary connection when it is off; with mux on the UDP pool is " +
                    "settings.multiplex.xudpMaxInnerConns (the profile's own muxXudpMaxInnerConns, " +
                    "8 when empty)"
            )
        }
        if (p.configType == ShardType.SOCKS && p.username.isNullOrEmpty() && !p.password.isNullOrEmpty()) {
            // The core sets server.User only when the username is non-empty
            // (infra/conf/socks.go: if len(v.Username) > 0), so a password on its
            // own cannot be sent. It stays in the link; say so instead of dropping it.
            out.add(
                "socks password without a username: the core sends credentials only with a user; " +
                    "the password stays in the link but is not sent"
            )
        }
        if (p.configType == ShardType.HYSTERIA2) {
            val obfs = p.obfs?.trim()?.lowercase().orEmpty()
            val pwd = p.obfsPassword.orEmpty()
            when {
                // a password with no mask named: the reference builds salamander
                obfs.isEmpty() && pwd.isNotEmpty() ->
                    out.add("obfs-password with no obfs mask: the salamander mask is built from the password")
                // the explicit negation, with a password: no mask, and the
                // password is kept in the link and not sent
                obfs.equals("none", ignoreCase = true) && pwd.isNotEmpty() ->
                    out.add("obfs=none: no mask is built; obfs-password stays in the link and is not sent")
                // the explicit negation, without a password
                obfs.equals("none", ignoreCase = true) ->
                    out.add("obfs=none: no mask is built")
                // a mask named without its password
                obfs.isNotEmpty() && pwd.isNullOrEmpty() ->
                    out.add("obfs=$obfs: the mask needs obfs-password; no mask is built")
                // a name the core does not know
                obfs.isNotEmpty() && obfs != "salamander" && obfs != "gecko" ->
                    out.add("obfs=$obfs: the core's hysteria2 masks are salamander and gecko; no mask is built, the name stays in the link")
            }
            if (obfs == "gecko") {
                val min = p.minPacketSize?.toIntOrNull() ?: 512
                val max = p.maxPacketSize?.toIntOrNull() ?: 1200
                if (min < 1 || max < min || max > 2048) {
                    out.add("packetSize=$min-$max is outside the core's 1-2048 (min<=max); clamped in the mask")
                }
            }
            val hopRaw = p.portHoppingInterval?.trim().orEmpty()
            if (p.portHopping?.isNotBlank() == true && hopRaw.isNotEmpty() && hopInterval(p) != hopRaw) {
                out.add("hop-interval=$hopRaw: the core needs at least 5 seconds; used ${hopInterval(p)}")
            }
            if (!p.finalMask.isNullOrBlank() && hysteriaFinalMask(p) != null) {
                out.add("fm: replaces the finalmask built from obfs/mport (the reference does the same); the built masks are not sent")
            }
        }
        // 3.5.44: the ECH outbound, and the two raw JSON fields the builder
        // parses. A text the core cannot read is named here instead of being
        // dropped in silence.
        if (!p.echOutbound.isNullOrBlank()) {
            if (!echApplies(p)) {
                out.add(
                    "echOutbound: kept but not used — it applies under TLS on VMess/VLESS/Shadowsocks/Trojan, " +
                        "and on Hysteria2 and MASQUE only"
                )
            } else if (!echReferenced(p)) {
                out.add(
                    "echOutbound: not carried — no tlsSettings names it (security is blank), " +
                        "so the helper has no dialerProxy point at it; set security=tls to use it"
                )
            } else {
                echProblem(p)?.let { out.add(it) }
            }
        }
        if (!p.xhttpExtra.isNullOrBlank()) {
            try {
                JSONObject(p.xhttpExtra)
            } catch (_: Exception) {
                out.add("xhttp extra: not a JSON object; ignored, the transport runs without it")
            }
        }
        if (!p.finalMask.isNullOrBlank()) {
            try {
                JSONObject(p.finalMask)
            } catch (_: Exception) {
                out.add("fm: not a JSON object; ignored, no finalmask is written")
            }
        }
        // 3.5.55: hidden fields the outbound reads (or never reads) are named
        // here too, so they are not applied in silence at save or connect.
        out.addAll(hiddenFields(p))
        // 3.5.58 item 5: what a save leaves behind is named too, not only what an
        // import reads (3.5.51 item 10).
        out.addAll(leftoverAndOutsideNotes(p))
        return out.distinct()
    }

    /**
     * 3.5.58 item 5: the leftovers a profile keeps after a save are named with
     * the fate the outbound gives them — a security leftover (the Reality-only
     * keys under another security), the TLS-only keys under no security, and the
     * fields that belong to a network the profile does not name. The import
     * note (V2Configs.importNotes, 3.5.51 item 10) covers the same ground when a
     * link is read; this is the save's side of it, so a value changed in the
     * editor is not applied in silence.
     */
    fun leftoverAndOutsideNotes(p: ShardProfile): List<String> {
        val out = ArrayList<String>()
        val type = p.configType
        if (type == ShardType.WIREGUARD || type == ShardType.MASQUE) return out
        val security = p.security.orEmpty().trim().lowercase()
        if (security != "reality") {
            val under = security.ifBlank { "none" }
            val leftovers = listOf(
                "pbk" to p.publicKey, "sid" to p.shortId,
                "spx" to p.spiderX, "pqv" to p.mldsa65Verify,
            ).filter { (_, v) -> !v.isNullOrBlank() }.map { it.first }
            if (leftovers.isNotEmpty())
                out += "security leftover(s) kept but not sent under $under: " + leftovers.joinToString()
            if (security.isBlank() || security == "none") {
                val tlsOnly = ArrayList<String>()
                p.sni?.takeIf { it.isNotBlank() }?.let { tlsOnly += "sni" }
                p.alpn?.takeIf { it.isNotBlank() }?.let { tlsOnly += "alpn" }
                p.fingerPrint?.takeIf { it.isNotBlank() }?.let { tlsOnly += "fp" }
                p.cipherSuites?.takeIf { it.isNotBlank() }?.let { tlsOnly += "cs" }
                p.curvePreferences?.takeIf { it.isNotBlank() }?.let { tlsOnly += "cp" }
                p.verifyPeerCertByName?.takeIf { it.isNotBlank() }?.let { tlsOnly += "vcn" }
                p.pinnedCA256?.takeIf { it.isNotBlank() }?.let { tlsOnly += "pcs" }
                p.echConfigList?.takeIf { it.isNotBlank() }?.let { tlsOnly += "ech" }
                if (p.insecure == true) tlsOnly += "insecure"
                if (tlsOnly.isNotEmpty())
                    out += "field(s) outside security none (kept, the builder sends none of them until tls is chosen): " +
                        tlsOnly.joinToString()
            }
        }
        val net = ShardNetwork.fromString(p.network)
        val misplaced = ArrayList<String>()
        if (net != ShardNetwork.GRPC) {
            if (!p.serviceName.isNullOrBlank()) misplaced += "serviceName"
            if (!p.authority.isNullOrBlank()) misplaced += "authority"
            if (!p.mode.isNullOrBlank()) misplaced += "mode"
        }
        if (net != ShardNetwork.KCP && !p.seed.isNullOrBlank()) misplaced += "seed"
        if (net != ShardNetwork.XHTTP) {
            if (!p.xhttpMode.isNullOrBlank()) misplaced += "xhttpMode"
            if (!p.xhttpExtra.isNullOrBlank()) misplaced += "xhttpExtra"
        }
        if (misplaced.isNotEmpty())
            out += "field(s) outside network $net (kept, the builder ignores them until it is chosen): " +
                misplaced.joinToString()
        return out
    }

    /**
     * 3.5.55: fields a link carries that the type's editor has no control for,
     * with the fate the outbound gives them — applied, or kept in the link and
     * not sent. The reference's editors carry no such field either (PattNG
     * ui/mobile/server/ServerSocksActivity.kt:30-52,
     * ui/mobile/server/ServerHysteria2Activity.kt:62-90) while its
     * CoreOutboundBuilder still writes streamSettings/tlsSettings from them;
     * this is that silent application turned into words.
     */
    fun hiddenFields(p: ShardProfile): List<String> {
        val out = ArrayList<String>()
        val type = p.configType
        fun tlsHidden(includeAlpn: Boolean): ArrayList<String> {
            val fields = ArrayList<String>()
            p.fingerPrint?.takeIf { it.isNotBlank() }?.let { fields += "fp=$it" }
            if (includeAlpn) p.alpn?.takeIf { it.isNotBlank() }?.let { fields += "alpn=$it" }
            p.cipherSuites?.takeIf { it.isNotBlank() }?.let { fields += "cs=$it" }
            p.curvePreferences?.takeIf { it.isNotBlank() }?.let { fields += "cp=$it" }
            if (p.enableSessionResumption == true) fields += "esr=1"
            p.verifyPeerCertByName?.takeIf { it.isNotBlank() }?.let { fields += "vcn=$it" }
            return fields
        }
        if (type == ShardType.SOCKS) {
            val applied = ArrayList<String>()
            val notSent = ArrayList<String>()
            val tls = p.security.equals("tls", true) || p.security.equals("reality", true)
            val net = p.network?.trim().orEmpty().ifEmpty { "tcp" }
            if (net != "tcp" || !p.headerType.isNullOrBlank() || !p.mode.isNullOrBlank()) {
                applied += "network=$net"
                p.headerType?.takeIf { it.isNotBlank() }?.let { applied += "headerType=$it" }
                p.mode?.takeIf { it.isNotBlank() }?.let { applied += "mode=$it" }
            }
            p.host?.takeIf { it.isNotBlank() }?.let { applied += "host=$it" }
            p.path?.takeIf { it.isNotBlank() }?.let { applied += "path=$it" }
            if (tls) {
                applied += "security=${p.security}"
                p.sni?.takeIf { it.isNotBlank() }?.let { applied += "sni=$it" }
                applied += tlsHidden(includeAlpn = true)
            } else {
                p.sni?.takeIf { it.isNotBlank() }?.let { notSent += "sni=$it" }
                notSent += tlsHidden(includeAlpn = true)
            }
            p.targetStrategy?.takeIf { it.isNotBlank() }?.let { applied += "targetStrategy=$it" }
            if (applied.isNotEmpty()) {
                out.add("SOCKS editor has no field for these; applied to the outbound: " + applied.joinToString(", "))
            }
            if (notSent.isNotEmpty()) {
                out.add("SOCKS security is blank; kept in the link, not sent: " + notSent.joinToString(", "))
            }
        }
        if (type == ShardType.HYSTERIA2) {
            val applied = tlsHidden(includeAlpn = false)
            p.targetStrategy?.takeIf { it.isNotBlank() }?.let { applied += "targetStrategy=$it" }
            if (applied.isNotEmpty()) {
                out.add("Hysteria2 editor has no field for these; applied to its TLS: " + applied.joinToString(", "))
            }
            val notSent = ArrayList<String>()
            p.host?.takeIf { it.isNotBlank() }?.let { notSent += "host=$it" }
            p.path?.takeIf { it.isNotBlank() }?.let { notSent += "path=$it" }
            p.headerType?.takeIf { it.isNotBlank() }?.let { notSent += "headerType=$it" }
            if (notSent.isNotEmpty()) {
                out.add("hysteria2 runs its own transport; kept in the link, not sent: " + notSent.joinToString(", "))
            }
        }
        // flow is applied only by VLESS and Trojan (flatSettings); every other
        // type's editor has no flow field, so it is named as not sent here.
        if (type != ShardType.VLESS && type != ShardType.TROJAN && !p.flow.isNullOrBlank()) {
            out.add("flow=${p.flow}: only VLESS and Trojan send flow; kept in the link, not sent")
        }
        return out
    }

    // ---- ECH outbound (3.5.44) ----

    const val ECH_INVALID_JSON =
        "echOutbound: not a JSON object; the ECH config query would go direct, so the profile is refused"
    const val ECH_NEEDS_CONFIG_LIST =
        "echOutbound: needs echConfigList; the ECH config query would go direct, so the profile is refused"
    const val ECH_INVALID_TAG =
        "echOutbound: needs a tag of its own (not empty, not direct or block, not starting with proxy); " +
            "the ECH config query would go direct, so the profile is refused"

    /**
     * The reference's EchOutbound.appliesTo: under TLS on VMess, VLESS,
     * Shadowsocks and Trojan; on Hysteria2 (whose blank security is saved as
     * TLS); and on MASQUE, which always runs over TLS. Elsewhere the text is
     * kept in the link but neither checked nor used.
     */
    fun echApplies(p: ShardProfile): Boolean = when (p.configType) {
        ShardType.VMESS, ShardType.VLESS, ShardType.SHADOWSOCKS, ShardType.TROJAN -> p.security == "tls"
        ShardType.HYSTERIA2 -> p.security.isNullOrBlank() || p.security == "tls"
        ShardType.MASQUE -> true
        else -> false
    }

    /**
     * 3.5.46: whether the proxy this builder writes will actually NAME the
     * helper, through tlsSettings.echSockopt.dialerProxy. [echApplies] alone does
     * not say that: populateTlsSettings writes tlsSettings only under tls or
     * reality, so a Hysteria2 profile whose security is blank (which echApplies
     * reads as TLS) gets no tlsSettings at all. The helper would then travel in
     * the outbounds pointed at by nothing — carried, inert, and unmentioned.
     * Such a helper is not carried, and notes() says why.
     */
    fun echReferenced(p: ShardProfile): Boolean = when (p.configType) {
        ShardType.HYSTERIA2 -> !p.security.isNullOrBlank()
        ShardType.VMESS, ShardType.VLESS, ShardType.SHADOWSOCKS, ShardType.TROJAN -> p.security == "tls"
        ShardType.MASQUE -> true
        else -> false
    }

    private fun echProblem(p: ShardProfile): String? {
        val text = p.echOutbound?.trim().orEmpty()
        if (text.isEmpty()) return null
        val obj = try { JSONObject(text) } catch (_: Exception) { return ECH_INVALID_JSON }
        if (p.echConfigList.isNullOrBlank()) return ECH_NEEDS_CONFIG_LIST
        val tag = obj.opt("tag") as? String
        if (tag.isNullOrBlank() || tag == "direct" || tag == "block" || tag.startsWith("proxy")) {
            return ECH_INVALID_TAG
        }
        return null
    }

    /**
     * 3.5.44: the profile's ECH outbound as the reference's EchOutbound builds
     * it: a whole xray outbound in JSON, appended to the config's outbounds
     * after every other one, with the proxy's tlsSettings.echSockopt.dialerProxy
     * naming its tag. The pinned core reads `echSockopt` (its libxray.so carries
     * the key), not the reference's transient `echOutbound` field — the text
     * this builder used to put in tlsSettings was ignored, so the ECH config
     * query went direct.
     *
     * Null when the profile carries none or it does not apply. Throws
     * Unsupported when the text cannot be used, so the refusal names it in the
     * screen and the log, as the reference fails the configuration.
     */
    fun echOutbound(p: ShardProfile): JSONObject? {
        // 3.5.46: an unreferenced helper is not carried (see echReferenced).
        if (!echApplies(p) || !echReferenced(p)) return null
        val text = p.echOutbound?.trim().orEmpty()
        if (text.isEmpty()) return null
        echProblem(p)?.let { throw Unsupported(it) }
        return JSONObject(text)
    }

    // ---- settings (flat) ----

    private fun flatSettings(p: ShardProfile): JSONObject = JSONObject().apply {
        put("address", p.server.orEmpty())
        when (p.configType) {
            ShardType.VLESS -> {
                put("port", port(p, 443))
                put("id", p.password.orEmpty())
                put("encryption", p.method?.takeIf { it.isNotBlank() } ?: "none")
                if (!p.flow.isNullOrBlank()) put("flow", p.flow)
            }
            ShardType.VMESS -> {
                put("port", port(p, 443))
                put("id", p.password.orEmpty())
                put("security", p.method?.takeIf { it.isNotBlank() } ?: "auto")
            }
            ShardType.TROJAN -> {
                put("port", port(p, 443))
                put("password", p.password.orEmpty())
                if (!p.flow.isNullOrBlank()) put("flow", p.flow)
            }
            ShardType.SHADOWSOCKS -> {
                put("port", port(p, 443))
                put("method", p.method.orEmpty())
                put("password", p.password.orEmpty())
            }
            ShardType.SOCKS -> {
                put("port", port(p, 1080))
                if (!p.username.isNullOrEmpty()) {
                    put("user", p.username)
                    put("pass", p.password.orEmpty())
                }
            }
            ShardType.HYSTERIA2 -> {
                put("port", port(p, 443))
                put("version", 2)
            }
            else -> put("port", port(p, 443))
        }
    }

    private fun port(p: ShardProfile, default: Int): Int = p.serverPort?.toIntOrNull() ?: default

    private fun protoName(p: ShardProfile): String = when (p.configType) {
        ShardType.VLESS -> "vless"; ShardType.VMESS -> "vmess"; ShardType.TROJAN -> "trojan"
        ShardType.SHADOWSOCKS -> "shadowsocks"
        ShardType.SOCKS -> "socks"; ShardType.HYSTERIA2 -> "hysteria"; else -> p.configType.name.lowercase()
    }

    // ---- transport ----

    fun populateTransportSettings(stream: JSONObject, p: ShardProfile): String? {
        val net = p.network?.lowercase().orEmpty().ifEmpty { ShardNetwork.TCP }
        if (net == "h2" || net == "http" || net == "quic") {
            throw Unsupported("network=$net: the core removed the HTTP/QUIC transports")
        }
        // 3.5.42: the reference's xdrive transport needs its own xdriveSettings
        // (CoreOutboundBuilder.buildXdriveSettings) plus a muxed outbound; this
        // build writes neither, so the network is refused in words rather than
        // handed to the core without its settings object.
        if (net == "xdrive") {
            throw Unsupported("network=xdrive: this build does not build an xdrive outbound; connect refused")
        }
        stream.put("network", net)
        var sni: String? = null
        when (net) {
            ShardNetwork.TCP -> {
                val tcp = JSONObject()
                val header = JSONObject()
                if (p.headerType == "http") {
                    header.put("type", "http")
                    val req = JSONObject()
                    req.put("version", "1.1"); req.put("method", "GET")
                    val headers = JSONObject()
                    headers.put("User-Agent", JSONArray().put("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36"))
                    headers.put("Accept-Encoding", JSONArray().put("gzip, deflate"))
                    headers.put("Connection", JSONArray().put("keep-alive"))
                    headers.put("Pragma", "no-cache")
                    val hosts = p.host.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    if (hosts.isNotEmpty()) headers.put("Host", JSONArray().apply { hosts.forEach { put(it) } })
                    req.put("headers", headers)
                    val paths = p.path.orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("/") }
                    req.put("path", JSONArray().apply { paths.forEach { put(it) } })
                    header.put("request", req)
                    sni = hosts.firstOrNull()
                } else {
                    header.put("type", "none"); sni = p.host
                }
                tcp.put("header", header)
                stream.put("tcpSettings", tcp)
            }
            ShardNetwork.WS -> {
                stream.put("wsSettings", JSONObject().apply { put("host", p.host.orEmpty()); put("path", p.path ?: "/") })
                sni = p.host
            }
            ShardNetwork.HTTP_UPGRADE -> {
                stream.put("httpupgradeSettings", JSONObject().apply { put("host", p.host.orEmpty()); put("path", p.path ?: "/") })
                sni = p.host
            }
            ShardNetwork.XHTTP -> {
                val x = JSONObject().apply {
                    put("host", p.host.orEmpty()); put("path", p.path ?: "/")
                    if (!p.xhttpMode.isNullOrBlank()) put("mode", p.xhttpMode)
                    if (!p.xhttpExtra.isNullOrBlank()) try { put("extra", JSONObject(p.xhttpExtra)) } catch (_: Exception) {}
                }
                stream.put("xhttpSettings", x); sni = p.host
            }
            ShardNetwork.GRPC -> {
                stream.put("grpcSettings", JSONObject().apply {
                    put("multiMode", p.mode == "multi")
                    put("serviceName", p.serviceName.orEmpty())
                    put("authority", p.authority.orEmpty())
                    put("idle_timeout", 60); put("health_check_timeout", 20)
                })
                sni = p.authority
            }
            ShardNetwork.KCP -> {
                val k = JSONObject().apply {
                    p.kcpMtu?.let { put("mtu", it) }
                    p.kcpTti?.let { put("tti", it) }
                }
                stream.put("kcpSettings", k)
                // 3.5.60 item 1: the pinned core reads none of kcpSettings.seed /
                // kcpSettings.header (patterniha/xray-core infra/conf/transport_method.go
                // KCPConfig.Build consumes mtu/tti/uplinkCapacity/downlinkCapacity/
                // cwndMultiplier/maxSendingWindow only), so writing them there dropped
                // the seed and the header in silence. The reference carries both as
                // finalmask.udp masks of type "mkcp-legacy"
                // (PattNG CoreOutboundBuilder.kt:747-789), the shape the core reads
                // (patterniha infra/conf/transport_finalmask.go:810-843).
                val udp = JSONArray()
                if (p.seed.isNullOrEmpty()) {
                    udp.put(JSONObject().put("type", "mkcp-legacy"))
                } else {
                    udp.put(JSONObject().apply {
                        put("type", "mkcp-legacy")
                        put("settings", JSONObject().put("value", p.seed))
                    })
                }
                val headerType = p.headerType.orEmpty()
                if (headerType.isNotEmpty() && headerType != "none") {
                    val kcpHeader = if (headerType == "wechat-video") "wechat" else headerType
                    val settings = JSONObject().put("header", kcpHeader)
                    if (headerType == "dns" && !p.host.isNullOrEmpty()) settings.put("value", p.host)
                    udp.put(JSONObject().apply {
                        put("type", "mkcp-legacy")
                        put("settings", settings)
                    })
                }
                stream.put("finalmask", JSONObject().put("udp", udp))
            }
            ShardNetwork.HYSTERIA -> {
                stream.put("hysteriaSettings", JSONObject().apply { put("version", 2); put("auth", p.password.orEmpty()) })
                hysteriaFinalMask(p)?.let { stream.put("finalmask", it) }
            }
        }
        // finalmask is copied verbatim: the publisher's masks are numerically
        // interlocked with cipherSuites and fingerprint (see ShardConfigs doc).
        p.finalMask?.takeIf { it.isNotBlank() }?.let { fm ->
            try { stream.put("finalmask", JSONObject(fm)) } catch (_: Exception) {}
        }
        return sni
    }

    /**
     * The finalmask the reference writes for a hysteria2 link (see
     * CoreOutboundBuilder.toOutboundHysteria2):
     *  - `obfs` with a password → udp mask `salamander`; `gecko` adds the
     *    packetSize range (the core turns a packetSize into its GeckoConfig),
     *  - port hopping (`mport`, or the multi-port authority form) → udp mask
     *    `udphop`, mode intervallocal,intervalremote, with the port list,
     *  - `up`/`down` → quicParams brutalUp/brutalDown, congestion "brutal".
     * Null when the link asked for none of them.
     */
    private fun hysteriaFinalMask(p: ShardProfile): JSONObject? {
        val obfs = p.obfs?.trim()?.lowercase().orEmpty()
        val udp = JSONArray()
        val pwd = p.obfsPassword.orEmpty()
        // 3.5.51 piece two, fix 2: a lone obfs-password builds the salamander
        // mask (the reference's own condition); only an explicit none builds
        // no mask.
        // Reference PattNG CoreOutboundBuilder.kt:862:
        //   if (profileItem.obfsPassword.isNotNullEmpty() && !profileItem.obfs.equals("none", ignoreCase = true))
        if (pwd.isNotEmpty() && !obfs.equals("none", ignoreCase = true)) {
            val settings = JSONObject().apply {
                put("password", pwd)
                if (obfs == "gecko") {
                    // 3.5.50 item 10: broken numbers are refused by validate(),
                    // never smoothed to the default here.
                    val min = (p.minPacketSize?.trim()?.takeIf { it.isNotEmpty() }?.toIntOrNull() ?: 512).coerceIn(1, 2048)
                    val max = (p.maxPacketSize?.trim()?.takeIf { it.isNotEmpty() }?.toIntOrNull() ?: 1200).coerceIn(min, 2048)
                    put("packetSize", "$min-$max")
                }
            }
            udp.put(JSONObject().apply {
                put("type", "salamander"); put("settings", settings)
            })
        }
        val hop = p.portHopping?.trim().orEmpty()
        if (hop.isNotEmpty()) {
            udp.put(JSONObject().apply {
                put("type", "udphop")
                put("settings", JSONObject().apply {
                    put("mode", "intervallocal,intervalremote")
                    put("interval", hopInterval(p))
                    put("remotePorts", hop)
                })
            })
        }
        val fm = JSONObject()
        if (udp.length() > 0) fm.put("udp", udp)
        val up = bandwidthValue(p.bandwidthUp)
        val down = bandwidthValue(p.bandwidthDown)
        if (up != null || down != null) {
            fm.put("quicParams", JSONObject().apply {
                if (up != null) put("brutalUp", up)
                if (down != null) put("brutalDown", down)
                put("congestion", "brutal")
            })
        }
        return if (fm.length() == 0) null else fm
    }

    /** Reference interval rule: blank or below 5 → 30; "a-b" keeps order, min 5. */
    private fun hopInterval(p: ShardProfile): String {
        val raw = p.portHoppingInterval?.trim().orEmpty()
        if (raw.isEmpty()) return "30"
        raw.toIntOrNull()?.let { return if (it < 5) "30" else raw }
        val parts = raw.split('-')
        if (parts.size == 2) {
            val s = parts[0].trim().toIntOrNull()
            val e = parts[1].trim().toIntOrNull()
            if (s != null && e != null) {
                val from = maxOf(5, s)
                return "$from-${maxOf(from, e)}"
            }
        }
        return "30"
    }

    private val BARE_NUMBER = Regex("^[0-9]+(\\.[0-9]+)?$")

    /** The core's Bandwidth reads "100Mbps" or bytes/s; a bare number in a link means Mbps. */
    private fun bandwidthValue(v: String?): String? {
        val s = v?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (BARE_NUMBER.matches(s)) "${s}Mbps" else s
    }

    private fun alpnProtocols(alpn: String?): List<String> =
        alpn?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()

    // ---- sockopt (dialMode, tcpUserTimeout) ----

    private fun applySockopt(stream: JSONObject, p: ShardProfile) {
        val sock = JSONObject()
        p.dialMode?.trim()?.takeIf { it.isNotEmpty() }?.let { sock.put("dialMode", it) }
        ShardTcpUserTimeout.valueOf(p)?.let { sock.put("tcpUserTimeout", it) }
        if (sock.length() > 0) stream.put("sockopt", sock)
    }

    // ---- TLS / Reality ----

    fun populateTlsSettings(stream: JSONObject, p: ShardProfile, sniExt: String?) {
        val sec = p.security.orEmpty()
        val sni = if (p.sni.isNullOrEmpty()) {
            when {
                !sniExt.isNullOrEmpty() && ShardUtils.isDomainName(sniExt) -> sniExt
                !p.server.isNullOrEmpty() && ShardUtils.isDomainName(p.server) -> p.server
                else -> sniExt
            }
        } else p.sni

        stream.put("security", sec.ifEmpty { null } ?: return)
        if (sec != "tls" && sec != "reality") return

        // 3.5.49 item 17: the two securities share serverName/fingerprint only.
        // TLS-only keys go to tlsSettings, Reality-only keys to realitySettings —
        // a leftover value from the other security is never written under this one.
        val tls = JSONObject().apply {
            if (!sni.isNullOrBlank()) put("serverName", sni)
            if (!p.fingerPrint.isNullOrBlank()) put("fingerprint", p.fingerPrint)
        }
        if (sec == "tls") {
            tls.apply {
                val alpnList = if (p.configType == ShardType.HYSTERIA2) listOf("h3") else alpnProtocols(p.alpn)
                if (alpnList.isNotEmpty()) put("alpn", JSONArray().apply { alpnList.forEach { put(it) } })
                if (!p.cipherSuites.isNullOrBlank()) put("cipherSuites", p.cipherSuites)
                val curves = alpnProtocols(p.curvePreferences)
                if (curves.isNotEmpty()) put("curvePreferences", JSONArray().apply { curves.forEach { put(it) } })
                if (p.enableSessionResumption == true) put("enableSessionResumption", true)
                if (!p.echConfigList.isNullOrBlank()) put("echConfigList", p.echConfigList)
                if (!p.verifyPeerCertByName.isNullOrBlank()) put("verifyPeerCertByName", p.verifyPeerCertByName)
                if (!p.pinnedCA256.isNullOrBlank()) put("pinnedPeerCertSha256", p.pinnedCA256)
                // 3.5.44: the ECH outbound is a whole outbound, appended to the
                // config's outbounds by ShardConfigs.tunnelConfig; tlsSettings only
                // names its tag, through echSockopt.dialerProxy, as the pinned core
                // reads it. The reference's `echOutbound` field is transient there.
                echOutbound(p)?.let { tls.put("echSockopt", JSONObject().put("dialerProxy", it.getString("tag"))) }
            }
            stream.put("tlsSettings", tls)
        } else {
            if (!p.publicKey.isNullOrBlank()) tls.put("publicKey", p.publicKey)
            if (!p.shortId.isNullOrBlank()) tls.put("shortId", p.shortId)
            if (!p.spiderX.isNullOrBlank()) tls.put("spiderX", p.spiderX)
            if (!p.mldsa65Verify.isNullOrBlank()) tls.put("mldsa65Verify", p.mldsa65Verify)
            stream.put("realitySettings", tls)
        }
    }

    // 3.5.52: the reference's mux defaults (PattNG AppConfig.kt:244-245).
    // Both are "8" there; the numbers are copied, not invented.
    const val DEFAULT_MUX_MAX_INNER_CONNS = 8
    const val DEFAULT_MUX_XUDP_MAX_INNER_CONNS = 8

    /**
     * 3.5.52: the reference's own mux rule, copied line for line
     * (PattNG CoreOutboundBuilder.kt:128-178).
     *
     * - Only VLESS and VMess carry mux; every other protocol and the XHTTP
     *   transport stay off even when `muxEnabled` is true
     *   (CoreOutboundBuilder.kt:133-139).
     * - XTLS Vision (`flow` set on VLESS) owns the TCP stream, so only the
     *   XUDP pool is multiplexed: maxInnerConns and maxReuseTimes are left
     *   out (CoreOutboundBuilder.kt:153-168).
     * - A value of 0 (or below) means "engine default" for the two inner
     *   counts; the reference writes DEFAULT_MUX_* then.
     * - `xudpProxyUDP443` is only written for reject/allow/skip; the core's
     *   own default is "reject" (CoreOutboundBuilder.kt:164-165).
     */
    fun multiplexFor(p: ShardProfile): JSONObject? {
        // Copied from PattNG CoreOutboundBuilder.kt:131-139: the switch is the
        // profile's own, false unless it says true; a protocol other than
        // VLESS/VMess turns it off, and so does the XHTTP transport.
        var muxEnabled = p.muxEnabled == true
        val isVless = p.configType == ShardType.VLESS
        val isVmess = p.configType == ShardType.VMESS
        if (!(isVless || isVmess)) {
            muxEnabled = false
        } else if (p.network?.trim()?.lowercase() == "xhttp") {
            muxEnabled = false
        }
        if (!muxEnabled) return null
        // Copied from PattNG CoreOutboundBuilder.kt:152-168: XTLS Vision owns
        // the TCP stream, so only the XUDP pool can be multiplexed.
        val xtlsFlow = isVless && !p.flow.isNullOrEmpty()
        return JSONObject().apply {
            if (!xtlsFlow) {
                put("maxInnerConns", p.muxMaxInnerConns?.takeIf { it > 0 } ?: DEFAULT_MUX_MAX_INNER_CONNS)
            }
            put("xudpMaxInnerConns", p.muxXudpMaxInnerConns?.takeIf { it >= 0 } ?: DEFAULT_MUX_XUDP_MAX_INNER_CONNS)
            p.muxXudpProxyUDP443
                ?.takeIf { it == "reject" || it == "allow" || it == "skip" }
                ?.let { put("xudpProxyUDP443", it) }
            if (!xtlsFlow) {
                p.muxMaxReuseTimes?.takeIf { it >= 0 }?.let { put("maxReuseTimes", it) }
            }
            p.muxXudpMaxReuseTimes?.takeIf { it >= 0 }?.let { put("xudpMaxReuseTimes", it) }
        }
    }
}
