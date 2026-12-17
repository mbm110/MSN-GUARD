package com.msnguard.vpn

/**
 * 3.5.32 / 3.5.33: the ONE place that decides what a WARP parameter really becomes
 * on the wire. [CoreConfig.env] and the settings-link preview both call these
 * rules, so a value the preview shows as applied is the value the core receives,
 * and a value the core cannot take is reported (never silently swapped).
 *
 * Limits read from the engine (core/aether):
 *  * handoff.rs: FOREIGN (the assisted handshake) moves a QUIC connection
 *    (Connection Migration), so it runs on H3 only; h2 cannot carry it. Its
 *    helper is Psiphon, never pinned to a country, and the real exit is logged.
 *  * fragment.rs / masque_h2.rs: AETHER_MASQUE_H2_FRAGMENT / _SIZE / _DELAY are
 *    read by the H2 wire only — an h3 run takes no fragmentation at all.
 *  * exitloc.rs: a policy is either an allow list ("DE,FR") or a deny list
 *    ("!IR"), never both.
 *  * dns.rs / masque.rs: AETHER_ECH ("auto" or a key), AETHER_ECH_DNS,
 *    AETHER_ECH_DOMAIN are read by the MASQUE carrier too.
 *  * modes/mod.rs: AETHER_NOIZE is read by the masque path as well.
 */
object WarpParams {

    const val TRANSPORT_PREF = "default_masque_transport"
    const val FRAGMENT_SIZE_PREF = "h2_fragment_size"
    const val FRAGMENT_DELAY_PREF = "h2_fragment_delay"
    const val EXIT_LOC_PREF = "warp_exit_location"
    const val DNS_PREF = "dns_servers"
    const val ECH_PREF = "aether_ech"
    const val ECH_DNS_PREF = "aether_ech_dns"
    const val ECH_DOMAIN_PREF = "aether_ech_domain"
    const val NOIZE_PREF = "obfuscation_profile"
    const val INNER_PREF = "manual_inner_endpoint"
    const val OUTER_PREF = "manual_endpoint"

    /** What a link carries for the editor's two handshake choices. */
    const val HANDSHAKE_FOREIGN = "foreign"
    const val HANDSHAKE_DIRECT = "direct"

    /** The result of one rule: what really goes to the core and why. */
    data class Rule(val value: String?, val applied: Boolean, val note: String = "")

    /** True when the text is a real two-letter country reference (not "auto"). */
    fun isCountry(raw: String?): Boolean {
        val v = raw?.trim().orEmpty()
        return v.length == 2 && v.all { it in 'A'..'Z' || it in 'a'..'z' }
    }

    /**
     * 3.5.33: does this raw `handshake_via` value mean Foreign IP?
     * A real two-letter country, or the words foreign / foreign_ip / foreignip.
     * "auto" is the old spelling and is NOT a foreign reference: it means Direct.
     */
    fun isForeignRef(raw: String?): Boolean {
        val v = raw?.trim()?.lowercase().orEmpty()
        if (v.isNotEmpty() && v in setOf("foreign", "foreign_ip", "foreignip", "foreign ip")) return true
        return isCountry(raw)
    }

    /** Why the link reads the way it does — shown in the preview, word for word. */
    fun handshakeReason(raw: String?): String {
        val v = raw?.trim().orEmpty()
        return when {
            v.isEmpty() -> "link names no handshake route"
            isCountry(v) -> "link names country ${v.uppercase()} (not pinned)"
            isForeignRef(v) -> "link asks for Foreign IP"
            v.equals("auto", ignoreCase = true) -> "handshake_via=auto is not a country reference"
            v.equals(HANDSHAKE_DIRECT, ignoreCase = true) -> "link asks for Direct"
            else -> "unrecognised handshake value"
        }
    }

    /**
     * 3.5.35: can this METHOD run Foreign IP at all? The engine's foreign exit
     * reads `effectiveProtocol == "masque"` (CoreConfig, the FOREIGN_IP_PREF
     * guard), so a chained Masque Over Masque or Wireguard Over Masque run
     * carries its own second hop and never runs the assisted handshake: those
     * stay Direct, with their own transport.
     *
     * Plain MASQUE is capable whatever the link says: a link that names a country
     * or Foreign is lifted to H3 when it is applied (H3 is the only transport
     * that hands the connection over), never demoted to Direct because the link
     * happened to write h2.
     */
    fun foreignCapable(method: AetherLink.Method): Boolean =
        method == AetherLink.Method.MASQUE

    /**
     * 3.5.34: does the CURRENT shape allow Foreign IP? Capable method AND h3 —
     * this gates the user's own H2 pick, which drops the option and sets Direct.
     */
    fun foreignSupported(method: AetherLink.Method, transport: String): Boolean =
        foreignCapable(method) && transport == "h3"

    /**
     * 3.5.33: Handshake via. Foreign IP needs plain MASQUE over H3 (Connection
     * Migration on QUIC, and the engine's single-hop guard), so a foreign pick
     * anywhere else is reported as Direct with the reason instead of being kept
     * silently. Direct means no Psiphon helper, FOREIGN off.
     */
    fun handshake(chosenForeign: Boolean, transport: String, method: AetherLink.Method): Rule {
        if (!chosenForeign) return Rule(HANDSHAKE_DIRECT, true)
        if (!method.masque) return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is Masque only")
        if (method != AetherLink.Method.MASQUE) {
            return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is plain Masque only")
        }
        if (transport != "h3") return Rule(HANDSHAKE_DIRECT, false, "Foreign IP needs H3")
        return Rule(HANDSHAKE_FOREIGN, true)
    }

    /** FOREIGN forces H3 (the one transport that can move the connection). */
    fun transport(chosen: String?, foreign: Boolean): Rule {
        val want = if (chosen?.trim()?.lowercase() == "h3") "h3" else "h2"
        if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")
        return Rule(want, true)
    }

    /** FOREIGN runs IPv4 only (handoff.rs takes IPv4), so v6/both is overridden. */
    fun ip(chosen: String?, foreign: Boolean): Rule {
        val want = when (chosen?.trim()?.lowercase()) {
            "v6" -> "v6"
            "both" -> "both"
            else -> "v4"
        }
        if (foreign && want != "v4") return Rule("v4", true, "FOREIGN runs IPv4 only")
        return Rule(want, true)
    }

    /**
     * The exit-location policy the core is given. The standing rule — a FOREIGN
     * exit is never Iran — stays: with no user value FOREIGN keeps "!IR", and an
     * explicit "IR" is refused rather than widening that rule.
     */
    fun exitLoc(user: String?, foreign: Boolean): Rule {
        val v = user?.trim()?.uppercase().orEmpty()
        if (v.isNotEmpty()) {
            if (foreign && v.trimStart('=', '!').split(',').any { it.trim() == "IR" }) {
                return Rule("!IR", true, "exit must not be Iran")
            }
            return Rule(v, true)
        }
        if (foreign) return Rule("!IR", true, "exit must not be Iran")
        return Rule(null, false)
    }

    /** H2 fragmentation; size/delay only reach the core when it is on. */
    data class Frag(val on: Boolean, val size: String?, val delay: String?, val applied: Boolean, val note: String = "")

    fun fragment(on: Boolean, transport: String, size: String?, delay: String?): Frag {
        if (!on) return Frag(false, null, null, true)
        val s = size?.trim()?.ifEmpty { null }
        val d = delay?.trim()?.ifEmpty { null }
        // 3.5.33: the engine's fragment knobs are read by the H2 wire only, so an
        // h3 run must not be told "on" — that switch has no effect there.
        if (transport != "h2") return Frag(true, s, d, false, "fragmentation is h2 only")
        return Frag(true, s, d, true)
    }

    /** Obfuscation: the user's pick wins; only an unset pref takes the default. */
    fun noize(storedProfile: String?, protocol: String?, isMasque: Boolean, chainedOuterLeg: Boolean): Rule {
        val chosen = storedProfile?.trim().orEmpty()
        if (chosen.isNotEmpty()) return Rule(chosen, true, "user selection")
        val fallback = when {
            isMasque -> "balanced"
            !chainedOuterLeg && (protocol == "wireguard" || protocol == "wg") -> "aggressive"
            else -> "balanced"
        }
        return Rule(fallback, true, "engine default")
    }

    /** ECH on the MASQUE carrier: key, or "auto" for the engine's own lookup. */
    data class Ech(val on: Boolean, val value: String?, val dns: String?, val domain: String?, val applied: Boolean, val note: String = "")

    fun ech(on: Boolean, key: String?, dns: String?, domain: String?): Ech {
        if (!on) return Ech(false, null, null, null, true)
        val k = key?.trim().orEmpty()
        val value = when {
            k.isEmpty() -> "auto"
            k.equals("off", true) || k == "0" || k.equals("false", true) -> null
            else -> k
        }
        if (value == null) return Ech(false, null, null, null, false, "ECH key is off")
        return Ech(true, value, dns?.trim()?.ifEmpty { null }, domain?.trim()?.ifEmpty { null }, true)
    }

    /** Chained shapes only: the inner gateway belongs to them, not plain Masque. */
    fun isChained(method: AetherLink.Method): Boolean =
        method.hops > 1 || method == AetherLink.Method.WIREGUARD_IN_MASQUE

    /** The whole fate table of a settings link, in the order the card reads. */
    fun fates(s: AetherLink.Settings): List<AetherLink.Row> {
        val rows = mutableListOf<AetherLink.Row>()
        val masque = s.method.masque
        // 3.5.35: the method decides the lift, not the transport the link wrote:
        // a plain MASQUE link that names a country is lifted to h3 (the row says
        // so) and the handshake row reads Foreign IP; a chained shape keeps its
        // own transport and reads Direct with the reason.
        val capable = foreignCapable(s.method)
        val transportRule = transport(s.transport.token, capable && s.foreign)
        val transport = transportRule.value ?: "h2"
        rows += AetherLink.Row("method", s.method.token, true)
        if (masque) rows += AetherLink.Row("transport", transport, true, transportRule.note)
        // 3.5.33: Handshake via is always named with its own reason.
        val hs = handshake(s.foreign, transport, s.method)
        val foreignApplied = s.foreign && hs.applied
        val hsNote = handshakeReason(s.handshakeVia) + (if (hs.note.isNotEmpty()) " — " + hs.note else "")
        rows += AetherLink.Row(
            "handshake_via",
            if (foreignApplied) "Foreign IP" else "Direct",
            if (!masque) !s.foreign else hs.applied,
            hsNote,
        )
        val ip = ip(s.ip.token, foreignApplied)
        rows += AetherLink.Row("ip", ip.value ?: "v4", true, ip.note)
        rows += AetherLink.Row("scan", s.scan.token, true)
        if (masque) {
            rows += AetherLink.Row("masque_sni_mode", AetherLink.sniModeOf(s.sni), true)
            rows += AetherLink.Row("sni", s.sni ?: "auto", true)
            rows += AetherLink.Row("fingerprint", s.print.token, true)
            rows += AetherLink.Row("opener", s.opener.token, true)
        }
        s.gateway?.let { rows += AetherLink.Row("gateway", it, true) }
        s.outer?.let { o ->
            if (s.gateway != null && s.method.hops == 1) {
                rows += AetherLink.Row("outer", o, false, "gateway already pinned")
            } else rows += AetherLink.Row("outer", o, true)
        }
        s.inner?.let { i ->
            // 3.5.33: the inner gateway is applied only on Masque Over Masque or
            // Wireguard Over Masque; plain Masque has no second hop to hand it to.
            if (isChained(s.method)) rows += AetherLink.Row("inner", i, true)
            else rows += AetherLink.Row("inner", i, false, "chained Masque / Wireguard-over-Masque only")
        }
        if (s.ech) {
            val e = ech(true, "auto", s.echDns, s.echDomain)
            rows += AetherLink.Row("ech", e.value ?: "-", e.applied, e.note)
            e.dns?.let { rows += AetherLink.Row("ech_dns", it, true) }
            e.domain?.let { rows += AetherLink.Row("ech_domain", it, true) }
        }
        if (s.fragment) {
            val f = fragment(true, transport, s.fragmentSize, s.fragmentDelay)
            rows += AetherLink.Row("fragment", "on" + (f.size?.let { " / $it" } ?: "") + (f.delay?.let { " / $it" } ?: ""), f.applied, f.note)
        }
        s.dns?.let { rows += AetherLink.Row("dns", it, true) }
        s.exitLoc?.let { e ->
            val x = exitLoc(e, foreignApplied)
            rows += AetherLink.Row("exit_loc", x.value ?: e, x.applied, x.note)
        }
        s.nat64?.let { n ->
            val applied = s.method == AetherLink.Method.WIREGUARD_IN_MASQUE
            rows += AetherLink.Row("nat64", n, applied, if (applied) "" else "NAT64 is WireGuard-over-MASQUE only")
        }
        // 3.5.33: obfuscation always has a row that names its fate and its source.
        val nz = noize(
            s.noize,
            if (s.method == AetherLink.Method.WIREGUARD) "wireguard" else "masque",
            masque,
            isChained(s.method),
        )
        rows += AetherLink.Row("noize", nz.value ?: "balanced", true, nz.note)
        for ((key, value) in s.extras) rows += AetherLink.Row(key, value.ifBlank { "-" }, false)
        return rows
    }
}
