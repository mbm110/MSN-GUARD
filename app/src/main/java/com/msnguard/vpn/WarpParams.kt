package com.msnguard.vpn

/**
 * 3.5.32: the ONE place that decides what a WARP parameter really becomes on the
 * wire. [CoreConfig.env] and the settings-link preview both call these rules, so
 * a value the preview shows as applied is the value the core receives, and a
 * value the core cannot take is reported (never silently swapped).
 *
 * Every limit here was read from the engine (core/aether):
 *  * handoff.rs: the assisted handshake (FOREIGN) hands an HTTP/3 connection over
 *    to the local line and refuses h2, and handoff::takes() accepts IPv4 only.
 *  * fragment.rs: AETHER_MASQUE_H2_FRAGMENT / _SIZE / _DELAY exist, H2 only.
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

    /** The result of one rule: what really goes to the core and why. */
    data class Rule(val value: String?, val applied: Boolean, val note: String = "")

    /** True when the text is a real two-letter country reference (not "auto"). */
    fun isCountry(raw: String?): Boolean {
        val v = raw?.trim().orEmpty()
        return v.length == 2 && v.all { it in 'A'..'Z' || it in 'a'..'z' }
    }

    /** FOREIGN runs h3 only (handoff.rs), so an h2 pick is overridden there. */
    fun transport(chosen: String?, foreign: Boolean): Rule {
        val want = if (chosen?.trim()?.lowercase() == "h3") "h3" else "h2"
        if (foreign && want != "h3") return Rule("h3", true, "FOREIGN runs h3 only")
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
        if (transport != "h2") return Frag(true, s, d, false, "fragmentation is h2 only")
        return Frag(true, s, d, true)
    }

    /** Obfuscation: the user's pick wins; only an unset pref takes the default. */
    fun noize(stored: String?, protocol: String?, isMasque: Boolean, chainedOuterLeg: Boolean): Rule {
        val chosen = stored?.trim().orEmpty()
        if (chosen.isNotEmpty()) return Rule(chosen, true, "user")
        val fallback = when {
            isMasque -> "balanced"
            !chainedOuterLeg && (protocol == "wireguard" || protocol == "wg") -> "aggressive"
            else -> "balanced"
        }
        return Rule(fallback, true, "default")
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

    /** The whole fate table of a settings link, in the order the card reads. */
    fun fates(s: AetherLink.Settings): List<AetherLink.Row> {
        val rows = mutableListOf<AetherLink.Row>()
        val foreign = s.foreign
        val masque = s.method.masque
        rows += AetherLink.Row("method", s.method.token, true)
        if (masque) {
            val t = transport(s.transport.token, foreign)
            rows += AetherLink.Row("transport", t.value ?: "h2", true, t.note)
        }
        val ip = ip(s.ip.token, foreign)
        rows += AetherLink.Row("ip", ip.value ?: "v4", true, ip.note)
        rows += AetherLink.Row("scan", s.scan.token, true)
        rows += AetherLink.Row("masque_sni_mode", AetherLink.sniModeOf(s.sni), true)
        rows += AetherLink.Row("sni", s.sni ?: "auto", true)
        if (masque) {
            rows += AetherLink.Row("fingerprint", s.print.token, true)
            rows += AetherLink.Row("opener", s.opener.token, true)
        }
        s.gateway?.let { rows += AetherLink.Row("gateway", it, true) }
        s.outer?.let { o ->
            if (s.gateway != null && s.method.hops == 1) {
                rows += AetherLink.Row("outer", o, false, "gateway already pinned")
            } else rows += AetherLink.Row("outer", o, true)
        }
        s.inner?.let { rows += AetherLink.Row("inner", it, true) }
        if (s.ech) {
            val e = ech(true, "auto", s.echDns, s.echDomain)
            rows += AetherLink.Row("ech", e.value ?: "-", e.applied, e.note)
            e.dns?.let { rows += AetherLink.Row("ech_dns", it, true) }
            e.domain?.let { rows += AetherLink.Row("ech_domain", it, true) }
        }
        if (s.fragment) {
            val f = fragment(true, transport(s.transport.token, foreign).value ?: "h2", s.fragmentSize, s.fragmentDelay)
            rows += AetherLink.Row("fragment", "on" + (f.size?.let { " / $it" } ?: "") + (f.delay?.let { " / $it" } ?: ""), f.applied, f.note)
        }
        s.dns?.let { rows += AetherLink.Row("dns", it, true) }
        s.exitLoc?.let { e ->
            val x = exitLoc(e, foreign)
            rows += AetherLink.Row("exit_loc", x.value ?: e, x.applied, x.note)
        }
        if (foreign) rows += AetherLink.Row("handshake_via", s.handshakeVia ?: "auto", true, "Psiphon picks the country, no pin")
        else s.handshakeVia?.let { rows += AetherLink.Row("handshake_via", it, false, "not a country: FOREIGN stays off") }
        s.nat64?.let { n ->
            val applied = s.method == AetherLink.Method.WIREGUARD_IN_MASQUE
            rows += AetherLink.Row("nat64", n, applied, if (applied) "" else "NAT64 is WireGuard-over-MASQUE only")
        }
        for ((key, value) in s.extras) rows += AetherLink.Row(key, value.ifBlank { "-" }, false)
        return rows
    }
}
