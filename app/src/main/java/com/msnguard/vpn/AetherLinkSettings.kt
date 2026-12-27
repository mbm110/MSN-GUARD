package com.msnguard.vpn

import android.content.Context
import android.content.SharedPreferences

/**
 * Where a settings link lands in this app.
 *
 * [plan] decides, without writing anything, what would change and what cannot be
 * applied here; the caller shows that plan and only then [write]s it. The values
 * the plan carries are the values [CoreConfig.env] feeds the core — a shape the
 * core cannot take is overridden by the same [WarpParams] rule the preview
 * shows, never silently.
 */
object AetherLinkSettings {

    // 3.5.55: the IP version row is gone and its key is never read as a choice.
    // A link that names a family still parses (acceptance is untouched); the
    // family half is reported as skipped, because every method uses both.
    const val OPENER_PREF = "warp_opener"
    const val SNI_PREF = "masque_sni"
    const val TRANSPORT_PREF = WarpParams.TRANSPORT_PREF
    const val SCAN_PREF = "default_scan_mode"
    const val FINGERPRINT_PREF = "tls_curve_preset"
    const val ENDPOINT_PREF = "manual_endpoint"
    const val FRAGMENT_PREF = "h2_fragmentation"
    const val INNER_PREF = WarpParams.INNER_PREF
    const val DNS_PREF = WarpParams.DNS_PREF
    const val EXIT_LOC_PREF = WarpParams.EXIT_LOC_PREF
    const val NOIZE_PREF = WarpParams.NOIZE_PREF
    const val ECH_PREF = WarpParams.ECH_PREF

    /** What applying a link would do, decided before anything is written. */
    data class Plan(
        val method: String? = null,
        /** `masque`'s one mode: plain, double MASQUE, or a foreign exit. */
        val masqueChained: Boolean? = null,
        /** FOREIGN: the assisted handshake, Psiphon picks the country, no pin. */
        val foreign: Boolean? = null,
        val wow: CoreConfig.WowMode? = null,
        /** 3.5.54: WireGuard-in-MASQUE arms the WireGuard carrier itself (the same
         *  switch the WireGuard card writes), so the outer and inner hops run. */
        val wgOverMasque: Boolean? = null,
        val nat64: String? = null,
        val transport: String? = null,
        val ip: String? = null,
        val opener: String? = null,
        val fingerprint: String? = null,
        val scan: String? = null,
        val sni: String? = null,
        val gateway: String? = null,
        val inner: String? = null,
        val fragment: Boolean? = null,
        val fragmentSize: String? = null,
        val fragmentDelay: String? = null,
        val dns: String? = null,
        val exitLoc: String? = null,
        val noize: String? = null,
        val ech: Boolean? = null,
        val echDns: String? = null,
        val echDomain: String? = null,
        /** Keys the link carries that this app gives no setting to. */
        val skipped: List<String> = emptyList(),
    ) {
        /** True when nothing at all would change. */
        val empty: Boolean
            get() = method == null && masqueChained == null && foreign == null && wow == null &&
                wgOverMasque == null && nat64 == null && transport == null && ip == null &&
                opener == null && fingerprint == null && scan == null && sni == null &&
                gateway == null && inner == null && fragment == null && dns == null &&
                exitLoc == null && noize == null && ech == null
    }

    /** Method tokens this app can switch to, and what each one means here. */
    private val METHODS = setOf("masque", "wg", "gool", "mim", "wg-over-masque")

    /** Fingerprints this app owns: the link's four plus the app's own modes. */
    private val PRINTS = setOf(
        "default", "chrome", "firefox", "safari", "android", "random", "semi-python", "go",
    )

    /** 3.5.32: every scan mode the engine accepts, `verified` included. */
    private val SCANS = setOf("turbo", "balanced", "thorough", "verified", "ironclad")

    /** What [settings] would change, with nothing written. */
    fun plan(settings: AetherLink.Settings, foreignOverride: Boolean? = null): Plan {
        val skipped = mutableListOf<String>()
        var method: String? = null
        var chained: Boolean? = null
        var wow: CoreConfig.WowMode? = null
        var wgOverMasque: Boolean? = null

        if (settings.method.token in METHODS) {
            when (settings.method) {
                AetherLink.Method.MASQUE -> {
                    method = "masque"; chained = false; wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.MASQUE_IN_MASQUE -> {
                    method = "masque"; chained = true; wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.WIREGUARD -> {
                    method = "wireguard"; wow = CoreConfig.WowMode.OFF; wgOverMasque = false
                }
                AetherLink.Method.WARP_IN_WARP -> {
                    method = "gool"; wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.WIREGUARD_IN_MASQUE -> {
                    method = "wireguard"
                    wow = if (settings.nat64 != null) CoreConfig.WowMode.NAT64 else CoreConfig.WowMode.MASQUE
                    wgOverMasque = true
                }
            }
        }
        val masque = settings.method.masque

        val fingerprint = settings.print.token.takeIf { it in PRINTS }
        if (fingerprint == null && masque) skipped += "fingerprint"
        val scan = settings.scan.token.takeIf { it in SCANS }
        if (scan == null) skipped += "scan"

        // 3.5.35: FOREIGN is explicit AND method-checked: plain MASQUE is the only
        // shape the engine's FOREIGN_IP_PREF guard runs, and it is capable even
        // when the link wrote h2 — the transport below is lifted to h3 for it. A
        // chained Masque Over Masque or Wireguard Over Masque link that asks for
        // Foreign stays Direct here, with its own transport, and says so: never
        // half-applied. Direct always clears a previous FOREIGN.
        val wantsForeign = (foreignOverride ?: settings.foreign) &&
            WarpParams.foreignCapable(settings.method)
        val foreign = wantsForeign
        if (settings.handshakeVia != null && settings.foreign && !wantsForeign) skipped += "handshake_via"

        // 3.5.33: Foreign IP runs on H3 only (QUIC Connection Migration), so the
        // transport is lifted to h3 and the preview says why. Otherwise an
        // explicit pick is applied and absent keeps this device's setting.
        val transport: String? = when {
            foreign -> WarpParams.transport(settings.transport.token, true).value
            settings.transportStated -> WarpParams.transport(settings.transport.token, false).value
            else -> null
        }
        // 3.5.55: the family is not a choice any more — the link still parses its
        // ip token, but nothing applies it and the preview says so.
        val ip: String? = null
        skipped += "ip"

        val exitLoc = WarpParams.exitLoc(settings.exitLoc, foreign).value ?: ""
        val nat64 = settings.nat64
        if (nat64 != null && settings.method != AetherLink.Method.WIREGUARD_IN_MASQUE) {
            skipped += "nat64"
        }
        // Both gateway and outer named on a one-hop link: outer is not applied.
        if (settings.gateway != null && settings.outer != null && settings.method.hops == 1) {
            skipped += "outer"
        }
        skipped += settings.extras.keys

        return Plan(
            method = method,
            masqueChained = chained,
            foreign = foreign,
            wow = wow,
            wgOverMasque = wgOverMasque,
            nat64 = if (settings.method == AetherLink.Method.WIREGUARD_IN_MASQUE) nat64 else null,
            transport = transport,
            ip = ip,
            opener = if (masque) settings.opener.token else null,
            fingerprint = if (masque) fingerprint else null,
            scan = scan,
            sni = if (masque) settings.sni ?: "auto" else null,
            gateway = settings.gateway ?: settings.outer,
            inner = settings.inner,
            fragment = if (masque) settings.fragment else null,
            fragmentSize = settings.fragmentSize,
            fragmentDelay = settings.fragmentDelay,
            dns = settings.dns,
            exitLoc = exitLoc,
            noize = settings.noize,
            ech = settings.ech,
            echDns = settings.echDns,
            echDomain = settings.echDomain,
            skipped = skipped.distinct(),
        )
    }

    /** Writes a confirmed [plan]. The method switch itself is the caller's. */
    fun write(context: Context, plan: Plan) {
        val prefs = preferences(context)
        val edit = prefs.edit()
        plan.opener?.let { edit.putString(OPENER_PREF, it) }
        plan.sni?.let { edit.putString(SNI_PREF, it) }
        plan.transport?.let { edit.putString(TRANSPORT_PREF, it) }
        plan.scan?.let { edit.putString(SCAN_PREF, it) }
        plan.fingerprint?.let { edit.putString(FINGERPRINT_PREF, it) }
        plan.fragment?.let { edit.putString(FRAGMENT_PREF, if (it) "on" else "off") }
        plan.fragmentSize?.let { edit.putString(WarpParams.FRAGMENT_SIZE_PREF, it) }
        plan.fragmentDelay?.let { edit.putString(WarpParams.FRAGMENT_DELAY_PREF, it) }
        if (plan.gateway != null) edit.putString(ENDPOINT_PREF, plan.gateway)
        if (plan.inner != null) edit.putString(INNER_PREF, plan.inner) else edit.putString(INNER_PREF, "")
        if (plan.dns != null) edit.putString(DNS_PREF, plan.dns)
        plan.exitLoc?.let { edit.putString(EXIT_LOC_PREF, it) }
        plan.noize?.let { edit.putString(NOIZE_PREF, it) }
        plan.ech?.let { on ->
            edit.putString(ECH_PREF, if (on) "auto" else "off")
            edit.putString(WarpParams.ECH_DNS_PREF, plan.echDns ?: "")
            edit.putString(WarpParams.ECH_DOMAIN_PREF, plan.echDomain ?: "")
        }
        edit.apply()
        val masque = plan.masqueChained
        if (plan.foreign == true) {
            CoreConfig.setMasqueMode(context, CoreConfig.MasqueMode.FOREIGN)
        } else if (masque != null) {
            CoreConfig.setMasqueMode(
                context,
                if (masque) CoreConfig.MasqueMode.CHAINED else CoreConfig.MasqueMode.OFF,
            )
        } else {
            // 3.5.34: Direct on a non-Masque method (WireGuard, Gool) clears a
            // previous FOREIGN too — only that flag, the Masque card's own MIM
            // state is not touched. No more "leave it as it was".
            CoreConfig.clearForeignIp(context)
        }
        plan.wow?.let { CoreConfig.setWowMode(context, it) }
        plan.nat64?.let { CoreConfig.setWowNat64(context, it) }
        // 3.5.54: a link that names the WireGuard-over-MASQUE carrier arms the
        // pref the engine gates on (CoreConfig.wgOverMasque), instead of only
        // showing the card: without this the outer/inner path never ran.
        plan.wgOverMasque?.let { CoreConfig.setWgOverMasque(context, it) }
    }

    /** The settings this app is on right now, as a link model: the source of the
     *  export. Unset values stay null and are simply not written. */
    fun current(context: Context, methodCoreName: String): AetherLink.Settings {
        val prefs = preferences(context)
        val sni = prefs.getString(SNI_PREF, null)?.takeIf { it.isNotBlank() }
        val gateway = prefs.getString(ENDPOINT_PREF, null)?.takeIf { it.isNotBlank() }
        val wow = CoreConfig.wowMode(context)
        val foreign = methodCoreName == "masque" && CoreConfig.foreignIpArmed(context)
        return AetherLink.Settings(
            gateway = gateway,
            method = when {
                methodCoreName == "masque" && CoreConfig.mimArmed(context) -> AetherLink.Method.MASQUE_IN_MASQUE
                methodCoreName == "masque" -> AetherLink.Method.MASQUE
                methodCoreName == "wireguard" && wow != CoreConfig.WowMode.OFF -> AetherLink.Method.WIREGUARD_IN_MASQUE
                methodCoreName == "wireguard" -> AetherLink.Method.WIREGUARD
                methodCoreName == "gool" -> AetherLink.Method.WARP_IN_WARP
                else -> AetherLink.Method.WIREGUARD
            },
            // 3.5.35: an armed FOREIGN ships H3 in the shared link even if the
            // stored transport still says h2 — the same lift every other path does.
            transport = if (foreign) AetherLink.Transport.H3
                else AetherLink.Transport.of(prefs.getString(TRANSPORT_PREF, "h2")),
            transportStated = if (foreign) true else prefs.getString(TRANSPORT_PREF, null) != null,
            ip = AetherLink.IpMode.BOTH,
            scan = AetherLink.Scan.of(prefs.getString(SCAN_PREF, "balanced")),
            sni = AetherLink.sniOf(sni),
            print = AetherLink.Print.of(prefs.getString(FINGERPRINT_PREF, "chrome")),
            opener = AetherLink.Opener.of(prefs.getString(OPENER_PREF, "auto")),
            fragment = stringOf(prefs, FRAGMENT_PREF)?.trim()?.equals("on", ignoreCase = true) == true,
            fragmentSize = prefs.getString(WarpParams.FRAGMENT_SIZE_PREF, null)?.ifBlank { null },
            fragmentDelay = prefs.getString(WarpParams.FRAGMENT_DELAY_PREF, null)?.ifBlank { null },
            nat64 = if (wow == CoreConfig.WowMode.NAT64) CoreConfig.wowNat64(context) else null,
            exitLoc = prefs.getString(EXIT_LOC_PREF, null)?.ifBlank { null },
            noize = prefs.getString(NOIZE_PREF, null)?.ifBlank { null },
            dns = prefs.getString(DNS_PREF, null)?.ifBlank { null },
            inner = prefs.getString(INNER_PREF, null)?.ifBlank { null },
            ech = prefs.getString(ECH_PREF, null)?.lowercase() in setOf("auto", "1", "true"),
            echDns = prefs.getString(WarpParams.ECH_DNS_PREF, null)?.ifBlank { null },
            echDomain = prefs.getString(WarpParams.ECH_DOMAIN_PREF, null)?.ifBlank { null },
            // 3.5.33: an export names the two real choices.
            handshakeVia = if (foreign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT,
            label = "MSN-GUARD",
        )
    }

    private fun preferences(context: Context): SharedPreferences = context.profiled()

    /** One stored value as text, whatever type an older writer left behind. */
    internal fun stringOf(prefs: SharedPreferences, key: String): String? =
        when (val raw = prefs.all[key]) {
            is String -> raw
            is Boolean -> if (raw) "on" else "off"
            else -> null
        }
}
