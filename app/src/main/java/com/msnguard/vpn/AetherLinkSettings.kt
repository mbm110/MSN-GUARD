package com.msnguard.vpn

import android.content.Context
import android.content.SharedPreferences

/**
 * Where a settings link lands in this app.
 *
 * The link is a general format; this app has its own names for the same ideas, and
 * it has no place at all for some of them. So reading a link is two steps:
 * [plan] decides, without writing anything, what would change and what cannot be
 * applied here; the caller shows that plan and only then [write]s it.
 *
 * Two rules the plan keeps:
 *
 * * A value this app cannot express is *not* silently approximated. The current
 *   setting stays, and the key is listed in [Plan.skipped] with a reason code, so
 *   the confirm card can say it out loud before the user agrees to anything.
 * * Changing the active method is a real change to the app's own state, not a
 *   preference write: [Plan.method] names the core to switch to and the caller
 *   performs the switch through the same path a rail tap uses.
 */
object AetherLinkSettings {

    /** Preference keys this file reads and writes, owned elsewhere but named here
     *  because the mapping is the contract: `CoreConfig.WARP_IP_VERSION_PREF`,
     *  `CoreConfig.WARP_OPENER_PREF` and `CoreConfig.MASQUE_SNI_PREF` are the
     *  originals; the rest are the app's own setting names. */
    const val IP_PREF = "warp_ip_version"
    const val OPENER_PREF = "warp_opener"
    const val SNI_PREF = "masque_sni"
    const val TRANSPORT_PREF = "default_masque_transport"
    const val SCAN_PREF = "default_scan_mode"
    const val FINGERPRINT_PREF = "tls_curve_preset"
    const val ENDPOINT_PREF = "manual_endpoint"
    const val FRAGMENT_PREF = "h2_fragmentation"

    /** What applying a link would do, decided before anything is written. */
    data class Plan(
        /** Core name to switch the active method to, or null to leave it alone. */
        val method: String? = null,
        /** `masque`'s one mode: plain, double MASQUE, or a foreign exit. */
        val masqueChained: Boolean? = null,
        /** 3.5.31: `handshake_via=auto` — MASQUE's FOREIGN state, whose helper
         *  runs unpinned and reports the exit it really gets. */
        val foreign: Boolean? = null,
        /** WARP-on-WARP's carrier: off, MASQUE, or NAT64. */
        val wow: CoreConfig.WowMode? = null,
        val nat64: String? = null,
        val transport: String? = null,
        val ip: String? = null,
        val opener: String? = null,
        val fingerprint: String? = null,
        val scan: String? = null,
        val sni: String? = null,
        val gateway: String? = null,
        val fragment: Boolean? = null,
        /** Keys the link carries that this app has no setting for. */
        val skipped: List<String> = emptyList(),
    ) {
        /** True when nothing at all would change. */
        val empty: Boolean
            get() = method == null && masqueChained == null && wow == null && nat64 == null &&
                transport == null && ip == null && opener == null && fingerprint == null &&
                scan == null && sni == null && gateway == null && fragment == null
    }

    /** Method tokens this app can switch to, and what each one means here. */
    private val METHODS = setOf("masque", "wg", "gool", "mim", "wg-over-masque")

    /** Fingerprints this app owns: the link's four plus the app's own modes. */
    private val PRINTS = setOf(
        "default", "chrome", "firefox", "safari", "android", "random", "semi-python", "go",
    )

    /** Scan modes this app owns. `verified` is the format's own name and has no
     *  counterpart here, so it is reported rather than approximated. */
    private val SCANS = setOf("turbo", "balanced", "thorough", "stealth", "ironclad")

    /**
     * What [settings] would change, with nothing written.
     *
     * [current] is the method the app is on now, as a core name, so the caller can
     * say "MASQUE → WireGuard" on the card; it is not used to decide anything else.
     */
    fun plan(settings: AetherLink.Settings): Plan {
        val skipped = mutableListOf<String>()
        var method: String? = null
        var chained: Boolean? = null
        var wow: CoreConfig.WowMode? = null

        if (settings.method.token in METHODS) {
            when (settings.method) {
                AetherLink.Method.MASQUE -> {
                    method = "masque"
                    chained = false
                    wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.MASQUE_IN_MASQUE -> {
                    method = "masque"
                    chained = true
                    wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.WIREGUARD -> {
                    method = "wireguard"
                    wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.WARP_IN_WARP -> {
                    method = "gool"
                    wow = CoreConfig.WowMode.OFF
                }
                AetherLink.Method.WIREGUARD_IN_MASQUE -> {
                    // WireGuard-over-MASQUE is this app's WARP-on-WARP carrier,
                    // armed on the WireGuard rail entry; NAT64 is its own switch.
                    method = "wireguard"
                    wow = if (settings.nat64 != null) CoreConfig.WowMode.NAT64 else CoreConfig.WowMode.MASQUE
                }
            }
        }

        val fingerprint = settings.print.token.takeIf { it in PRINTS }
        if (fingerprint == null && settings.method.masque) skipped += "fingerprint"
        val scan = settings.scan.token.takeIf { it in SCANS }
        if (scan == null) skipped += "scan"

        // Everything the format carries and this app has no setting for. `extras`
        // already holds the unknown keys; these are the known-and-unmapped ones.
        skipped += settings.extras.keys
        if (settings.ech) skipped += "ech"
        if (settings.dns != null) skipped += "dns"
        if (settings.exitLoc != null) skipped += "exit_loc"
        if (settings.noize != null) skipped += "noize"
        // 3.5.31: `handshake_via=auto` is applied as MASQUE's FOREIGN state (the
        // unpinned helper); on any other shape the format cannot carry it here.
        val foreign = settings.handshakeAuto && settings.method == AetherLink.Method.MASQUE
        if (settings.handshakeAuto && !foreign) skipped += "handshake_via"

        return Plan(
            method = method,
            masqueChained = chained,
            foreign = if (foreign) true else null,
            wow = wow,
            nat64 = settings.nat64,
            transport = settings.transport.token,
            ip = settings.ip.token,
            opener = settings.opener.token,
            fingerprint = fingerprint,
            scan = scan,
            // 3.5.31: absent `sni` means the format's Auto (the built-in list), and
            // the preview says Auto is applied — so Auto is what gets written.
            sni = settings.sni ?: "auto",
            gateway = settings.gateway ?: settings.outer,
            fragment = settings.fragment,
            skipped = skipped.distinct(),
        )
    }

    /** Writes a confirmed [plan]. The method switch itself is the caller's, through
     *  the same path a rail tap takes; this writes only what a preference holds. */
    fun write(context: Context, plan: Plan) {
        val prefs = preferences(context)
        val edit = prefs.edit()
        plan.ip?.let { edit.putString(IP_PREF, it) }
        plan.opener?.let { edit.putString(OPENER_PREF, it) }
        plan.sni?.let { edit.putString(SNI_PREF, it) }
        plan.transport?.let { edit.putString(TRANSPORT_PREF, it) }
        plan.scan?.let { edit.putString(SCAN_PREF, it) }
        plan.fingerprint?.let { edit.putString(FINGERPRINT_PREF, it) }
        // 3.5.31: this app stores the fragmentation switch as the text "on"/"off"
        // (H2Fragmentation.coreName) and every reader reads it as text. A Boolean
        // here made CoreConfig.json throw ClassCastException on the next connect.
        plan.fragment?.let { edit.putString(FRAGMENT_PREF, if (it) "on" else "off") }
        if (plan.gateway != null) edit.putString(ENDPOINT_PREF, plan.gateway)
        edit.apply()
        val masque = plan.masqueChained
        if (plan.foreign == true) {
            // 3.5.31: Auto is the FOREIGN state; one writer sets both prefs.
            CoreConfig.setMasqueMode(context, CoreConfig.MasqueMode.FOREIGN)
        } else if (masque != null) {
            CoreConfig.setMasqueMode(
                context,
                if (masque) CoreConfig.MasqueMode.CHAINED else CoreConfig.MasqueMode.OFF,
            )
        }
        plan.wow?.let { CoreConfig.setWowMode(context, it) }
        plan.nat64?.let { CoreConfig.setWowNat64(context, it) }
    }

    /**
     * The settings this app is on right now, as a link model: the source of the
     * export. A value that is not set here stays null and is simply not written,
     * so the link says only what this device actually configured.
     */
    fun current(context: Context, methodCoreName: String): AetherLink.Settings {
        val prefs = preferences(context)
        val sni = prefs.getString(SNI_PREF, null)?.takeIf { it.isNotBlank() }
        val gateway = prefs.getString(ENDPOINT_PREF, null)?.takeIf { it.isNotBlank() }
        val wow = CoreConfig.wowMode(context)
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
            transport = AetherLink.Transport.of(prefs.getString(TRANSPORT_PREF, "h3")),
            ip = AetherLink.IpMode.of(prefs.getString(IP_PREF, "v4")),
            scan = AetherLink.Scan.of(prefs.getString(SCAN_PREF, "balanced")),
            sni = AetherLink.sniOf(sni),
            print = AetherLink.Print.of(prefs.getString(FINGERPRINT_PREF, "chrome")),
            opener = AetherLink.Opener.of(prefs.getString(OPENER_PREF, "auto")),
            fragment = stringOf(prefs, FRAGMENT_PREF)?.trim()?.equals("on", ignoreCase = true) == true,
            nat64 = if (wow == CoreConfig.WowMode.NAT64) CoreConfig.wowNat64(context) else null,
            // 3.5.31: an export names the assisted handshake only in the state
            // that really runs it — MASQUE's FOREIGN — and then as Auto.
            handshakeAuto = methodCoreName == "masque" && CoreConfig.foreignIpArmed(context),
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
