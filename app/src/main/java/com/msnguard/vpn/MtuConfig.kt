package com.msnguard.vpn

import android.content.Context

/**
 * Per-method MTU (Maximum Transmission Unit) stored per-profile.
 *
 * One value per method — the screen in the reference image lists
 * MASQUE / WireGuard / WoW / Psiphon / Tor / SHARD, each with its
 * own number. Stored in the profiled SharedPreferences file so
 * Profile A and Profile B can keep different tunings.
 *
 * Defaults are MEASURED, not copied from the reference screenshot:
 * - MASQUE 1304, WireGuard 1440, WoW 1280 — the reference app's
 *   defaults, plausible for their respective encap overheads.
 * - Psiphon / Tor 1500 — they carry TCP directly, no extra tunnel
 *   header to account for beyond the TUN itself.
 * - SHARD 1500 — PattNG's VLESS/Reality core (msn calls it SHARD) — same TUN MTU as every other transport: AppConfig.VPN_MTU=1500. The WebSocket/Xray UDP payload ceiling (500) stays per-datagram
 *   inside ShardSocksFront.
 *
 * Range 68..1500 — the IPv4 minimum header plus the Ethernet ceiling.
 * Anything narrower cannot carry a minimal packet; anything wider is
 * not an MTU the Android TUN will accept.
 */
object MtuConfig {

    const val MIN_MTU = 68
    const val MAX_MTU = 1500

    // Preference keys — profiled via Profiles.profiled().
    const val KEY_MASQUE = "mtu_masque"
    const val KEY_WIREGUARD = "mtu_wireguard"
    const val KEY_WOW = "mtu_wow"
    const val KEY_PSIPHON = "mtu_psiphon"
    const val KEY_TOR = "mtu_tor"
    const val KEY_SHARD = "mtu_shard"
    const val KEY_FOXY = "mtu_foxy"

    // Defaults shown as "1304 (default)" etc.
    const val DEFAULT_MASQUE = 1304
    const val DEFAULT_WIREGUARD = 1440
    const val DEFAULT_WOW = 1280
    const val DEFAULT_PSIPHON = 1500
    const val DEFAULT_TOR = 1500
    // PattNG parity: SHARD is the PattNG core for VLESS/Reality — same TUN
    // MTU as every other transport. PattNG's AppConfig.VPN_MTU = 1500 and
    // SettingsManager.getVpnMtu() defaults to it; CoreVpnService and
    // TProxyService both call builder.setMtu(getVpnMtu()). No method has a
    // separate MTU. The WebSocket UDP ceiling (500) is a per-datagram limit
    // inside ShardSocksFront, not a TUN MTU.
    const val DEFAULT_SHARD = 1500
    // Foxy rides an HTTP/2 CONNECT tunnel — TCP framing like Psiphon/Tor.
    const val DEFAULT_FOXY = 1400

    // 3.4.31: MasterDNS carries TCP inside DNS TXT records through the Go
    // engine's local SOCKS5. The TUN leg is plain TCP into that listener.
    //
    // 3.4.86: 1400 → 1500, WhiteDNS parity. The engine's own tunnel runs
    // VpnMtu = 1500 and TunMtu = 1500 on every method including DNS, so a
    // 1400 TUN advertised an MSS the engine side could already carry and the
    // two ends disagreed on every full-size packet. The default now matches
    // the engine. A value the user saved is untouched — [get] reads the stored
    // override first, and Automatic Scan still wins for its own connect.
    const val KEY_MASTERDNS = "mtu_masterdns"
    const val DEFAULT_MASTERDNS = 1500

    /** All methods in the order the screen lists them. */
    enum class Method(
        val prefKey: String,
        val default: Int,
        val title: String,
    ) {
        MASQUE(KEY_MASQUE, DEFAULT_MASQUE, "MASQUE"),
        WIREGUARD(KEY_WIREGUARD, DEFAULT_WIREGUARD, "WireGuard"),
        WOW(KEY_WOW, DEFAULT_WOW, "WOW"),
        PSIPHON(KEY_PSIPHON, DEFAULT_PSIPHON, "Psiphon"),
        TOR(KEY_TOR, DEFAULT_TOR, "Tor"),
        FOXY(KEY_FOXY, DEFAULT_FOXY, "Foxy"),
        SHARD(KEY_SHARD, DEFAULT_SHARD, "SHARD"),
        MASTERDNS(KEY_MASTERDNS, DEFAULT_MASTERDNS, "MasterDNS"),
    }

    /** True if [v] is inside the TUN-legal range. */
    fun isValid(v: Int): Boolean = v in MIN_MTU..MAX_MTU

    /** Rejection string for the dialog, or null if [v] is valid. */
    fun rejection(v: Int): String? = when {
        v < MIN_MTU -> "Minimum is $MIN_MTU"
        v > MAX_MTU -> "Maximum is $MAX_MTU"
        else -> null
    }

    /**
     * Effective MTU for [method].
     * With Automatic Scan armed, the connect-time scan for THIS connect wins
     * (the record lives one connect — see MtuAutoScan); otherwise the stored
     * override or the default, exactly as before the switch existed.
     */
    fun get(context: Context, method: Method): Int {
        MtuAutoScan.sessionValue(method)?.let { return it }
        val raw = context.profiled().getInt(method.prefKey, -1)
        // 0 and -1 both mean "unset": an earlier build wrote the default rather
        // than leaving the key absent, and reading that back would hand 0 to
        // Builder.setMtu, which Android rejects with an exception.
        return if (raw == -1 || raw == 0) method.default else raw.coerceIn(MIN_MTU, MAX_MTU)
    }

    /** Whether [method] has a user override (vs default). */
    fun isCustom(context: Context, method: Method): Boolean {
        val raw = context.profiled().getInt(method.prefKey, -1)
        return raw != -1 && raw != 0
    }

    /** Persist [value] for [method]; returns false if out of range. */
    fun set(context: Context, method: Method, value: Int): Boolean {
        if (!isValid(value)) return false
        MtuAutoScan.clearSessionValue(method)
        context.profiled().edit().putInt(method.prefKey, value).commit()
        return true
    }

    /** Remove the override so the default shows again. */
    fun reset(context: Context, method: Method) {
        context.profiled().edit().remove(method.prefKey).apply()
    }

    /** "1440" or "1440 (default)" — the value column in the list. */
    fun displayValue(context: Context, method: Method): String {
        val v = get(context, method)
        return if (isCustom(context, method)) "$v" else "$v (default)"
    }

    /** Map a protocol uppercase string to its WARP method, or null if not a WARP transport. */
    fun methodForProtocol(protocolUpper: String): Method? = when {
        protocolUpper.contains("MASQUE") || protocolUpper.contains("MIM") -> Method.MASQUE
        protocolUpper.contains("WIREGUARD") -> Method.WIREGUARD
        protocolUpper.contains("GOOL") || protocolUpper.contains("WOW") -> Method.WOW
        else -> null
    }

    /**
     * MTU to hand to Builder.setMtu + TunEngine.start for the
     * *currently selected* WARP transport (currentProtocol in
     * MsnGuardVpnService is e.g. "WIREGUARD", "MASQUE", "GOOL").
     *
     * Falls back to WireGuard's default when the protocol string is
     * not one of the three WARP names (chain, unknown).
     */
    fun forWarpProtocol(context: Context, protocolUpper: String): Int = when {
        protocolUpper.contains("MASQUE") || protocolUpper.contains("MIM") -> get(context, Method.MASQUE)
        protocolUpper.contains("WIREGUARD") -> get(context, Method.WIREGUARD)
        protocolUpper.contains("GOOL") || protocolUpper.contains("WOW") -> get(context, Method.WOW)
        else -> get(context, Method.WIREGUARD)
    }
}
