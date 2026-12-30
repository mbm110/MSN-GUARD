package com.msnguard.vpn

import android.content.Context
import org.json.JSONObject
import java.io.File
import com.msnguard.vpn.profiled

object CoreConfig {
    /**
     * The one SOCKS port the app uses, everywhere.
     *
     * Was user-configurable, which served no purpose once proxy mode was removed:
     * in VPN mode nothing binds this port except Psiphon's own Go controller, and
     * the TUN is created *before* Psiphon starts, so the port has to be known up
     * front anyway. Hardcoding it removes a setting that could only break things.
     */
    const val SOCKS_PORT = 1819

    /**
     * Official signed server-list URLs for the Psiphon core to fetch and verify.
     *
     * EMPTY ON PURPOSE. The publisher's list URL is not part of this repository,
     * and a guessed one is worse than none: the request would go somewhere that
     * is not the publisher, fail, and leave the list exactly as stale as before
     * while looking configured. Empty means the feature is off and the entries
     * compiled into the core are the whole list — the behaviour every release so
     * far has shipped. Fill this in with the official URL(s) and the rest of the
     * machinery (verified-at-the-core fetch, where the file lands, the reporting)
     * takes over with no other change.
     */
    val PSIPHON_REMOTE_SERVER_LIST_URL: String =
        // Exactly as supplied, including the double slash after the host: S3 serves
        // it (HTTP 200, 2026-12-11) and normalising it here would make this the
        // address we decided on rather than the publisher's.
        "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"

    /**
     * Where the Rust core publishes its SOCKS5 listener in Psiphon-over-WARP mode.
     *
     * Must differ from [SOCKS_PORT]: in that mode both listeners exist at once —
     * the core's (WARP, the outer leg) and Psiphon's (the inner leg, which
     * tun2socks dials). Reusing one port would make the second bind fail and the
     * chain would silently collapse to whichever came up first.
     */
    const val CHAIN_SOCKS_PORT = 1820

    /**
     * The loopback port [SmartDnsFront] listens on.
     *
     * Only one listener can occupy a port, so this must not duplicate anything
     * that can be up at the same time. The internal block is contiguous:
     * [SOCKS_PORT] 1819, [CHAIN_SOCKS_PORT] 1820, 1822/1823 Tor, 1824 xray under
     * SHARD, 1825 [ShardSocksFront], 1826 Warp exit (xray), 1827
     * [WarpUdpgwFront]. That leaves 1828 as the next free slot, and it is safe
     * because this front only ever runs on the Hev/Zeptun WARP path, where none
     * of those are bound.
     */
    const val SMART_DNS_FRONT_PORT = 1827

    /**
     * The virtual resolver advertised on the TUN when the user has encrypted DNS
     * and the engine cannot speak it itself.
     *
     * Hev and Zeptun publish [HevEngine.MAP_DNS_ADDRESS] and hand the encrypted
     * servers to the core instead, so a TUN resolver that works is one Android
     * can actually reach AND whose answers the front can answer — which for
     * `tls://`/`https://` entries means a synthetic address owned by this app,
     * not a real server. 10.10.14.2 is an RFC1918 address inside the TUN's own
     * subnet, so it is always routed through the tunnel and never out the modem,
     * and it is a different range from Hev's 198.18.0.2, so the two resolvers can
     * never be confused for each other in a log.
     */
    const val SMART_DNS_RESOLVER = "10.10.14.2"

    /**
     * Which outer transport last carried the chain on this device.
     *
     * An index into [CHAIN_OUTER_LADDER], written with the transport's name
     * alongside it ([MsnGuardVpnService]'s `chain_outer_transport`) so a ladder
     * reorder cannot make the index lie. Since 3.4.69 this is history, not a
     * starting point: every automatic raise begins at MASQUE regardless, and
     * nothing reads it to decide a connect — it survives for a support log and
     * for the settings backup.
     */
    const val CHAIN_OUTER_PREF = "chain_outer_index"

    /**
     * Which transport last carried a PLAIN (unchained) tunnel far enough to move
     * real bytes, as a `CHAIN_OUTER_LADDER` entry — or absent if none ever has.
     *
     * Separate key from [CHAIN_OUTER_PREF] because they are different measurements:
     *
     *  - [CHAIN_OUTER_PREF] = "this transport carried Psiphon **inside** it". Direct
     *    evidence about the chain.
     *  - this key = "this transport reached the internet on this carrier **on its
     *    own**".
     *
     * Since 3.4.69 the ladder always starts at MASQUE, so this no longer chooses a
     * starting rung; it stays as the record of what this carrier has carried, for
     * diagnostics.
     *
     * Written only after the byte threshold in
     * [MsnGuardVpnService.recordWorkingPlainTransport] — a handshake is not
     * evidence, which is the whole lesson of the fake-connected bugs.
     */
    const val PLAIN_WORKING_TRANSPORT_PREF = "plain_working_transport"

    /**
     * Whether the next MASQUE connect chains a second MASQUE hop inside the
     * first (upstream Aether v2.0.0 "masque-in-masque").
     *
     * OFF by default, deliberately unlike Psiphon/Tor over WARP: the chain is
     * what makes those two reachable at all, while double MASQUE is a slower
     * variant of a transport that usually works single-hop — so the user opts
     * in on the networks where one layer is not enough instead of paying two
     * handshakes everywhere by default.
     *
     * Read by [json] itself rather than by the callers, so every entry point
     * (the dial, the tile, quick reconnect) picks it up without each one
     * having to remember to ask.
     */
    const val MIM_ARMED_PREF = "mim_armed"
    const val MIM_ARMED_DEFAULT = false

    /**
     * Whether MASQUE's third state — a foreign exit reached by handing the
     * first handshake to a German Psiphon hop — is the selected one.
     *
     * A separate key from [MIM_ARMED_PREF] rather than an int holding all three
     * states: the two flags are never both true ([setMasqueMode] is the only
     * writer and clears the other), and keeping the existing key means every
     * install that already armed double MASQUE keeps exactly that behaviour and
     * exactly its stored value — nothing to migrate, nothing to re-ask.
     *
     * OFF by default, like [MIM_ARMED_PREF]: a mode that changes where the
     * internet sees the user come from is opted into, never assumed.
     */
    const val FOREIGN_IP_PREF = "masque_foreign_ip"

    /** The three states of the MASQUE card, in the card's own order. */
    enum class MasqueMode {
        /** Middle cell: plain MASQUE, exactly what every build before this did. */
        OFF,

        /** END cell: a second MASQUE hop inside the first (upstream 2.0.0 "mim"). */
        CHAINED,

        /** START cell: the handshake is assisted from a foreign Psiphon hop. */
        FOREIGN,
    }

    /**
     * Whether WoW runs gool over MASQUE (foreign exit) instead of classic
     * wireguard-in-wireguard (local, Iranian exit).
     *
     * OFF by default (3.2.43, the user's call): the field logs showed the
     * armed direction is the experiment, not the promised outcome — the
     * classic carrier is the state WoW always connected with. A user who
     * wants the masque carrier arms the card once and the explicit ON is
     * remembered — never quietly disarmed.
     */
    const val GOOL_OVER_MASQUE_PREF = "gool_over_masque"
    const val GOOL_OVER_MASQUE_DEFAULT = false

    /**
     * The Lantern DNS region (3.3.3). This is not a cosmetic setting: the
     * locale string the sidecar is started with IS the DNS choice — verified
     * in Radiance's vpn/dnsoptions.go: FAIR/ZHCN/CN/IR → AliDNS 223.5.5.5,
     * RU/RURU → Yandex 77.88.8.8, anything else → Quad9 DoH 9.9.9.9 (which
     * Iranian DPI resets — the 3.3.1 mid-session EOF cascade). The reference
     * project has no Europe/America/Asia DNS variants, exactly these three
     * families, so these are the choices offered. "auto" keeps the radio-based
     * detection of 3.3.2 (SIM / network country IR → fa-IR; abroad the device
     * locale passes through unchanged, exactly like the reference app).
     * Iran is the default: Quad9 DoH is what the field logs showed failing.
     */
    const val LANTERN_DNS_REGION = "lantern_dns_region"

    /** The chosen region's coreName; see [LANTERN_DNS_REGION]. */
    fun lanternDnsRegion(context: Context): String =
        context.profiled().getString(LANTERN_DNS_REGION, "iran") ?: "iran"

    /**
     * Which server pool Lantern draws (3.3.7): "iran" (default) — the sidecar
     * presents no country identity, so Lantern geo-serves the pinned IR pool
     * from the device's own IP — or "global", where LanternEngine sets
     * RADIANCE_COUNTRY and the config fetch presents a non-IR identity
     * (x-lantern-client-country) and draws the worldwide free pool. Read when
     * the sidecar process starts: applies at the next connect.
     */
    const val LANTERN_POOL = "lantern_server_pool"

    /** The chosen pool's coreName; see [LANTERN_POOL]. */
    fun lanternPool(context: Context): String =
        context.profiled().getString(LANTERN_POOL, "iran") ?: "iran"

    /**
     * WireGuard over MASQUE (3.2.45): the WireGuard carrier's twin of
     * [GOOL_OVER_MASQUE_PREF] — armed, a WireGuard connect runs wireguard
     * INSIDE the masque tunnel (identity registered through it) on exactly the
     * engine path the WoW card arms, instead of a plain wireguard tunnel.
     *
     * OFF by default: plain wireguard is the state every WireGuard build
     * shipped with; the masque carrier is opt-in and remembered.
     */
    const val WG_OVER_MASQUE_PREF = "wireguard_over_masque"
    const val WG_OVER_MASQUE_DEFAULT = false

    fun wgOverMasque(context: Context): Boolean =
        context.profiled().getBoolean(WG_OVER_MASQUE_PREF, WG_OVER_MASQUE_DEFAULT)

    /**
     * The one writer of [WG_OVER_MASQUE_PREF]: the WireGuard card and a
     * wg-over-masque settings link. A settings link's writer keeps to text
     * prefs, so the Boolean arm lives here beside the getter it mirrors.
     */
    fun setWgOverMasque(context: Context, armed: Boolean) {
        context.profiled().edit().putBoolean(WG_OVER_MASQUE_PREF, armed).apply()
    }

    /** The core's protocol name for masque-over-masque. */
    const val MIM_PROTOCOL = "mim"

    // ── Warp Setting — per-transport (Masque / WireGuard / WoW) ──
    // The single-transport keys below stay as the Masque alias so a user who
    // already saved a Masque Lithuania exit before 3.0.28 does not lose it.
    const val WARP_EXIT_MODE_PREF = "warp_exit_mode"
    const val WARP_EXIT_MODE_FREEDOM = "freedom"
    const val WARP_EXIT_MODE_CUSTOM = "custom"
    const val WARP_EXIT_MODE_DEFAULT = WARP_EXIT_MODE_FREEDOM
    const val WARP_EXIT_CUSTOM_PREF = "warp_exit_custom"
    const val WARP_EXIT_MODE_PREF_MASQUE = "warp_exit_mode_masque"
    const val WARP_EXIT_CUSTOM_PREF_MASQUE = "warp_exit_custom_masque"
    const val WARP_EXIT_MODE_PREF_WIREGUARD = "warp_exit_mode_wireguard"
    const val WARP_EXIT_CUSTOM_PREF_WIREGUARD = "warp_exit_custom_wireguard"
    const val WARP_EXIT_MODE_PREF_WOW = "warp_exit_mode_wow"
    const val WARP_EXIT_CUSTOM_PREF_WOW = "warp_exit_custom_wow"
    const val WARP_EXIT_CHAIN_MODE_PREF = "warp_exit_chain_mode"
    const val WARP_EXIT_CHAIN_V2RAY_OVER_WARP = "v2ray-over-warp"
    const val WARP_EXIT_CHAIN_WARP_OVER_V2RAY = "warp-over-v2ray"

    enum class WarpTransport { MASQUE, WIREGUARD, WOW }

    fun warpKeys(t: WarpTransport): Pair<String, String> = when (t) {
        WarpTransport.MASQUE -> WARP_EXIT_MODE_PREF_MASQUE to WARP_EXIT_CUSTOM_PREF_MASQUE
        WarpTransport.WIREGUARD -> WARP_EXIT_MODE_PREF_WIREGUARD to WARP_EXIT_CUSTOM_PREF_WIREGUARD
        WarpTransport.WOW -> WARP_EXIT_MODE_PREF_WOW to WARP_EXIT_CUSTOM_PREF_WOW
    }

    // Warp endpoint scanner selector — Warp Setting only (isolated).
    // When the user picks Ptech, the engine's discovery surface stays identical
    // (UDP-verify + AETHER_NOIZE), only the CANDIDATE list changes: the 7 Ptech
    // /24s + 2 IPv6 /48s instead of the default WG_PREFIXES. No engine logic,
    // no protocol policy, no SHARD/WoW code is touched — just which addresses
    // the WireGuard/Masque/WoW prober samples before the wire check.
    // REVERT: comment the block that writes AETHER_PTECH_SCAN (env/jSON below)
    // and this whole pref becomes inert — the default scanner returns.
    const val WARP_SCANNER_MODE_PREF = "warp_scanner_mode"
    // 3.5.55: two buttons, two scan engines. Normal = the engine's own CIDRs;
    // Ptech = the Ptech pool (7 v4 /24s + 2 v6 /48s). Both engines scan BOTH
    // families — the scanner never names a family, and it only reaches
    // WireGuard/WoW; MASQUE keeps its own endpoints and races both families.
    const val WARP_SCANNER_MODE_DEFAULT = "ptech" // normal | ptech
    const val WARP_SCANNER_MODE_NORMAL = "normal"
    const val WARP_SCANNER_MODE_PTECH = "ptech"

    /** Warp Setting → IP version. The row is gone (3.5.55) and this key is
     *  never read as a choice: what an older build stored is reported once as
     *  ignored and reaches no method. */
    const val WARP_IP_VERSION_PREF = "warp_ip_version"

    /** Warp Setting → h3 opener. Empty until the row is used, which is the
     *  engine's own "auto". */
    const val WARP_OPENER_PREF = "warp_opener"

    /** The value an older build stored for the removed IP version row, when it
     *  holds one of the three that row could write. Read only so the connect
     *  can say out loud that it is ignored; it never reaches the engine. */
    fun ignoredIpVersion(context: Context): String {
        val raw = context.profiled()
            .getString(WARP_IP_VERSION_PREF, "")?.trim()?.lowercase().orEmpty()
        return if (raw == "v4" || raw == "v6" || raw == "both") raw else ""
    }

    /**
     * The family `AETHER_IP` carries for this connect.
     *
     * 3.5.55: the family is not a choice any more. The removed row's key is not
     * read here (or anywhere that decides a connect), the scanner never sends a
     * family, and the engine races both families on every WireGuard, WoW and
     * MASQUE shape. The masque carriers keep the v4 value every build has sent
     * (their own comment in env() records why) and the rest keep the app-wide
     * scan target; neither narrows the race, and the app never writes
     * AETHER_IP_CHOSEN, so MASQUE is always free to race both families.
     */
    fun ipScanFor(context: Context, isMasqueForEnv: Boolean): String =
        if (isMasqueForEnv) {
            "v4"
        } else {
            context.profiled().getString("default_scan", "both")
                ?.trim()?.lowercase().orEmpty().ifEmpty { "both" }
        }

    /** The scanner the two buttons show. An older build could store the split
     *  "ptech-ipv4"/"ptech-ipv6" pair: both are the one Ptech button now. */
    fun warpScannerMode(context: Context): String {
        val raw = context.profiled().getString(WARP_SCANNER_MODE_PREF, WARP_SCANNER_MODE_DEFAULT)
            ?.trim()?.lowercase().orEmpty()
        return when (raw) {
            "normal", "default", "engine" -> WARP_SCANNER_MODE_NORMAL
            "ptech", "ptech-ipv4", "ptech_ipv4", "ptech-v4", "ptech_v4",
            "ptech-ipv6", "ptech_ipv6", "ptech-v6", "ptech_v6" -> WARP_SCANNER_MODE_PTECH
            "" -> WARP_SCANNER_MODE_PTECH
            else -> WARP_SCANNER_MODE_PTECH
        }
    }

    /** What the stored scanner value became in 3.5.55, for the log and the
     *  report. Nothing is lost silently: a split value says which button it
     *  moved to and that its family half is gone on purpose. */
    fun scannerMigrationNote(context: Context): String {
        val raw = context.profiled()
            .getString(WARP_SCANNER_MODE_PREF, "")?.trim()?.lowercase().orEmpty()
        return when (raw) {
            "ptech-ipv4", "ptech_ipv4", "ptech-v4", "ptech_v4" ->
                "stored scanner '$raw' → Ptech - Ipv4/Ipv6 (both families are scanned now; the family half of the old choice is dropped)"
            "ptech-ipv6", "ptech_ipv6", "ptech-v6", "ptech_v6" ->
                "stored scanner '$raw' → Ptech - Ipv4/Ipv6 (both families are scanned now; the family half of the old choice is dropped)"
            "ptech" -> "stored scanner '$raw' → Ptech - Ipv4/Ipv6"
            "normal", "default", "engine" -> "stored scanner '$raw' → Normal - Ipv4/Ipv6"
            "" -> "no stored scanner → default Ptech - Ipv4/Ipv6"
            else -> "stored scanner '$raw' is not a scanner this build knows → default Ptech - Ipv4/Ipv6"
        }
    }
    // Ptech surface: the 7 Warp v4 /24s warpendpoint samples + the 2 IPv6
    // ranges install.sh builds (2606:4700:d0/d1). Sent as env so the engine
    // needs zero new args — it just expands CIDRs it is given.
    const val PTECH_PREFIXES_V4 = "162.159.192.0/24,162.159.193.0/24,162.159.195.0/24,188.114.96.0/24,188.114.97.0/24,188.114.98.0/24,188.114.99.0/24"
    const val PTECH_PREFIXES_V6 = "2606:4700:d0::/48,2606:4700:d1::/48"
    // Wire ports Ptech-quality Warp surfaces actually answer on. 2408 is
    // warpendpoint's default, but limiting to a single port starved the
    // scan for diversity (log #21: stale after 12s). 3.5.55: the scanner no
    // longer sends a port list — the Ptech button is the scan engine, not a
    // port filter — so the engine dials its own real WG_PORTS table for both
    // engines (wireguard::wg_ports()).

    // ── MASQUE SNI (3.4.67) ───────────────────────────────────────────────
    // The TLS name a MASQUE handshake puts in its ClientHello. Only the name
    // changes: the HTTP :authority of the CONNECT request stays
    // cloudflareaccess.com (the engine's own contract, quic.rs).
    //
    // Only the picker writes this preference. Missing means Auto.
    const val MASQUE_SNI_AUTO = "auto"
    const val MASQUE_SNI_PREF = "masque_sni"
    const val MASQUE_SNI_DEFAULT = "chatgpt.com"

    /**
     * The preset TLS names, in the order the Warp Setting page shows them.
     *
     * The first entry is [MASQUE_SNI_DEFAULT]. Duplicates were dropped when the
     * list was drawn up, so every name here is unique and every one is a domain
     * — the page can render them without re-validating.
     *
     * `www.cloudflare.com` closes the original thirty. It is what every build before 3.4.67
     * sent, and on today's Iranian carriers it is blocked for masque-h2 — but a
     * block is a property of the moment, not of the name, so the pick stays on
     * the list instead of hiding behind the custom field.
     */
    val MASQUE_SNI_PRESETS: List<String> = listOf(
        "chatgpt.com",
        "www.chatgpt.com",
        "chat.openai.com",
        "ws.chatgpt.com",
        "android.chat.openai.com",
        "tcr9i.chat.openai.com",
        "chess.com",
        // 3.5.25: the name a Tehran carrier's field report connected on where the
        // names above it did not. It sits after chatgpt.com in the automatic
        // scan order in sni_order.rs, which is where a name's priority lives.
        "www.chess.com",
        "cloudflareinsights.com",
        "grok.com",
        "elsevier.com",
        "qaraati.ir",
        "iranva.ir",
        "app.hubspot.com",
        "masterwow.ir",
        "ilovepdf.com",
        "tgju.org",
        "hcaptcha.com",
        "github.com",
        "sciencedirect.com",
        "researchgate.net",
        "hyundai.com",
        "verizon.com",
        "scopus.com",
        "sourceforge.net",
        "speedtest.net",
        "npmjs.com",
        "tandfonline.com",
        "speedtest.org",
        "yahoo.com",
        // 3.4.68: the name every build before 3.4.67 sent. Blocked for masque-h2
        // on today's Iranian carriers, but the list is where a pick belongs.
        "www.cloudflare.com",
        "cdnjs.cloudflare.com",
        "imagedelivery.net",
        "static.cloudflareinsights.com",
        "developers.cloudflare.com",
        "blog.cloudflare.com",
        "speed.cloudflare.com",
        "dash.cloudflare.com",
    )

    /**
     * [raw] as the TLS name a MASQUE handshake may send, or null when it is not
     * one.
     *
     * Mirrors the engine's own `masque_sni_of` (core/aether/src/quic.rs) step
     * for step, because anything this lets through is handed to the core
     * verbatim and a value the core refuses fails the whole connect instead of
     * showing a settings error: trim, drop ONE trailing dot, then reject a name
     * that is empty, still ends in a dot, parses as an IP, or is not a domain by
     * `valid_domain` — labels of 1..63 ASCII letters/digits/`-`/`_`, 253 bytes
     * in all.
     */
    fun masqueSniOf(raw: String): String? {
        val value = raw.trim()
        if (value.isEmpty()) return null
        val name = value.removeSuffix(".")
        if (name.equals(MASQUE_SNI_AUTO, ignoreCase = true)) return null
        if (name.endsWith('.') || isIpLiteral(name) || !isDomainName(name)) return null
        return name
    }

    /**
     * Four dot-separated numbers.
     *
     * `valid_domain` cannot tell `1.2.3.4` from a domain — it is four valid
     * labels — so the engine checks `parse::<IpAddr>` first and so must we,
     * or an address would reach the ClientHello. IPv6 needs no branch: its
     * colons already fail the label check.
     */
    private fun isIpLiteral(value: String): Boolean {
        val parts = value.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' }
        }
    }

    /** The engine's `valid_domain`, spelled out: ASCII letters/digits/`-`/`_`. */
    private fun isDomainName(value: String): Boolean {
        if (value.isEmpty() || value.length > 253) return false
        return value.split('.').all { label ->
            label.isNotEmpty() && label.length <= 63 && label.all { char ->
                char in 'a'..'z' || char in 'A'..'Z' || char in '0'..'9' || char == '-' || char == '_'
            }
        }
    }

    internal fun sniSelection(stored: String?): String {
        val raw = stored.orEmpty().trim()
        if (raw.isEmpty()) return MASQUE_SNI_AUTO
        if (raw.equals(MASQUE_SNI_AUTO, ignoreCase = true)) return MASQUE_SNI_AUTO
        // 3.5.31: a comma list of valid names is a list mode the core takes as
        // AETHER_MASQUE_SNI itself (sni.rs splits on ','), so it is kept in order
        // rather than falling back to Auto.
        val names = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            .mapNotNull { masqueSniOf(it) }.distinct()
        return if (names.isEmpty()) MASQUE_SNI_AUTO else names.joinToString(",")
    }

    fun masqueSni(context: Context): String =
        sniSelection(context.profiled().getString(MASQUE_SNI_PREF, null))

    fun warpTransportOf(protocol: String): WarpTransport? = when (protocol.trim().lowercase()) {
        "masque", "mim" -> WarpTransport.MASQUE
        "wireguard", "wg" -> WarpTransport.WIREGUARD
        "gool", "wow", "warp-in-warp", "warp_in_warp" -> WarpTransport.WOW
        else -> null
    }

    private fun warpExitModeRaw(context: android.content.Context, t: WarpTransport): String {
        val (modeKey, _) = warpKeys(t)
        val v = context.profiled().getString(modeKey, null)?.trim()?.lowercase().orEmpty()
        if (v == WARP_EXIT_MODE_CUSTOM || v == WARP_EXIT_MODE_FREEDOM) return v
        // One-time migration for Masque: if the namespaced key was never written
        // but the legacy single key was, treat the legacy value as the Masque one.
        if (t == WarpTransport.MASQUE) {
            val legacy = context.profiled().getString(WARP_EXIT_MODE_PREF, null)?.trim()?.lowercase().orEmpty()
            if (legacy == WARP_EXIT_MODE_CUSTOM || legacy == WARP_EXIT_MODE_FREEDOM) return legacy
        }
        return WARP_EXIT_MODE_DEFAULT
    }

    private fun warpExitCustomRaw(context: android.content.Context, t: WarpTransport): String {
        val (_, customKey) = warpKeys(t)
        val v = context.profiled().getString(customKey, null)?.trim().orEmpty()
        if (v.isNotBlank()) return v
        if (t == WarpTransport.MASQUE) {
            val legacy = context.profiled().getString(WARP_EXIT_CUSTOM_PREF, null)?.trim().orEmpty()
            if (legacy.isNotBlank()) return legacy
        }
        return ""
    }

    fun warpExitMode(context: android.content.Context, t: WarpTransport): String =
        warpExitModeRaw(context, t).let { if (it == WARP_EXIT_MODE_CUSTOM) WARP_EXIT_MODE_CUSTOM else WARP_EXIT_MODE_FREEDOM }

    fun warpExitCustom(context: android.content.Context, t: WarpTransport): String = warpExitCustomRaw(context, t)

    fun warpExitIsCustom(context: android.content.Context, t: WarpTransport): Boolean =
        warpExitMode(context, t) == WARP_EXIT_MODE_CUSTOM && warpExitCustom(context, t).isNotBlank()

    fun warpExitChainMode(context: android.content.Context, t: WarpTransport): String {
        val key = when (t) {
            WarpTransport.MASQUE -> "warp_exit_chain_mode_masque"
            WarpTransport.WIREGUARD -> "warp_exit_chain_mode_wireguard"
            WarpTransport.WOW -> "warp_exit_chain_mode_wow"
        }
        val raw = context.profiled().getString(key, WARP_EXIT_CHAIN_V2RAY_OVER_WARP)?.trim().orEmpty()
        return if (raw == WARP_EXIT_CHAIN_WARP_OVER_V2RAY) raw else WARP_EXIT_CHAIN_V2RAY_OVER_WARP
    }

    fun warpExitChainModeKey(t: WarpTransport): String = when (t) {
        WarpTransport.MASQUE -> "warp_exit_chain_mode_masque"
        WarpTransport.WIREGUARD -> "warp_exit_chain_mode_wireguard"
        WarpTransport.WOW -> "warp_exit_chain_mode_wow"
    }

    // Legacy single-transport surface — Masque alias. Kept so existing callers
    // compile and existing installs keep their Masque exit.
    fun warpExitMode(context: android.content.Context): String = warpExitMode(context, WarpTransport.MASQUE)
    fun warpExitCustom(context: android.content.Context): String = warpExitCustom(context, WarpTransport.MASQUE)
    fun warpExitIsCustom(context: android.content.Context): Boolean = warpExitIsCustom(context, WarpTransport.MASQUE)

    /** Whether the user armed masque-over-masque. */
    fun mimArmed(context: Context): Boolean =
        context.profiled()
            .getBoolean(MIM_ARMED_PREF, MIM_ARMED_DEFAULT)

    /** Whether the user selected MASQUE's foreign-exit state. See [FOREIGN_IP_PREF]. */
    fun foreignIpArmed(context: Context): Boolean =
        context.profiled()
            .getBoolean(FOREIGN_IP_PREF, false)

    /**
     * The MASQUE card's one state, derived from the two flags so a corrupted or
     * half-written preference pair can never present two selected cells.
     *
     * Foreign wins a tie on purpose: if both somehow ended up set, the state that
     * needs the stranger setup (a helper, h3, a foreign exit) is the one the user
     * last asked for, and silently downgrading it to double MASQUE would hand back
     * a local exit they did not choose. [setMasqueMode] never writes that pair.
     */
    fun masqueMode(context: Context): MasqueMode =
        masqueModeOf(
            foreign = foreignIpArmed(context),
            chained = mimArmed(context),
        )

    /** [masqueMode]'s rule without a Context, so a JVM test can pin all four inputs. */
    fun masqueModeOf(foreign: Boolean, chained: Boolean): MasqueMode = when {
        foreign -> MasqueMode.FOREIGN
        chained -> MasqueMode.CHAINED
        else -> MasqueMode.OFF
    }

    /**
     * The one writer of the pair. Selecting a cell clears the other flag, which
     * is what keeps [masqueMode] total and the engine env unambiguous.
     */
    fun setMasqueMode(context: Context, mode: MasqueMode) {
        context.profiled().edit()
            .putBoolean(MIM_ARMED_PREF, mode == MasqueMode.CHAINED)
            .putBoolean(FOREIGN_IP_PREF, mode == MasqueMode.FOREIGN)
            .apply()
    }

    /**
     * 3.5.34: clears ONLY the FOREIGN flag. A Direct pick on a non-Masque method
     * (WireGuard, Gool) must turn a previous Foreign IP off, but it must not
     * re-write the Masque card's own chained (MIM) state that it never showed.
     */
    fun clearForeignIp(context: Context) {
        context.profiled().edit().putBoolean(FOREIGN_IP_PREF, false).apply()
    }

    /**
     * The loopback port the foreign-exit handshake helper listens on, or 0 when
     * no helper is up.
     *
     * Written by the service once the helper's SOCKS listener answers and
     * cleared when it stops; [env] reads it to build AETHER_HANDSHAKE_VIA, so
     * the value only ever exists for a connect that actually has a helper
     * behind it.
     *
     * 1829 is the next free slot in the internal block: 1819 core SOCKS, 1820
     * chain outer, 1821/1822 Tor, 1824/1825 SHARD, 1826 Warp exit, 1827
     * SmartDns/WarpUdpgw fronts, 1828 [ChainSocksFront]. A FOREIGN IP connect is
     * a plain MASQUE connect, so none of those are bound while this one is —
     * and the port is never opened unless that state is selected.
     */
    const val FOREIGN_HELPER_PORT_PREF = "masque_foreign_helper_port"
    const val FOREIGN_HELPER_SOCKS_PORT = 1829

    fun foreignHelperPort(context: Context): Int =
        context.profiled().getInt(FOREIGN_HELPER_PORT_PREF, 0)

    fun setForeignHelperPort(context: Context, port: Int) {
        context.profiled().edit().putInt(FOREIGN_HELPER_PORT_PREF, port).apply()
    }

    enum class WowMode { NAT64, OFF, MASQUE }
    private const val WOW_NAT64_ACTIVE = "wow_nat64_active"
    private const val WOW_NAT64_SPEC = "wow_nat64_spec"

    fun wowMode(context: Context): WowMode {
        val prefs = context.profiled()
        if (prefs.getBoolean(WOW_NAT64_ACTIVE, false)) return WowMode.NAT64
        return if (prefs.getBoolean(GOOL_OVER_MASQUE_PREF, GOOL_OVER_MASQUE_DEFAULT))
            WowMode.MASQUE else WowMode.OFF
    }

    fun setWowMode(context: Context, mode: WowMode) {
        context.profiled().edit()
            .putBoolean(WOW_NAT64_ACTIVE, mode == WowMode.NAT64)
            .putBoolean(GOOL_OVER_MASQUE_PREF, mode == WowMode.MASQUE)
            .apply()
    }

    fun wowNat64(context: Context): String =
        context.profiled().getString(WOW_NAT64_SPEC, "auto") ?: "auto"

    fun setWowNat64(context: Context, spec: String) {
        context.profiled().edit().putString(WOW_NAT64_SPEC, spec).apply()
    }

    /** Both outer buttons require the same carrier identity. */
    fun goolOverMasque(context: Context): Boolean = wowMode(context) != WowMode.OFF

    /**
     * The obfuscation profile used when the user has never picked one.
     *
     * WireGuard (W1) ships Aggressive: in the field run that motivated this, a
     * single WireGuard session on an Iranian carrier held for roughly half an
     * hour on Aggressive, while the same network under Balanced dropped about
     * every ten seconds. Every other transport keeps Balanced — WoW/Gool and
     * the chained outer legs are not touched, and MASQUE/MIM never receive a
     * NOIZE value at all (see [obfuscationForEnv]).
     *
     * This is a DEFAULT only. A stored `obfuscation_profile` always wins, so a
     * user who explicitly picked Balanced stays on Balanced; nothing is
     * rewritten behind their back.
     */
    fun defaultObfuscationProfile(protocol: String?, chainedOuterLeg: Boolean = false): String =
        if (!chainedOuterLeg && (protocol == "wireguard" || protocol == "wg")) "aggressive" else "balanced"

    /**
     * The AETHER_NOIZE value for this connect, or null when the transport takes
     * none.
     *
     * [storedProfile] is the raw pref: empty means "never picked", and only then
     * does the transport default apply. [chainedOuterLeg] is the Psiphon-over-WARP
     * outer leg, which keeps its previous Balanced default so that chain's setup
     * cost does not change.
     */
    fun obfuscationForEnv(
        storedProfile: String,
        protocol: String?,
        isMasqueForEnv: Boolean,
        chainedOuterLeg: Boolean = false,
    ) : String? = WarpParams.noize(storedProfile, protocol, isMasqueForEnv, chainedOuterLeg).value

    fun json(context: Context, protocol: String? = null): String =
        json(context, protocol, listenOverride = null, socksProxyForCore = "")

    /**
     * @param listenOverride binds the core's SOCKS listener somewhere other than
     *   [SOCKS_PORT]. Only the outer leg of Psiphon-over-WARP uses this: Psiphon
     *   owns [SOCKS_PORT] in that mode, so the core has to move aside.
     * @param socksProxyForCore route the account API through a SOCKS5 listener,
     *   so a fresh install can register an identity on a carrier that blocked
     *   api.cloudflareclient.com. See [IdentityProvisioner].
     */
    fun json(
        context: Context,
        protocol: String?,
        listenOverride: Int?,
        socksProxyForCore: String = "",
    ): String {
        val prefs = context.profiled()
        fun text(key: String, fallback: String = "") =
            prefs.getString(key, fallback)?.trim().orEmpty()
        val effectiveProtocol = when {
            protocol == "masque" && mimArmed(context) -> MIM_PROTOCOL
            // WireGuard over MASQUE (3.2.45): the engine runs the armed-WoW
            // path (wireguard inside the masque tunnel), and the service keys
            // its whole setup off this protocol field — so a WireGuard
            // selection armed with the masque carrier reads "gool" here and
            // every downstream branch (SOCKS-front prep, MTU method, udpgw,
            // lastconn) takes the proven WoW-over-MASQUE shape. Covers the
            // null-protocol entry points too (tile, quick reconnect): they
            // must not silently run plain wireguard over an armed card.
            (protocol == "wireguard" ||
                (protocol == null && text("default_protocol", "wireguard") == "wireguard")) &&
                wgOverMasque(context) -> "gool"
            protocol == null -> text("default_protocol", "wireguard")
            else -> protocol
        }
        return org.json.JSONObject().apply {
            // The old core read these; the 2.3.0 job reads env, but sending them
            // here keeps currentProtocol/protocol parsing and lastResult fallbacks
            // working and avoids {} in logs/notifications.
            put("protocol", effectiveProtocol)
            // The carrier cards (3.2.45) map a WireGuard selection onto "gool"
            // for the engine — but env() decides which CARRIER that gool runs
            // on by reading the ORIGINAL selection's pref, and a bare "gool"
            // here reads the WoW card's pref and pins classic WIW (3.2.45 field
            // log: the armed WireGuard run connected through warp-in-warp with
            // an IR exit instead of the masque carrier). The original selection
            // rides along as selected_protocol; envFromEffectiveConfig prefers
            // it. Absent for every other protocol — WoW runs read "gool" here
            // because the user picked gool.
            if (effectiveProtocol == "gool" &&
                (protocol ?: text("default_protocol", "wireguard")) == "wireguard"
            ) {
                put("selected_protocol", "wireguard")
            }
            put("config_path", java.io.File(context.filesDir, "aether.toml").absolutePath)
            put("listen", if (listenOverride != null) "127.0.0.1:$listenOverride" else "${proxyBindHost(context)}:${sharedSocksPort(context)}")
            put("scan_mode", text("default_scan_mode", "balanced"))
            put("ip_scan", ipScanFor(context, effectiveProtocol == "masque" || effectiveProtocol == MIM_PROTOCOL))
            // Warp Setting scanner — mirrored into JSON too so the service log
            // shows which scanner this connect used (no engine read).
            // REVERT: delete this put → JSON no longer mentions it.
            put("warp_scanner", warpScannerMode(context))
            // forwarded verbatim when present — keeps pin/SHARD-identity logic from breaking
            if (socksProxyForCore.isNotBlank()) put("socks_proxy", socksProxyForCore)
            text("manual_endpoint").ifBlank { null }?.let { put("forced_peer", it) }
            text("manual_inner_endpoint").ifBlank { null }?.let { put("forced_inner_peer", it) }
            // Default follows the transport: plain WireGuard reads Aggressive,
            // everything else stays Balanced. A stored value still wins here.
            put("obfuscation_profile", text("obfuscation_profile",
                defaultObfuscationProfile(effectiveProtocol, chainedOuterLeg = listenOverride != null)))
            put("tls_curve_preset", text("tls_curve_preset", "chrome"))
            put("wireguard_data_check", prefs.getBoolean("wireguard_data_check", true))
            put("log_level", text("log_level", "info"))
            put("perf_profile", text("perf_profile", "auto"))
            put("h2_fragmentation", stringOfPref(prefs, H2_FRAGMENTATION_PREF, "on") == "on")
            put("mixed_case_sni", prefs.getBoolean("mixed_case_sni", false))
            text("dns_servers").ifBlank { null }?.let { put("dns_servers", it) }
            text("route_block").ifBlank { null }?.let { put("route_block", it) }
            text("route_direct").ifBlank { null }?.let { put("route_direct", it) }
            // AETHER_* is the live path from the next block; this JSON is just compat.
        }.toString()
    }

    /**
     * 3.5.31: a stored fragmentation switch that is a Boolean instead of the
     * text every reader expects ("on"/"off"). One settings-link import wrote a
     * Boolean here, and the next connect crashed in CoreConfig.json with
     * ClassCastException (Boolean cannot be cast to String). Repairing it at
     * process start cures an installed device without wiping its data.
     */
    fun healPrefTypes(context: Context) {
        val prefs = context.profiled()
        val raw = prefs.all[H2_FRAGMENTATION_PREF]
        if (raw is Boolean) {
            prefs.edit().putString(H2_FRAGMENTATION_PREF, if (raw) "on" else "off").apply()
            ConnectionLog.record("Repaired stored fragmentation switch type")
        }
    }

    /** One stored switch as text whatever type an older writer left behind. */
    internal fun stringOfPref(prefs: android.content.SharedPreferences, key: String, fallback: String): String =
        when (val raw = prefs.all[key]) {
            is String -> raw.trim().ifEmpty { fallback }
            is Boolean -> if (raw) "on" else "off"
            else -> fallback
        }

    const val H2_FRAGMENTATION_PREF = "h2_fragmentation"

    /**
     * The Aether 2.3.0 engine is configured entirely through its `AETHER_*`
     * process environment — the same surface fcae-ffi's aether bridge projects
     * a `FcaeConfig` onto (core/fcae-ffi/runtime/src/config.rs, `env_compat`).
     * This builds that environment from the app's preferences, one key per
     * option, and is what the VpnService installs before NativeCore.start().
     */
    fun env(
        context: Context,
        protocol: String? = null,
        listenOverride: Int? = null,
        socksProxyForCore: String = "",
        localUdpAssociate: Boolean = false,
    ): Map<String, String> {
        val prefs = context.profiled()
        fun text(key: String, fallback: String = "") =
            prefs.getString(key, fallback)?.trim().orEmpty()
        fun bool(key: String, fallback: Boolean) = prefs.getBoolean(key, fallback)

        // Fallback must match MainActivity's `savedProtocol()` and the tile's
        // default. This is the value used before the user has ever picked
        // anything, i.e. on a first connect — and WireGuard now leads the rail,
        // so a disagreement here would build a MASQUE config under a UI showing
        // WireGuard selected.
        // WireGuard over MASQUE (3.2.45): the armed WireGuard card reuses the
        // armed-WoW engine path — wireguard inside the masque tunnel — so both
        // carrier cards funnel into the same "gool" protocol and the same
        // masque-shaped env below. MIM rewrites MASQUE the same way (see
        // [MIM_ARMED_PREF]); the carrier arming rewrites WireGuard.
        val originalProtocol = protocol ?: text("default_protocol", "wireguard")
        val effectiveProtocol = when {
            originalProtocol == "masque" && mimArmed(context) -> MIM_PROTOCOL
            originalProtocol == "wireguard" && wgOverMasque(context) -> "gool"
            else -> originalProtocol
        }

        // WoW mode: gool over MASQUE (engine `WarpInWarp if !gool_classic()`:
        // masque outer, wireguard identity registered THROUGH the tunnel, so
        // the exit is foreign) or classic wireguard-in-wireguard. The pref
        // decides; AETHER_GOOL_MODE below is what actually tells the engine.
        // WireGuard over MASQUE arms the very same carrier (3.2.45), so the
        // armed flag covers either card.
        val wow = if (originalProtocol == "gool") wowMode(context) else WowMode.OFF
        val masqueCarrierArmed =
            (wow != WowMode.OFF) ||
            (originalProtocol == "wireguard" && wgOverMasque(context))

        val out = LinkedHashMap<String, String>()

        // The identity file. The engine loads an existing one or provisions a
        // fresh one next to it (`loaded existing warp identity from .../aether.toml`).
        out["AETHER_CONFIG"] = File(context.filesDir, "aether.toml").absolutePath

        // Masque's identity is a sibling of the WARP one, derived by the engine
        // itself; no key is set so both live in filesDir.

        // Which protocol carries the tunnel. The engine's own Protocol::parse
        // maps wg/wireguard, gool/wiw/warp-in-warp, mim/m2/masque-in-masque,
        // everything else -> masque.
        out["AETHER_PROTOCOL"] = effectiveProtocol
        if (wow == WowMode.NAT64) {
            out["AETHER_NAT64"] = wowNat64(context)
            out["AETHER_NAT64_STRICT"] = "1"
        }

        // Classic gool selection. The engine's gool_classic() flips to
        // wireguard-in-wireguard on AETHER_GOOL_MODE=classic; without the
        // variable "gool" is WARP-in-MASQUE — masque outer, wireguard carried
        // inside, identity registered through the tunnel for a FOREIGN exit
        // (upstream Aether v2.3.0 --gool). The Gool Over MASQUE card owns the
        // choice now: ON leaves the variable unset (foreign exit), OFF pins
        // classic exactly the way FCAE does — the scan + AETHER_WG_PEER path
        // classic WoW was built for.
        if (effectiveProtocol == "gool" && !masqueCarrierArmed) {
            out["AETHER_GOOL_MODE"] = "classic"
        }

        // Where the core's own SOCKS listener goes.
        //
        // Three cases, and the first two are why this is not a constant any more:
        //
        //  - CHAINED OUTER LEG (listenOverride set): always loopback. It is an
        //    internal pipe between the core and Psiphon/Tor inside this process,
        //    and publishing it on the LAN would hand strangers the raw WARP leg.
        //  - SOCKS TUNNEL TYPE on a WARP transport: the listener IS the product,
        //    so it binds the user's port, and 0.0.0.0 when they asked to share it.
        //  - VPN mode: the engine still binds it, and the host's TunEngine
        //    bridges the Android VPN interface to it (the engine owns no TUN in
        //    2.3.0), so this is the port TunEngine dials.
        out["AETHER_SOCKS"] = if (listenOverride != null) {
            // Internal pipe: loopback ALWAYS, whatever the sharing preference
            // says. Publishing the chain's outer leg would hand anyone on the
            // network the bare WARP tunnel with no Psiphon or Tor above it.
            "127.0.0.1:$listenOverride"
        } else {
            "${proxyBindHost(context)}:${sharedSocksPort(context)}"
        }

        // HTTP CONNECT proxy, only when sharing is on and this session actually
        // publishes a listener. Windows takes an HTTP proxy system-wide while
        // SOCKS has to be set per application, so a shared tunnel needs both.
        // Never on the chained outer leg, for the same reason its SOCKS stays on
        // loopback.
        if (listenOverride == null && proxyOnly(context) && lanSharingEnabled(context)) {
            out["AETHER_HTTP_PROXY"] = "0.0.0.0:$HTTP_PROXY_PORT"
        }

        // Scan mode and IP family. The engine's ScanMode::parse takes
        // turbo/fast, thorough/deep/pro, verified/proven/stealth/quiet,
        // ironclad/real/verify/guaranteed, everything else -> balanced.
        // IpScan::parse takes v6/ipv6/6, both/all/dual, everything else -> v4.
        out["AETHER_SCAN"] = text("default_scan_mode", "balanced")
        // Masque in Iran: always H2 and always IPv4 (hardcoded, 2026-10-10). Other
        // transports keep the user's choice; masque/mim ignore it.
        // Gool over MASQUE runs on the engine's masque carrier (run_gool_tunnel
        // dials the outer hop exactly the way plain MASQUE does), so it needs
        // the same masque-shaped env: v4 scan (masque's standing rule), H2
        // transport, no aethernoize, ECH off, the H2-fragment knobs. Without
        // this the masque handshake would run on the wireguard-shaped env.
        val isMasqueForEnv = effectiveProtocol == "masque" || effectiveProtocol == MIM_PROTOCOL ||
            (effectiveProtocol == "gool" && masqueCarrierArmed)
        // FOREIGN IP is the MASQUE card's START cell and nothing else: a mim or
        // gool run carries its own second hop and must keep the env it has, so
        // the guard is the plain protocol, not the masque-carrier family.
        //
        // `listenOverride`/`socksProxyForCore` are the two arguments a run that is
        // ALREADY being carried by another leg passes: the Psiphon-over-WARP
        // chain moves the engine's listener aside, and every exit/custom chain
        // hands it an upstream. Those runs have their own carrier and their own
        // h2 contract, so the assisted handshake — and the h3 lock that comes
        // with it — belongs to neither.
        val foreignExit = effectiveProtocol == "masque" &&
            prefs.getBoolean(FOREIGN_IP_PREF, false) &&
            listenOverride == null && socksProxyForCore.isBlank()
        // 3.5.33: the handshake route is stated every connect, in words.
        if (effectiveProtocol == "masque") {
            ConnectionLog.record(
                if (foreignExit) "WARP handshake: Foreign IP (Psiphon helper, no country pinned)"
                else "WARP handshake: Direct (no Psiphon helper, FOREIGN off)",
            )
        }

        // Obfuscation (aethernoize). off/light/balanced/aggressive/firewall/gfw;
        // the engine defaults wireguard to "firewall" and masque to "balanced".
        // PattNG parity: MASQUE over H2 takes no obfuscation at all (UDP-only).
        // MSN hardcodes masque to H2, so skip NOIZE for masque/mim.
        val noizeRule = WarpParams.noize(
            storedProfile = text("obfuscation_profile"),
            protocol = originalProtocol,
            isMasque = isMasqueForEnv,
            chainedOuterLeg = listenOverride != null,
        )
        noizeRule.value?.let { out["AETHER_NOIZE"] = it }
        // 3.5.33: the log names the profile AND where it came from.
        ConnectionLog.record("WARP obfuscation profile: ${noizeRule.value} (${noizeRule.note})")

        // Manual obfuscation overrides. 2.3.0 exposes only the profile through
        // AETHER_NOIZE; the jc/jmin/jmax knobs the old JSON config carried are
        // profile-internal now, so a manual entry is dropped rather than sent
        // to a variable the engine never reads.
        // (kept intentionally empty: obfuscation_profile above is the knob)

        // A manual peer pins ONE address, and it belongs to whichever transport
        // the user entered it for. Handing it to the chain's ladder would send a
        // MASQUE gateway to the WireGuard rung, where it cannot work — so the
        // chain's outer legs always scan.
        if (listenOverride == null) {
            // A manual endpoint entered on WoW names a wireguard-style peer for
            // the CLASSIC stack. In gool-over-masque the outer hop is a masque
            // dial and AETHER_PEER would force that peer into it (probe
            // skipped, straight handshake), so the outer scans on its own and
            // AETHER_WG_PEER is simply unread there. Pinning is a classic-WoW
            // feature; gool-over-masque ignores the field the way the engine
            // does.
            if (!masqueCarrierArmed) {
                text("manual_endpoint").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
                    // The engine splits AETHER_PEER across protocols: AETHER_PEER is
                    // the masque peer, AETHER_WG_PEER the wireguard one. Set both so
                    // a manual endpoint reaches whichever transport the user picked.
                    out["AETHER_PEER"] = it
                    out["AETHER_WG_PEER"] = it
                }
            } else if (originalProtocol == "wireguard" && wgOverMasque(context)) {
                // 3.5.53: WireGuard over MASQUE runs the engine's "gool" on the
                // masque carrier, whose outer hop IS a MASQUE gateway: the
                // reference pins that outer hop as --peer (AetherCoreManager.kt:481)
                // and the inner one as --gool-peer (:482); the link's own host is
                // not a gateway for this shape (AetherFmt.kt:106-115). AETHER_PEER
                // is the engine's --peer, so the outer pin goes here and nothing
                // else does.
                text("manual_endpoint").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
                    out["AETHER_PEER"] = it
                }
            }
            // The inner hop of a nested transport. Empty means "same as the
            // outer", which is the behaviour every version before this had —
            // so an unset field changes nothing for existing users.
            text("manual_inner_endpoint").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
                if (masqueCarrierArmed) {
                    // The engine's gool_inner_peers reads AETHER_GOOL_INNER.
                    // AETHER_WIW_INNER_PEER must NOT be set here: its mere
                    // presence makes the engine's gool_classic() flip the whole
                    // run back to wireguard-in-wireguard.
                    out["AETHER_GOOL_INNER"] = it
                } else {
                    out["AETHER_WIW_INNER_PEER"] = it
                }
                out["AETHER_MIM_INNER_PEER"] = it
            }
        }

        // MASQUE transport: H2/TCP is the only working mode on this carrier.
        // Hardcode for masque/mim (2026-10-10); other transports keep the toggle.
        //
        // The foreign-exit state is the ONE exception, and it is not a preference:
        // the engine hands an HTTP/3 connection over to the local line after the
        // assisted handshake (handoff.rs) and refuses to start at all with h2
        // ("--handshake-via hands an HTTP/3 connection over to this line, so it
        // does not work with --h2"), so h3 is the only shape that can carry it.
        // 3.5.32: the pick (h3/h2) reaches the core instead of a hardcoded h2.
        // FOREIGN still forces h3 (handoff.rs), and that is the only override.
        if (isMasqueForEnv) {
            val chosen = text("default_masque_transport", "h2")
            // A stored pick is marked for the engine: with the flag the race is
            // the picked lane alone, without it the row was never touched and the
            // race keeps both lanes. The flag says the same thing for every mode.
            if (text("default_masque_transport", "").isNotEmpty()) {
                out["AETHER_MASQUE_HTTP2_CHOSEN"] = "1"
            }
            val rule = WarpParams.transport(chosen, foreignExit)
            out["AETHER_MASQUE_HTTP2"] = if (rule.value == "h3") "0" else "1"
            if (rule.note.isNotEmpty()) {
                ConnectionLog.record("WARP transport: $chosen -> ${rule.value} (${rule.note})")
            }
        } else if (text("default_masque_transport", "h3") == "h2") {
            out["AETHER_MASQUE_HTTP2"] = "1"
        }
        // The handshake helper the service started for this very connect. Absent
        // for every other mode and every other transport, so the engine's own
        // default (no assisted handshake) stands everywhere else.
        if (foreignExit) {
            val helperPort = foreignHelperPort(context)
            if (helperPort > 0) {
                out["AETHER_HANDSHAKE_VIA"] = "socks5://127.0.0.1:$helperPort"
            }
        }
        // 3.5.32: the exit-location policy is one rule for every shape. With no
        // user value a FOREIGN exit keeps the standing rule (never Iran); an
        // explicit IR is refused rather than widening it; and a named country is
        // enforced by the core's own exit verification (exitloc.rs).
        val exitRule = WarpParams.exitLoc(text(WarpParams.EXIT_LOC_PREF, "").ifEmpty { null }, foreignExit)
        exitRule.value?.let { out["AETHER_EXIT_LOC"] = it }
        if (exitRule.note.isNotEmpty()) {
            ConnectionLog.record("WARP exit location -> ${exitRule.value} (${exitRule.note})")
        }

        // 2.3.21: the user's MTU has to reach the engine too, not just the
        // Android TUN. The engine sizes its own netstack and the masque
        // datagram budget from these two variables alone; without them the
        // inner tunnel keeps 1280/1500 whatever the screen says, and the
        // TUN/engine mismatch the comment in MsnGuardVpnService warns about
        // comes back — the number changes and nothing on the wire does.
        // Only sent when the user actually picked something, so an untouched
        // install keeps the engine's own defaults exactly.
        // Automatic Scan: the connect-time winner reaches the engine with the
        // same gate as a manual value — MtuConfig.get returns the one-connect
        // session scan when armed, so the TUN and the engine netstack keep
        // taking THE SAME number (scan without the gate would leave a scanned
        // TUN feeding the engine's built-in default: the exact mismatch the
        // screen's own comment warns about). No scan this connect → gate is
        // still just isCustom, identical to before.
        if (MtuConfig.isCustom(context, MtuConfig.Method.MASQUE) ||
            MtuAutoScan.sessionValue(MtuConfig.Method.MASQUE) != null
        ) {
            out["AETHER_MASQUE_MTU"] = MtuConfig.get(context, MtuConfig.Method.MASQUE).toString()
        }
        if (MtuConfig.isCustom(context, MtuConfig.Method.WIREGUARD) ||
            MtuAutoScan.sessionValue(MtuConfig.Method.WIREGUARD) != null
        ) {
            out["AETHER_WG_MTU"] = MtuConfig.get(context, MtuConfig.Method.WIREGUARD).toString()
        }
        if (MtuConfig.isCustom(context, MtuConfig.Method.WOW) ||
            MtuAutoScan.sessionValue(MtuConfig.Method.WOW) != null
        ) {
            // WoW's outer leg is WireGuard and its inner hop rides inside a
            // masque tunnel, so both knobs apply; the masque one is capped by
            // mim_inner_budget so an inner that no longer fits is refused with
            // a named error rather than silently truncated.
            out["AETHER_WG_MTU"] = MtuConfig.get(context, MtuConfig.Method.WOW).toString()
            out["AETHER_MASQUE_MTU"] = MtuConfig.get(context, MtuConfig.Method.WOW).toString()
        }

        // TLS fingerprint. One setting, one source: `tls_curve_preset` is the key
        // the Warp Setting row writes and the key an older build already stored,
        // so a saved value keeps its meaning. A mode writes the engine fields its
        // handshake differs in (tls.rs applies them to every ClientHello: the
        // MASQUE carrier, the WARP API and the DoH lookups); a custom group list
        // is passed as groups only, never as a cipher list as well.
        TlsFingerprint.apply(
            text(TlsFingerprint.PREF, TlsFingerprint.DEFAULT),
            out,
        )

        // The IP family the whole WARP path dials with. 3.5.55: the family is
        // no longer a user choice — the removed row's key is not read here, the
        // scanner sends none, and the engine races both families on every
        // shape. The masque carriers keep their v4 value and the rest keep the
        // app-wide scan target, exactly as before; neither narrows the race.
        val ipRule = WarpParams.ip(ipScanFor(context, isMasqueForEnv), foreignExit)
        out["AETHER_IP"] = ipRule.value ?: "v4"
        // AETHER_IP_CHOSEN is never written: without it the MASQUE race is free
        // to use both families whatever AETHER_IP says. The key stays in
        // clearIfAbsent so a value an older build left behind is cleared before
        // the engine reads it.
        if (ipRule.note.isNotEmpty()) {
            ConnectionLog.record("WARP IP family -> ${ipRule.value} (${ipRule.note})")
        }
        // The removed row's stored value is reported, never used.
        val ignoredIp = ignoredIpVersion(context)
        if (ignoredIp.isNotEmpty()) {
            ConnectionLog.record("Warp Setting: stored IP version '$ignoredIp' is ignored — the row is gone and every method uses both families")
        }

        // The h3 opener: what the engine sends before its first QUIC packet, for
        // networks that cut an unknown UDP flow after a few packets. Only the
        // QUIC (h3) paths read it — an h2 carrier ignores it, which is why this
        // row does nothing there. Empty keeps the engine's own choice.
        val opener = context.profiled()
            .getString(WARP_OPENER_PREF, "")?.trim()?.lowercase().orEmpty()
        if (opener == "auto" || opener == "stun" || opener == "quic-v2" || opener == "off") {
            out["AETHER_OPENER"] = opener
        }

        // WireGuard handshake + data-plane verification, the engine's own
        // AETHER_WG_NO_DATA_CHECK is the inverse of the app's toggle.
        if (!bool("wireguard_data_check", true)) {
            out["AETHER_WG_NO_DATA_CHECK"] = "1"
        }

        // Warp endpoint scanner — Warp Setting isolated, reversible.
        // 3.5.55: two engines, one choice. Normal = the engine's own CIDRs.
        // Ptech = the Ptech pool (7 v4 /24s + 2 v6 /48s). Both engines scan
        // BOTH families: the scanner names the engine, never the family, and it
        // writes no AETHER_IP. It reaches WireGuard and WoW only — MASQUE and
        // MiM keep their own endpoints and race both families in every scanner
        // state, so the scanner can never narrow them.
        // REVERT: delete this whole block → engine falls back to built-ins.
        run {
            val sm = warpScannerMode(context)
            ConnectionLog.record("Warp Setting: ${scannerMigrationNote(context)}")
            // Gool over MASQUE is a masque-carrier run (3.2.39): WG Ptech
            // CIDRs would steer the OUTER masque hunt off the working gateway
            // pool — engine CIDRs, exactly like masque/mim.
            if (isMasqueForEnv) {
                ConnectionLog.record("Warp Setting: scanner $sm changes WireGuard and WoW only; MASQUE keeps its own endpoints and races both families")
                return@run
            }
            if (sm == WARP_SCANNER_MODE_PTECH) {
                out["AETHER_SCAN_CIDRS_V4"] = PTECH_PREFIXES_V4
                out["AETHER_SCAN_CIDRS_V6"] = PTECH_PREFIXES_V6
                out["AETHER_PTECH_SCAN"] = "1"
                // Both families, always: no AETHER_IP and no AETHER_WG_PORTS
                // here — the engine dials its own real WG_PORTS table.
            }
        }

        // Keep the preference separate from the last validated name.
        if (isMasqueForEnv) {
            val selected = masqueSni(context)
            // Register the name before any line about it can be logged: a custom
            // name is not in the presets, and the log has to print the real one
            // on the setting, scan, proof, ready and saved lines.
            LogRedactor.rememberName(selected)
            if (selected == MASQUE_SNI_AUTO) {
                out["AETHER_MASQUE_SNI"] = MASQUE_SNI_PRESETS.joinToString(",")
                out["AETHER_SNI_CACHE"] = java.io.File(
                    context.noBackupFilesDir, "sni-${Profiles.active(context)}"
                ).absolutePath
            } else {
                out["AETHER_MASQUE_SNI"] = selected
            }
        }

        // Traffic counters for the WARP path: socks.rs add_up/add_down is
        // gated on AETHER_STATS, and 2.3.0's job model emits no "traffic"
        // events to the host. Without this the VPN-mode MASQUE/WireGuard/WoW
        // counters never move and Up/Down/Speed + Traffic Monitor sit at 0 on
        // every TunEngine (Hev/Zeptun/Badvpn). FCAE sets exactly the same
        // (runtime/src/config.rs: flag("AETHER_STATS", true) + 86400).
        out["AETHER_STATS"] = "1"
        out["AETHER_STATS_SECS"] = "86400"

        out["AETHER_LOG_LEVEL"] = text("log_level", "info")
        out["AETHER_PERF_PROFILE"] = text("perf_profile", "auto")

        // H2 fragmentation is opt-in, matching the working profile's default.
        // Mixed-case SNI is only meaningful when fragmentation is enabled.
        // 3.5.32: the switch is honoured on every masque shape (it used to be
        // forced off), and its size/delay reach the core with it.
        val fragOn = stringOfPref(prefs, H2_FRAGMENTATION_PREF, "off") == "on"
        val fragRule = WarpParams.fragment(
            fragOn && isMasqueForEnv,
            if ((out["AETHER_MASQUE_HTTP2"] ?: "1") == "1") "h2" else "h3",
            stringOfPref(prefs, WarpParams.FRAGMENT_SIZE_PREF, ""),
            stringOfPref(prefs, WarpParams.FRAGMENT_DELAY_PREF, ""),
        )
        if (isMasqueForEnv) {
            out["AETHER_MASQUE_H2_FRAGMENT"] = if (fragOn && fragRule.applied) "1" else "0"
            if (fragOn) {
                if (fragRule.applied) {
                    fragRule.size?.let { out["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = it }
                    fragRule.delay?.let { out["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = it }
                } else {
                    // 3.5.33: the h3 wire reads no fragment knob — say so instead
                    // of handing the core a switch that has no effect.
                    ConnectionLog.record("WARP fragmentation: not applied (${fragRule.note})")
                }
            }
            if (bool("mixed_case_sni", false)) {
                out["AETHER_MASQUE_H2_FRAGMENT_SNI"] = "1"
            }
        } else if (fragOn && !isMasqueForEnv && (out["AETHER_MASQUE_HTTP2"] == "1")) {
            out["AETHER_MASQUE_H2_FRAGMENT"] = "1"
            if (bool("mixed_case_sni", false)) {
                out["AETHER_MASQUE_H2_FRAGMENT_SNI"] = "1"
            }
        }

        // ECH: per-exit handling — Identity via ECH like FCAE (2.3.2) & 3.0.11.
        // - Custom exit (sidecar Lithuania): goes via AETHER_UPSTREAM, so both
        //   api.cloudflareclient.com and the 162.159 scan ride the Lithuania
        //   egress — no DPI on this carrier, no ECH needed. Keep ECH OFF
        //   like PattNG screenshot 1-22-03.
        // - Freedom (direct): api.cloudflareclient.com IS filtered on this
        //   carrier (log: Connection refused). The API needs ECH but the H2
        //   scan to www.cloudflare.com must NOT offer cloudflare-ech.com or
        //   every probe fails — hence the split into AETHER_API_ECH (API
        //   only) and no AETHER_ECH for the H2 session (see tls.rs
        //   API_ECH_OPTION + lib.rs resolve_ech). MASQUE sensitive: Freedom
        //   direct embeds cloudflare-ech.com on AETHER_API_ECH only, H2 stays OFF.
        //   WireGuard/WoW (gool) + Masque/MIM all need the same API ECH for
        //   identity (filtered carrier); Fcae does it with AETHER_ECH=auto on
        //   every WARP connect — we embed the key directly (no DoH, filtered).
        // User pref aether_ech still wins when set (off/0/false → force off).
        // Exit Node case is handled below in the socksProxyForCore branch;
        // this if is Freedom direct only. DO NOT touch Masque H2/fragment logic.
        if (socksProxyForCore.isBlank() && !isMasqueForEnv) {
            val echRaw = text("aether_ech", "").trim()
            val echLower = echRaw.lowercase()
            val useEch: Boolean
            var echValue: String? = null
            var useApiEch = false
            var echIsEmbedded = false
            // MASQUE H2 follows the working profile with ECH fully off:
            // the API and the tunnel both use clear TLS. WireGuard/WoW keep
            // their API-only ECH path.
            val isWarpForIdentity = !isMasqueForEnv &&
                (effectiveProtocol == "wireguard" || effectiveProtocol == "gool")
            when {
                echLower.isEmpty() && isWarpForIdentity -> {
                    // MASQUE H2 keeps ECH off when no validated key is present.
                    // An unfulfilled auto lookup stops the API before H2 starts.

                    // Freedom WireGuard/WoW keep the embedded API key because
                    // their API path is filtered on the direct carrier.
                    useEch = true
                    echValue = EchEndpointRoster.freshApiEch(context)
                        ?: "AEX+DQBBrwAgACCbK1mYDYFz/BAn6S5t+Q/v+Oej3eFNxtPWgz50fNnFPAAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA="
                    echIsEmbedded = true
                    useApiEch = true
                }
                echLower.isEmpty() -> useEch = false
                echLower in setOf("auto", "1", "true") -> { useEch = true; echValue = "auto" }
                echLower in setOf("off", "0", "false") -> useEch = false
                else -> { useEch = true; echValue = echRaw }
            }
            if (useEch && echValue != null) {
                if (useApiEch) {
                    out["AETHER_API_ECH"] = echValue
                } else {
                    out["AETHER_ECH"] = echValue
                    if (!echIsEmbedded) {
                        val dns = text("aether_ech_dns", "").trim()
                        if (dns.isNotEmpty()) out["AETHER_ECH_DNS"] = dns
                        val dom = text("aether_ech_domain", "").trim()
                        if (dom.isNotEmpty()) out["AETHER_ECH_DOMAIN"] = dom
                    }
                }
            }
        } else if (socksProxyForCore.isNotBlank()) {
            out["AETHER_UPSTREAM"] = socksProxyForCore
            if (localUdpAssociate) out["AETHER_LOCAL_UDP_ASSOCIATE"] = "1"
            // Exit Node via Lithuania: no ECH — the log proves 3.0.20 worked
            // with ECH OFF from the very first Freedom=custom attempt.
            // Do not set AETHER_ECH here even if the pre-patched env would have.
            out.remove("AETHER_ECH")
            out.remove("AETHER_API_ECH")
            out.remove("AETHER_ECH_DNS")
            out.remove("AETHER_ECH_DOMAIN")
        }
        // MASQUE H2 must never inherit the API-only ECH switch. The API call
        // runs before the H2 carrier and stops the job when its lookup has no
        // HTTPS ECH record, exactly as the device log showed.
        // 3.5.32: a user who asked for ECH on MASQUE keeps it: the carrier's
        // resolve_ech() reads AETHER_ECH / _ECH_DNS / _ECH_DOMAIN, so the pick is
        // applied then, not thrown away. Unset still means clear TLS (the
        // working profile), and API-only ECH is never inherited.
        out.remove("AETHER_API_ECH")
        if (isMasqueForEnv) {
            val echPick = text("aether_ech", "").trim().lowercase()
            if (echPick.isEmpty() || echPick in setOf("off", "0", "false")) {
                out.remove("AETHER_ECH")
                out.remove("AETHER_ECH_DNS")
                out.remove("AETHER_ECH_DOMAIN")
            } else {
                val echRule = WarpParams.ech(
                    true,
                    if (echPick in setOf("auto", "1", "true")) "auto" else text("aether_ech", ""),
                    text("aether_ech_dns", "").ifEmpty { null },
                    text("aether_ech_domain", "").ifEmpty { null },
                )
                echRule.value?.let { out["AETHER_ECH"] = it }
                echRule.dns?.let { out["AETHER_ECH_DNS"] = it }
                echRule.domain?.let { out["AETHER_ECH_DOMAIN"] = it }
                ConnectionLog.record("WARP ECH: on for MASQUE (${echRule.value})")
            }
        }

        // Zero Trust / Teams. The engine reads the team name and the Access
        // credentials; a blank team means a personal account.
        text("zero_trust_team").ifBlank { SecureStore.getSecret(context, "zero_trust_team") }
            .ifBlank { "" }.takeIf { it.isNotBlank() }?.let { out["AETHER_TEAM"] = it }
        SecureStore.getSecret(context, "zero_trust_client_id").ifBlank { "" }
            .takeIf { it.isNotBlank() }?.let { out["AETHER_ACCESS_CLIENT_ID"] = it }
        SecureStore.getSecret(context, "zero_trust_client_secret").ifBlank { "" }
            .takeIf { it.isNotBlank() }?.let { out["AETHER_ACCESS_CLIENT_SECRET"] = it }
        SecureStore.getSecret(context, "zero_trust_token").ifBlank { "" }
            .takeIf { it.isNotBlank() }?.let { out["AETHER_ACCESS_TOKEN"] = it }
        SecureStore.getSecret(context, "zero_trust_email").ifBlank { "" }
            .takeIf { it.isNotBlank() }?.let { out["AETHER_ACCESS_EMAIL"] = it }

        // Custom DNS. The engine takes a comma/space/semicolon list of
        // resolvers, each a plain host or a tls://https:// URL.
        text("dns_servers").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
            out["AETHER_DNS"] = it
        }

        // Split routing: domains that must NOT take the tunnel, and hosts that
        // must. The engine reads space/comma lists.
        text("route_block").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
            out["AETHER_ROUTE_BLOCK"] = it
        }
        text("route_direct").ifBlank { "" }.takeIf { it.isNotBlank() }?.let {
            out["AETHER_ROUTE_DIRECT"] = it
        }

        // Endpoint discovery: honoured on every WARP transport (MASQUE/WireGuard/WoW).
        // CACHE (default): quick-reconnect may reuse a verified lastconn ring.
        // FRESH: force a new scan on next connect by disabling quick-reconnect.
        // The service clears the on-disk cache before start as well; this env is
        // the in-engine half so even a lingering file cannot be reused.
        when (text("endpoint_discovery", "cache").lowercase()) {
            "fresh" -> out["AETHER_QUICK_RECONNECT"] = "0"
            // Android has no interactive stdin for the core. Leaving this unset
            // lets the core's CLI fallback decide whether to reuse the gateway;
            // make the app preference explicit so Cache & refresh really verifies
            // the saved endpoint before scanning again on every WARP transport.
            else -> out["AETHER_QUICK_RECONNECT"] = "1"
        }

        return out
    }

    /**
     * Like [env] but merges overrides from [overridesJson] (an [effectiveConfig]
     * that already contains `forced_peer`/`socks_proxy`). The forged fields
     * come from [overridesJson] while every other preference is still read
     * from [context]. This is the glue that keeps the old `effectiveConfig`
     * construction working with the new Aether 2.3.0 engine.
     *
     * Prefer [env] when there is no artificial forced_peer/socks_proxy in play.
     */
    fun envFromEffectiveConfig(
        context: Context,
        overridesJson: String,
        listenOverride: Int? = null,
        localUdpAssociate: Boolean = false,
    ): Map<String, String> {
        val json = runCatching { org.json.JSONObject(overridesJson) }.getOrElse { org.json.JSONObject() }
        val proto = json.optString("protocol").ifBlank { null }
        // The carrier mapping (3.2.45) writes the engine's protocol as "gool"
        // for an armed WireGuard selection; env() reads the ORIGINAL selection
        // to decide which carrier that gool runs on. Without this, a bare
        // "gool" reads the WoW card's pref — off — and pins classic WIW: the
        // 3.2.45 field log's armed WireGuard run connected through
        // warp-in-warp with an IR exit instead of the masque carrier.
        val selected = json.optString("selected_protocol").ifBlank { proto }
        val peer = json.optString("forced_peer").ifBlank { null }
        val w = runCatching { json.optString("socks_proxy").ifBlank { null } }.getOrNull()
        // socks_proxy was written as a plain `127.0.0.1:port` listener without a
        // scheme by every caller since v1.3 — the engine now expects a socks5://
        // URL in AETHER_UPSTREAM.
        val upstream = when {
            w == null -> null
            w.startsWith("socks5://", ignoreCase = true) -> w
            w.contains("://") -> w // http:// / https:// passthrough
            else -> "socks5://$w"
        }
        val base = env(
            context,
            protocol = selected,
            listenOverride = listenOverride,
            socksProxyForCore = upstream ?: "",
            localUdpAssociate = localUdpAssociate,
        )
        if (peer != null) {
            val ov = LinkedHashMap(base)
            // Mirrors the old JSON -> engine mapping: a manual pin reached both
            // AETHER_PEER and AETHER_WG_PEER. On the masque carrier both are
            // meaningless-to-harmful (AETHER_PEER would force a wireguard-style
            // peer into the masque outer dial, probe skipped), and env() already
            // drops the manual endpoint there — so the forced-peer injection
            // sits behind the same gate. Either carrier card arms it (an armed
            // WireGuard run reads selected_protocol "wireguard" above).
            val carrierArmed = (selected == "gool" && goolOverMasque(context)) ||
                (selected == "wireguard" && wgOverMasque(context))
            if (!carrierArmed) {
                ov["AETHER_PEER"] = peer
                ov["AETHER_WG_PEER"] = peer
            }
            return ov
        }
        return base
    }

    /**
     * Installs [env] on this process so the Aether engine reads it.
     *
     * The engine is dlopen'd in-process and reads `std::env`. Java has no
     * `setenv`, so the write goes through NativeCore.nativeSetEnv/nativeUnsetEnv,
     * which call libc `setenv`/`unsetenv` — the JNI bridge then inherits it on
     * `aether_core_start`. Call immediately before NativeCore.start(); a later
     * start rewrites it wholesale, so nothing is ever left stale.
     *
     * Variables that were set on a previous connect but are absent from the new
     * [map] must be UNSET, not left behind. The critical one is
     * AETHER_UPSTREAM: an Exit Node run writes
     * `AETHER_UPSTREAM=socks5://127.0.0.1:1826`, and a Freedom run builds its
     * [map] with `socksProxyForCore=""` so the `AETHER_UPSTREAM` else-branch
     * never fires. Without an unset the Freedom run still dials through the
     * dead sidecar and every probe fails with `no clean endpoint found` — only a
     * Force Stop (fresh process) clears the env. Same for AETHER_API_ECH /
     * AETHER_ECH which are Freedom-only.
     */
    fun applyEnv(map: Map<String, String>) {
        for ((key, value) in map) NativeCore.setEnv(key, value)
        // Env vars that can appear in one exit mode and not the other.
        // Anything in the map wins; anything absent is actively cleared.
        val clearIfAbsent = listOf(
            "AETHER_UPSTREAM", "AETHER_LOCAL_UDP_ASSOCIATE",
            "AETHER_ECH", "AETHER_API_ECH", "AETHER_ECH_DNS", "AETHER_ECH_DOMAIN",
            // Ptech toggle: when user flips back to Default, the previous
            // Ptech CIDRs/ports must not linger in the process env.
            "AETHER_SCAN_CIDRS_V4", "AETHER_SCAN_CIDRS_V6", "AETHER_WG_PORTS", "AETHER_PTECH_SCAN",
            // Warp Setting register job: must not leak into the next normal connect,
            // otherwise the engine would just `--register` and exit without a tunnel.
            "AETHER_REGISTER",
            // Proton chain paths: must not linger into a non-Proton connect.
            "AETHER_PROTON_IDENTITY", "AETHER_PROTON_PEER",
            // Carrier-mode keys (3.2.39 field log): the engine keeps ONE process
            // env across connects, and AETHER_GOOL_MODE=classic from a
            // Gool-over-Masque OFF connect survived into the next ON connect —
            // the engine ran wireguard-in-wireguard again and the exit stayed
            // IR. The same leak family covers the peer pins: AETHER_WIW_*
            // presence alone flips gool_classic() true, and a stale
            // AETHER_GOOL_INNER / AETHER_MIM_INNER_PEER / AETHER_PEER /
            // AETHER_WG_PEER from a manual endpoint or a pinned transport
            // would steer a connect that never asked for it.
            "AETHER_GOOL_MODE", "AETHER_GOOL_INNER",
            "AETHER_NAT64", "AETHER_NAT64_STRICT",
            "AETHER_WIW_OUTER_PEER", "AETHER_WIW_INNER_PEER", "AETHER_WIW_PEERS",
            "AETHER_MIM_INNER_PEER", "AETHER_PEER", "AETHER_WG_PEER",
            "AETHER_MASQUE_SNI", "AETHER_SNI_CACHE",
            // FOREIGN IP's assisted handshake: the helper behind it lives only
            // for that one connect, so a stale socks5:// URL here would make the
            // NEXT masque connect dial a closed loopback port before it scanned
            // anything.
            "AETHER_HANDSHAKE_VIA", "AETHER_EXIT_LOC",
            // The fingerprint and opener rows: a mode that writes a variable in
            // one connect must not leave it behind for the next, where a
            // different mode (or the engine's own default) is what the user
            // picked. `TlsFingerprint.KEYS` is the same list the modes write.
            "AETHER_OPENER",
            // The stored-choice flags of the two Warp Setting rows the MASQUE
            // race reads: a mode that writes neither must not inherit the last
            // connect's pick, or the race would stay narrowed to it.
            "AETHER_MASQUE_HTTP2_CHOSEN", "AETHER_IP_CHOSEN",
        ) + TlsFingerprint.KEYS
        for (key in clearIfAbsent) if (key !in map) NativeCore.clearEnv(key)
    }

    /**
     * Config for the OUTER leg of Psiphon-over-WARP.
     *
     * Differences from a normal connect, each one load-bearing:
     *  - `protocol` is a WARP transport, never "psiphon"; the chain's Psiphon half
     *    is the Go library, not the core.
     *  - `listen` moves to [CHAIN_SOCKS_PORT] because Psiphon keeps [SOCKS_PORT].
     *  - no `tun_fd` is passed by the caller (see NativeCore.startProxy), so the
     *    core runs its userspace netstack and publishes SOCKS instead of taking
     *    the device TUN — tun2socks owns that, on Psiphon's side.
     *
     * @param protocol which WARP transport carries this attempt. The service walks
     *   [CHAIN_OUTER_LADDER] and calls this once per rung, so the choice belongs to
     *   the caller rather than to a stored preference.
     */
    fun chainOuterJson(context: Context, protocol: String): String =
        json(context, protocol, listenOverride = CHAIN_SOCKS_PORT)

    /**
     * The outer transports tried, in order, until one carries Psiphon or Tor.
     *
     * Ordered by user request (3.4.69): MASQUE leads the auto ladder. HTTP/2
     * over TCP/443 with a name the user chooses and TLS fragmentation is the
     * rung that gets through this carrier's filter, and it is the one the
     * one-click default is built around; WireGuard follows (the cheapest
     * single-layer rung); `gool` last — WARP-on-WARP stacks two tunnels under
     * the inner tunnel, the slowest rung, only worth reaching when the
     * single-layer ones are blocked.
     *
     * Every automatic raise starts at the head of this list (see
     * `raiseOuterLeg`): the rung that last worked is remembered per device
     * (CHAIN_OUTER_PREF / CHAIN_OUTER_TRANSPORT_PREF) as history for a support
     * log, but it no longer decides where the walk begins. A pinned transport
     * (chain_outer_mode) is unaffected — that is the user's manual choice and
     * bypasses the ladder entirely.
     */
    val CHAIN_OUTER_LADDER = listOf("masque", "wireguard", "gool")

    /**
     * Which transport the user pinned for the chain's outer leg, or "auto".
     *
     * Separate from [CHAIN_OUTER_PREF]: this is a choice, that is a measurement.
     * Pinning is for the case where the user already knows what their carrier
     * allows and does not want to sit through the search — the automatic ladder
     * remains the default because it is right without being told anything.
     */
    const val CHAIN_OUTER_MODE_PREF = "chain_outer_mode"

    /**
     * Tor's own outer-transport pin. Separate key from [CHAIN_OUTER_MODE_PREF].
     *
     * The two inner tunnels have genuinely different outer needs, so one shared pin
     * would be wrong in both directions. Tor bootstraps through a SOCKS proxy and
     * cares only that it is reachable; Psiphon runs its own protocol ladder inside
     * and is far more sensitive to the outer leg's latency. A user who pins WoW to
     * get Psiphon through a hostile carrier should not thereby force every Tor
     * bootstrap through three stacked tunnels.
     *
     * Absent means auto, exactly as for Psiphon, so nothing changes for anyone who
     * never opens the row.
     */
    const val CHAIN_OUTER_MODE_TOR_PREF = "chain_outer_mode_tor"

    /** Value of [CHAIN_OUTER_MODE_PREF] meaning "try them all, in order". */
    const val CHAIN_OUTER_AUTO = "auto"

    /**
     * Which egress country the user asked Psiphon to try first, or "auto".
     *
     * A *preference*, not a constraint. Psiphon's own `EgressRegion` key is a hard
     * filter — set it and every server outside that country disappears from the
     * candidate pool — and pinning it for the whole session would break the one
     * path that works on the worst domestic operator: of the 430 embedded server
     * entries only 5 advertise FRONTED-MEEK, and all 5 are US/GB. So the country is
     * used for a single short attempt in front of the ladder, then dropped.
     *
     * Shared by both Psiphon paths (plain and chained) on purpose: the question
     * "which country do you want to come out in" has the same answer either way.
     *
     * Read only on the chained path, though — see
     * [MsnGuardVpnService.armRegionPhase]. A plain Psiphon connect always takes
     * whichever server answers first, which is the fastest path and the behaviour
     * that predates this setting.
     */
    const val EGRESS_REGION_PREF = "psiphon_egress_region"

    /** Value of [EGRESS_REGION_PREF] meaning "let Psiphon choose". */
    const val EGRESS_REGION_AUTO = "auto"

    /**
     * How Psiphon picks its protocol family: [PSIPHON_MODE_AUTO] lets the ladder
     * and Psiphon's own tactics decide (the only mode that existed before 2.1.18),
     * [PSIPHON_MODE_CDN] restricts the tunnel to the FRONTED-MEEK-CDN protocols
     * and forces the CDN dial overrides below.
     */
    const val PSIPHON_MODE_PREF = "psiphon_connection_mode"
    const val PSIPHON_MODE_AUTO = "auto"
    const val PSIPHON_MODE_CDN = "cdn_fronting"

    /**
     * The CDN edge IPs the user wants tried *first*, one per line/comma/space.
     *
     * Empty means "use the built-in edges", which is the behaviour the app has
     * always had. This is deliberately a plain string and not a structured list:
     * the value is typed by hand into a text field, and a malformed entry must
     * not break the config — [parseCdnIpList] drops anything that is not a valid
     * IPv4 address or CIDR, exactly as Shirokhorshid does.
     */
    const val PSIPHON_CDN_IPS_PREF = "psiphon_cdn_edge_ips"

    /**
     * Extra SNI hostnames to front the CDN dial with.
     *
     * Empty means "no custom SNI": the override then sends the edge's own IP as
     * the SNI value and additionally trusts the Akamai verification names, which
     * is how Psiphon's stock CDN fronting works. The user's list is tried in
     * order and a no-SNI variant is also attempted (upstream tests that itself).
     */
    const val PSIPHON_CDN_SNI_PREF = "psiphon_cdn_sni_hostnames"

    /**
     * The built-in CDN edges, in the order upstream dials them.
     *
     * Carried verbatim from Shirokhorshid's `makeCdnFrontingDialOverrides` —
     * these are Akamai edges that serve Psiphon's fronted domains, and without
     * at least one reachable edge the FRONTED-MEEK-CDN protocols have nothing to
     * dial. The user's own IPs are tried ahead of these, never instead of them,
     * so leaving the field blank is always safe.
     */
    val CDN_EDGE_IPS = listOf(
        "23.215.0.206", "23.215.0.203", "23.212.250.91", "23.212.250.78",
        "23.12.147.13", "23.12.147.29", "23.73.207.8", "23.73.207.15",
        "92.123.102.43",
    )

    /**
     * Hostnames a blank CDN SNI field falls back to.
     *
     * Not dial addresses — they are the `VerifyServerNames` Psiphon must accept
     * the edge certificate for when the user has not given a fronting domain of
     * their own. Without these the TLS handshake fails on an edge whose
     * certificate names the CDN, not the IP we dialled.
     */
    val CDN_DEFAULT_VERIFY_NAMES = listOf(
        "a248.e.akamai.net", "a.akamaized.net", "a.akamaized-staging.net",
        "a.akamaihd.net", "a.akamaihd-staging.net", "www.akamai.com",
    )

    /** Connection mode: auto, or CDN fronting only. */
    fun psiphonConnectionMode(context: Context): String {
        val stored = context.profiled()
            .getString(PSIPHON_MODE_PREF, PSIPHON_MODE_AUTO)
            ?.trim()
            .orEmpty()
            .lowercase()
        return if (stored == PSIPHON_MODE_CDN) PSIPHON_MODE_CDN else PSIPHON_MODE_AUTO
    }

    /** True only in CDN Fronting mode — the field rows are gated on this. */
    fun isCdnFronting(context: Context): Boolean =
        psiphonConnectionMode(context) == PSIPHON_MODE_CDN

    /** The raw text the user typed, untouched (validation happens on use). */
    fun cdnEdgeIps(context: Context): String =
        context.profiled().getString(PSIPHON_CDN_IPS_PREF, "").orEmpty()

    fun cdnSniHostnames(context: Context): String =
        context.profiled().getString(PSIPHON_CDN_SNI_PREF, "").orEmpty()

    /**
     * Parses the raw CDN IP text into a deduplicated list of valid IPv4/CIDR
     * entries, in the order the user wrote them.
     *
     * Mirrors Shirokhorshid's `parseCdnFrontingCustomIpCandidates`, including
     * the tolerance for commas, spaces, semicolons and newlines as separators.
     * A garbage entry is skipped, never propagated — the Go core would reject
     * the whole config otherwise and the tunnel would not start at all.
     */
    fun parseCdnIpList(raw: String): List<String> {
        val seen = HashSet<String>()
        return raw.split("[\\s,;]+".toRegex())
            .map { it.trim() }
            .filter { it.isNotEmpty() && (isValidIpv4(it) || isValidIpv4Cidr(it)) }
            .filter { seen.add(it) }
    }

    /**
     * Parses the raw SNI text into deduplicated, lowercased hostnames.
     *
     * Mirrors `parseCdnFrontingCustomSniList`. Hostnames only — an IP address or
     * a space inside a label is not a valid SNI and is dropped rather than sent.
     */
    fun parseCdnSniList(raw: String): List<String> {
        val seen = HashSet<String>()
        return raw.split("[\\s,;]+".toRegex())
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && isValidHostname(it) }
            .filter { seen.add(it) }
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split(".", limit = 4)
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                part.all { it.isDigit() } && part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    private fun isValidIpv4Cidr(value: String): Boolean {
        val slash = value.indexOf('/')
        if (slash <= 0) return false
        val prefix = value.substring(0, slash)
        val bits = value.substring(slash + 1)
        return isValidIpv4(prefix) &&
            bits.isNotEmpty() && bits.length <= 2 &&
            bits.all { it.isDigit() } && bits.toIntOrNull()?.let { it in 0..32 } == true
    }

    private fun isValidHostname(value: String): Boolean {
        if (value.isEmpty() || value.length > 253) return false
        return value.split(".")
            .all { label ->
                label.isNotEmpty() && label.length <= 63 &&
                    label.all { it.isLetterOrDigit() || it == '-' } &&
                    !label.startsWith('-') && !label.endsWith('-')
            }
    }

    /**
     * One entry of a custom-DNS list, per transport.
     *
     * Plain UDP accepts a bare IP or host with an optional port. DoT requires the
     * `tls://`/`dot://` prefix the field's own placeholder tells the user to type
     * — a bare IP is silently accepted without it, and the resolver never gets a
     * TLS server. DoH requires `https://` or `doh:`, for the same reason.
     */
    fun validateDnsEntry(transport: String, entry: String): String? {
        val raw = entry.trim()
        if (raw.isEmpty()) return "empty entry"

        when (transport) {
            "dot" -> {
                val body = raw.removePrefix("tls://").removePrefix("dot://")
                    .removePrefix("TLS://").removePrefix("DOT://").trim()
                if (body == raw.trim()) {
                    return "DoT entries need the tls:// prefix, e.g. tls://dns.google"
                }
                val (host, port) = splitDnsHostPort(body, 853)
                if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                if (port !in 1..65535) return "port $port is out of range"
            }
            "doh" -> {
                val body = raw.removePrefix("doh:").removePrefix("DOH:").trim()
                val isHttps = body.startsWith("https://", ignoreCase = true)
                if (body == raw.trim() && !isHttps) {
                    return "DoH entries need https:// or the doh: prefix, e.g. https://cloudflare-dns.com/dns-query"
                }
                if (isHttps) {
                    val after = body.substring(8)
                    val hostPart = after.substringBefore('/').substringBefore('?')
                    val host = hostPortHost(hostPart)
                    if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                } else {
                    val host = hostPortHost(body.substringBefore('/'))
                    if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                }
            }
            "mixed" -> {
                // The combined field the DNS page shows: plain UDP, DoT and DoH
                // entries side by side. Each entry is validated by the rules of
                // its own transport, so a tls:// entry is checked as DoT and a
                // bare IP as UDP — rather than being rejected outright, which
                // is what the plain-UDP branch does to a prefixed entry.
                val lowered = raw.lowercase()
                when {
                    lowered.startsWith("tls://") || lowered.startsWith("dot://") -> {
                        val body = raw.substring(lowered.indexOf("//") + 2)
                        val (host, port) = splitDnsHostPort(body, 853)
                        if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                        if (port !in 1..65535) return "port $port is out of range"
                    }
                    lowered.startsWith("https://") -> {
                        val after = raw.substring(8)
                        val hostPart = after.substringBefore('/').substringBefore('?')
                        val host = hostPortHost(hostPart)
                        if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                    }
                    else -> {
                        val (host, port) = splitDnsHostPort(raw, 53)
                        if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                        if (port !in 1..65535) return "port $port is out of range"
                    }
                }
            }
            else -> {
                // Plain UDP speaks neither prefix. A tls:// entry here is silently
                // handed to Android's resolver, which cannot parse it and drops
                // the lookup; the user needs to hear that they filed it wrong.
                for (prefix in listOf("tls://", "dot://", "https://", "doh:")) {
                    if (raw.startsWith(prefix, ignoreCase = true)) {
                        return "this is a $prefix entry — it belongs in the field above for that transport"
                    }
                }
                val (host, port) = splitDnsHostPort(raw, 53)
                if (!isValidDnsHost(host)) return "\"$host\" is not an IP or hostname"
                if (port !in 1..65535) return "port $port is out of range"
            }
        }
        return null
    }

    private fun isValidDnsHost(host: String): Boolean =
        isValidIpv4(host) || host.contains(':') || isValidHostname(host)

    /** "host", "host:port", "[v6]:port" → host, port. */
    private fun splitDnsHostPort(entry: String, defaultPort: Int): Pair<String, Int> {
        if (entry.startsWith('[')) {
            val close = entry.indexOf(']')
            if (close <= 0) return entry.substring(1) to defaultPort
            val host = entry.substring(1, close)
            val rest = entry.substring(close + 1)
            val port = rest.removePrefix(":").toIntOrNull() ?: defaultPort
            return host to port
        }
        val colon = entry.lastIndexOf(':')
        if (colon <= 0) return entry to defaultPort
        val maybePort = entry.substring(colon + 1).toIntOrNull()
        if (maybePort == null) return entry to defaultPort
        return entry.substring(0, colon) to maybePort
    }

    private fun hostPortHost(entry: String): String = splitDnsHostPort(entry, 443).first


    /**
     * Whether Psiphon's local proxies listen on 0.0.0.0 instead of 127.0.0.1.
     *
     * Off by default, and deliberately so: binding to 0.0.0.0 exposes an OPEN,
     * UNAUTHENTICATED proxy to every device that can reach the phone. On a hotspot
     * that is only the tethered clients, but on a public Wi-Fi it is everyone on
     * the network, and psiphon-tunnel-core has no authentication for its local
     * proxies. It is a real exposure, not a theoretical one, so it stays an
     * explicit opt-in with the risk stated in the UI rather than a silent default.
     *
     * Applies to every transport now, by a different mechanism for each:
     *
     *  - PSIPHON: `ListenInterface: "any"` + `LocalHttpProxyPort`, in its own config.
     *  - MASQUE / WireGuard / WoW: only in SOCKS tunnel type, where the core takes
     *    the no-`tun_fd` branch and binds `listen` — moved to 0.0.0.0 by
     *    [proxyBindHost], with `http_proxy` alongside it. In VPN mode these bind
     *    nothing at all, so there is still nothing to share.
     *  - TOR: a second `SocksPort`/`HTTPTunnelPort` on 0.0.0.0 in the torrc, guarded
     *    by a `SocksPolicy` that accepts private ranges only. tor's own listener,
     *    not TorSocksFront — that one is a udpgw-speaking bridge for tun2socks and
     *    stays on loopback where only tun2socks can reach it.
     */
    const val LAN_SHARING_PREF = "psiphon_lan_sharing"

    /**
     * HTTP proxy port for LAN sharing, alongside SOCKS on [SOCKS_PORT].
     *
     * Both are offered because they are not interchangeable to the client: Windows
     * takes an HTTP proxy system-wide from Internet Options, while SOCKS has to be
     * configured per-application. 8080 is the conventional choice and does not
     * collide with anything else this app binds.
     */
    const val HTTP_PROXY_PORT = 8080

    /** Whether the user has opted into exposing the local proxies on the LAN. */
    fun lanSharingEnabled(context: Context): Boolean =
        context.profiled()
            .getBoolean(LAN_SHARING_PREF, false)

    // ---------------------------------------------------------------------
    // Tunnel type: whole-device VPN, or a local SOCKS proxy only
    // ---------------------------------------------------------------------

    /**
     * How the tunnel is exposed to the device: [TUNNEL_MODE_VPN] (default) or
     * [TUNNEL_MODE_PROXY].
     *
     * This is a restoration, not a new feature. The app used to offer both and the
     * proxy half was dropped when badvpn tun2socks took over whole-device routing —
     * the dead `if (!psiphonVpnMode)` arm in `MsnGuardVpnService.onConnected` is what
     * was left of it. The two modes are mutually exclusive by construction:
     *
     *  - VPN: `Builder().establish()` creates a TUN, tun2socks bridges it to the
     *    tunnel's SOCKS listener, every app on the phone is routed. Untouched by
     *    this setting being *present* — see [proxyOnly], which is the only thing
     *    the service branches on.
     *  - PROXY: no TUN is created at all, so no VPN consent is needed and nothing
     *    is routed implicitly. The tunnel publishes a SOCKS5 listener on
     *    [proxyListenPort] and only apps configured to use it go through.
     */
    const val TUNNEL_MODE_PREF = "tunnel_mode"

    const val TUNNEL_MODE_VPN = "vpn"
    const val TUNNEL_MODE_PROXY = "socks"

    /** User-chosen port for [TUNNEL_MODE_PROXY]. */
    const val PROXY_PORT_PREF = "proxy_listen_port"

    /**
     * Default SOCKS port offered in the UI.
     *
     * 10808 by convention — it is what v2rayNG/Nekobox use on Android, so a user who
     * has ever configured a proxy in Telegram has probably typed it before. It also
     * sits well clear of everything this app binds internally ([SOCKS_PORT],
     * [CHAIN_SOCKS_PORT], Tor's 1822/1823, udpgw 7300, [HTTP_PROXY_PORT]).
     */
    const val DEFAULT_PROXY_PORT = 10808

    /**
     * Ports the app binds for its own internal plumbing.
     *
     * Refused for the user's listener because a collision does not fail loudly: the
     * second bind loses, and the symptom is a tunnel that connects and carries
     * nothing. Note [SOCKS_PORT] (1819) is NOT here — in proxy mode Psiphon takes
     * the user's port instead of 1819, so 1819 is genuinely free then.
     */
    /**
     * Ports the user's proxy-mode port box must refuse.
     *
     * 1822 and 1823 are Tor's; 1824 is xray's under SHARD and 1825 is the SHARD
     * front-end tun2socks dials; 1826 is the Warp exit's xray listener; the
     * 211xx/212xx blocks are the SHARD race's probe listeners. 7300 is udpgw,
     * and [HTTP_PROXY_PORT] is the LAN HTTP listener.
     */
    private val RESERVED_PORTS = setOf(CHAIN_SOCKS_PORT, 1822, 1823, 1824, 1825, 1826, 1827, SMART_DNS_FRONT_PORT, 7300, HTTP_PROXY_PORT)

    /** The stored tunnel mode, defaulting to VPN. */
    fun tunnelMode(context: Context): String =
        context.profiled()
            .getString(TUNNEL_MODE_PREF, TUNNEL_MODE_VPN)
            ?.takeIf { it == TUNNEL_MODE_PROXY } ?: TUNNEL_MODE_VPN

    /**
     * True when the user asked for a local proxy instead of a device-wide VPN.
     *
     * The ONE question the service asks. Every proxy-mode branch is gated on this
     * and nothing else, so with it false the whole-device path is byte-for-byte the
     * code that shipped in 1.6.2.
     */
    fun proxyOnly(context: Context): Boolean = tunnelMode(context) == TUNNEL_MODE_PROXY

    /**
     * 3.5.51 piece-two item 1: the DNS transport is started from the DNS bar on
     * the main screen with its own switch and its own config; a quick-settings
     * tile tap must never start it, even while DEFAULT_PROTOCOL still stores
     * "masterdns". Reads the same config JSON the tile would hand the service.
     */
    fun isDnsTransport(json: String): Boolean = try {
        JSONObject(json).optString("protocol") == "masterdns"
    } catch (_: Exception) {
        json.contains("\"protocol\":\"masterdns\"")
    }

    /**
     * The port the local SOCKS5 listener binds in proxy mode.
     *
     * Falls back to [DEFAULT_PROXY_PORT] for anything unusable, so a corrupt or
     * hand-edited preference cannot leave the tunnel with no listener.
     */
    fun proxyListenPort(context: Context): Int {
        val stored = context.profiled()
            .getInt(PROXY_PORT_PREF, DEFAULT_PROXY_PORT)
        return if (portRejection(stored) == null) stored else DEFAULT_PROXY_PORT
    }

    /**
     * Host the core's SOCKS listener binds, for a session that publishes one.
     *
     * Loopback unless the user opted into LAN sharing AND this is a proxy-mode
     * session. Both conditions matter: sharing is meaningless without a listener,
     * and a listener must not silently appear on the LAN because a preference was
     * left on from a Psiphon session.
     */
    fun proxyBindHost(context: Context): String =
        if (proxyOnly(context) && lanSharingEnabled(context)) "0.0.0.0" else "127.0.0.1"

    /**
     * The port this session publishes — what [json] binds, and what the user types
     * on the other device.
     *
     * One function for both so the config, the settings subtitle and the connected
     * line cannot disagree about a number the user has to copy by hand. In SOCKS
     * mode it is the port they chose; in VPN mode it stays [SOCKS_PORT], which is
     * both what Psiphon publishes (its LocalSocksProxyPort) and an inert value in
     * the core's config, since the `tun_fd` branch never binds `listen` at all.
     * VPN-mode configs therefore stay byte-identical to the shipped whole-device
     * path.
     */
    fun sharedSocksPort(context: Context): Int =
        if (proxyOnly(context)) proxyListenPort(context) else SOCKS_PORT

    /**
     * Why [port] cannot be used, or null when it is fine.
     *
     * Returns the message the UI shows, so the rule lives in one place instead of
     * being restated (and drifting) in the settings screen.
     */
    fun portRejection(port: Int): String? = when {
        port < 1024 -> "Ports below 1024 need root"
        port > 65535 -> "Highest port is 65535"
        port in RESERVED_PORTS -> "$port is used internally by MSN-GUARD"
        else -> null
    }

    /**
     * The phone's own address on the LOCAL network, or null when it has none.
     *
     * Used to show the user the address to type on the other device, so the only
     * acceptable answer is an address a second device can actually open a socket to.
     *
     * Three rules, in this order, because each of the two previous single-rule
     * versions of this function got a field report wrong in the OPPOSITE
     * direction:
     *
     *  1. POSITIVE, from the OS: if ConnectivityManager says an interface belongs
     *     to a WIFI or ETHERNET network, any site-local IPv4 on it is the answer.
     *     This is authoritative and needs no guessing at all. It covers the normal
     *     case — phone joined to the same Wi-Fi router as the laptop.
     *
     *  2. RANGE, for tethering: 192.168/16, 172.16/12 and 169.254/16 are accepted
     *     on any non-cellular, non-virtual interface even with NO broadcast
     *     address. This is the rule the broadcast-only build was missing: Android
     *     configures the softap/rndis address over netlink WITHOUT IFA_BROADCAST
     *     on many devices, so `getBroadcast()` is null on a perfectly working
     *     hotspot and the row reported "no local network" while clients were
     *     already associated. Those three ranges are never handed out by a
     *     carrier, so accepting them without the broadcast test is safe.
     *
     *  3. BROADCAST, for everything else: 10/8 is the one private range Iranian
     *     carriers DO assign (10.100.144.206 on an Irancell CGNAT link is
     *     site-local and lives on an interface whose name I did not predict), so a
     *     10.x address is only trusted when the kernel also gave the address a
     *     broadcast address — which a point-to-point modem link never has.
     *
     * The name blocklist and the CM cellular/VPN exclusion stay in front of all
     * three as belt and braces, but nothing rests on them alone.
     */
    fun localNetworkAddress(context: Context? = null): String? {
        val interfaces = try {
            java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
        } catch (_: java.net.SocketException) {
            return null
        }
        val survey = surveyNetworks(context)
        val excluded = survey.excludedNames
        // Rule 1. The OS named the interface itself, so there is nothing to infer.
        // Checked before the scan below because it is the only source that cannot
        // be wrong, and on a phone joined to a router it is always available.
        for (name in survey.lanNames) {
            val nic = interfaces.firstOrNull { it.name == name } ?: continue
            for (ifAddr in nic.interfaceAddresses) {
                val address = ifAddr.address
                if (address !is java.net.Inet4Address) continue
                if (address.isLoopbackAddress) continue
                if (!address.isSiteLocalAddress) continue
                return address.hostAddress ?: continue
            }
        }
        // Tethering first: when a user shares their VPN the client is almost always
        // on the hotspot, so that address is the one that works. Wi-Fi next. Anything
        // unrecognised still ranks last but is NOT rejected — that is what keeps an
        // unknown hotspot spelling working.
        val rank = { name: String ->
            when {
                name.startsWith("ap") || name.startsWith("swlan") || name.startsWith("softap") -> 0
                name.startsWith("rndis") || name.startsWith("usb") -> 1
                name.startsWith("wlan") -> 2
                name.startsWith("eth") -> 3
                else -> 4
            }
        }
        val candidates = interfaces
            .filter { nic ->
                val name = nic.name.orEmpty()
                name.isNotEmpty() &&
                    name !in excluded &&
                    !isNeverReachablePrefix(name) &&
                    runCatching { nic.isUp }.getOrDefault(false) &&
                    !runCatching { nic.isLoopback }.getOrDefault(true)
            }
            .sortedBy { rank(it.name.orEmpty()) }
        for (nic in candidates) {
            // interfaceAddresses, not inetAddresses, because only the former carries
            // the broadcast address, which rule 3 needs.
            for (ifAddr in nic.interfaceAddresses) {
                val address = ifAddr.address
                if (address !is java.net.Inet4Address) continue
                if (address.isLoopbackAddress) continue
                val text = address.hostAddress ?: continue
                // Rule 2: ranges no carrier ever hands out. Accepted with or
                // without a broadcast address, because Android brings the
                // hotspot/rndis address up without IFA_BROADCAST on many devices
                // and the broadcast-only build therefore reported "no local
                // network" on a working hotspot. 169.254 is here for a USB-tethered
                // laptop that never got a DHCP lease.
                if (isDefinitelyLocalRange(text)) return text
                // Rule 3: everything else — in practice 10/8, which Iranian
                // carriers do assign on CGNAT links — needs the structural proof
                // that this is a broadcast domain and not a point-to-point modem.
                if (ifAddr.broadcast == null) continue
                if (!address.isSiteLocalAddress) continue
                return text
            }
        }
        return null
    }

    /**
     * Ranges that can only be a local network, never a carrier link.
     *
     * 192.168/16 is every consumer router and every Android hotspot; 172.16/12 is
     * the other RFC1918 block used by tethering on some vendors; 169.254/16 is
     * link-local, which a USB-tethered client reaches with no DHCP at all.
     * Deliberately excludes 10/8 — that is exactly what an Irancell CGNAT link
     * hands out, and trusting it by range is the bug this whole function keeps
     * relapsing into.
     */
    private fun isDefinitelyLocalRange(text: String): Boolean {
        if (text.startsWith("192.168.")) return true
        if (text.startsWith("169.254.")) return true
        if (text.startsWith("172.")) {
            val second = text.split('.').getOrNull(1)?.toIntOrNull() ?: return false
            return second in 16..31
        }
        return false
    }

    /**
     * What the OS says about the current networks.
     *
     * [excludedNames] are interface names behind a cellular or VPN network.
     * [lanNames] are interface names behind a Wi-Fi or Ethernet network — the
     * positive half, and the only fully authoritative signal available: when the OS
     * itself says "this interface is the Wi-Fi network", no range or broadcast
     * heuristic can improve on it.
     * [describe] is a one-line, log-safe summary used by the diagnostic line, so a
     * repeat failure in the field names the interfaces instead of making me guess
     * a third time.
     */
    private class NetworkSurvey(
        val excludedNames: Set<String>,
        val lanNames: Set<String>,
        val describe: String,
    )

    private fun surveyNetworks(context: Context?): NetworkSurvey {
        if (context == null) return NetworkSurvey(emptySet(), emptySet(), "no context")
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE)
            as? android.net.ConnectivityManager
            ?: return NetworkSurvey(emptySet(), emptySet(), "no ConnectivityManager")
        val names = mutableSetOf<String>()
        val lan = mutableSetOf<String>()
        val notes = mutableListOf<String>()
        try {
            // getAllNetworks() is deprecated but is the only one-shot enumeration;
            // the callback API would mean holding state for a value read once per
            // repaint. Both cellular and VPN are excluded: the VPN entry is our own
            // tun, whose address is no more reachable from the LAN than the modem's.
            @Suppress("DEPRECATION")
            for (network in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                val iface = cm.getLinkProperties(network)?.interfaceName ?: continue
                val transports = mutableListOf<String>()
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR)) {
                    transports.add("cell")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                    transports.add("vpn")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)) {
                    transports.add("wifi")
                }
                if (caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) {
                    transports.add("eth")
                }
                notes.add("$iface=${transports.joinToString("+").ifEmpty { "other" }}")
                if (transports.contains("cell") || transports.contains("vpn")) {
                    names.add(iface)
                } else if (transports.contains("wifi") || transports.contains("eth")) {
                    // Never both: a VPN network can also report wifi in its
                    // transport set, and that entry must stay excluded.
                    lan.add(iface)
                }
            }
        } catch (_: SecurityException) {
            // ACCESS_NETWORK_STATE missing. The range and broadcast rules stand
            // alone in that case.
            return NetworkSurvey(emptySet(), emptySet(), "ACCESS_NETWORK_STATE denied")
        }
        return NetworkSurvey(
            names,
            lan,
            notes.joinToString(" ").ifEmpty { "no networks" },
        )
    }

    /**
     * One log-safe line describing why [localNetworkAddress] answered as it did.
     *
     * Exists because the first two attempts at this picked the wrong address and I
     * had no way to tell which interface it came from — only the user's screenshot.
     * Lists every interface with its broadcast flag, which is the deciding test, and
     * the ConnectivityManager verdict. Addresses are private LAN addresses by
     * definition here, and the tunnel's public exit IP is already logged elsewhere,
     * so this leaks nothing new.
     */
    fun describeLocalNetworks(context: Context? = null): String {
        val survey = surveyNetworks(context)
        val rows = mutableListOf<String>()
        try {
            for (nic in java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()) {
                val name = nic.name.orEmpty()
                if (name.isEmpty()) continue
                if (!runCatching { nic.isUp }.getOrDefault(false)) continue
                if (runCatching { nic.isLoopback }.getOrDefault(false)) continue
                for (ifAddr in nic.interfaceAddresses) {
                    val a = ifAddr.address
                    if (a !is java.net.Inet4Address) continue
                    val bcast = if (ifAddr.broadcast != null) "bcast" else "p2p"
                    rows.add("$name:${a.hostAddress}/$bcast")
                }
            }
        } catch (_: java.net.SocketException) {
            return "interface scan failed"
        }
        val picked = localNetworkAddress(context) ?: "none"
        return "ifaces[${rows.joinToString(" ")}] cm[${survey.describe}] picked=$picked"
    }

    /**
     * Names that can never carry LAN traffic, as a fallback for when
     * ConnectivityManager tells us nothing.
     *
     * Cellular spellings collected from the wild plus this app's own tun and the
     * kernel's virtual interfaces. Deliberately narrow: anything not listed here is
     * accepted, because a false rejection hides a working hotspot.
     */
    private fun isNeverReachablePrefix(name: String): Boolean =
        name.startsWith("rmnet") ||
            name.startsWith("rev_rmnet") ||
            name.startsWith("ccmni") ||
            name.startsWith("pdp") ||
            name.startsWith("clat") ||
            name.startsWith("v4-") ||
            name.startsWith("tun") ||
            name.startsWith("ppp") ||
            name.startsWith("dummy") ||
            name.startsWith("sit") ||
            name.startsWith("p2p")

    /**
     * The preferred egress country, or null when the user has not picked one.
     *
     * Anything that is not two ASCII letters is treated as "auto" rather than
     * passed through: an invalid region would silently empty Psiphon's candidate
     * pool and every rung would then fail for a reason that looks like censorship.
     */
    fun egressRegion(context: Context): String? {
        val stored = context.profiled()
            .getString(EGRESS_REGION_PREF, EGRESS_REGION_AUTO)
            ?.trim()
            ?.uppercase()
            .orEmpty()
        if (stored.isEmpty() || stored.equals(EGRESS_REGION_AUTO, ignoreCase = true)) return null
        return if (PsiphonRegions.isCode(stored)) stored else null
    }


    /**
     * The transports this connect may use for the outer leg.
     *
     * Auto returns the whole ladder. A pinned transport returns only itself — no
     * silent fallback, because a pin exists precisely to stop the app spending time
     * on transports the user knows are blocked. A stale or unknown pin falls back
     * to auto rather than producing an empty ladder.
     *
     * [forTor] selects Tor's pin instead of Psiphon's. The caller has to say which
     * inner tunnel it is raising the leg for, since the two keys are independent.
     */
    fun chainOuterCandidates(context: Context, forTor: Boolean = false): List<String> {
        val key = if (forTor) CHAIN_OUTER_MODE_TOR_PREF else CHAIN_OUTER_MODE_PREF
        val mode = context.profiled()
            .getString(key, CHAIN_OUTER_AUTO)
            ?.trim()
            .orEmpty()
        return when {
            mode.isEmpty() || mode == CHAIN_OUTER_AUTO -> CHAIN_OUTER_LADDER
            CHAIN_OUTER_LADDER.contains(mode) -> listOf(mode)
            else -> CHAIN_OUTER_LADDER
        }
    }

    /** Whether the outer transport is being chosen automatically. */
    fun chainOuterIsAuto(context: Context, forTor: Boolean = false): Boolean =
        chainOuterCandidates(context, forTor).size > 1

    /** Human-readable name for a rung of [CHAIN_OUTER_LADDER]. */
    fun chainOuterLabel(protocol: String): String = when (protocol) {
        "masque" -> "MASQUE"
        "wireguard" -> "WireGuard"
        "gool" -> "WoW"
        else -> protocol.uppercase()
    }
}
