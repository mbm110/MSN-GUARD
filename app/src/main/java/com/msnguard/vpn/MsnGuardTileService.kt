package com.msnguard.vpn

import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import android.net.VpnService

class MsnGuardTileService : TileService() {

    override fun onTileAdded() {
        super.onTileAdded()
        updateTile()
    }

    override fun onTileRemoved() {
        super.onTileRemoved()
    }

    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        // toggleConnection() reports whether it already dealt with the shade —
        // the consent path opens the app, which collapses it. Starting a second
        // activity on top of that would cover Android's consent dialog.
        if (!toggleConnection()) collapseShade()
    }

    private fun updateTile() {
        if (AppLanguage.appContext == null) AppLanguage.appContext = applicationContext
        val tile = qsTile ?: return
        val isConnected = TunnelStatus.isActive()
        val state = if (isConnected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE

        tile.state = state
        tile.icon = Icon.createWithResource(
            this,
            R.drawable.ic_notification
        )
        tile.label = Strings.t("MSN-GUARD")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (isConnected) Strings.t("Connected") else Strings.t("Disconnected")
        }
        tile.updateTile()
    }

    /**
     * Applies the tap.
     *
     * @return true when this call already started an activity (and therefore
     *   collapsed the shade itself), so the caller must not start another.
     */
    private fun toggleConnection(): Boolean {
        val tile = qsTile ?: return false
        val isConnected = TunnelStatus.isActive()

        if (isConnected) {
            // Disconnect
            startService(Intent(this, MsnGuardVpnService::class.java).setAction(MsnGuardVpnService.ACTION_DISCONNECT))
            tile.state = Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = Strings.t("Disconnected")
            }
            tile.updateTile()
            return false
        }

        // Connect. Proxy mode builds no TUN, so it needs no VPN consent — asking
        // would send the user to the app for a permission the session never uses.
        // VPN mode still always asks; it is the only mode that establishes a TUN.
        val permissionIntent =
            if (CoreConfig.proxyOnly(this)) null else VpnService.prepare(this)
        if (permissionIntent == null) {
            // Already have permission
            val config = configJson()
            // 3.5.51 piece-two item 1: the DNS transport has its own switch on
            // the DNS bar; a tile tap opens the app instead of starting it.
            if (CoreConfig.isDnsTransport(config)) {
                Log.w(LOG_TAG, "DNS transport selected; opening the app")
                openApp()
                return true
            }
            // FOXY gate — same as MainActivity.connect: without a stored FxA
            // session the service's refresh fails and failAndStop REMOVES the
            // notification, so a tile-initiated dial used to bounce from Active
            // back to Inactive with zero guidance. Open the app on the Foxy
            // settings instead.
            if (config.contains("\"protocol\":\"foxy\"") &&
                com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this) == null
            ) {
                Log.w(LOG_TAG, "Foxy selected but not signed in; opening the app")
                openApp()
                return true
            }
            startForegroundService(
                Intent(this, MsnGuardVpnService::class.java)
                    .setAction(MsnGuardVpnService.ACTION_CONNECT)
                    .putExtra(MsnGuardVpnService.EXTRA_CONFIG, config)
            )
            tile.state = Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                tile.subtitle = Strings.t("Connecting…")
            }
            tile.updateTile()
            return false
        }

        // No VPN consent yet. A TileService cannot host the consent dialog, so
        // open the app and let it ask — silently logging left the user tapping a
        // tile that visibly did nothing.
        Log.w(LOG_TAG, "VPN permission required; opening the app to ask")
        openApp()
        return true
    }

    /**
     * Collapses the Quick Settings shade after a toggle.
     *
     * `startActivityAndCollapse` is the only supported way to do this, and it
     * insists on a real activity — hence [ShadeCollapseActivity], which finishes
     * immediately and draws nothing.
     *
     * Skipped when the consent path already ran: that path calls [openApp], which
     * collapses the shade itself, and starting a second activity on top would
     * cover the consent dialog.
     */
    private fun collapseShade() {
        val intent = Intent(this, ShadeCollapseActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startActivityAndCollapse(
                    PendingIntent.getActivity(
                        this,
                        1,
                        intent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                )
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (error: Exception) {
            // Never let a cosmetic shade animation break the toggle: some OEM
            // shells restrict activity starts from a tile. The connect/disconnect
            // has already been issued by this point.
            Log.w(LOG_TAG, "Could not collapse the shade: ${error.message}")
        }
    }

    /**
     * Brings the app up so it can ask for VPN consent, and closes the shade.
     *
     * The `Intent` overload of `startActivityAndCollapse` throws on API 34+, and
     * the `PendingIntent` overload does not exist below it, so both are needed.
     */
    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                PendingIntent.getActivity(
                    this,
                    // Distinct from the service notification's content intent
                    // (requestCode 0): shared requestCode + UPDATE_CURRENT made
                    // the two PendingIntents overwrite each other's flags.
                    7,
                    intent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    /**
     * Config for a tile-initiated connect.
     *
     * Honours the chain card: the tile's whole promise is "reconnect the way I
     * last connected", so if Psiphon-over-WARP is armed the tile must raise the
     * chain, not the bare transport underneath it.
     *
     * Tor needs nothing here. Its config is the plain `tor` one either way and the
     * service decides the chain from `TorManager.chainArmed`, so a tile connect
     * picks up Tor-over-WARP automatically.
     */
    private fun configJson(): String {
        val prefs = getSharedPreferences(SETTINGS, MODE_PRIVATE)
        val armed = prefs.getBoolean(CHAIN_ARMED, CHAIN_ARMED_DEFAULT)
        // 3.4.28: language-following first-run default, same rule as the main
        // screen — MASQUE for en/fa. The tile's Protocol enum carries only the
        // five core transports (no Lantern), so zh/ru keep MASQUE here too; the
        // language-specific Lantern default lives on the main screen only.
        val fallback = Protocol.MASQUE
        val picked = prefs.getString(DEFAULT_PROTOCOL, fallback.coreName) ?: fallback.coreName
        // Same rule as the main screen: this marker is Psiphon's, so it only applies
        // when Psiphon is the selected transport.
        return if (armed && picked == Protocol.PSIPHON.coreName) {
            CoreConfig.json(this, MsnGuardVpnService.CHAIN_PROTOCOL_MARKER.lowercase())
        } else {
            CoreConfig.json(this)
        }
    }

    // All the settings-reader helpers that used to live here (defaultScan,
    // obfuscationProfile, manualEndpoint, …) were DEAD CODE — configJson() is
    // the only config surface the tile needs and it reads CoreConfig.json
    // directly. Removed in the v3.2.27 audit; CoreConfig owns every default.

    companion object {
        private const val LOG_TAG = "AetherTile"

        // From MainActivity
        const val SETTINGS = "settings"
        const val DEFAULT_PROTOCOL = "default_protocol"
        /** Mirrors MainActivity.CHAIN_ARMED — same SharedPreferences file. */
        const val CHAIN_ARMED = "chain_armed"

        /**
         * Mirrors MainActivity.CHAIN_ARMED_DEFAULT.
         *
         * Must stay in step with it: the tile's promise is "reconnect the way I last
         * connected", so if the two defaults disagree, a tile-initiated connect on a
         * fresh install raises a different tunnel shape than the button does.
         * Same lesson the Tor side just taught: defaults that differ across
         * processes produce a UI that shows one thing while the service does
         * another. MainActivity arms this key on by default (3.4.69, with the
         * outer ladder led by MASQUE), so the tile does too.
         */
        const val CHAIN_ARMED_DEFAULT = true


        enum class Protocol(
            val enLabel: String,
            val coreName: String,
            val enDescription: String,
        ) {
            // Order mirrors MainActivity.Protocol — WireGuard first. Nothing here is
            // laid out from the order, but the two enums are read as one list by
            // anyone maintaining them, and the tile's default is the first entry's
            // sibling on the main screen.
            WIREGUARD("WireGuard", "wireguard", "WireGuard tunnel"),
            MASQUE("MASQUE", "masque", "HTTP/3 or HTTP/2 tunnel"),
            WARP_IN_WARP("WARP-on-WARP", "gool", "Double-layer tunnel"),
            PSIPHON("Psiphon", "psiphon", "SOCKS5 proxy tunnel"),
            TOR("Tor", "tor", "Onion routing");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class ScanTarget(
            val enLabel: String,
            val coreName: String,
            val enDescription: String,
        ) {
            IPV4("IPv4", "v4", "Scan IPv4 endpoints only"),
            IPV6("IPv6", "v6", "Scan IPv6 endpoints only"),
            BOTH("Both", "both", "Scan IPv4 and IPv6 endpoints");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class ScanMode(
            val enLabel: String,
            val coreName: String,
            val enDescription: String,
        ) {
            TURBO("Turbo", "turbo", "Fastest scan; first verified route wins"),
            BALANCED("Balanced", "balanced", "Default mix of speed and coverage"),
            THOROUGH("Thorough", "thorough", "Deep scan; selects best latency"),
            STEALTH("Stealth", "stealth", "Quiet, patient probing"),
            IRONCLAD("Ironclad", "ironclad", "Strict CONNECT-IP verification before selection");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class EndpointDiscovery(
            val enLabel: String,
            val coreName: String,
            val enDescription: String,
        ) {
            CACHE("Cache & refresh", "cache", "Use verified gateways first, then discover more"),
            FRESH("Fresh scan", "fresh", "Start a new scan every connection");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class MasqueTransport(
            val enLabel: String,
            val coreName: String,
            val enDescription: String,
        ) {
            H3("HTTP/3", "h3", "QUIC; best on healthy UDP networks"),
            H2("HTTP/2", "h2", "TCP; use when UDP or QUIC is blocked");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class ObfuscationProfile(val enLabel: String, val coreName: String, val enDescription: String) {
            OFF("Off", "off", "No traffic-shape padding"),
            LIGHT("Light", "light", "Lower overhead on mild filtering"),
            BALANCED("Balanced", "balanced", "Recommended filtering resistance"),
            AGGRESSIVE("Aggressive", "aggressive", "Highest resistance; slower setup");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }

        enum class TlsCurvePreset(val enLabel: String, val coreName: String, val enDescription: String) {
            DEFAULT("Default", "default", "The engine's own handshake, unchanged"),
            CHROME("Chrome", "chrome", "Chrome TLS curve ordering"),
            FIREFOX("Firefox", "firefox", "X25519 first, no GREASE, one extension order, zlib certificates"),
            SAFARI("Safari", "safari", "X25519 first, no GREASE, no session ticket, brotli certificates"),
            ANDROID("Android", "android", "P-256 first, ALPS on the older codepoint"),
            RANDOM("Random", "random", "One of the modes above, drawn once per connect"),
            SEMI_PYTHON("Semi-Python", "semi-python", "Python suite and group order, no GREASE, no OCSP or SCT, fixed extension order"),
            GO("Go", "go", "Go suite and signature-algorithm order, no GREASE, no session ticket"),
            COMPATIBILITY("Compatibility", "compatibility", "P-256 and X25519 only");

            val label: String get() = Strings.t(enLabel)
            val description: String get() = Strings.t(enDescription)
        }
    }
}
