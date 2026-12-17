package com.msnguard.vpn

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import org.json.JSONObject
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.animation.Animator
import android.animation.AnimatorListenerAdapter
import android.animation.ObjectAnimator
import android.graphics.Color
import android.graphics.Paint
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.widget.ImageView.ScaleType
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings as AndroidSettings
import android.text.InputType
import android.text.TextUtils
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowInsetsController
import android.view.WindowManager
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.view.animation.DecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.EditText
import android.widget.CheckBox
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import android.graphics.Typeface
import androidx.core.content.res.ResourcesCompat
import android.widget.LinearLayout.LayoutParams
import androidx.core.content.FileProvider
import java.io.File
import java.util.Locale
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import kotlin.math.min
import kotlin.math.roundToInt
import com.msnguard.vpn.profiled
import com.msnguard.vpn.foxy.RELAYER_AUTOMATIC
import com.msnguard.vpn.foxy.RELAYER_CUSTOM
import com.msnguard.vpn.foxy.RELAYER_DIRECT

class MainActivity : Activity() {
    private lateinit var orbitDial: OrbitDialView
    private lateinit var connectionTitle: TextView
    private lateinit var connectionDetail: TextView
    private lateinit var chipLatency: TextView
    private lateinit var chipProtocol: TextView
    private lateinit var tileDown: MetricTile
    private lateinit var tileUp: MetricTile
    private lateinit var tileSpeed: MetricTile
    private lateinit var exitNodeCard: ExitNodeCard
    private lateinit var chainCard: ChainModeCard

    /**
     * The MASQUE twin of [chainCard], in the same slot: masque-over-masque
     * chains a second MASQUE hop inside the first, exactly as the chain card
     * wraps Psiphon/Tor in WARP. Only ever visible with MASQUE selected.
     */
    private lateinit var mimCard: MimCard
    /**
     * The WoW twin of [chainCard]/[mimCard], in the same slot. Only ever
     * visible with WoW (WARP-on-WARP) selected.
     */
    private lateinit var goolCard: WowModeCard
    private lateinit var wgOverMasqueCard: GoolCard
    /**
     * The SHARD twin of [chainCard], in the same slot.
     *
     * Only one of the two is ever applicable — the chain wraps Psiphon/Tor, this
     * splits SHARD — so they share the row and the layout never grows.
     */
    private lateinit var smartSplitCard: SmartSplitCard
    /**
     * Whether the transport controls accept input, i.e. no tunnel is up.
     *
     * Mirrored here because [renderChainCard] needs it alongside the selected
     * protocol, and reading it back off the rail's `isEnabled` would couple the two
     * controls for no reason.
     */
    private var modeControlsEnabled = true
    private lateinit var transportRail: TransportRail

    /** Measured once from the rail's own row count; see where it is assigned. */
    private var transportRailHeight = 0
    /**
     * Height the transport slot gained over its old dp(56), in px.
     *
     * [fitConsoleToViewport] keeps the fa/zh dial at [LOCALIZED_DIAL_FLOOR] against
     * text-driven overflow; this much is a deliberate layout choice (the slot
     * matching the IP card) and is allowed on top of that floor, down to
     * [OrbitDialView.MIN_SIZE_SCALE] and no further.
     */
    private var slotExtraHeight = 0
    /**
     * The rail's transport list — every protocol EXCEPT MasterDNS, which is
     * reachable only from the DNS page (3.4.31). Held as a field because the
     * rail's index space is this list's index space, and every later
     * `transportRail.select(...)` call must resolve against the same list.
     */
    private lateinit var railProtocols: List<Protocol>
    private lateinit var footerWave: OrbitFooterWave
    private lateinit var statusLed: View
    private lateinit var mainRoot: FrameLayout
    private lateinit var pageHost: FrameLayout
    private lateinit var appUpdater: AppUpdater
    private var predictiveBackCallback: Any? = null
    private var selectedProtocol = Protocol.MASQUE
    // v1.8.7: English keeps the exact v1.8.5 layout; fa/zh get tighter text
    // blocks and a dial no smaller than the English one. See fitConsoleToViewport.
    private val localizedTypography: Boolean get() = AppLanguage.current() != "en"
    // Consecutive handshook-but-empty WireGuard sessions on this device.
    // Core cached this peer (lastconn) so every retry handshakes the same
    // edge and the UI's own gate keeps tearing it down — from the user's
    // side it loops forever on Verifying. After N fails, evict the cached
    // peer so the next retry actually scans.
    private var consecutiveFakeWireguard = 0
    // 3.4.13: consecutive dead-on-arrival Lantern sessions (watchdog drops
    // the tunnel right after connect); bounds the auto-reconnect loop.
    private var consecutiveFakeLantern = 0
    // 3.4.21: mid-session engine-death recoveries started by the liveness
    // sensor (LanternEngine.onEngineHealthVerdict). Bounds its own loop the
    // same way consecutiveFakeLantern bounds the dead-on-arrival one.
    private var consecutiveEngineDeaths = 0
    @Volatile private var engineRecoveryInFlight = false
    private var pendingConfig: String? = null
    /**
     * The backup JSON built before the file picker opened.
     *
     * Held here because `ACTION_CREATE_DOCUMENT` returns asynchronously and the
     * snapshot must be the one the user saw when they tapped, not whatever the
     * preferences hold when the picker finally comes back.
     */
    private var pendingBackupJson: String? = null
    private var settingsBackupRow: OrbitSettingsRow? = null
    private var profileRow: OrbitSettingsRow? = null
    private var batteryRow: LinearLayout? = null
    private var manualEndpointRow: OrbitSettingsRow? = null
    private var innerEndpointRow: OrbitSettingsRow? = null
    private var gatewayCacheRow: OrbitSettingsRow? = null
    private var dnsRow: OrbitSettingsRow? = null
    private var visualState = OrbitDialView.State.DISCONNECTED
    private var receiverRegistered = false
    private var autoPingRunning = false
    /**
     * Whether the UI is in the foreground.
     *
     * Everything periodic on this screen — the session timer, the status poll,
     * the auto-ping — exists to keep *visible* widgets truthful. While the app
     * is backgrounded or the screen is off there is nothing to keep truthful,
     * and on a phone that periodic work is the expensive part: each auto-ping is
     * an HTTP request that pulls the radio out of its low-power state, and each
     * timer tick denies the CPU a long idle window.
     *
     * The tunnel itself is unaffected. It lives in the service and the Rust
     * core, which keep their own health checks running; this flag only gates
     * work whose entire purpose is repainting a screen nobody is looking at.
     */
    private var uiForeground = false
    /** elapsedRealtime at the moment the tunnel came up; 0 when down. */
    private var sessionStartedAt = 0L
    private val sessionHandler = Handler(Looper.getMainLooper())
    private val sessionTicker = object : Runnable {
        override fun run() {
            // Backgrounded means the timer text is not on screen, so ticking it
            // every second is work with no observer. The elapsed time is derived
            // from `sessionStartedAt` on the next resume, so nothing drifts.
            if (sessionStartedAt == 0L || !uiForeground) return
            orbitDial.timerText = formatUptime(android.os.SystemClock.elapsedRealtime() - sessionStartedAt)
            sessionHandler.postDelayed(this, 1_000L)
        }
    }
    private val autoPingHandler = Handler(Looper.getMainLooper())
    private val autoPingRunnable = object : Runnable {
        override fun run() {
            // The foreground check is what makes this cheap: a real HTTP request
            // every 15s wakes the radio briefly, and in the background nothing
            // consumes the result. Liveness is not lost — the core's own health
            // check (every 3s, 10s staleness limit) drops a dead tunnel
            // regardless of whether this screen is up. 3.4.10 battery report:
            // 5s woke the radio for no observable benefit.
            if (isTunnelActive() && autoPingRunning && uiForeground) {
                pingConnection()
                autoPingHandler.postDelayed(this, 15000L)
            }
        }
    }
    /**
     * The DNS console page (header MAIN/DNS pill, second face). Built lazily on
     * the first switch to DNS and kept mounted while the app lives; the main
     * screen stays mounted underneath so the shared header never flickers.
     * Never closed — the pill toggles [View.GONE] instead, so a tab switch back
     * and forth costs nothing and the remembered scroll position survives.
     */
    private var masterDnsPage: View? = null

    /**
     * The header pill's segments. Held as fields so a language or palette
     * change can repaint both labels without rebuilding the header, and so
     * the selected/unselected state can be flipped in place.
     */
    private var mainTabLabel: android.widget.TextView? = null
    private var dnsTabLabel: android.widget.TextView? = null
    private var mainTabSegment: View? = null
    private var dnsTabSegment: View? = null

    private var showingSettings = false
    /**
     * Settings rows that outlive the builder that created them.
     *
     * The settings page is built imperatively and then navigated away from — to the
     * mode screen, to a choice sheet — so any row whose value can change while the
     * page is still alive has to be reachable afterwards. Nulled in
     * [closeSettingsScreen] so a destroyed view is never repainted.
     */
    private var connectionModeRow: OrbitSettingsRow? = null
    private var psiphonChainRow: OrbitToggleRow? = null
    private var chainOuterRow: OrbitSettingsRow? = null
    private var torChainOuterRow: OrbitSettingsRow? = null
    private var egressRegionRow: OrbitSettingsRow? = null
    private var tunEngineRow: OrbitSettingsRow? = null
    private var psiphonModeRow: OrbitSettingsRow? = null
    private var cdnEdgeIpsRow: OrbitSettingsRow? = null
    /** Lantern settings rows: server picker, like the Psiphon ones. */
    private var lanternServerRow: OrbitSettingsRow? = null
    private var lanternDnsRow: OrbitSettingsRow? = null
    private var lanternPoolRow: OrbitSettingsRow? = null
    private var cdnSniRow: OrbitSettingsRow? = null

    /** LAN-sharing switch; its subtitle carries the live proxy address. */
    private var lanSharingRow: OrbitToggleRow? = null

    /** Settings row showing the Tor connection mode; repainted after a pick. */
    private var torModeRowRef: OrbitSettingsRow? = null

    /** Tor's own over-WARP switch, in the TOR section. */
    private var torChainRowRef: OrbitToggleRow? = null

    /** Settings row showing the preferred Tor exit country. */
    private var torRegionRowRef: OrbitSettingsRow? = null

    /** Settings row opening the manual bridge editor; shows a count and kinds. */
    private var torBridgeRowRef: OrbitSettingsRow? = null

    /** The Tunnel type picker (VPN vs SOCKS proxy) in the CONNECTION section. */
    private var tunnelTypeRow: OrbitSettingsRow? = null

    /**
     * The proxy-port row: greyed while the tunnel type is VPN, live in SOCKS mode.
     *
     * Held as a field because the type picker has to enable it in place — the user
     * chooses SOCKS and the port box under it must light up immediately, which is
     * the whole interaction the request describes.
     */
    private var proxyPortRow: OrbitSettingsRow? = null

    private var showingLogs = false
    /** Native core log position hidden by Clear on the Logs screen only. */
    private var logCoreBaseline = ""
    private var showingScanner = false
    private var showingMode = false
    private var settingsPage: View? = null
    private var tunnelControlsPage: View? = null
    private var logsPage: View? = null
    private var scannerPage: View? = null
    private var modePage: View? = null
    private var splitTunnelPage: View? = null
    private var splitTunnelAppsPage: View? = null
    private var splitTunnelSummaryButton: OrbitSettingsRow? = null
    /** Repainted when the verbosity sheet picks a new level. */
    private var logVerbosityRow: OrbitSettingsRow? = null

    /**
     * The endpoint-scanner row, kept so it can be greyed per transport.
     *
     * Only MASQUE and WireGuard have endpoints to scan. Psiphon, Tor and SHARD each
     * find their own paths, so on those the row would open a screen whose every
     * setting is ignored.
     */
    private var scannerRow: OrbitSettingsRow? = null

    /** SHARD's node-list row; its subtitle carries the pool count and staleness. */
    private var shardPoolRow: OrbitSettingsRow? = null

    /**
     * The settings mirror of the home-screen Smart Split card.
     *
     * Nullable and re-read on every settings build, like [psiphonChainRow]: the
     * settings page is constructed on demand and thrown away, so a strong reference
     * held across pages would repaint a detached view.
     */
    private var smartSplitRow: OrbitToggleRow? = null

    /**
     * The SHARD section's other rows, gated on SHARD being the selected transport.
     *
     * Psiphon and Tor grey their rows the same way — nothing under them can take
     * effect while a different transport is active — and SHARD's rows are the same
     * shape of nothing: the node list, the custom IP, Smart Split and its
     * re-measure all feed a config that is not built when SHARD is not selected.
     * Kept as fields so [refreshShardRows] can grey them from the mode picker,
     * exactly as [refreshPsiphonRows] does for its three.
     */
    private var shardCustomIpRow: LinearLayout? = null
    private var shardReMeasureRow: OrbitSettingsRow? = null
    private var splitTunnelDraftMode: SplitTunnelSettings.Mode? = null
    private var splitTunnelDraftPackages: MutableSet<String>? = null
    private var trafficMonitorPage: View? = null
    private var dnsPage: View? = null
    private var donatePage: View? = null
    private var coffeePage: View? = null
    private var mtuPage: View? = null
    private var warpSettingPage: View? = null
    private var mtuScanning: Boolean = false
    private var mtuScanResult: MtuProbe.Result? = null
    private var trafficSpeedValue: TextView? = null
    private var trafficSessionValue: TextView? = null
    private var trafficTx = 0L
    private var trafficRx = 0L
    private var trafficSpeedTx = 0L
    private var trafficSpeedRx = 0L
    @Volatile private var cachedUserApps: List<ApplicationInfo>? = null
    private var latencyRequest = 0
    @Volatile private var pingInFlight = false
    /**
     * Connection verification. STATUS_CONNECTED from the service only means
     * "the transport handshake finished" — on MCI/Hamrah-e-Aval a WireGuard
     * handshake can complete while no payload ever crosses, which is how the UI
     * ended up showing Connected with byte-level counters and no reachable
     * sites. Nothing calls itself Connected until [verifyDataPlane] has pulled a
     * real HTTP response through the tunnel.
     */
    private var verifyRequest = 0
    @Volatile private var verifyInFlight = false

    /**
     * 3.4.71: repaints the live resolver-scan numbers while a DNS connect is
     * still scanning — the DNS bar's row and the MAIN detail line, four times a
     * second at most, the same limit the editor's scan runs under. Off unless a
     * DNS connect is in flight.
     */
    private val dnsScanHandler = android.os.Handler(android.os.Looper.getMainLooper())
    @Volatile private var dnsScanTickerOn = false
    /**
     * 3.4.86: the line [showConnected] wrote, kept so the proxy-mode scan can
     * hand it back when the engine's scan settles. Nothing else writes the
     * detail line while a session is connected, so this is the only owner.
     */
    private var connectedDetailText: String? = null
    private val dnsScanRunnable = object : Runnable {
        override fun run() {
            if (!dnsScanTickerOn || isFinishing || isDestroyed) return
            // 3.4.85 took the Verifying gate out of a proxy-mode DNS connect, and
            // that gate was where this ticker started — so the scan numbers the
            // engine keeps printing never reached either surface. The engine
            // scans AFTER the session is proven here (the service waits for the
            // s0 listener, not for the scan), so the numbers ride the connected
            // line until the scan settles, then the line goes back to its own
            // text. VPN mode keeps the window it always had: while Connecting.
            val proxyScan = TunnelStatus.isProxyMode && isDnsSession() &&
                visualState == OrbitDialView.State.CONNECTED
            if (proxyScan) {
                if (dnsScanFinished()) {
                    connectedDetailText?.let { connectionDetail.text = it }
                    stopDnsScanTicker()
                    renderMasterDnsBar()
                    return
                }
                dnsScanLabelLine()?.let {
                    connectionDetail.text = it
                    renderMasterDnsBar()
                }
                dnsScanHandler.postDelayed(this, DNS_SCAN_REFRESH_MS)
                return
            }
            if (visualState != OrbitDialView.State.CONNECTING) {
                stopDnsScanTicker()
                return
            }
            val line = dnsScanLabelLine()
            if (line != null) {
                connectionDetail.text = line
                renderMasterDnsBar()
            }
            dnsScanHandler.postDelayed(this, DNS_SCAN_REFRESH_MS)
        }
    }
    /** Consecutive failed health checks while nominally connected. */
    private var pingFailureStreak = 0
    /**
     * [trafficRx] as it stood when the last health check was judged.
     *
     * The delta against the current value is what separates "this tunnel is
     * dead" from "this tunnel is busy". Measured on this project's own server
     * through a real three-hop circuit: with 32 concurrent bulk streams on one
     * tor instance (40.8 MB in 30s, 1375 KB/s), probe RTT went from a 351 ms
     * median to a 687 ms median with a 4567 ms worst case, and the tail kept
     * growing the longer the load ran — 336, 1036, 844, 1531, 4567 ms. Zero
     * streams were refused, so nothing was broken; the queue was simply full.
     *
     * That is the regime a speed test puts the phone in, and with a 12 s
     * per-probe timeout and a three-strike budget it is close enough to the
     * teardown threshold to cross it. Tearing a tunnel down there would kill a
     * session that is moving a megabyte a second.
     */
    private var rxAtLastProbe = 0L

    /**
     * Set when we tore a tunnel down ourselves because it never passed traffic.
     * The teardown makes the service broadcast DISCONNECTED, which would repaint
     * the screen as a plain "Not connected" and hide the real reason — this flag
     * makes the receiver keep the failure message on screen.
     */
    private var suppressNextDisconnectedPaint = false
    @Volatile private var ipRequest = 0
    @Volatile private var exitLookupAllowed = true
    @Volatile private var ipRefreshInFlight = false
    @Volatile private var ipRefreshPending = false
    /**
     * Retry bookkeeping for the window right after a teardown.
     *
     * A disconnect does not restore the carrier link immediately — on the
     * tun2socks paths (SHARD, Psiphon VPN, Tor) the native thread unwinds and the
     * TUN is closed after it, and Android only re-plumbs the default network when
     * that interface is gone. The three fast attempts inside [refreshPublicIp] all
     * fall inside that window, so the card used to settle on "IP unavailable" and
     * stay there until the user tapped it. These retries are spaced for the
     * interface teardown rather than for a flaky endpoint.
     */
    private var ipRetryAttempt = 0
    private val ipRetryHandler = Handler(Looper.getMainLooper())
    private val ipRetryRunnable = Runnable { refreshPublicIp(resetRetry = false) }
    /**
     * Exit address as measured by the core from inside the tunnel, and its
     * country. Empty until the core reports one.
     *
     * This is the trustworthy number. [fetchPublicIp] runs in our own process,
     * which `applySplitTunneling()` deliberately keeps off the TUN via
     * `addDisallowedApplication(packageName)`, so its HTTP request exits over the
     * carrier and returns the carrier's address — Iran — while the tunnel really
     * exits elsewhere. Once this is set, the HTTP result is ignored.
     */
    private var coreExitIp = ""
    private var coreExitCountry = ""
    /** Generation counter for country lookups, so a stale one cannot repaint. */
    @Volatile private var countryRequest = 0
    /**
     * The address the in-flight country lookup is about.
     *
     * Not the same thing as [coreExitIp]: in Tor and Psiphon mode the address
     * comes from an HTTP fetch through the local SOCKS port, so [coreExitIp] is
     * blank and could not be used to decide whether a late answer is still
     * relevant.
     */
    private var countryLookupIp = ""
    private val statusHandler = Handler(Looper.getMainLooper())
    private var refreshWarpIdentityCards: (() -> Unit)? = null
    private val statusPoll = object : Runnable {
        override fun run() {
            if (!uiForeground) return
            renderStatus()
            if (warpSettingPage != null) refreshWarpIdentityCards?.invoke()
            statusHandler.postDelayed(this, STATUS_POLL_MS)
        }
    }
    private lateinit var palette: AppAppearance.Palette
    private val CANVAS get() = palette.canvas
    // Accents split in two on a light palette: the vivid value paints shapes,
    // the *_TEXT value paints letters. See AppAppearance.Palette.
    private val PRIMARY_TEXT get() = palette.primaryText
    private val AMBER_TEXT get() = palette.amberText
    private val ERROR_TEXT get() = palette.error
    private val SURFACE get() = palette.surface
    private val SURFACE_VARIANT get() = palette.surfaceVariant
    private val INK get() = palette.ink
    private val MUTED get() = palette.muted
    private val DIVIDER get() = palette.divider
    private val primary get() = palette.primary
    private val primaryContainer get() = palette.primaryContainer
    private val selectedSurface get() = palette.selectedSurface
    private val connected get() = palette.connected
    private val connectedContainer get() = palette.connectedContainer
    private val motionInterpolator = PathInterpolator(0.2f, 0f, 0f, 1f)

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            // The core measured the exit address from inside the tunnel. It wins
            // over anything fetchPublicIp() could produce, so handle it first and
            // return: in native TUN mode our own HTTP request bypasses the tunnel.
            intent.getStringExtra(MsnGuardVpnService.EXTRA_EXIT_IP)?.let { ip ->
                if (ip.isNotBlank()) {
                    // Same address again (a re-report, or the activity was
                    // recreated) keeps the country already known. Only a
                    // different address invalidates it.
                    if (ip != coreExitIp) coreExitCountry = ""
                    coreExitIp = ip
                    // The core reports an exit only after the tunnel is stable.
                    // Do not start country work while the dial is still connecting.
                    if (!exitLookupAllowed) return
                    // An in-flight HTTP lookup must not overwrite this with the
                    // carrier's address when it finishes late.
                    ipRequest++
                    exitNodeCard.render(ip, null, isTunnelActive())
                    if (isTunnelActive()) updateNotificationHealth(ip = ip)
                    // The country is a property of the address, not of the link the
                    // question travels over, so it can be asked over the carrier.
                    resolveExitCountry(ip)
                }
                return
            }
            if (intent.hasExtra(MsnGuardVpnService.EXTRA_TRAFFIC_TX)) {
                trafficTx = intent.getLongExtra(MsnGuardVpnService.EXTRA_TRAFFIC_TX, 0)
                trafficRx = intent.getLongExtra(MsnGuardVpnService.EXTRA_TRAFFIC_RX, 0)
                trafficSpeedTx = intent.getLongExtra(MsnGuardVpnService.EXTRA_TRAFFIC_SPEED_TX, 0)
                trafficSpeedRx = intent.getLongExtra(MsnGuardVpnService.EXTRA_TRAFFIC_SPEED_RX, 0)
                renderTrafficMonitor()
                renderHomeMetrics()
                // 3.4.82 (work 2): the pool cards follow the same tick, so a
                // change the engine prints is on screen within a second.
                refreshMasterDnsResolverCards()
                return
            }
            when (intent.getStringExtra(MsnGuardVpnService.EXTRA_STATUS)) {
                MsnGuardVpnService.STATUS_CONNECTING -> {
                    showConnecting(
                        intent.getStringExtra(MsnGuardVpnService.EXTRA_DETAIL),
                        intent.getIntExtra(MsnGuardVpnService.EXTRA_PROGRESS, -1),
                        intent.getIntExtra(MsnGuardVpnService.EXTRA_STEPS, 0),
                    )
                    // 3.4.87: a proxy-mode DNS connect now waits for healthy
                    // resolvers before it reports Connected, and this ticker is
                    // the only thing painting that wait. Started here as well as
                    // in showConnected, so the numbers are live from the first
                    // scan line the service forwards.
                    if (TunnelStatus.isProxyMode && isDnsSession()) startDnsScanTicker()
                }
                MsnGuardVpnService.STATUS_STARTING -> showStarting()
                MsnGuardVpnService.STATUS_SCANNING -> showScanning()
                // NOT showConnected(). The service's CONNECTED only means the
                // transport handshake finished; it is not proof that payload
                // crosses. beginVerification() proves it before the UI claims it.
                MsnGuardVpnService.STATUS_CONNECTED -> beginVerification()
                MsnGuardVpnService.STATUS_FAILED ->
                    showFailure(intent.getStringExtra(MsnGuardVpnService.EXTRA_DETAIL))
                MsnGuardVpnService.STATUS_DISCONNECTED -> {
                    // Our own verification teardown produces this broadcast. Keep
                    // the "no traffic passes" message instead of overwriting it
                    // with a generic "Not connected".
                    if (suppressNextDisconnectedPaint) {
                        suppressNextDisconnectedPaint = false
                        setModeEnabled(true)
                    } else {
                        showDisconnected()
                    }
                    val pendingSettings = settingsLinkSwitchId
                    val pendingGeneration = settingsLinkSwitchGeneration
                    pendingSettingsSession = null
                    if (pendingSettings != null) {
                        window.decorView.post {
                            if (!isFinishing && !isDestroyed &&
                                settingsLinkSwitchId == pendingSettings &&
                                settingsLinkSwitchGeneration == pendingGeneration &&
                                selectedSettingsLink()?.id == pendingSettings) {
                                settingsLinkSwitchId = null
                                onSettingsLinkDialTapped()
                            }
                        }
                    }
                    // Second half of a transport swap started on the DNS bar.
                    // The service tears the old transport down before it
                    // broadcasts, so the ordinary connect path is clear here.
                    if (masterDnsSwitchPending) {
                        masterDnsSwitchPending = false
                        masterDnsSwitchSeq++
                        // This fires on whatever DISCONNECTED arrives next, which
                        // may be much later than the swap and after the user has
                        // changed things. Re-check the two facts the swap relied
                        // on; if either moved, drop it instead of connecting.
                        val stillSelected = !(preferences()
                            .getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "") ?: "").isBlank()
                        val stillDns = selectedProtocol == Protocol.MASTERDNS
                        if (stillSelected && stillDns) {
                            window.decorView.post {
                                if (!isFinishing && !isDestroyed) toggleTunnel()
                            }
                        } else {
                            renderMasterDnsBar()
                        }
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // No DynamicColors. The two Orbit palettes are fixed, and letting the OS
        // inject Material You colours repainted theme-derived surfaces (ripple
        // tints, dialog backgrounds) in the phone's wallpaper hues, which is
        // exactly the multi-palette behaviour that was removed with the old theme
        // picker. A user-chosen dark/light switch is not that: it selects one of
        // two designed palettes, and nothing is derived from the wallpaper.
        //
        // setTheme() BEFORE super.onCreate(): the framework resolves the window's
        // background, decor and system-bar attributes while the window is being
        // attached inside super.onCreate(). Called after, the light theme would
        // apply to dialogs but the window itself would stay dark.
        if (!AppAppearance.isNight(this)) setTheme(R.style.Theme_MsnGuard_Light)
        super.onCreate(savedInstanceState)
        // First thing after super: the service reads the language preference on
        // its own status sends, and t() needs a context to resolve "system".
        // The application context outlives this activity, so a mid-session
        // recreate() never orphans it.
        AppLanguage.appContext = applicationContext
        // Fresh UI-only process (no service, no prior sign-in): FoxySettings /
        // FoxyRemoteConfig defaults must be live before ANY Foxy request this
        // screen makes (quota fetch, sign-in bootstrap), or defaultRelayerConfig
        // silently falls back to AUTOMATIC and drops the user's CUSTOM relayer
        // (v3.2.27 audit). Idempotent — the service calls it too.
        com.msnguard.vpn.foxy.FoxyRemoteConfig.init(applicationContext)
        palette = AppAppearance.load(this)
        // Profiles: prefix any settings key written before this feature existed,
        // so an upgrade keeps every value the user set. Idempotent — a second
        // run finds nothing bare and returns 0.
        Profiles.migrateIfNeeded(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // A registered OnBackInvokedCallback ALWAYS consumes the gesture — its
            // `onBackInvoked()` returns Unit, so unlike `onBackPressed()` there is
            // no "return false and let the system handle it". The old code passed
            // `handleBack()` in and discarded its result, so wherever this callback
            // is the live back path, the app could not be exited with Back at all:
            // with no page open, handleBack() returned false and nothing happened.
            //
            // Why only SOME phones (the field report): whether this callback or
            // onBackPressed() receives Back depends on the OS version, because this
            // app targets SDK 36 and does not set
            // `android:enableOnBackInvokedCallback`.
            //   - Android 13/14: the flag defaults to false, the callback is
            //     ignored, Back goes to onBackPressed() -> exits correctly.
            //   - Android 15+: predictive back is on by default for targetSdk 35+,
            //     the callback becomes authoritative, onBackPressed() is no longer
            //     called -> Back did nothing on the home screen.
            //
            // finish() is what super.onBackPressed() does for a root launcher
            // activity, so both paths now behave identically.
            OnBackInvokedCallback {
                if (!com.msnguard.vpn.foxy.FoxyBrowserLogin.handleBack() && !handleBack()) finish()
            }.also { callback ->
                predictiveBackCallback = callback
                onBackInvokedDispatcher.registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    callback,
                )
            }
        }
        requestNotificationPermission()
        // Version stamped in, so an update drops the previous build's mirror: its
        // lines were coded by that build's rules, and a mixed log is a leak.
        // Read from PackageManager rather than BuildConfig, which this module does
        // not generate — same pattern as ShardManager's geo-asset stamp.
        ConnectionLog.bind(
            File(filesDir, "connection.log"),
            runCatching {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0).versionCode.toString()
            }.getOrDefault(""),
        )

        appUpdater = AppUpdater(this)
        // 3.4.15 EXIT-STOP: the SHARD-list JobScheduler job is GONE. The
        // user's standing rule (2026-11-24): once the user disconnects and
        // leaves the app, the app must draw ZERO battery — no background
        // wake-ups of any kind. A periodic job that wakes the process every
        // 6 hours while the app is closed violated it by design. The
        // foreground refreshIfDue calls below already keep every list fresh
        // each time the app opens: they return without I/O when the cache
        // is young, and their min-interval/single-flight flags prevent any
        // double fetch. What stays here instead is a CANCEL: any device
        // upgrading from an older build still carries the old registration
        // in its JobScheduler table (manifest-declared services are how it
        // re-registers), and one pending job could still fire once after
        // "uninstall-grade" silence. Cancelling the id here, on every
        // launch, retires those stale registrations for good.
        ShardRefreshJob.cancel(this)
        // And one opportunistic refresh now. The job's window is up to six hours
        // wide; someone who installs the app and taps SHARD immediately should not
        // have to wait for it. Returns without I/O if the list is already fresh.
        ShardSubscription.refreshIfDue(this)
        // Same trigger for the edge and geo-blocked lists. Separate file, separate
        // ETag, same 6-hour floor — see [RemotePolicy]. Cheap enough to sit next to
        // the subscription fetch: a 304 is a few hundred bytes.
        RemotePolicy.refreshIfDue(this)
        // And the Smart Split fragment profiles, on the same triggers and the
        // same floor — see [SmartSplitSub]. Same shape: a 304 costs nothing.
        SmartSplitSub.refreshIfDue(this)

        // Orbit console. Every control below is built in onCreate so a single
        // pass wires the whole screen; no XML layouts exist in this app.
        orbitDial = OrbitDialView(this, palette).apply {
            setOnClickListener { onMainDialTapped() }
        }
        connectionTitle = label(
            textSize = if (localizedTypography) 25f else 21f,
            color = INK,
            style = TypefaceStyle.MEDIUM,
        ).apply {
            gravity = Gravity.CENTER
            val localizedTypography = this@MainActivity.localizedTypography
            if (localizedTypography) {
                typeface = Typefaces.extraBold(this@MainActivity)
                // Vertical padding 0: the font's own line box already carries
                // generous headroom (see Typefaces.lineHeightMult), and every
                // dp of padding here was dp the console took away from the dial.
                setPadding(dp(10), 0, dp(10), 0)
            }
            // One line, always. Every headline this view shows is short ("Connecting",
            // "Connection degraded"), and a wrap would change the
            // console's height — see connectionDetail below for why that is the
            // expensive kind of change.
            maxLines = 1
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        connectionDetail = label(textSize = 13.5f, color = MUTED).apply {
            gravity = Gravity.CENTER
            // TWO LINES, ALWAYS — this is a layout fix, not a typographic choice.
            //
            // The status line changes text on every broadcast of a connect, and its
            // messages straddle the wrap point: "Starting WireGuard tunnel" is one
            // line, "Tunnel handshake succeeded but no traffic passes — try another
            // protocol" is two. Each change of line COUNT changed the console's
            // measured height, and [fitConsoleToViewport] answers a height change by
            // rescaling the dial — which relayouts the whole column, which is the
            // "screen goes and comes back" the user sees under the OVER WARP card.
            //
            // Fixed at two lines the height is constant, the fit pass settles once,
            // and nothing below the dial moves for the rest of the session. Ellipsis
            // rather than three lines because two is enough for every message the app
            // produces (the longest is 71 characters).
            minLines = 2
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        chipLatency = label(Strings.t("Latency —"), 12f, MUTED, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER
            contentDescription = "سنجش پینگ اتصال"
            isClickable = true
            isFocusable = true
            setOnClickListener { pingConnection() }
        }
        chipProtocol = label(transportLabel().uppercase(), 12f, MUTED, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER
            letterSpacing = spacing(0.08f)
        }
        selectedProtocol = savedProtocol()
        chipProtocol.text = transportLabel().uppercase()
        // One accent per tile, as in the approved mock: download mint, upload
        // violet, speed amber. They were all `primary` before, which is why every
        // sparkline looked identical.
        tileDown = MetricTile(
            this, palette, Strings.t("↓ DOWN"),
            palette.mint, Sculpt.lighten(palette.mint, 0.30f), palette.mintText,
        ) { openTrafficMonitorScreen() }
        tileUp = MetricTile(
            this, palette, Strings.t("↑ UP"),
            palette.violet, Sculpt.lighten(palette.violet, 0.30f), palette.violetText,
        ) { openTrafficMonitorScreen() }
        tileSpeed = MetricTile(
            this, palette, Strings.t("SPEED"),
            palette.amber, Sculpt.lighten(palette.amber, 0.30f), palette.amberText,
        ) { openTrafficMonitorScreen() }
        exitNodeCard = ExitNodeCard(this, palette) { refreshPublicIp() }
        chainCard = ChainModeCard(this, palette) { armed -> setChainArmed(armed) }
        mimCard = MimCard(this, palette) { mode -> setMasqueMode(mode) }
        goolCard = WowModeCard(this, palette, ::setWowMode)
        // WireGuard keeps its two-state carrier card and independent preference.
        wgOverMasqueCard = GoolCard(
            this, palette,
            onToggle = { armed -> setWgOverArmed(armed) },
            title = Strings.t("WIREGUARD OVER MASQUE"),
            onText = Strings.t("foreign exit — the identity registers through the tunnel"),
            offText = Strings.t("plain wireguard, a local exit"),
            name = "WireGuard over Masque",
        )
        smartSplitCard = SmartSplitCard(this, palette) { on -> setSmartSplitEnabled(on) }
        // v3.2.26: perRow=4 — the eight transports sit in two rows of four:
        // WireGuard · MASQUE · WoW · Lantern / Psiphon · Tor · Foxy · SHARD.
        // The 7-label fallback keeps its own 3+4 special case inside TransportRail.
        // 3.4.31: MASTERDNS is deliberately NOT on the rail — a ninth label
        // would force a third row and [fitConsoleToViewport] would pay for it
        // by shrinking the dial, which is the one layout change this feature
        // is forbidden to make. It is selected from the DNS page instead.
        railProtocols = Protocol.entries.filter { it != Protocol.MASTERDNS }
        transportRail = TransportRail(this, palette, railProtocols.map { railLabel(it) }, perRow = 4) { index ->
            preferences().edit().remove(SETTINGS_LINK_SELECTED).apply()
            settingsLinkSwitchId = null
            settingsLinkSwitchGeneration++
            rebuildMasterDnsCards()
            updateConnectionMode(railProtocols[index])
            renderMasterDnsBar()
        }
        // Height follows the grid rather than being a constant: the rail decides how
        // many rows six transports need, and a hardcoded dp(46) would squash them.
        // v1.8.7: fa/zh cells are 34dp — the localized fonts' line boxes are taller
        // than Latin at the same sp, so the same 38dp reads looser; 34 + the tighter
        // lineHeightMult reclaims two rows' worth of height for the dial. English
        // keeps the v1.8.5 38dp exactly.
        transportRailHeight = dp(8) + transportRail.rowCount *
            (if (localizedTypography) dp(34) else dp(38))
        transportRail.select(railProtocols.indexOf(selectedProtocol), animate = false)
        renderChainCard()
        // The dead space under the action bar looked like a rendering bug. It is
        // now a thin signal trace that idles flat and grey, and ripples in the
        // connected accent once traffic is flowing. One 48-point path repainted at
        // 20fps only while connected — no bitmaps, no extra APK weight.
        footerWave = OrbitFooterWave(this, palette, Strings.t("SECURED BY MSN-GUARD"))
        statusLed = View(this).apply {
            background = Sculpt.sculptedBackground(
                resources.displayMetrics.density,
                Sculpt.withAlpha(MUTED, 0.5f),
                999,
            )
        }

        mainRoot = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            // Mirror the UI language: Persian lays out right-to-left, the
            // Latin/Chinese consoles left-to-right. Views inherit this once.
            layoutDirection = when (AppLanguage.current()) {
                "fa" -> android.view.View.LAYOUT_DIRECTION_RTL
                else -> android.view.View.LAYOUT_DIRECTION_LTR
            }
        }
        val header = createHeader()
        val console = createConnectionConsole()
        // The console can still scroll, but it is meant not to need it: the dial
        // shrinks first (see [fitConsoleToViewport]) and scrolling is only the
        // last resort on a screen too short even for the smallest dial. Clipping
        // the connect button would be the single worst failure this screen could
        // have, so the ScrollView stays as the safety net.
        val consoleScroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            // Deliberately NOT isFillViewport: see [fitConsoleToViewport], which
            // needs the console's real measured height to know how much room is
            // free.
            // The dial paints its halo and pulse rings outside its own bounds, so
            // every ancestor in the chain has to stop clipping — one clipping
            // parent anywhere above the view is enough to cut the glow off.
            clipChildren = false
            clipToPadding = false
            addView(console, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
        }
        mainRoot.clipChildren = false
        mainRoot.addView(consoleScroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply { topMargin = dp(52) })
        fitConsoleToViewport(consoleScroll, console)
        mainRoot.addView(header, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            // 3.4.25 (audit §6.2): start/end margins — physical left/right do
            // not flip in RTL, so the header sat 20dp off the wrong edge in
            // Persian.
            marginStart = dp(20)
            marginEnd = dp(20)
            topMargin = dp(10)
        })
        mainRoot.setOnApplyWindowInsetsListener { _, insets ->
            (header.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(10)
                header.layoutParams = this
            }
            (consoleScroll.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(52)
                bottomMargin = insets.systemWindowInsetBottom
                consoleScroll.layoutParams = this
            }
            // The DNS page rides the same top rule as the console, so the
            // shared header keeps its clearance over BOTH tab bodies. The
            // page is added later; guard for it being absent.
            masterDnsPage?.let { page ->
                (page.layoutParams as FrameLayout.LayoutParams).apply {
                    topMargin = insets.systemWindowInsetTop + dp(52)
                    bottomMargin = insets.systemWindowInsetBottom
                    page.layoutParams = this
                }
            }
            insets
        }
        pageHost = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            // Same language mirror as mainRoot below, but on the actual root:
            // Settings and every other page are children of pageHost, NOT of
            // mainRoot, so an unmirrored pageHost left the whole Persian menu
            // left-to-right on phones whose OS locale is not Persian (the
            // in-app language picker chose fa, the resources did not follow).
            // The comment that used to live on mainRoot was attached to a
            // sibling and only covered the main screen.
            layoutDirection = when (AppLanguage.current()) {
                "fa" -> android.view.View.LAYOUT_DIRECTION_RTL
                else -> android.view.View.LAYOUT_DIRECTION_LTR
            }
            addView(mainRoot, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        }
        setContentView(pageHost)
        configureSystemBars()
        showOpeningOverlay()
        // The one-time language prompt. Sits over a fully built first frame, so
        // the user picks a language while the real UI is already behind it — not
        // a blank splash. Records a choice on any exit path, so it shows once.
        showLanguagePickerOnce()
        // MSN 3.4.22: the coffee popup. NEVER on the first run — the user
        // asked for a 7-day grace: first appearance only once the app has
        // been installed for a full week (packageManager.firstInstallTime,
        // so it survives log/data wipes and is a NEW day only on a true
        // reinstall), then every 7 days after each «بعداً». Checked in the
        // FOREGROUND on activity start — no JobScheduler, no WorkManager,
        // no alarms, no battery: the EXIT-STOP rule. "بعداً"
        // re-arms 7 days from the CURRENT day; "دیگه نشون نده" is
        // permanent. Clearing the app's data keeps firstInstallTime intact,
        // so a data wipe does not throw the user back to day zero — and an
        // UNINSTALL resets it, which is correct: that is a new install.
        if (AppLanguage.hasChosen(this)) maybeShowCoffeePopup()
        // Reattach to a tunnel that is already up. Without this the dial opens in
        // the disconnected state while the VPN is running, and the session timer
        // would only start on the next status broadcast. [adoptRunningTunnel]
        // keeps the elapsed time honest by reading the service's connect
        // timestamp, and runs again on every resume — see its own comment.
        if (!adoptRunningTunnel()) refreshPublicIp()
        // 3.4.31: restore the MAIN/DNS tab the user left the app on. Runs after
        // the whole first frame is built (see onCreate's ordering) so the DNS
        // page, when remembered, covers the console only after it rendered.
        restoreHomeTab()
        // 3.4.47: the app was opened BY a share link. Posted, so the DNS page
        // exists before the import asks to show it; only on a cold start, since
        // onNewIntent owns every later one.
        if (savedInstanceState == null && intent?.data != null) {
            mainRoot.post { handleShareLinkIntent(intent) }
        }
    }

    /** 3.4.47: a share link tapped while the app is already open. */
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.data != null) mainRoot.post { handleShareLinkIntent(intent) }
    }

    override fun onStart() {
        super.onStart()
        // 3.4.21: the mid-session liveness sensor. The callback fires on the
        // sidecar's log thread, so bounce to the UI thread before touching
        // activity state. Registered here (not onCreate) so a recreated
        // activity picks it up too; LanternEngine is an object, the setter is
        // idempotent, and onStop leaves the last callback in place harmlessly
        // (the in-flight guard and runOnUiThread isFinishing checks stop a
        // dead activity from acting).
        LanternEngine.onEngineHealthVerdict = { reason ->
            runOnUiThread { if (!isFinishing && !isDestroyed) onLanternEngineDeath(reason) }
        }
        val filter = IntentFilter(MsnGuardVpnService.ACTION_STATUS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(statusReceiver, filter)
        }
        receiverRegistered = true
    }

    override fun onStop() {
        if (receiverRegistered) {
            unregisterReceiver(statusReceiver)
            receiverRegistered = false
        }
        super.onStop()
    }

    override fun onDestroy() {
        com.msnguard.vpn.foxy.FoxyBrowserLogin.close()
        // A verification still in flight dies with this instance (its verdict
        // only ever painted this activity). Release the row from "Connecting…"
        // so a swiped-away app cannot leave the notification stuck on it over
        // a live tunnel — it falls back to the service's own handshake edge.
        if (verifyInFlight) {
            reportVerifyState(MsnGuardVpnService.VERIFY_PHASE_ABANDONED)
        }
        // The session ticker is a Handler post, not tied to a view, so it has to
        // be cancelled by hand. The dial's own animators already stop in
        // onDetachedFromWindow.
        stopDnsScanTicker()
        sessionHandler.removeCallbacks(sessionTicker)
        autoPingHandler.removeCallbacks(autoPingRunnable)
        ipRetryHandler.removeCallbacks(ipRetryRunnable)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            (predictiveBackCallback as? OnBackInvokedCallback)?.let {
                onBackInvokedDispatcher.unregisterOnBackInvokedCallback(it)
            }
        }
        // The offline server picker boots a list-only Lantern sidecar. If the
        // picker is gone and no Lantern tunnel is up, reap it now instead of
        // waiting for the 4-minute idle reaper. The engine-side guards make
        // this a no-op while a Lantern connect/session is live.
        lanternPickerOpen = false
        LanternEngine.stopIdleListOnly()
        // 3.4.49: nothing keeps turning once this instance is gone.
        masterDnsBarButton?.let { setMasterDnsBarSpinning(false, it) }
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        uiForeground = true
        // Restart everything the pause stopped. Each of these is idempotent and
        // cheap; the point is that the screen is correct the instant it appears
        // rather than after one poll interval.
        statusHandler.removeCallbacks(statusPoll)
        statusPoll.run()
        if (sessionStartedAt != 0L) {
            sessionHandler.removeCallbacks(sessionTicker)
            sessionHandler.post(sessionTicker)
        }
        if (isTunnelActive() && autoPingRunning) {
            // Fire one immediately: the latency shown on screen was measured
            // before the pause and may be minutes stale.
            autoPingHandler.removeCallbacks(autoPingRunnable)
            autoPingHandler.post(autoPingRunnable)
        }
        renderStatus()
        // A tunnel can be raised while this screen is merely STOPPED rather than
        // destroyed — the Quick Settings tile is the normal way — and the status
        // receiver is unregistered between onStop and onStart, so the CONNECTED
        // broadcast reaches nobody. onCreate's adoption does not help then,
        // because there is no onCreate: the same activity instance simply resumes
        // with a dial still painted "Not connected" over a working tunnel that is
        // visibly passing traffic. Field report, and the exact reason this call is
        // here and not only in onCreate.
        adoptRunningTunnel()
        // 3.5.26: the field report's sharper case — the user tapped Connect and
        // the screen went dark WHILE the dial still read CONNECTING. The service
        // then connected with the receiver unregistered, so the CONNECTED
        // broadcast reached nobody and the gate never started; adoptRunningTunnel
        // above refuses to touch a CONNECTING paint ("the gate owns the paint").
        //
        // The old fix replayed that missed edge by RE-RUNNING the whole
        // verification gate. That gate is a fresh probe race — seconds of work
        // during which the screen still says Connecting over a session that is
        // already up — so the display fell behind reality exactly when the user
        // came back to look, and the log carried a "replaying the CONNECTED edge"
        // line on every single return.
        //
        // The state of this moment is not a broadcast to be replayed: the service
        // records it (lastServiceStatus is written where the broadcast is sent)
        // and its data path answers for itself (TunnelStatus.isActive). When both
        // say connected and no gate is mid-flight, the dial shows connected now
        // and the health poller takes over — it re-probes the latency and the exit
        // IP, and paints DEGRADED on its own if the tunnel is not really passing
        // traffic. Nothing is restarted: a connect in flight and a connect already
        // up are both left exactly as the service has them.
        //
        // A gate that IS mid-flight keeps the paint: it will paint within seconds
        // anyway, and letting a fresh adoption paint over it would be the blind
        // paint the gate exists to prevent.
        if (!verifyInFlight &&
            visualState == OrbitDialView.State.CONNECTING &&
            TunnelStatus.lastServiceStatus == MsnGuardVpnService.STATUS_CONNECTED &&
            TunnelStatus.isActive()
        ) {
            ConnectionLog.record(
                "UI resume: the service is CONNECTED and its data path is up; " +
                    "showing that live state instead of re-running verification"
            )
            showConnected(restored = true)
            startAutoPing()
            pingConnection()
            refreshPublicIp()
        }
        // The LAN-sharing subtitle carries a live network address, and the usual way
        // to get one is to leave for the system Wi-Fi/hotspot screen and come back.
        // Every row this touches is null unless the settings page is on screen, so
        // this is a no-op everywhere else.
        refreshPsiphonRows()
        refreshShardRows()
    }

    /**
     * Stops every periodic repaint while the screen is not visible.
     *
     * onPause rather than onStop deliberately: onStop does not fire for a screen
     * merely dimmed or partially covered, and those are exactly the long idle
     * stretches where a 1-second ticker and a 5-second HTTP probe cost the most.
     */
    override fun onPause() {
        uiForeground = false
        statusHandler.removeCallbacks(statusPoll)
        sessionHandler.removeCallbacks(sessionTicker)
        autoPingHandler.removeCallbacks(autoPingRunnable)
        super.onPause()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == BACKUP_EXPORT_REQUEST) {
            // A cancelled picker must drop the pending payload, or the next
            // successful export would write a snapshot taken before whatever the
            // user changed in between.
            if (resultCode == RESULT_OK) data?.data?.let(::writeBackup) else pendingBackupJson = null
            return
        }
        if (requestCode == BACKUP_IMPORT_REQUEST) {
            if (resultCode == RESULT_OK) data?.data?.let(::readBackup)
            return
        }
        if (requestCode == MASTERDNS_IMPORT_REQUEST) {
            if (resultCode == RESULT_OK) data?.data?.let(::readMasterDnsResolvers)
            return
        }
        if (requestCode == MASTERDNS_KEY_IMPORT_REQUEST) {
            if (resultCode == RESULT_OK) data?.data?.let(::readMasterDnsPrivateKey)
            return
        }
        if (requestCode == SETTINGS_LINK_IMPORT_REQUEST) {
            // 3.5.28: a picked file only ever produces the confirm card.
            if (resultCode == RESULT_OK) data?.data?.let(::readSettingsLink)
            return
        }
        if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) {
            pendingConfig?.let(::connect)
        } else if (requestCode == VPN_REQUEST) {
            showDisconnected(Strings.t("VPN permission required"))
        }
        pendingConfig = null
    }

    private fun showOpeningOverlay() {
        val overlay = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val logo = ImageView(this).apply {
            setImageResource(R.drawable.msnguard_splash_logo)
            contentDescription = getString(R.string.app_name)
            scaleType = ScaleType.FIT_CENTER
            alpha = 0f
            scaleX = 0.82f
            scaleY = 0.82f
        }
        overlay.addView(logo, FrameLayout.LayoutParams(dp(198), dp(276), Gravity.CENTER))
        pageHost.addView(overlay)

        logo.animate()
            .alpha(1f)
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(500)
            .setInterpolator(PathInterpolator(0.2f, 0f, 0f, 1f))
            .withEndAction {
                logo.animate()
                    .scaleX(1.05f)
                    .scaleY(1.05f)
                    .setDuration(700)
                    .setInterpolator(PathInterpolator(0.4f, 0f, 0.2f, 1f))
                    .withEndAction {
                        overlay.animate()
                            .alpha(0f)
                            .setDuration(300)
                            .withEndAction {
                                pageHost.removeView(overlay)
                                orbitDial.requestFocus()
                            }
                            .start()
                    }
                    .start()
            }
            .start()
    }

    private fun startAutoPing() {
        autoPingRunning = true
        autoPingHandler.removeCallbacks(autoPingRunnable)
        autoPingHandler.postDelayed(autoPingRunnable, 15000L)
    }

    private fun stopAutoPing() {
        autoPingRunning = false
        autoPingHandler.removeCallbacks(autoPingRunnable)
    }

    private fun pingConnection() {
        if (!isTunnelActive() || pingInFlight) return
        pingInFlight = true
        val request = ++latencyRequest
        chipLatency.text = Strings.t("Latency …")
        Thread {
            // Try each endpoint until one answers. A single unreachable probe URL
            // must not be reported as a degraded tunnel.
            val result: Pair<String, Float?> = pingAnyEndpoint() ?: ("Ping unavailable" to null)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                pingInFlight = false
                if (request == latencyRequest && isTunnelActive()) {
                    chipLatency.text = result.second?.let { Strings.tf("Latency %s ms", it.toInt()) } ?: Strings.t("Latency n/a")
                    // 3.4.71: on a DNS session this probe is a latency sample
                    // and nothing more. WhiteDNS's rule — a DNS connect ends
                    // when the user disconnects, the engine dies or its
                    // listener dies, never because an HTTP probe missed. The
                    // streak stays at zero so no later round can inherit a
                    // half-built strike and tear a live session down.
                    if (isDnsSession()) {
                        pingFailureStreak = 0
                        updateNotificationHealth(ping = result.first)
                        return@runOnUiThread
                    }
                    val reachable = result.second
                    // Bytes moved since the previous judgement, taken before the
                    // branches below because both of them need it.
                    val movedBytes = trafficRx - rxAtLastProbe
                    // The counter restarting means the service began a new tunnel
                    // under us (documented on watchForTunnelBytes) — the delta is
                    // then meaningless rather than zero, so re-baseline and treat
                    // this round as "cannot tell".
                    val counterRestarted = trafficRx < rxAtLastProbe
                    rxAtLastProbe = trafficRx
                    // Whether the probe actually rode the tunnel. The app is
                    // excluded from its own TUN (addDisallowedApplication on the
                    // native path), so in native mode the probe leaves over the
                    // carrier link. That makes it a latency sample, not a health
                    // verdict: a carrier-side block or a Psiphon mid-rotation
                    // looks identical to a dead tunnel from out here. Only a
                    // probe that went through the tunnel may be allowed to tear
                    // one down.
                    // In reverse WireGuard with Hev/Zeptun, Aether has already
                    // validated the WARP data-plane, but this app process is
                    // excluded from the Android TUN. Its Java probe therefore
                    // cannot prove the selected engine's device path and may
                    // report a carrier-side close. Do not let that false negative
                    // tear down the validated session.
                    val reverseWireguardEngineProbe =
                        selectedProtocol == Protocol.WIREGUARD &&
                            CoreConfig.warpExitChainMode(this@MainActivity, CoreConfig.WarpTransport.WIREGUARD) == CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY &&
                            TunEnginePref.get(this@MainActivity) != TunEnginePref.LEGACY
                    // 3.4.21 field log (msn-guard-log__2_): in an engine-owned
                    // Lantern session the app is excluded from the TUN and
                    // neither tun2socks nor proxy-mode is set, so the old
                    // `!isNativeTunMode` fallback alone read the carrier-link
                    // probe as tunnel-proof. A dead front path then left the
                    // dial green for 1h42m while retry noise crossed the TUN.
                    // A Lantern session's health probe is carrier-side: it may
                    // paint latency, never a verdict. (The engine's own liveness
                    // sensor in LanternEngine owns Lantern's verdicts now.)
                    val lanternCarrierProbe = selectedProtocol == Protocol.LANTERN &&
                        !Tun2SocksManager.isRunning && !TunnelStatus.isProxyMode
                    val probeRodeTunnel = TunnelStatus.isActive() &&
                        !reverseWireguardEngineProbe && !lanternCarrierProbe &&
                        (Tun2SocksManager.isRunning || TunnelStatus.isProxyMode || !TunnelStatus.isNativeTunMode)
                    if (reachable != null) {
                        pingFailureStreak = 0
                        if (visualState == OrbitDialView.State.DEGRADED) showConnected(restored = true)
                    } else if (movedBytes >= BUSY_TUNNEL_RX_BYTES && !lanternCarrierProbe || counterRestarted) {
                        // A probe that timed out while the TUN carried real payload
                        // says nothing about the tunnel's health. Measured: under a
                        // speed-test-shaped load one shared tor pushed probe RTT to
                        // 4.5s with an ever-growing tail while moving 1375 KB/s and
                        // refusing zero streams. Counting that as a strike is how a
                        // perfectly good session gets torn down mid-download — the
                        // opposite of what the streak is for.
                        //
                        // The streak is not merely skipped, it is RESET: the tunnel
                        // just proved itself with bytes, which is stronger evidence
                        // than the probe that failed, and a half-full streak carried
                        // across a busy patch would tear down on the next single miss
                        // after the load ended.
                        pingFailureStreak = 0
                        ConnectionLog.record(
                            "Probe timed out but the tunnel moved ${formatTraffic(movedBytes)}" +
                                " since the last check — busy, not dead"
                        )
                        // If a previous round already painted amber, take it back.
                        // Bytes crossing the TUN is the same evidence
                        // watchForTunnelBytes() trusts, and it is measured inside
                        // the tunnel rather than over the carrier link — so leaving
                        // the dial amber through a whole download because the
                        // probes lost their race would be the mirror image of the
                        // dead-green bug this screen exists to prevent.
                        if (visualState == OrbitDialView.State.DEGRADED) showConnected(restored = true)
                    } else if (!probeRodeTunnel) {
                        // The probe never went through the tunnel at all — the app
                        // is split-tunnel-excluded, so this failure happened on the
                        // carrier link while the tunnel itself was untouched. This
                        // is the case in the field log: a mid-rotation Psiphon made
                        // the carrier path briefly unreachable, the probe saw three
                        // consecutive misses, and a tunnel that stayed up for an hour
                        // afterwards was torn down at 18:32:14.
                        //
                        // Tearing down here is not a verdict, it is a guess — and a
                        // wrong guess costs the session. Skip the streak, keep the
                        // dial honest with amber, and let the next round's bytes or
                        // the core's own counters be the judge.
                        pingFailureStreak = 0
                        ConnectionLog.record(
                            "Health probe failed but it left over the carrier link, not the tunnel — not counting against the session"
                        )
                        // This probe never measured the tunnel, so it must not
                        // paint a healthy data path as degraded. Keep the current
                        // state unchanged; a real tunnel probe still owns the
                        // DEGRADED transition in the branch below.
                    } else {
                        // A session that stops passing traffic is a dead tunnel,
                        // not a cosmetic "degraded" badge. Show degraded for the
                        // first misses (a carrier hiccup recovers), then stop
                        // pretending and tear it down.
                        pingFailureStreak++
                        if (pingFailureStreak >= MAX_PING_FAILURES) {
                            ConnectionLog.record(
                                "Tunnel stopped passing traffic ($pingFailureStreak consecutive failed probes) — dropping it"
                            )
                            failFakeConnection()
                            return@runOnUiThread
                        }
                        showDegraded()
                    }
                    updateNotificationHealth(ping = result.first)
                }
            }
        }.start()
    }

    /**
     * Per-probe timeout, widened while Tor is the transport.
     *
     * Measured through a real three-hop circuit on the server: ten fresh
     * circuits fetching `google/generate_204` gave a median of 1.19s and a
     * worst case of 1.62s, and the field log's own successful probes took
     * 3180ms, 2251ms and 3359ms. So 5s is *almost* enough, which is the worst
     * kind of budget — it passes in testing and fails on a slow circuit.
     */
    private fun pingTimeoutMs(): Int =
        if (TorManager.isTorActive) TOR_PING_TIMEOUT_MS else PING_TIMEOUT_MS

    /**
     * How long the gate may keep probing before it declares the tunnel dead.
     *
     * Must be comfortably larger than one full sweep of [PING_URLS], or the
     * sweep itself eats the whole budget and the gate fails after a single
     * attempt. That is exactly what the 1.4.1 field log recorded on Tor:
     * `No reachability after 1 probe(s)` — four endpoints × 5s = 20s worst case
     * against an 18s deadline, so a healthy tunnel was torn down without ever
     * getting a second try.
     */
    private fun verifyTimeoutMs(): Long =
        if (TorManager.isTorActive) TOR_VERIFY_TIMEOUT_MS else VERIFY_TIMEOUT_MS

    /**
     * Why the last failed sweep produced nothing. The gate's fail branch
     * appends it to the log so a dead tunnel names the real refusal
     * ("Connection refused", "TLS handshake failed", …) instead of just a
     * probe count.
     */
    @Volatile private var lastProbeFailure: String? = null

    /**
     * Probe every health-check endpoint in turn, returning the first success.
     *
     * Returns null only when all of them failed, which is the one case that
     * genuinely warrants the degraded state.
     */
    private fun pingAnyEndpoint(): Pair<String, Float>? {
        val timeout = pingTimeoutMs()
        var firstError: String? = null
        for (url in PING_URLS) {
            val attempt = runCatching {
                val startedAt = System.nanoTime()
                val connection = openTunnelConnection(url)
                try {
                    connection.connectTimeout = timeout
                    connection.readTimeout = timeout
                    connection.requestMethod = "GET"
                    connection.instanceFollowRedirects = false
                    check(connection.responseCode in 200..399) { "HTTP ${connection.responseCode}" }
                    val ms = (System.nanoTime() - startedAt) / 1_000_000
                    "${ms} ms" to ms.toFloat()
                } finally {
                    connection.disconnect()
                }
            }
            attempt.getOrNull()?.let { lastProbeFailure = null; return it }
            if (firstError == null) {
                val host = url.substringAfter("//").substringBefore("/")
                val cause = attempt.exceptionOrNull()
                firstError = host + " — " + (cause?.message ?: "no response")
            }
        }
        lastProbeFailure = firstError
        return null
    }

    /**
     * Gate between "the transport says it is up" and "the UI says Connected".
     *
     * Why this exists: on Hamrah-e-Aval a WireGuard handshake completes but no
     * payload ever crosses. The service broadcast CONNECTED, the dial went green,
     * and the counters sat at a few bytes while Telegram and every site stayed
     * dark — a connection that is connected to nothing. A handshake is not a data
     * plane, so it is not allowed to paint Connected on its own.
     *
     * The gate is a real HTTP fetch pulled through the tunnel, retried for up to
     * [VERIFY_TIMEOUT_MS]. Pass → Connected. Fail → tear the tunnel down and say
     * so, instead of leaving the user on a dead green dial. Protocol-agnostic on
     * purpose: it verifies bytes, so it covers WireGuard, MASQUE, WoW and
     * Psiphon without per-protocol special cases.
     */
    /**
     * Waits for the core's own byte counters to move, which is the only signal
     * on this screen that is measured *inside* the tunnel.
     *
     * Needed because in native TUN mode our own package is excluded from the VPN
     * (otherwise the core's control sockets would route into their own tunnel),
     * so an HTTP probe from this process leaves over the carrier link and
     * succeeds even when the tunnel carries nothing. That is exactly how a dead
     * Hamrah-e-Aval WireGuard session produced "Reachability probe passed in 1
     * attempt — 479 ms" followed by zero bytes. A probe that cannot enter the
     * tunnel cannot be evidence about the tunnel.
     *
     * Returns true as soon as [trafficRx] exceeds [rxAtStart].
     */
    private fun awaitTunnelBytes(request: Int, rxAtStart: Long, deadline: Long): Boolean {
        // Not "> 0": the core's own WireGuard health probe sends a small DNS query
        // every few seconds and its reply crosses the TUN, so a completely dead
        // tunnel still drips a few hundred bytes. That drip is what made the
        // counters show a trickle while nothing loaded. Requiring
        // [VERIFY_MIN_RX_BYTES] puts the bar above the probe traffic and below
        // anything a real app does on connect.
        var base = rxAtStart
        var target = base + VERIFY_MIN_RX_BYTES
        while (System.currentTimeMillis() < deadline && request == verifyRequest) {
            // The counter going backwards means the core started a fresh tunnel
            // (its totals are per-tunnel locals) — its own reconnect loop can do
            // that mid-verification. Re-baseline instead of waiting out the
            // deadline against a target the new counter can never reach.
            if (trafficRx < base) {
                base = trafficRx
                target = base + VERIFY_MIN_RX_BYTES
            }
            if (trafficRx >= target) return true
            Thread.sleep(VERIFY_RETRY_DELAY_MS)
        }
        return trafficRx >= target
    }

    /**
     * 3.4.71: is this session one of the DNS transports?
     *
     * MasterDNS, StormDNS, CottenDNS and the eight SlipNet modes all sit behind
     * the single [Protocol.MASTERDNS] rail entry, so the running engine is what
     * separates them from every other rail. Read live: this is asked after
     * STATUS_CONNECTED, when the engine process is already up.
     */
    private fun isDnsSession(): Boolean =
        selectedProtocol == Protocol.MASTERDNS &&
            (MasterDnsEngine.isRunning || SlipNetEngine.isRunning)

    /** The local SOCKS port the running DNS session publishes. */
    private fun dnsSocksPort(): Int =
        if (SlipNetEngine.isRunning) SlipNetEngine.BRIDGE_PORT else MasterDnsEngine.PORT

    /**
     * 3.4.71 — the WhiteDNS rule for a DNS connect: the listener is the proof.
     *
     * A DNS engine scans thousands of resolvers before it can claim anything.
     * The 3.4.69 log spent 46 s on 7629 of them, came up, carried 22 s of real
     * DNS and TCP, and was torn down by an HTTP probe that had one attempt to
     * answer — see [beginVerification]. WhiteDNS never lets that happen: it
     * waits for its own local SOCKS port to accept TCP, every 500 ms, with no
     * deadline, and keeps the session until the user disconnects or the engine
     * itself dies.
     *
     * That is exactly what this does. No probe result can stop the wait, stop
     * the engine, or close Hev; [verifyRequest] moving is the only exit — the
     * user's disconnect, a service-side teardown, or the engine-death watchdog
     * all take that path.
     */
    private fun verifyDnsListener(request: Int) {
        showVerifying()
        startDnsScanTicker()
        Thread {
            val port = dnsSocksPort()
            ConnectionLog.record(
                "DNS verification: waiting for 127.0.0.1:$port to accept TCP — " +
                    "no HTTP probe can end this session"
            )
            var waitedMs = 0L
            var noted = false
            while (request == verifyRequest) {
                // 3.4.72: the listener is not the only thing that can go quiet.
                // If the engine itself has exited, no port will ever answer —
                // WhiteDNS fails this wait instead of hanging on it, checking
                // the process every iteration. Same rule here, no deadline
                // added: a live engine with a silent listener keeps waiting.
                if (!dnsEngineAlive()) {
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (request != verifyRequest) return@runOnUiThread
                        ConnectionLog.record(
                            "DNS engine exited before its listener answered " +
                                "(${activeDnsEngineLabel()}, 127.0.0.1:$port, after ${waitedMs}ms) — session failed"
                        )
                        stopDnsScanTicker()
                        // The same shape a failed connect leaves: the session is
                        // torn down from here (it is the UI's failure to report,
                        // and a user-initiated stop, so no auto-reconnect loop
                        // on a config whose engine dies), and the dial is left in
                        // its failed state, ready for a retry.
                        suppressNextDisconnectedPaint = true
                        startService(Intent(this, MsnGuardVpnService::class.java)
                            .setAction(MsnGuardVpnService.ACTION_DISCONNECT))
                        showFailure(Strings.t(
                            "The DNS engine stopped before its listener answered — tap the dial to retry"
                        ))
                    }
                    return@Thread
                }
                if (dnsListenerAnswers(port)) {
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        if (request != verifyRequest) return@runOnUiThread
                        verifyInFlight = false
                        ConnectionLog.record("DNS listener answered on 127.0.0.1:$port — connected")
                        consecutiveFakeWireguard = 0
                        consecutiveFakeLantern = 0
                        consecutiveEngineDeaths = 0
                        showConnected()
                        stopDnsScanTicker()
                        // Latency is cosmetic: a failed probe changes nothing here.
                        Thread {
                            val probe = pingAnyEndpoint()
                            runOnUiThread {
                                if (isFinishing || isDestroyed) return@runOnUiThread
                                if (request != verifyRequest) return@runOnUiThread
                                probe?.let {
                                    chipLatency.text = Strings.tf("Latency %s ms", it.second.toInt())
                                }
                            }
                        }.apply { isDaemon = true }.start()
                    }
                    return@Thread
                }
                if (!noted && waitedMs >= DNS_LISTENER_NOTE_MS) {
                    noted = true
                    ConnectionLog.record(
                        "DNS listener still quiet on 127.0.0.1:$port after ${waitedMs / 1000}s — " +
                            "still waiting, the session is not dropped"
                    )
                }
                Thread.sleep(DNS_LISTENER_POLL_MS)
                waitedMs += DNS_LISTENER_POLL_MS
            }
        }.apply { isDaemon = true }.start()
    }

    /** One TCP accept test against the engine's own listener. */
    private fun dnsListenerAnswers(port: Int): Boolean =
        DnsListenerProbe.answers(port, DNS_LISTENER_TIMEOUT_MS.toInt())

    /**
     * 3.4.72: is the DNS engine still there to answer?
     *
     * The same test the session watchdog uses, with one addition: SlipNet's
     * `isRunning` is a flag set at start and cleared only by stop(), so a
     * sidecar that dies on its own would read as running forever. Its child
     * is checked too, which is what that flag is meant to stand for.
     */
    private fun dnsEngineAlive(): Boolean = DnsVerifyGate.engineAlive(
        masterRunning = MasterDnsEngine.isRunning,
        slipnetRunning = SlipNetEngine.isRunning,
        slipnetChildAlive = SlipNetEngine.isAlive,
    )

    /** The word the row and the MAIN line both start with, in the live phase. */
    private fun dnsScanLabel(): String = when {
        // 3.4.86: a proxy-mode DNS scan runs after the session is Connected, so
        // the label has to agree with the dial rather than say Connecting.
        visualState == OrbitDialView.State.CONNECTED -> Strings.t("Connected")
        verifyInFlight -> Strings.t("Verifying…")
        else -> Strings.t("Connecting…")
    }

    /**
     * True once the engine has reported the scan it is running as finished.
     * Until it reports any count at all this is false — a scan that has not
     * started yet is not a scan that has settled.
     */
    private fun dnsScanFinished(): Boolean {
        val s = DnsScanProgress.current() ?: return false
        return s.total > 0 && s.done >= s.total
    }

    /**
     * The one resolved line, shared by the DNS bar and MAIN so the two can never
     * disagree: `Connecting… · Scanning resolvers 16 / 7629 · 8 healthy`.
     * Null until the engine has reported a real count.
     */
    private fun dnsScanLabelLine(): String? =
        DnsScanProgress.line(dnsScanLabel(), Strings.t("Scanning resolvers %s / %s · %s healthy"))

    private fun startDnsScanTicker() {
        if (dnsScanTickerOn) return
        dnsScanTickerOn = true
        dnsScanHandler.removeCallbacks(dnsScanRunnable)
        dnsScanHandler.postDelayed(dnsScanRunnable, DNS_SCAN_REFRESH_MS)
    }

    private fun stopDnsScanTicker() {
        dnsScanTickerOn = false
        dnsScanHandler.removeCallbacks(dnsScanRunnable)
    }

    private fun beginVerification() {
        // Already verified and live: a Psiphon rotation and the native core's own
        // reconnect loop both re-broadcast CONNECTED mid-session, and neither must
        // restart the whole gate. DEGRADED counts as live — the auto-ping owns
        // recovery from there.
        if (visualState == OrbitDialView.State.CONNECTED ||
            visualState == OrbitDialView.State.DEGRADED
        ) return
        if (verifyInFlight) return
        verifyInFlight = true
        val request = ++verifyRequest
        // The notification follows this gate: the service's handshake edge and
        // this proof are different moments, and a row that says "Connected"
        // while the dial still says "Connecting" is the exact contradiction
        // the field report called out. Report the phase so the row holds
        // "Connecting…" until this gate passes.
        reportVerifyState(MsnGuardVpnService.VERIFY_PHASE_VERIFYING)

        // ==== 3.4.71: a DNS connect never waits on an HTTP probe ====
        //
        // The 3.4.69 field log (2026-12-08 11:34, StormDNS, 7629 resolvers):
        // the engine came up, logged "connected — StormDNS up on port 10886",
        // carried 22 seconds of real DNS and TCP — and this gate killed it with
        // "No reachability after 1 probe(s)". One sweep of [pingAnyEndpoint] is
        // four generate_204 hosts at up to 5 s each, so a single miss already
        // outran [VERIFY_TIMEOUT_MS]; the gate never got a second look, and the
        // only thing it measured was a probe, never the tunnel.
        //
        // WhiteDNS's rule, and now ours: a DNS session is up when its engine is
        // up and its own local SOCKS listener accepts TCP. The HTTP probe stays
        // a latency figure and a status label; it cannot end the session.
        if (isDnsSession()) {
            // ==== 3.4.85: a proxy-mode DNS session has no listener to poll ====
            //
            // The 3.4.84 field log (18:04:04) shows the session fully up — the
            // s0 listener bound on loopback, the HTTP proxy chained to it, and
            // `MasterDNS proxy: connected — s0 on <port> (the engine's own
            // listener)` — and the dial still sat on Verifying at 80% forever.
            // (The log's concrete ports are left out on purpose: the DNS page
            // contracts forbid a UI literal for the HTTP proxy port.)
            //
            // The gate was asking the wrong port. [dnsSocksPort] answers with the
            // engine's own constant (MasterDNS/StormDNS 10886, SlipNet's bridge)
            // because in TUN mode that is where the engine listens. In proxy mode
            // the engine takes the port the user chose (10808 by default), and
            // the service's `startMasterDnsProxy` already proved it BEFORE it
            // broadcast CONNECTED: `awaitTcpListener` refuses to return until
            // something accepts TCP there, with a 10 s ceiling. Polling 10886
            // here can only ever time out.
            //
            // VPN-mode DNS keeps its gate exactly as it was: there the engine
            // really does listen on its own port, the service's probe is skipped
            // (`Probe: skipped for MASTERDNS — proxy mode, nothing is tunneled to
            // test`), and this listener check is the one that proves the session.
            // MAIN's own transports above and below are untouched.
            if (TunnelStatus.isProxyMode) {
                ConnectionLog.record(
                    "Verification skipped — DNS in SOCKS proxy mode: the service " +
                        "already proved its s0 listener before CONNECTED"
                )
                showVerifying()
                showConnected()
                verifyInFlight = false
                return
            }
            verifyDnsListener(request)
            return
        }

        // DIAGNOSTIC BYPASS — plain SHARD only.
        //
        // Plain SHARD connects (the race picks a node, xray boots, the SOCKS
        // listener comes up) and then the verification gate kills the session
        // anyway. This skips the gate for that one transport so we can see whether
        // the tunnel itself is healthy: if Telegram connects and the byte counters
        // move with the gate out of the way, the tunnel is fine and the problem is
        // the probe; if nothing loads, the tunnel is really dead.
        //
        // Smart Split is deliberately NOT covered: that path already passes the
        // gate, so skipping it would tell us nothing and only weaken the check we
        // know works.
        //
        // The transport check is not cosmetic. Psiphon and Tor reach the device
        // through Tun2Socks too, so `Tun2SocksManager.isRunning` is true on all
        // three and the condition without it skipped verification for Psiphon as
        // well — logs 13-15 show the bypass firing on a Psiphon-over-WARP session,
        // where the gate is the only thing that would have caught a handshake-only
        // tunnel. Restricted to the one transport it was written for.
        val plainShard = selectedProtocol == Protocol.SHARD &&
            TunnelStatus.isActive() &&
            Tun2SocksManager.isRunning &&
            !TunnelStatus.isNativeTunMode &&
            !SmartSplit.enabled(this)
        if (plainShard) {
            ConnectionLog.record("Verification skipped — plain SHARD diagnostic bypass")
            showVerifying()
            showConnected()
            verifyInFlight = false
            return
        }

        // Aether has already completed an end-to-end WireGuard data-plane
        // validation before exposing its SOCKS listener. With Hev/Zeptun, this
        // app process is excluded from the Android TUN, so a Java HTTP probe
        // cannot validate that engine path and can falsely close the session.
        // Keep the exemption limited to the broken reverse-WireGuard engine
        // combination; all Direct, V2ray Over Warp, MASQUE and BadVPN checks
        // retain their existing verification.
        val reverseWireguardEngine = selectedProtocol == Protocol.WIREGUARD &&
            CoreConfig.warpExitChainMode(this, CoreConfig.WarpTransport.WIREGUARD) == CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY &&
            TunEnginePref.get(this) != TunEnginePref.LEGACY
        if (reverseWireguardEngine) {
            ConnectionLog.record("Verification delegated to Aether — reverse WireGuard via ${TunEnginePref.get(this)}")
            showVerifying()
            showConnected()
            verifyInFlight = false
            return
        }

        // Byte counter at the moment the transport claimed to be up. The probe
        // below cannot see the tunnel in native mode (see pingAnyEndpoint: our
        // package is disallowed on the TUN, so the request leaves over the
        // carrier link), but this counter is emitted by the core from inside the
        // TUN bridge and therefore cannot be faked by the carrier.
        val rxAtStart = trafficRx
        showVerifying()
        Thread {
            val budget = verifyTimeoutMs()
            var deadline = System.currentTimeMillis() + budget
            // In native TUN mode the HTTP probe rides the carrier link, not the
            // tunnel, so it proves nothing. Gate on in-tunnel bytes instead and
            // use the probe only for the latency figure afterwards.
            val nativeMode = TunnelStatus.isNativeTunMode
            if (nativeMode) {
                val moved = awaitTunnelBytes(request, rxAtStart, deadline)
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    verifyInFlight = false
                    if (request != verifyRequest) return@runOnUiThread
                    if (moved) {
                        ConnectionLog.record("Tunnel is passing traffic — verified from inside the tunnel")
                        consecutiveFakeWireguard = 0
                        consecutiveFakeLantern = 0
                        // 3.4.21: a verified session is a healthy session —
                        // the engine-death recovery counter starts clean.
                        consecutiveEngineDeaths = 0
                        showConnected()
                        // Latency is cosmetic, so a failure here must not undo a
                        // verification that already succeeded on real bytes.
                        Thread {
                            val probe = pingAnyEndpoint()
                            runOnUiThread {
                                if (isFinishing || isDestroyed) return@runOnUiThread
                                if (request != verifyRequest) return@runOnUiThread
                                probe?.let { chipLatency.text = Strings.tf("Latency %s ms", it.second.toInt()) }
                            }
                        }.start()
                    } else {
                        ConnectionLog.record(
                            "Tunnel moved no bytes in ${budget / 1000}s — handshake succeeded but nothing passes"
                        )
                        failFakeConnection()
                    }
                }
                return@Thread
            }
            var proof: Pair<String, Float>? = null
            var attempts = 0
            // ECONNREFUSED extensions: the core's own reconnect loop tears its
            // SOCKS listener down between cycles, so a failed probe during a
            // live core means "reconnecting", not "dead". The 3.2.34 WG field
            // log is the shape this guards against: peer throttled at 11s,
            // core mid-retry 4s from restoring the tunnel, gate gave up at
            // 5 refused probes and tore down a session that was coming back.
            //
            // 3.2.35 shipped a first cut of this that never fired: it matched
            // "/127.0.0.1:" (colon) but Android's ConnectException reads
            // "failed to connect to /127.0.0.1 (port 1819) ..." (no colon), so
            // the 3.2.35 WOW field log shows the gate dying at 6 probes with
            // zero extensions granted. The matching is now not textual at all:
            // any probe failure while the native core still runs is a cycle of
            // its self-healing loop. Front-end transports (Tor, SHARD, Foxy,
            // Lantern, Psiphon) own listeners outside the core — for them a
            // dead listener really is a dead front, so they keep the plain
            // budget because NativeCore.isRunning() is false there.
            var extensions = 0
            while (System.currentTimeMillis() < deadline && request == verifyRequest) {
                attempts++
                proof = pingAnyEndpoint()
                if (proof != null) break
                if (extensions < VERIFY_RECONNECT_EXTENSIONS && NativeCore.isRunning()) {
                    extensions++
                    ConnectionLog.record(
                        "probe failed while native core is reconnecting — " +
                            "extending verify patience ${extensions}/${VERIFY_RECONNECT_EXTENSIONS}"
                    )
                    deadline += VERIFY_RECONNECT_EXTENSION_MS
                }
                // The tunnel may still be settling (routes, DNS, lwIP warm-up),
                // so retry rather than failing on the first miss.
                Thread.sleep(VERIFY_RETRY_DELAY_MS)
            }
            val verified = proof
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                verifyInFlight = false
                if (request != verifyRequest) return@runOnUiThread
                if (verified != null) {
                    ConnectionLog.record("Reachability probe passed in $attempts attempt(s) — ${verified.first}")
                    consecutiveFakeWireguard = 0
                    consecutiveFakeLantern = 0
                    // 3.4.21: same clean slate as the byte gate above.
                    consecutiveEngineDeaths = 0
                    showConnected()
                    chipLatency.text = Strings.tf("Latency %s ms", verified.second.toInt())
                    // Second opinion, from inside the tunnel. A probe that rode
                    // the carrier link proves nothing about the TUN, so if the
                    // core has still not moved a single byte after the settle
                    // window, do not leave the user on a confident green dial.
                    // Tor/SHARD (and chained Psiphon) count bytes in their
                    // front-ends, not in the core's TUN bridge — the core's
                    // counter stays at 0 while TorSocksFront/ShardSocksFront
                    // already moves bytes. Judging them on trafficRx painted
                    // a healthy Tor session DEGRADED 12 s after connect. Only
                    // the WARP native path genuinely needs this byte gate; for
                    // front-end transports the probe that just passed already
                    // went through the front (openTunnelConnection SOCKS) so it
                    // IS inside the tunnel.
                    if (TunnelStatus.isNativeTunMode) {
                        watchForTunnelBytes(request, rxAtStart)
                    }
                } else {
                    ConnectionLog.record(
                        "No reachability after $attempts probe(s) — treating the tunnel as dead" +
                            (lastProbeFailure?.let { " ; probe: " + it } ?: "")
                    )
                    failFakeConnection()
                }
            }
        }.start()
    }

    /**
     * Watches the core's own byte counters after the UI has gone green.
     *
     * The counters come from [core] tun.rs, which increments them as packets
     * cross the TUN fd — the one number on this screen that is measured inside
     * the tunnel. If it has not budged [BYTE_WATCH_MS] after connect, the tunnel
     * is carrying nothing regardless of what the handshake said, and the dial
     * drops to DEGRADED with a message that says so. It is not torn down: the
     * core's own 10s stale-timeout owns teardown, and killing a tunnel that is
     * merely idle would be worse than labelling it.
     *
     * @param rebased guards the single re-arm below, so a counter that keeps
     *   restarting cannot schedule this forever.
     */
    private fun watchForTunnelBytes(request: Int, rxAtStart: Long, rebased: Boolean = false) {
        sessionHandler.postDelayed({
            if (isFinishing || isDestroyed) return@postDelayed
            if (request != verifyRequest) return@postDelayed
            if (visualState != OrbitDialView.State.CONNECTED) return@postDelayed
            if (trafficRx > rxAtStart) return@postDelayed
            // The counter went BACKWARDS, so the baseline this watch was armed with
            // no longer refers to the same tunnel: the core's totals are per-tunnel
            // locals and its own reconnect loop restarts them at zero without the
            // UI being told. `trafficRx > rxAtStart` is then false no matter how
            // much traffic flows, which reported a healthy tunnel as degraded —
            // the same class of bug as the monthly-total inflation, from the same
            // discontinuity. Re-arm once against the new baseline instead of
            // judging the tunnel on a stale one.
            if (trafficRx < rxAtStart && !rebased) {
                ConnectionLog.record("Byte counter restarted — re-checking traffic from the new baseline")
                watchForTunnelBytes(request, trafficRx, rebased = true)
                return@postDelayed
            }
            ConnectionLog.record("Tunnel moved no bytes in ${BYTE_WATCH_MS / 1000}s — reporting degraded")
            visualState = OrbitDialView.State.DEGRADED
            exitLookupAllowed = false
            orbitDial.state = OrbitDialView.State.DEGRADED
            connectionTitle.setTextColor(AMBER_TEXT)
            connectionDetail.text = Strings.t("Tunnel is up but no traffic is passing")
            renderStatusLed()
        }, BYTE_WATCH_MS)
    }

    /** Cancels an in-flight verification (user disconnect, real failure, stop). */
    private fun cancelVerification() {
        verifyRequest++
        verifyInFlight = false
    }

    /**
     * A handshake-only tunnel: tear it down and report it honestly.
     *
     * Leaving it running would keep the TUN installed and silently blackhole the
     * whole device, which is worse than being disconnected.
     */
    private fun failFakeConnection() {
        suppressNextDisconnectedPaint = true
        startService(Intent(this, MsnGuardVpnService::class.java)
            .setAction(MsnGuardVpnService.ACTION_DISCONNECT))
        // Count consecutive handshook-but-empty failures. The core's own
        // cooldown needs the tunnel to exit with an error; here the tunnel
        // DID handshake and the UI tore it down, so the core never cools
        // this peer — it will retry the same cached edge forever.
        // After two in a row on WireGuard, evict the cached peer so the
        // next retry scans fresh instead of re-validating the same edge.
        if (selectedProtocol == Protocol.WIREGUARD) {
            consecutiveFakeWireguard++
            ConnectionLog.record("Fake WireGuard $consecutiveFakeWireguard/2 on this peer")
            if (consecutiveFakeWireguard >= 2) {
                consecutiveFakeWireguard = 0
                ConnectionLog.record("Evicting cached WireGuard endpoint — will scan fresh")
                MsnGuardVpnService.clearStaleWireguardCache(this)
                // Give the same protocol one more try with a fresh scan. The
                // service already stopped; reconnect through the same protocol.
                sessionHandler.postDelayed({
                    if (isFinishing || isDestroyed) return@postDelayed
                    connect(configJson())
                }, 600)
                return
            }
        } else if (selectedProtocol == Protocol.LANTERN) {
            // 3.4.13 field log 3.4.12: an Iran-pool session held 28 minutes,
            // then every ir-free server went dead at once (six 'cycle
            // exhausted' sweeps, the fresh draws carried no ir-free member
            // either) and the watchdog dropped the tunnel — and the app just
            // sat there showing "try another protocol". The user's ask: the
            // app must reconnect itself, fast, onto whatever server answers.
            // A fresh Lantern connect re-boot's the sidecar, re-draws the
            // pool and lets auto-select pick whatever passed its probe this
            // time — exactly the "reconnect to a healthy server" behavior.
            // Bound the loop: after three consecutive dead-on-arrival
            // Lantern sessions, stop and report instead of flip-flopping.
            consecutiveFakeLantern++
            ConnectionLog.record("Dead Lantern session $consecutiveFakeLantern/3 — reconnecting automatically")
            if (consecutiveFakeLantern >= 3) {
                consecutiveFakeLantern = 0
                ConnectionLog.record("Lantern failed 3 times in a row — stopping auto-reconnect")
                showFailure(Strings.t("Tunnel stopped passing traffic — tap the dial to reconnect"))
                return
            }
            sessionHandler.postDelayed({
                if (isFinishing || isDestroyed) return@postDelayed
                ConnectionLog.record("Lantern: automatic reconnect after a dead session")
                connect(configJson())
            }, 1_200)
            return
        } else {
            consecutiveFakeWireguard = 0
        }
        // The tunnel handshook but carried nothing (the Hamrah-e-Aval WireGuard
        // case): the service thinks that session succeeded, so the failure is
        // reported here. The teardown above IS the disconnect.
        showFailure(Strings.t("Tunnel handshake succeeded but no traffic passes — try another protocol"))
    }

    /**
     * MSN 3.4.21 — mid-session Lantern engine death, from the liveness
     * sensor ([LanternEngine.onEngineHealthVerdict]).
     *
     * The 2026-11-26 field log: the engine's front path died at 13:40 and the
     * tunnel sat "connected" for 1h42m — app retries crossing the TUN read as
     * busy traffic, so the byte-based watchdog never fired, while the engine
     * printed its own death in plain text the whole time. Here we listen to
     * the engine instead: tear the dead session down and reconnect at once.
     *
     * Safety rails, mirroring the 3.4.13 auto-reconnect exactly:
     *  - only when the dial is CONNECTED (a CONNECTING session's errors are
     *    the connect path's business, not ours);
     *  - one recovery in flight ([engineRecoveryInFlight] until the sensor
     *    is re-armed), so a burst of verdicts cannot stack reconnects;
     *  - bounded: after 3 consecutive failed recoveries, stop and report —
     *    the user must not be trapped in a silent loop; a manual connect
     *    resets the counter.
     */
    private fun onLanternEngineDeath(reason: String) {
        if (engineRecoveryInFlight) return
        // A live session reads CONNECTED, or DEGRADED when a probe already
        // painted it amber — both are a session worth recovering. Anything
        // else (CONNECTING, FAILED, DISCONNECTED) is the connect path's
        // business: hand the verdict back so the sensor keeps watching.
        if (visualState != OrbitDialView.State.CONNECTED && visualState != OrbitDialView.State.DEGRADED) {
            LanternEngine.healthVerdictHandled()
            return
        }
        if (selectedProtocol != Protocol.LANTERN) {
            LanternEngine.healthVerdictHandled()
            return
        }
        engineRecoveryInFlight = true
        val cause = when (reason) {
            "keepalive" -> "the engine's connection went silent (no recent network activity)"
            // 3.4.29, field log 4: a burst of `endpoint not connected` closes —
            // the front path dropped mid-download and every open app stalled.
            "dead-socket-burst" -> "open connections died in a burst (endpoint not connected x5 in 60s)"
            else -> "no Lantern server could be reached (front path dead)"
        }
        ConnectionLog.record("Lantern: session died mid-connection — $cause. Recovering…")
        consecutiveEngineDeaths++
        if (consecutiveEngineDeaths >= 3) {
            consecutiveEngineDeaths = 0
            engineRecoveryInFlight = false
            LanternEngine.healthVerdictHandled()
            ConnectionLog.record("Lantern recovery failed 3 times in a row — stopping auto-recovery")
            showFailure(Strings.t("Tunnel stopped passing traffic — tap the dial to reconnect"))
            return
        }
        // The recover itself is the same path the user taps: a clean
        // disconnect so the service tears down the dead engine, then a fresh
        // connect — which re-boots the sidecar, re-draws the pool with the
        // phone's own Iranian IP (no tunnel), pings, and lets auto-select
        // land on whatever answers.
        startService(Intent(this, MsnGuardVpnService::class.java)
            .setAction(MsnGuardVpnService.ACTION_DISCONNECT))
        sessionHandler.postDelayed({
            if (isFinishing || isDestroyed) {
                engineRecoveryInFlight = false
                LanternEngine.healthVerdictHandled()
                return@postDelayed
            }
            ConnectionLog.record("Lantern: automatic recovery reconnect ($consecutiveEngineDeaths/3)")
            suppressNextDisconnectedPaint = true
            connect(configJson())
            // The connect path paints its own states; the sensor re-arms the
            // moment the new session's log lines start flowing.
            engineRecoveryInFlight = false
            LanternEngine.healthVerdictHandled()
        }, 1_200)
    }

    /**
     * Tells the service which phase the verification gate is in so the
     * notification row and the dial never disagree. Only ever called with the
     * service live (these states exist solely while a session broadcasts), but
     * guarded anyway: a service that died mid-verify must not be resurrected
     * into a connect by a stray status intent.
     */
    private fun reportVerifyState(phase: String) {
        try {
            startService(
                Intent(this, MsnGuardVpnService::class.java)
                    .setAction(MsnGuardVpnService.ACTION_VERIFY_STATE)
                    .putExtra(MsnGuardVpnService.EXTRA_VERIFY_PHASE, phase)
            )
        } catch (_: Exception) {
        }
    }

    /** The state between handshake and proof. Keeps the dial in its CONNECTING look. */
    private fun showVerifying() {
        showConnectionProgress(Strings.t("Verifying"), Strings.t("Checking that traffic really passes"))
    }

    private fun createHeader(): LinearLayout = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        // No mark in the header. The brand lives on the launcher icon and the
        // opening splash; repeating it above a single connect button was upstream
        // furniture, not information. What belongs here is live state: a small
        // LED that mirrors the dial, plus the settings entry.
        statusLed.layoutParams = LinearLayout.LayoutParams(dp(9), dp(9)).apply {
            marginEnd = dp(8)
        }
        addView(statusLed, statusLed.layoutParams)
        addView(label(Strings.t("MSN-GUARD"), 13f, MUTED, TypefaceStyle.MEDIUM).apply {
            letterSpacing = spacing(0.14f)
        })
        addView(label(appVersion(), 11f, MUTED).apply {
            setSingleLine(true)
            // 3.4.27: a PHYSICAL 5dp left pad does not flip in RTL, so in
            // Persian the version sat flush against the name (no gap) while
            // the pad landed on the far side. marginStart flips with the
            // layout direction — the gap sits between name and version in
            // every locale.
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(5) }
        })
        addView(View(this@MainActivity), LinearLayout.LayoutParams(0, 1, 0.25f))
        // 3.4.31 (header-toggle): the MAIN/DNS pill takes the middle of the
        // header. It occupies the space the full-width spacer used to own —
        // no height or dial change, the header row is untouched otherwise.
        // Two quarters of the free space go to the pill, one to each side, so
        // on a narrow phone the pill yields FIRST and the title/gear keep
        // their sizes.
        addView(buildHeaderTabPill(), LinearLayout.LayoutParams(0, dp(30), 0.5f))
        addView(View(this@MainActivity), LinearLayout.LayoutParams(0, 1, 0.25f))
        addView(ImageView(this@MainActivity).apply {
            setImageResource(R.drawable.ic_settings)
            contentDescription = "تنظیمات"
            isClickable = true
            isFocusable = true
            val p = dp(12)
            setPadding(p, p, p, p)
            setColorFilter(INK)
            val outValue = android.util.TypedValue()
            context.theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, outValue, true)
            setBackgroundResource(outValue.resourceId)
            setOnClickListener { openSettingsScreen() }
        }, LinearLayout.LayoutParams(dp(44), dp(44)))
    }

    private fun railLabel(protocol: Protocol): String = when (protocol) {
        // "WoW" is the table key for the short rail label; the enum's own label
        // is the longer "WARP-on-WARP" which would not fit the rail cells.
        Protocol.WARP_IN_WARP -> Strings.t("WoW")
        else -> protocol.label
    }

    /**
     * The MAIN/DNS segmented pill in the header (3.4.31, header-toggle).
     *
     * Shape: two equal halves in one fully-rounded container, 30dp tall. NO
     * sliding thumb — a tap flips the selected segment's fill/text in place
     * with a 100ms alpha fade, per the request ("no sliding animation").
     * MAIN is blue, DNS is red, both tuned to the dark Orbit palette; the
     * unselected half is transparent with a muted label.
     *
     * Behaviour: MAIN shows the existing console; DNS shows the MasterDNS
     * page (placeholder this step). The last tab is remembered across opens.
     */
    private fun buildHeaderTabPill(): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        // Dark translucent body + hairline border, matching the console cards.
        background = roundedBackground(
            Sculpt.withAlpha(palette.surfaceVariant, 0.55f),
            dp(16),
            Sculpt.withAlpha(palette.divider, 0.9f),
        )
        clipToOutline = true

        val selectedColorMain = 0xFF3D8BFF.toInt()      // blue segment fill
        val selectedColorDns = 0xFFE5484D.toInt()        // red segment fill
        val unselectedText = palette.faint

        fun segment(text: String, onClick: () -> Unit): FrameLayout = FrameLayout(this@MainActivity).apply {
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
            addView(label(Strings.t(text), 11f, unselectedText, TypefaceStyle.MEDIUM).apply {
                gravity = Gravity.CENTER
                layoutParams = FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                )
            })
        }

        val mainSegment = segment("MAIN") { showHomeTab(false) }
        val dnsSegment = segment("DNS") { showHomeTab(true) }
        mainTabSegment = mainSegment
        dnsTabSegment = dnsSegment
        mainTabLabel = mainSegment.getChildAt(0) as android.widget.TextView
        dnsTabLabel = dnsSegment.getChildAt(0) as android.widget.TextView

        addView(mainSegment, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))
        addView(dnsSegment, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))

        // Apply the persisted/initial state without animating on first build.
        renderHeaderTabPill(animate = false)
    }

    /** Selected/unselected paint for both pill halves. */
    private fun renderHeaderTabPill(animate: Boolean) {
        val dnsActive = preferences().getString(MasterDnsPageContract.PREF_KEY, MasterDnsPageContract.TAB_MAIN) == MasterDnsPageContract.TAB_DNS
        val mainColor = 0xFF3D8BFF.toInt()
        val dnsColor = 0xFFE5484D.toInt()
        val unselectedText = palette.faint

        // Only the OUTER corners of each half are rounded, so the fill runs
        // flat through the seam in the middle and follows the container's
        // pill shape at the two ends.
        fun apply(segment: View?, textLabel: android.widget.TextView?, selected: Boolean, fillColor: Int, leftSide: Boolean) {
            val seg = segment ?: return
            val tv = textLabel ?: return
            val fill = if (selected) fillColor else android.graphics.Color.TRANSPARENT
            val r = dp(16).toFloat()
            val radii = if (leftSide) floatArrayOf(r, r, 0f, 0f, 0f, 0f, r, r)
                        else floatArrayOf(0f, 0f, r, r, r, r, 0f, 0f)
            seg.background = GradientDrawable().apply {
                cornerRadii = radii
                setColor(fill)
            }
            tv.setTextColor(if (selected) android.graphics.Color.WHITE else unselectedText)
            if (animate) {
                seg.animate().alpha(0.6f).setDuration(50).withEndAction {
                    seg.animate().alpha(1f).setDuration(50).start()
                }.start()
            }
        }
        // In RTL the row mirrors, so "left side of the pill" is whichever
        // segment renders first after the mirroring — pass layout direction.
        val rtl = resources.configuration.layoutDirection == android.view.View.LAYOUT_DIRECTION_RTL
        apply(mainTabSegment, mainTabLabel, !dnsActive, mainColor, leftSide = !rtl)
        apply(dnsTabSegment, dnsTabLabel, dnsActive, dnsColor, leftSide = rtl)
    }

    /**
     * Switch between the MAIN console and the DNS page.
     *
     * The DNS page is a mainRoot sibling of the console, INSERTED BETWEEN
     * consoleScroll and the header — so the shared header (title, version,
     * gear, and this pill) stays on top and visible on both tabs, exactly as
     * requested. The page covers the console only; its top margin matches
     * the console's (status-bar inset + 52dp).
     */
    private fun showHomeTab(dns: Boolean, animate: Boolean = true) {
        preferences().edit()
            .putString(MasterDnsPageContract.PREF_KEY, if (dns) MasterDnsPageContract.TAB_DNS else MasterDnsPageContract.TAB_MAIN)
            .apply()
        renderHeaderTabPill(animate = animate)
        if (dns) {
            if (masterDnsPage == null) {
                masterDnsPage = buildMasterDnsPage()
                // Insert BELOW the header (header is currently index 1): the
                // DNS body covers the console but never the header row.
                mainRoot.addView(masterDnsPage, 1, FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ).apply { topMargin = dp(52) })
                // The inset listener ran before this page existed; re-apply
                // insets so the top margin picks up the status-bar height —
                // same rule as consoleScroll, applied on the same listener.
                masterDnsPage?.requestApplyInsets()
            }
            masterDnsPage?.visibility = View.VISIBLE
            renderMasterDnsBar()
            // Opening the DNS tab must not leave the exit line hidden because a
            // country lookup was lost while another tab was up. The bar itself
            // stays pure (no network, no thread); the restart lives here. Only
            // when the address is known and its country is not.
            if ((MasterDnsEngine.isRunning || SlipNetEngine.isRunning) && !verifyInFlight &&
                coreExitCountry.isBlank() && coreExitIp.isNotBlank()
            ) {
                resolveExitCountry(coreExitIp)
            }
            // 3.4.60: the one-time DNS introduction. Posted, not called inline:
            // the page was just added to the root and the dialog must attach to
            // a laid-out window, not race the current layout pass.
            masterDnsPage?.post { maybeShowDnsIntroPopup() }
        } else {
            masterDnsPage?.visibility = View.GONE
        }
    }

    /** Restore the remembered tab on launch, without stealing the first frame. */
    private fun restoreHomeTab() {
        val dns = preferences().getString(MasterDnsPageContract.PREF_KEY, MasterDnsPageContract.TAB_MAIN) == MasterDnsPageContract.TAB_DNS
        renderHeaderTabPill(animate = false)
        if (dns) showHomeTab(true, animate = false)
    }

    /**
     * 3.4.58: the profile this build carries, assembled in memory only.
     *
     * The pieces sit in two unrelated files, each reversed and stored out of
     * order; the index array puts them back. Nothing is logged and nothing is
     * written — the string lives for the length of one import call. This is
     * concealment, not secrecy: the app has to read it, so anyone holding the
     * APK can read it too.
     */
    private fun revealCarriedProfile(): String {
        val order = Sculpt.WEAVE_ORDER
        val pool = Sculpt.WEAVE_A + RemotePolicy.WEAVE_B
        val slots = Array(order.size) { pool[order[it]].reversed() }
        val raw = android.util.Base64.decode(slots.joinToString(""), android.util.Base64.DEFAULT)
        return String(raw, Charsets.UTF_8)
    }

    /**
     * 3.4.58: one attempt per install, on the first open of this page.
     *
     * The attempt runs off the UI thread, so opening DNS never waits on it. The
     * flag is written before the attempt, so a kill mid-way cannot become a
     * second try later. Import goes through the ordinary path — the lock still
     * applies and the key is stored the usual way — but with no password
     * prompt, and every outcome (refused, already present, unreadable) is
     * silent: this must never greet anyone with a dialog or a crash.
     */
    private fun seedCarriedProfile() {
        val prefs = preferences()
        if (prefs.getBoolean(CARRY_FLAG, false)) return
        prefs.edit().putBoolean(CARRY_FLAG, true).apply()
        Thread({
            try {
                val text = revealCarriedProfile()
                if (text.isNotEmpty() && !MasterDnsConfigs.holdsSameServer(this, text)) {
                    MasterDnsConfigs.importShareLinks(this, text, askPassword = null)
                }
            } catch (_: Throwable) {
                // Nothing to report: the first open must never fail on this.
            }
            runOnUiThread { rebuildMasterDnsCards() }
        }, "carried-profile").apply { isDaemon = true }.start()
    }

    /**
     * 3.4.58: the third entry of this page's + menu.
     *
     * Fetches the sheet and hands the text to the path a paste already uses —
     * extraction, the lock, bundle passwords, duplicates and the added/failed
     * count are all that path's, so nothing here parses a link. Off the UI
     * thread, and one short toast however it ends.
     */
    private fun importMasterDnsConfigsFromInternet() {
        Thread({
            val text = try {
                fetchWebSheet()
            } catch (_: Throwable) {
                null
            }
            runOnUiThread {
                if (text.isNullOrBlank()) {
                    toastShort(Strings.t("No configs found"))
                    return@runOnUiThread
                }
                importMasterDnsLinks(text, openPage = false)
            }
        }, "config-sheet").apply { isDaemon = true }.start()
    }

    /** A plain GET, the same shape as [RemotePolicy]'s own fetch. */
    private fun fetchWebSheet(): String {
        val connection =
            java.net.URL(WEB_SHEET_URL).openConnection() as java.net.HttpURLConnection
        try {
            connection.connectTimeout = 12_000
            connection.readTimeout = 20_000
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = true
            // Same reason as RemotePolicy: never leave an idle pooled connection
            // for the Android 8 platform pool to crash on later.
            connection.setRequestProperty("Connection", "close")
            if (connection.responseCode != java.net.HttpURLConnection.HTTP_OK) return ""
            return connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }

    /**
     * The DNS page's view tree (3.4.31, header-toggle step 2). Follows the
     * house page contract: a mainRoot child sized to the viewport, inset-aware
     * top padding so the shared header stays visible above it, and no header
     * of its own — the main screen's header (title/version/gear + the MAIN/DNS
     * pill) serves both faces.
     *
     * Structure (mirroring the reference client's config list page):
     *   - config cards (remark, domain, type pill, ping pill, row menu)
     *   - an empty state with one guiding sentence + an Add button
     *   - a bottom connect bar sharing the main screen's connection state
     */
    private fun buildMasterDnsPage(): View = FrameLayout(this).apply {
        // One-time migration for installs that already carry the auto-select
        // from before. The pref still holds the id that the old rule set, so the
        // card would stay painted as chosen after the rule changed. Cleared once;
        // the flag keeps a later, deliberate selection from being wiped.
        val prefs = preferences()
        if (!prefs.getBoolean(MASTERDNS_SELECTION_V2, false)) {
            prefs.edit()
                .remove(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG)
                .putBoolean(MASTERDNS_SELECTION_V2, true)
                .apply()
        }
        setBackgroundColor(palette.canvas)
        isClickable = true
        val scroll = ScrollView(this@MainActivity).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val content = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL
            // 12dp side margin: the reference card inset.
            setPadding(dp(12), dp(12), dp(12), dp(96))
        }
        masterDnsCardBody = content
        // 3.4.58: the carried profile lands here, once per install, before the
        // first card list is drawn — so it is already in the list the first time
        // this page opens, not one frame later.
        seedCarriedProfile()
        rebuildMasterDnsCards()
        scroll.addView(content)
        addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        addView(buildMasterDnsBottomBar(), FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
            Gravity.BOTTOM,
        ))
        // The page's own topMargin is driven by mainRoot's inset listener —
        // same rule as consoleScroll — so the shared header stays clear of
        // the status bar and the body starts under it.
    }

    /** The scroll body of the DNS page; rebuilt when configs change. */
    private var masterDnsCardBody: LinearLayout? = null

    /**
     * 3.4.82 (work 2): the two live pool cards at the top of the DNS page.
     *
     * WhiteDNS shows Active and Valid side by side on its Connect screen. Both
     * numbers come from the engine's own `WD_RESOLVERS active=… standby=… valid=…`
     * line, which [MasterDnsStats] already parses for the main screen — this page
     * reads that same object, so there is one parser and the two screens cannot
     * disagree. Standby is never shown: in this engine it is always empty.
     */
    private var masterDnsActiveCount: TextView? = null
    private var masterDnsValidCount: TextView? = null

    /** What a card reads when no DNS session is up. */
    private val MASTERDNS_POOL_NONE = "—"

    /** Rebuilds the DNS page's card list from storage. */
    private fun rebuildMasterDnsCards() {
        val body = masterDnsCardBody ?: return
        body.removeAllViews()
        // 3.4.82 (work 2): the live pool cards come first, and come back on every
        // rebuild — this method owns the whole body, so a card added in
        // buildMasterDnsPage() alone would vanish the first time a config was
        // saved or deleted.
        body.addView(masterDnsPoolCards(), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(8) })
        // 3.5.28: settings links live in this list too — same list, same cards, so a
        // saved setting is found where settings are saved.
        val links = AetherLinkStore.all(this)
        for (entry in links) {
            body.addView(settingsLinkRow(entry), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }
        val configs = MasterDnsConfigs.list(this)
        val activeId = preferences().getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "") ?: ""

        if (configs.isEmpty()) {
            body.addView(label(
                Strings.t("No MasterDNS configs yet — add your server's domain and key"),
                14f, palette.muted,
            ), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(28) })
            body.addView(createSettingsButton(Strings.t("Add config")) {
                editMasterDnsConfig(null)
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52),
            ).apply { topMargin = dp(16) })
            return
        }

        for (config in configs) {
            body.addView(masterDnsCard(config, isActive = config.id == activeId && selectedSettingsLink() == null), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }
        // Paint the numbers this rebuild inherited; the 1 s traffic tick keeps
        // them current while a session runs.
        refreshMasterDnsResolverCards()
    }

    /**
     * 3.4.82 (work 2): Active and Valid as two cards, side by side.
     *
     * Same shape as WhiteDNS's pair — a rounded surface card, a small muted
     * label, the number under it — and the same numbers the engine prints:
     * `valid` is a resolver whose MTU test passed (upload > 0 and download > 0),
     * `active` one the balancer currently counts as usable, so active is always
     * a subset of valid. Nothing here counts anything itself.
     */
    private fun masterDnsPoolCards(): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        addView(masterDnsPoolCard(Strings.t("Active Resolvers")) { masterDnsActiveCount = it },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                .apply { marginEnd = dp(8) })
        addView(masterDnsPoolCard(Strings.t("Valid Resolvers")) { masterDnsValidCount = it },
            LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    }

    /** One pool card; [bind] hands back the view its number is written into. */
    private fun masterDnsPoolCard(title: String, bind: (TextView) -> Unit): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = roundedBackground(palette.surface, 16, Sculpt.withAlpha(palette.divider, 0.9f), 1)
            addView(label(title, 12f, palette.muted, TypefaceStyle.MEDIUM))
            addView(label(MASTERDNS_POOL_NONE, 12f, palette.ink, TypefaceStyle.MEDIUM).apply {
                bind(this)
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(4) })
        }

    /**
     * Writes the live counts, or a dash when no DNS session is up.
     *
     * The engine prints `WD_RESOLVERS` on every pool change and once every 30 s
     * as a heartbeat ([MasterDnsStats]' heartbeat interval), and the service's
     * traffic tick arrives once a second, so both a change and a slowdown are on
     * screen without a timer of this page's own. A disconnected session reads
     * null — MasterDnsEngine.stop() resets the stats — so the cards show a dash,
     * never a number from the session before.
     */
    private fun refreshMasterDnsResolverCards() {
        val active = masterDnsActiveCount ?: return
        val valid = masterDnsValidCount ?: return
        val pool = if (MasterDnsEngine.isRunning) MasterDnsStats.resolvers() else null
        active.text = pool?.active?.toString() ?: MASTERDNS_POOL_NONE
        valid.text = pool?.valid?.toString() ?: MASTERDNS_POOL_NONE
    }

    /**
     * One config card, PingNG-style: name (bold) with three round icon buttons
     * on the trailing edge, the domain on its own muted line, a MasterDNS tag,
     * and the selected card gets a bolder fill and border.
     *
     * No ping pill here, by design: the only number this transport can show
     * before a connection is a resolver RTT, not tunnel latency, and it would
     * go stale the moment the user disconnects. The bottom bar shows the real
     * connection-test result instead.
     */
    private fun masterDnsCard(config: MasterDnsConfigs.Config, isActive: Boolean): View {
        val selected = isActive
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(12), dp(14))
            // roundedBackground() converts to pixels itself; passing dp(16)
            // converted twice, so the card rounded to ~44dp instead of 16.
            background = roundedBackground(
                if (selected) Sculpt.withAlpha(palette.primary, 0.16f) else palette.surface,
                16,
                if (selected) palette.primary else Sculpt.withAlpha(palette.divider, 0.9f),
                if (selected) 2 else 1,
            )
            isClickable = true
            isFocusable = true
            setOnClickListener { selectMasterDnsConfig(config.id) }

            // Row 1: name (START, bold, white) + three round icon actions (END).
            val titleRow = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            // 3.4.51: a locked profile is MARKED, never revealed. The glyph
            // sits beside the name and the line below reads "Locked" instead of
            // the domain — the same shape SlipNet's own list uses.
            if (config.isLocked) {
                titleRow.addView(ImageView(this@MainActivity).apply {
                    setImageResource(R.drawable.ic_lock_24dp)
                    setColorFilter(palette.muted)
                    // The drawable is 24dp; this view is 16dp. CENTER would
                    // paint it at full size and clip the glyph.
                    scaleType = ImageView.ScaleType.FIT_CENTER
                    contentDescription = Strings.t("Locked")
                }, LinearLayout.LayoutParams(dp(16), dp(16)).apply { marginEnd = dp(6) })
            }
            titleRow.addView(label(config.remark.ifBlank { "MasterDNS" }, 16f, palette.ink, TypefaceStyle.MEDIUM).apply {
                setSingleLine(true)
                ellipsize = android.text.TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            titleRow.addView(masterDnsIconAction(R.drawable.ic_share_24dp, Strings.t("Share")) { shareMasterDnsConfig(config) })
            titleRow.addView(masterDnsIconAction(R.drawable.ic_edit_24dp, Strings.t("Edit")) { editMasterDnsConfig(config) })
            titleRow.addView(masterDnsIconAction(R.drawable.ic_delete_24dp, Strings.t("Delete")) { confirmDeleteMasterDnsConfig(config) })
            addView(titleRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ))

            // Row 2: the domain, muted, the only secondary line.
            addView(label(
                if (config.isLocked) SlipNetLock.lockLabel(config) else config.domain,
                13f, palette.muted,
            ).apply {
                setSingleLine(true)
                ellipsize = android.text.TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(3) })

            // Row 3: the transport tag — the card's own engine, not the family
            // name (3.4.48). Shape and colour stay as they were.
            addView(masterDnsPill(MasterDnsConfigs.engineLabel(config), 0xFF2EC4C0.toInt(), 0xFF06201F.toInt()), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
        }
    }

    /**
     * A 30dp round, light-grey icon action (PingNG's compact server action).
     * The 18dp vector sits centred; the tap target stays at least 30dp.
     */
    private fun masterDnsIconAction(iconRes: Int, description: String, onTap: () -> Unit): View =
        ImageView(this).apply {
            setImageResource(iconRes)
            setColorFilter(palette.muted)
            scaleType = ImageView.ScaleType.CENTER
            // No disc behind the glyph: the reference card's icons sit on the
            // card itself and only the touch ripple is drawn.
            background = circleRipple()
            contentDescription = description
            isClickable = true
            isFocusable = true
            setOnClickListener { onTap() }
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }.let { icon ->
            // The 18dp glyph is the 24dp vector with 3dp of padding per side.
            icon.layoutParams = LinearLayout.LayoutParams(dp(30), dp(30)).apply { marginStart = dp(2) }
            icon
        }

    /** A small rounded pill with centered text — the reference card's tag style. */
    private fun masterDnsPill(text: String, fill: Int, textColor: Int): TextView =
        label(text, 11f, textColor, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(3), dp(10), dp(3))
            background = roundedBackground(Sculpt.withAlpha(fill, 0.85f), dp(12), fill, 1)
        }

    /** Delete asks first — a config carries a domain and a key the user typed. */
    private fun confirmDeleteMasterDnsConfig(config: MasterDnsConfigs.Config) {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(Strings.t("Delete"))
            .setMessage(config.remark.ifBlank { config.domain })
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("Delete")) { _, _ -> deleteMasterDnsConfig(config) }
            .show()
    }

    private fun shareMasterDnsConfig(config: MasterDnsConfigs.Config) {
        // 3.4.51: every engine shares through the Export Profile dialog, where a
        // profile can also be LOCKED for distribution. The dialog decides between
        // the plain link and the sealed one — SlipNet's own scheme for SlipNet
        // profiles, the locked-profile scheme for Storm / MasterDNS / Cotten.
        if (config.isLocked) {
            exportLockedProfile(config)
            return
        }
        showExportProfileDialog(config)
    }

    /**
     * 3.4.51: re-export of a LOCKED profile.
     *
     * The owner's lock is never taken off here: the original terms ride along
     * unchanged (same password hash, same expiry, same device binding) and the
     * output is the sealed form only — never a plain link, never a second lock,
     * and no password prompt. A profile whose owner disabled re-sharing yields
     * no link at all.
     */
    private fun exportLockedProfile(config: MasterDnsConfigs.Config) {
        if (!config.allowSharing) {
            toastShort(Strings.t("This locked profile does not allow sharing"))
            return
        }
        val link = if (MasterDnsConfigs.isSlipNet(config.engine)) {
            SlipNetLink.encodeReshare(config)
        } else {
            MasterDnsConfigs.encodeMsnReshare(config, MasterDnsConfigs.getKey(this, config.id))
        }
        if (link == null) {
            toastShort(Strings.t("Could not export this profile"))
            return
        }
        copyShareText(link)
        toastShort(Strings.t("Locked share link copied"))
    }


    /**
     * 3.4.61: Save on a locked page writes everything that page shows — the
     * resolver pair, Fast mode, Parallel MTU and the whole Advance block — and
     * nothing else.
     *
     * The identity rows are not on this page at all, so they are copied from the
     * stored record rather than read from empty fields: `copy()` carries `remark`,
     * `domain`, `method`, `engine`, `cotten`, `slipnet` and every lock term
     * (`isLocked`, `lockPasswordHash`, `expirationDate`, `boundDeviceId`,
     * `allowSharing`) untouched. The SecureStore key is never rewritten here.
     *
     * A hidden resolver list stays hidden and stays byte-identical: the box opens
     * empty, and an empty box must never overwrite it.
     */
    private fun saveLockedProfileEdits(existing: MasterDnsConfigs.Config?) {
        existing ?: return
        // 3.4.81: an empty or out-of-range box falls back to the default instead
        // of refusing the save. The field is the only writer of
        // MTU_TEST_PARALLELISM_RESOLVERS, so a value the engine cannot honour
        // must never reach the TOML — and a save that silently keeps 50 is a
        // better answer than one that drops every other edit on the page.
        val parallelism = masterDnsEditorFields["mtuParallel"]?.text?.toString()?.trim()?.toIntOrNull()
            ?.takeIf { it in 1..10000 }
            ?: MasterDnsTuning.DEFAULT_MTU_PARALLELISM
        MasterDnsTuning.firstInvalid(masterDnsTuningFields, masterDnsAdvanceValues)?.let { bad ->
            toastShort(Strings.tf("Invalid value for %s", bad.key))
            return
        }
        val advanced = MasterDnsTuning.render(masterDnsTuningFields, masterDnsAdvanceValues, parallelism)
        val boxResolvers = masterDnsEditorFields["resolvers"]?.text?.toString()?.trim().orEmpty()
        val keepHidden = existing.resolversHidden && boxResolvers.isBlank()
        val updated = existing.copy(
            slipnet = masterDnsSlipnet.normalized(),
            resolvers = if (keepHidden) existing.resolvers else boxResolvers,
            resolverSource = masterDnsResolverSource,
            fastMode = masterDnsFastValue,
            // 3.4.91: the row is on this page, so this save must write it —
            // without this line the number would only ever be shown.
            healthyResolvers = masterDnsHealthyResolvers,
            advanced = MasterDnsEngine.filterReserved(advanced),
            resolversHidden = existing.resolversHidden && boxResolvers.isBlank(),
        )
        MasterDnsConfigs.upsert(this, updated)
        closeMasterDnsEditor()
        rebuildMasterDnsCards()
        toastShort(Strings.t("Saved"))
    }

    /**
     * 3.4.51: the Locked Profile page.
     *
     * It is the profile editor in locked view — the same DNS controls, the same
     * resolver group, the same Save path — because a second editor for locked
     * profiles is exactly how the two would drift apart. What it may show is
     * decided by two named gates, [SlipNetLock.canEditDns] and
     * [SlipNetLock.canEditCreds]; everything else in the profile stays hidden
     * until the admin password unlocks it.
     */
    private fun showLockedProfilePage(config: MasterDnsConfigs.Config) {
        editMasterDnsConfig(config, lockedView = true)
    }

    /** Locked-profile expiry, rendered in the phone's locale (date only). */
    private fun expireDateText(epochMillis: Long): String =
        java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.getDefault())
            .format(java.util.Date(epochMillis))

    /**
     * 3.4.51: unlock with the admin password.
     *
     * The check is the stored salted hash, exactly as SlipNet verifies it. A
     * correct password unlocks PERMANENTLY — `isLocked` and the hash are both
     * cleared, so the profile behaves as an ordinary one from then on. A wrong
     * one writes nothing at all.
     */
    private fun unlockSlipNetProfile(config: MasterDnsConfigs.Config) {
        askPasswordDialog(
            Strings.t("Unlock"),
            Strings.t("Enter the profile's admin password"),
        ) { typed ->
            if (!SlipNetLock.verifyPassword(typed, config.lockPasswordHash)) {
                toastShort(Strings.t("Wrong password"))
                return@askPasswordDialog
            }
            MasterDnsConfigs.upsert(this, config.copy(isLocked = false, lockPasswordHash = ""))
            closeMasterDnsEditor()
            rebuildMasterDnsCards()
            toastShort(Strings.t("Unlocked"))
        }
    }

    /**
     * 3.4.51: the Export Profile dialog, laid out like SlipNet's.
     *
     * With `Lock for distribution` OFF this is the old behaviour — the plain
     * `slipnet://` link, unchanged. Turning it ON reveals the lock fields: the
     * password is mandatory (Export stays disabled while it is empty), the
     * resolver toggle moves the list to the hidden field, the expiry toggle
     * takes DAYS (30 by default) and the optional device id binds the profile to
     * one phone. The output is `slipnet-enc://` and nothing else.
     */
    private fun showExportProfileDialog(config: MasterDnsConfigs.Config) {
        var lockForDistribution = false
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(4), dp(20), 0)
        }

        // One switch row: the label is a view of its own — full size, flush
        // left, weight 1 — and the switch sits at the end of the row. It has to
        // be split like this: dnsSwitch() scales the whole view around its
        // centre, so a label carried inside the switch gets dragged toward the
        // middle of the row and the toggle away from the end (3.4.56).
        fun switchRow(
            sw: com.google.android.material.materialswitch.MaterialSwitch,
            title: String,
        ): LinearLayout {
            val row = LinearLayout(this)
            row.orientation = LinearLayout.HORIZONTAL
            row.gravity = Gravity.CENTER_VERTICAL
            row.addView(label(title, 14f, INK, TypefaceStyle.REGULAR),
                LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            row.addView(sw)
            return row
        }

        val lockSwitch = dnsSwitch(false)
        box.addView(switchRow(lockSwitch, Strings.t("Lock for distribution")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        val section = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        fun caption(text: String): TextView = label(text, 12f, MUTED, TypefaceStyle.REGULAR)

        fun outline(): com.google.android.material.textfield.TextInputLayout =
            com.google.android.material.textfield.TextInputLayout(this).apply {
                isHintEnabled = false
                boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                boxStrokeColor = frameStroke(DIVIDER)
            }

        // Lock Password — mandatory; the eye is the TextInputLayout's own toggle.
        val passwordShell = outline().apply {
            endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_PASSWORD_TOGGLE
        }
        val passwordEdit = com.google.android.material.textfield.TextInputEditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = Strings.t("Lock Password")
        }
        passwordShell.addView(passwordEdit)
        section.addView(caption(Strings.t("Lock Password")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(14) })
        section.addView(passwordShell, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(4) })

        val hideResolversSwitch = dnsSwitch(false)
        section.addView(switchRow(hideResolversSwitch, Strings.t("Hide DNS resolver")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) })

        val expirationSwitch = dnsSwitch(false)
        section.addView(switchRow(expirationSwitch, Strings.t("Set expiration")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(6) })

        val daysShell = outline().apply { visibility = View.GONE }
        val daysEdit = com.google.android.material.textfield.TextInputEditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setText("30")
            hint = Strings.t("Days")
        }
        daysShell.addView(daysEdit)
        section.addView(daysShell, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(4) })

        val reshareSwitch = dnsSwitch(false)
        section.addView(switchRow(reshareSwitch, Strings.t("Allow re-sharing")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(6) })

        val deviceShell = outline()
        val deviceEdit = com.google.android.material.textfield.TextInputEditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT
            hint = Strings.t("Target Device ID (optional)")
        }
        deviceShell.addView(deviceEdit)
        section.addView(caption(Strings.t("Target Device ID (optional)")), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(12) })
        section.addView(deviceShell, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(4) })
        section.addView(label(
            Strings.t("Device ID can be found in Settings on the target device"),
            11f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(4) })

        box.addView(section, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        val scrollHost = ScrollView(this).apply { addView(box) }
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(Strings.t("Export Profile"))
            .setView(scrollHost)
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("Export"), null)
            .create()

        dialog.setOnShowListener {
            val exportButton = dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE)
            fun refresh() {
                // SlipNet's own gate: a locked export needs a password.
                exportButton.isEnabled = !lockForDistribution || passwordEdit.text.toString().isNotBlank()
            }
            lockSwitch.setOnCheckedChangeListener { _, on ->
                lockForDistribution = on
                section.visibility = if (on) View.VISIBLE else View.GONE
                refresh()
            }
            expirationSwitch.setOnCheckedChangeListener { _, on ->
                daysShell.visibility = if (on) View.VISIBLE else View.GONE
            }
            passwordEdit.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun afterTextChanged(s: android.text.Editable?) = refresh()
            })
            refresh()

            exportButton.setOnClickListener {
                val link = if (!lockForDistribution) {
                    MasterDnsConfigs.exportLink(this, config)
                } else {
                    val bound = deviceEdit.text.toString().trim()
                    if (bound.isNotEmpty() && !SlipNetLock.isDeviceIdShaped(bound)) {
                        toastShort(Strings.t("Enter the 16-character device ID"))
                        return@setOnClickListener
                    }
                    val days = if (expirationSwitch.isChecked) daysEdit.text.toString().toIntOrNull() ?: 0 else 0
                    if (expirationSwitch.isChecked && days <= 0) {
                        toastShort(Strings.t("Days must be 1 or more"))
                        return@setOnClickListener
                    }
                    if (MasterDnsConfigs.isSlipNet(config.engine)) {
                        SlipNetLink.encodeLocked(
                            config = config,
                            password = passwordEdit.text.toString(),
                            hideResolvers = hideResolversSwitch.isChecked,
                            expirationDays = days,
                            allowResharing = reshareSwitch.isChecked,
                            boundDeviceId = bound,
                        )
                    } else {
                        // 3.4.51: Storm / MasterDNS / Cotten seal the plain engine
                        // link under MSN's own key. SlipNet could never open it.
                        MasterDnsConfigs.encodeMsnLocked(
                            config = config,
                            key = MasterDnsConfigs.getKey(this, config.id),
                            password = passwordEdit.text.toString(),
                            expirationDays = days,
                            allowResharing = reshareSwitch.isChecked,
                            boundDeviceId = bound,
                            hideResolvers = hideResolversSwitch.isChecked,
                        )
                    }
                }
                if (link == null) {
                    toastShort(Strings.t("Could not export this profile"))
                    return@setOnClickListener
                }
                copyShareText(link)
                dialog.dismiss()
                toastShort(Strings.t("Share link copied"))
            }
        }
        dialog.show()
    }

    /** One line of pasteboard for a share link; the log never sees it. */
    private fun copyShareText(link: String) {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("MasterDNS", link))
    }

    /**
     * The one password prompt both flows use: Unlock, and a bundle import.
     *
     * The dialog returns the typed string and forgets it; nothing here writes a
     * password anywhere — the field is a `textPassword` box with the platform's
     * own show/hide toggle.
     */
    private fun askPasswordDialog(title: String, message: String, onOk: (String) -> Unit) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
        }
        val shell = com.google.android.material.textfield.TextInputLayout(this).apply {
            boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
            endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_PASSWORD_TOGGLE
        }
        val edit = com.google.android.material.textfield.TextInputEditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = message
            // "Enter the profile's admin password" is longer than the dialog is
            // wide at the default 14sp and came out as "Enter the profile's ad…".
            // The sentence stays as it is; the type gets smaller.
            textSize = 12f
        }
        shell.addView(edit)
        box.addView(shell)
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setView(box)
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("OK"), null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val typed = edit.text.toString()
                if (typed.isEmpty()) return@setOnClickListener
                dialog.dismiss()
                onOk(typed)
            }
        }
        dialog.show()
    }

    private fun deleteMasterDnsConfig(config: MasterDnsConfigs.Config) {
        MasterDnsConfigs.delete(this, config.id)
        // Never leave a deleted config selected.
        if ((preferences().getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "") ?: "") == config.id) {
            preferences().edit().remove(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG).apply()
        }
        rebuildMasterDnsCards()
    }

    private val SETTINGS_LINK_SELECTED = "settings_link_selected"
    private var pendingSettingsSession: String? = null
    private fun settingsSessionKey(entry: AetherLinkStore.Entry): String = entry.id + ":" + entry.link
    private fun ownsSettingsSession(entry: AetherLinkStore.Entry): Boolean =
        MsnGuardVpnService.savedSettingsSession == settingsSessionKey(entry)
    private var settingsLinkSwitchGeneration = 0L
    private var settingsLinkSwitchId: String? = null

    private fun selectedSettingsLink(): AetherLinkStore.Entry? {
        val id = preferences().getString(SETTINGS_LINK_SELECTED, "").orEmpty()
        return AetherLinkStore.all(this).firstOrNull { it.id == id }
    }

    private fun selectSettingsLink(id: String) {
        settingsLinkSwitchId = null
        settingsLinkSwitchGeneration++
        val entry = AetherLinkStore.all(this).firstOrNull { it.id == id } ?: return
        val settings = (AetherLink.parse(entry.link) as? AetherLink.Outcome.Ok)?.settings ?: return
        // Selecting is not applying: keep a running tunnel's configuration intact.
        preferences().edit().putString(SETTINGS_LINK_SELECTED, id).apply()
        if (!TunnelStatus.isActive() && visualState != OrbitDialView.State.CONNECTING) {
            // 3.5.32: card pick, card button and the main button all use the
            // same fresh settings.
            val plan = AetherLinkSettings.plan(settings)
            plan.method?.let { core ->
                Protocol.entries.firstOrNull { it.coreName == core }?.let { updateConnectionMode(it) }
            }
            AetherLinkSettings.write(this, plan)
        }
        rebuildMasterDnsCards()
        renderMasterDnsBar()
    }

    private fun onSettingsLinkDialTapped() {
        val entry = selectedSettingsLink() ?: return
        if (settingsLinkSwitchId != null) {
            settingsLinkSwitchId = null
            settingsLinkSwitchGeneration++
            renderMasterDnsBar()
            return
        }
        if (TunnelStatus.isActive() || MasterDnsEngine.isRunning || SlipNetEngine.isRunning ||
            visualState == OrbitDialView.State.CONNECTING) {
            if (!ownsSettingsSession(entry)) {
                settingsLinkSwitchId = entry.id
                val generation = ++settingsLinkSwitchGeneration
                window.decorView.postDelayed({
                    if (settingsLinkSwitchGeneration == generation) {
                        settingsLinkSwitchId = null
                        renderMasterDnsBar()
                    }
                }, 10_000)
            } else settingsLinkSwitchId = null
            disconnectTunnelFromUi()
            return
        }
        val settings = (AetherLink.parse(entry.link) as? AetherLink.Outcome.Ok)?.settings ?: return
        val plan = AetherLinkSettings.plan(settings)
        AetherLinkSettings.write(this, plan)
        plan.method?.let { core ->
            Protocol.entries.firstOrNull { it.coreName == core }?.let { updateConnectionMode(it) }
        }
        pendingSettingsSession = settingsSessionKey(entry)
        toggleTunnel()
    }

    /** Uses the DNS bar's existing views, rows, icons and animator; no second dial. */
    private fun renderSettingsLinkBar(entry: AetherLinkStore.Entry) {
        val status = masterDnsBarStatus ?: return
        val dot = masterDnsBarDot ?: return
        val button = masterDnsBarButton ?: return
        val info = masterDnsBarInfo ?: return
        val owned = (ownsSettingsSession(entry) || pendingSettingsSession == settingsSessionKey(entry)) &&
            selectedProtocol != Protocol.MASTERDNS
        val up = owned && TunnelStatus.isActive() &&
            (visualState == OrbitDialView.State.CONNECTED || visualState == OrbitDialView.State.DEGRADED)
        val starting = (owned && visualState == OrbitDialView.State.CONNECTING) ||
            settingsLinkSwitchId == entry.id
        val row = when {
            up -> BarRow(Strings.t("Connected"), connected, R.drawable.ic_stop_24dp, false)
            starting && verifyInFlight -> BarRow(Strings.t("Verifying…"), palette.danger, R.drawable.ic_stop_24dp, true)
            starting -> BarRow(Strings.t("Connecting…"), palette.danger, R.drawable.ic_stop_24dp, true)
            else -> BarRow(Strings.t("Not connected"), palette.danger, R.drawable.ic_play_24dp, false)
        }
        status.text = entry.label + " · " + row.label
        dot.background = statusDot(row.dotColor)
        button.setImageResource(row.icon)
        button.background = roundedBackground(if (up || row.spinning) palette.danger else palette.primary,
            999, android.graphics.Color.TRANSPARENT)
        setMasterDnsBarSpinning(row.spinning, button)
        val ip = MsnGuardVpnService.lastMeasuredExitIp().ifBlank { coreExitIp }
        if (up && ip.isNotBlank() && ip != Strings.t("IP unavailable") && IpFormatter.isRealCountry(coreExitCountry)) {
            info.text = "${IpFormatter.flag(coreExitCountry)} ${IpFormatter.fit(ip).text}"
            info.visibility = View.VISIBLE
        } else info.visibility = View.GONE
    }

    private fun selectMasterDnsConfig(id: String) {
        settingsLinkSwitchId = null
        settingsLinkSwitchGeneration++
        preferences().edit().remove(SETTINGS_LINK_SELECTED).apply()
        pendingSettingsSession = null
        // Selecting a card IS selecting the transport: the play button on this
        // page and the dial on MAIN both connect with whatever protocol the
        // rail says, so the card must set it — exactly like tapping a rail cell.
        updateConnectionMode(Protocol.MASTERDNS)
        preferences().edit()
            .putString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, id)
            .apply()
        rebuildMasterDnsCards()
    }

    /**
     * The bottom connect bar. Three faces, one state machine:
     *   CONNECTED   -> green dot,  "Connected",     stop icon  (+ result line)
     *   CONNECTING  -> red dot,    "Connecting…",   play icon  (no spin)
     *   otherwise   -> red dot,    "Not connected", play icon
     *
     * "Connected" waits for the real verification gate (beginVerification):
     * a tunnel that is up but still being proven shows "Connecting…", never
     * "Not connected", because the user did press connect. The state is the
     * same [visualState] the MAIN dial reads, and the button routes to the same
     * [toggleTunnel] — no second connection path.
     */
    /**
     * The DNS page's bar, shaped like the reference: one row padded 10dp/6dp,
     * a 64dp status surface taking the free width, a 48dp add button and the
     * 56dp round connect button beside it — not inside it. The surface sets the
     * height (64 + 2*6 = 76dp), so shrinking the dial does not shrink the bar.
     */
    private fun buildMasterDnsBottomBar(): View = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(10), dp(6), dp(10), dp(6))
        // roundedBackground() dp()s the radius; 26 here is 26dp of corner.
        background = roundedBackground(palette.surface, 26, Sculpt.withAlpha(palette.divider, 0.9f))
        // The reference lifts only the bar and the round button.
        elevation = dp(8).toFloat()

        // Status surface: dot + two text lines. It owns the click (the
        // connection test), so a tap beside the round button does not connect.
        val surface = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(64)
            setPadding(dp(12), dp(6), dp(10), dp(6))
            background = roundedBackground(
                Sculpt.withAlpha(palette.surfaceVariant, 0.55f), 26, android.graphics.Color.TRANSPARENT,
            )
            isClickable = true
            isFocusable = true
            setOnClickListener { onMasterDnsBarInfoTapped() }
        }

        // 28dp footprint, 14dp core (see statusDot).
        masterDnsBarDot = View(this@MainActivity)
        surface.addView(masterDnsBarDot, LinearLayout.LayoutParams(dp(28), dp(28)).apply { marginEnd = dp(10) })

        // Status text and the connection-test line share one column.
        val column = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
        masterDnsBarStatus = label(Strings.t("Not connected"), 12f, palette.ink, TypefaceStyle.MEDIUM)
        column.addView(masterDnsBarStatus)
        masterDnsBarInfo = label("", 11f, palette.muted).apply {
            setSingleLine(true)
            ellipsize = android.text.TextUtils.TruncateAt.END
            visibility = View.GONE
        }
        column.addView(masterDnsBarInfo, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(1) })
        surface.addView(column, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        addView(surface, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        // Add config: a real 48dp icon button with the 24dp plus glyph, not a
        // 22sp character in a 36x40 box.
        val add = ImageView(this@MainActivity).apply {
            setImageResource(R.drawable.ic_add_24dp)
            setColorFilter(palette.ink)
            scaleType = ImageView.ScaleType.CENTER
            background = circleRipple()
            contentDescription = Strings.t("Add config")
            isClickable = true
            isFocusable = true
            setOnClickListener { showMasterDnsAddSheet(this) }
        }
        addView(add, LinearLayout.LayoutParams(dp(48), dp(48)).apply { marginStart = dp(8) })

        // The round play/stop button. The glyph is swapped instantly; the only
        // movement is a transform spin while the bar is starting up (3.4.49) —
        // see setMasterDnsBarSpinning(), which owns start/stop and the stop
        // conditions. The background is a circle, so spinning it changes nothing.
        masterDnsBarButton = ImageView(this@MainActivity).apply {
            scaleType = ImageView.ScaleType.CENTER
            setColorFilter(android.graphics.Color.WHITE)
            background = roundedBackground(palette.primary, 999, android.graphics.Color.TRANSPARENT)
            isClickable = true
            isFocusable = true
            // 56dp with 16dp padding leaves the same 24dp icon area the 64dp
            // circle had, so the glyph inside does not change size.
            setPadding(dp(16), dp(16), dp(16), dp(16))
            setOnClickListener { onMasterDnsDialTapped() }
        }
        addView(masterDnsBarButton, LinearLayout.LayoutParams(dp(56), dp(56)).apply { marginStart = dp(8) })

        // 3.4.49: switching tabs detaches this bar. The spin is a view animator,
        // so it would happily keep turning off-screen; stop it on detach.
        addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) {}
            override fun onViewDetachedFromWindow(v: View) {
                val button = masterDnsBarButton ?: return
                setMasterDnsBarSpinning(false, button)
            }
        })
    }

    /** 3.4.49: one DNS bar row — what it says, and whether the button spins. */
    private data class BarRow(
        val label: String,
        val dotColor: Int,
        val icon: Int,
        val spinning: Boolean,
    )

    /**
     * 3.4.49: the one spin animator for the DNS bar button.
     *
     * A transform rotation of the existing ImageView — ViewPropertyAnimator on
     * `rotation` (API 12) over a single shared ObjectAnimator, linear 0..360 in
     * 1s, repeat infinite. Nothing is redrawn per frame: the vector is rasterised
     * once and the view's matrix is rotated, so this is cheap on API 26 and needs
     * no new dependency, drawable or custom onDraw.
     */
    private var masterDnsBarSpin: ObjectAnimator? = null
    private var masterDnsBarSpinView: ImageView? = null

    private var masterDnsBarDot: View? = null
    private var masterDnsBarStatus: TextView? = null
    private var masterDnsBarInfo: TextView? = null
    private var masterDnsBarButton: ImageView? = null

    /**
     * Set when the DNS dial's tap was only the first half of a transport swap:
     * another tunnel had to stop before MasterDNS could start. The DISCONNECTED
     * broadcast clears it and runs the connect.
     */
    @Volatile private var masterDnsSwitchPending: Boolean = false

    /** Generation of the pending swap; a stale timeout must not clear a newer one. */
    @Volatile private var masterDnsSwitchSeq: Int = 0

    /** Marker for the one-time "nothing is selected" migration of the DNS page. */
    private val MASTERDNS_SELECTION_V2 = "masterdns_selection_v2"

    /**
     * The DNS bar's round button.
     *
     * It owns the MasterDNS tunnel only. Calling toggleTunnel() here was wrong:
     * that function's stop branch disconnects the MAIN session and returns, so
     * a tap while MAIN was up stopped MAIN and went no further. The three cases
     * below reuse the existing disconnect and connect paths — no new engine
     * logic, and the service's currentProtocol still decides what stops.
     */
    private fun onMasterDnsDialTapped() {
        if (selectedSettingsLink() != null) {
            onSettingsLinkDialTapped()
            return
        }
        // Gate on the config id, before any branch. selectedProtocol alone is not
        // enough: updateConnectionMode persists it in DEFAULT_PROTOCOL, so it can
        // still say MASTERDNS after the config is gone. With no config the else
        // branch would hand the tap to toggleTunnel(), which dials MAIN — and a
        // tap during MAIN would stop MAIN and come back to dial it again.
        val activeConfigId = preferences().getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "") ?: ""
        if (activeConfigId.isBlank()) {
            toastShort(Strings.t("Select a MasterDNS config first"))
            return
        }
        // The pref and the protocol are two different states written by two
        // different actions: tapping a card sets both, tapping a rail cell on MAIN
        // moves only the protocol. So a remembered config with the rail on Lantern
        // is normal, and without this line the else branch below hands the tap to
        // toggleTunnel(), which dials whatever the rail says — Lantern, from the
        // DNS page. A card that is visibly selected must dial DNS, so re-assert
        // the transport. Not a stricter gate with a toast: the card looks chosen
        // (its colour reads the pref), so "select a config first" would be a lie.
        if (selectedProtocol != Protocol.MASTERDNS) {
            updateConnectionMode(Protocol.MASTERDNS)
        }
        // 3.4.51: the SlipNet engines are the same transport from the UI's point
        // of view, so every "is DNS up" read covers both.
        val dnsRunning = MasterDnsEngine.isRunning || SlipNetEngine.isRunning
        val dnsSelected = selectedProtocol == Protocol.MASTERDNS
        val busy = TunnelStatus.isActive() || visualState == OrbitDialView.State.CONNECTING
        when {
            // DNS is up, or still coming up under the DNS protocol: stop it.
            dnsRunning || (dnsSelected && busy) -> {
                masterDnsSwitchPending = false
                masterDnsSwitchSeq++
                stopForMasterDnsDial()
            }
            // Another transport is up or on its way: stop it, then come back
            // here on the DISCONNECTED broadcast to connect DNS.
            busy -> {
                masterDnsSwitchPending = true
                val seq = ++masterDnsSwitchSeq
                // The DISCONNECTED broadcast normally lands in a second or two.
                // If it never does (dead service, lost broadcast, recreated
                // activity) the pending flag would hold the bar on "Connecting…"
                // forever, so it expires on its own. The generation check keeps a
                // stale expiry from clearing a swap the user started since.
                window.decorView.postDelayed({
                    if (masterDnsSwitchSeq == seq && masterDnsSwitchPending) {
                        masterDnsSwitchPending = false
                        renderMasterDnsBar()
                    }
                }, 10_000)
                stopForMasterDnsDial()
            }
            // Nothing is running: the ordinary connect path already dials
            // whatever the rail says, and picking a DNS card set MASTERDNS.
            else -> {
                masterDnsSwitchPending = false
                masterDnsSwitchSeq++
                toggleTunnel()
            }
        }
    }

    private fun stopForMasterDnsDial() = disconnectTunnelFromUi()

    /**
     * 3.4.48: the label of the DNS engine the active config runs.
     *
     * Reads the same active id the card list marks as selected, so the name on
     * MAIN is the name of the card the user picked; no config at all still means
     * Storm, because that is what connecting would start.
     */
    private fun activeDnsEngineLabel(): String {
        val activeId = preferences().getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "").orEmpty()
        val configs = MasterDnsConfigs.list(this)
        val active = configs.firstOrNull { it.id == activeId } ?: configs.firstOrNull()
        return MasterDnsConfigs.engineLabel(active)
    }

    /**
     * 3.4.48: what MAIN should call the transport that is running.
     *
     * Every text that names the transport goes through here — the detail line,
     * the protocol chip, the "starting" line — so a DNS session says StormDNS or
     * CottenDNS while the eight MAIN methods keep their own labels untouched.
     */
    private fun transportLabel(forProtocol: Protocol = selectedProtocol): String =
        if (forProtocol == Protocol.MASTERDNS) activeDnsEngineLabel() else forProtocol.label

    /**
     * Repaints the DNS bar from the shared connection state. Called on every
     * connection state change (see renderStatusLed), so the bar cannot drift
     * from the MAIN dial.
     */
    private fun renderMasterDnsBar() {
        selectedSettingsLink()?.let {
            renderSettingsLinkBar(it)
            return
        }
        val status = masterDnsBarStatus ?: return
        val dot = masterDnsBarDot ?: return
        val button = masterDnsBarButton ?: return
        val info = masterDnsBarInfo ?: return

        // This bar speaks for the MasterDNS tunnel and nothing else.
        //
        // It used to read the shared visualState, which is not transport-aware:
        // showConnected paints CONNECTED for whichever transport came up, and
        // the service sends STATUS_CONNECTED for MasterDNS through the same
        // channel. So a MAIN session made this bar say "Connected" with a stop
        // square. The engine process is the only DNS-owned fact, so that is what
        // it reads now. The relationship is deliberately one-way: DNS shows up
        // on MAIN (showConnectionProgress / showConnected / beginVerification
        // are untouched), but MAIN never shows up here.
        val dnsRunning = MasterDnsEngine.isRunning || SlipNetEngine.isRunning
        val dnsSelected = selectedProtocol == Protocol.MASTERDNS
        // 3.4.48: a live process is NOT a connected session. The engine is
        // spawned before the service sends STATUS_CONNECTED and before the
        // verification gate closes, so through the whole resolver scan
        // "!verifyInFlight" was true while the dial still said CONNECTING — and
        // the bar claimed Connected first. The dial owns the verdict (only
        // showConnected()/showDegraded() set CONNECTED/DEGRADED, and only after
        // verification), so the bar mirrors that instead of inferring its own.
        val sessionConnected = dnsRunning && (
            visualState == OrbitDialView.State.CONNECTED ||
                visualState == OrbitDialView.State.DEGRADED
            )
        val verifying = dnsRunning && verifyInFlight
        // The engine is started by the service after the TUN is up, so between
        // the tap and process?.isAlive there is a window where dnsRunning is
        // still false; visualState CONNECTING covers it while DNS is selected.
        // masterDnsSwitchPending covers the swap window the tap opened: MAIN is
        // down, the DNS connect has not been issued yet, so neither dnsRunning
        // nor CONNECTING is true and the bar would flash "Not connected".
        val connecting = (dnsRunning && visualState == OrbitDialView.State.CONNECTING) ||
            (dnsSelected && (visualState == OrbitDialView.State.CONNECTING || masterDnsSwitchPending))

        // Verifying sits above the plain start window on purpose: during the
        // resolver scan both are true, and the scan is the more specific truth.
        // Every row that is not idle shows the stop square: while starting it is
        // a stop square that spins (cancel is exactly what a tap does), and when
        // up it is the same square standing still. Only the idle row is a play
        // triangle on the primary colour.
        val row = when {
            sessionConnected -> BarRow(Strings.t("Connected"), connected, R.drawable.ic_stop_24dp, false)
            verifying -> BarRow(Strings.t("Verifying…"), palette.danger, R.drawable.ic_stop_24dp, true)
            connecting -> BarRow(Strings.t("Connecting…"), palette.danger, R.drawable.ic_stop_24dp, true)
            else -> BarRow(Strings.t("Not connected"), palette.danger, R.drawable.ic_play_24dp, false)
        }
        val label = row.label
        // 3.4.71: while a DNS connect is scanning, the live numbers ride on this
        // same row — `Connecting… · Scanning resolvers 16 / 7629 · 8 healthy` —
        // and MAIN prints the identical string. A session with no counts yet
        // keeps the plain word (never "0 / 0").
        // 3.4.86: in proxy mode the engine scans after the session is Connected,
        // so the numbers stay on the Connected row until the scan settles
        // instead of vanishing the moment the s0 listener answers.
        val proxyScanLive =
            sessionConnected && TunnelStatus.isProxyMode && !dnsScanFinished()
        val shownLabel =
            if (verifying || connecting || proxyScanLive) (dnsScanLabelLine() ?: label) else label
        val dotColor = row.dotColor
        val icon = row.icon
        val spinning = row.spinning
        status.text = shownLabel
        dot.background = statusDot(dotColor)
        button.setImageResource(icon)
        // Red for the whole session, primary only when idle — the same danger
        // accent the app already uses for stop and failure. Painted on a state
        // change only, so it is not a per-frame cost.
        button.background = roundedBackground(
            if (sessionConnected || spinning) palette.danger else palette.primary,
            999, android.graphics.Color.TRANSPARENT,
        )
        // The spin is driven by this bar's own rows alone — not by the MAIN dial,
        // not by the engine process. Leaving Connecting/Verifying stops it.
        setMasterDnsBarSpinning(spinning, button)

        // The info line is the exit, the same pair MAIN's exit card shows: flag,
        // then address. It is read from the values MAIN already measures — the
        // service's core-measured IP and the activity's resolved country — so
        // nothing new is looked up here. When either is missing the line is
        // hidden rather than showing a guess (IpFormatter.flag() falls back to
        // the globe for anything it cannot place).
        if (sessionConnected) {
            val ip = MsnGuardVpnService.lastMeasuredExitIp().ifBlank { coreExitIp }
            val country = coreExitCountry
            val unavailable = ip.isBlank() || ip == Strings.t("IP unavailable") ||
                !IpFormatter.isRealCountry(country)
            if (unavailable) {
                info.visibility = View.GONE
            } else {
                info.text = "${IpFormatter.flag(country)} ${IpFormatter.fit(ip).text}"
                info.visibility = View.VISIBLE
            }
        } else {
            info.visibility = View.GONE
        }
    }

    /**
     * 3.4.49: starts or stops the bar button's spin.
     *
     * Started only while this bar's own row is Connecting… or Verifying…, and
     * stopped the moment it leaves them — including on error and disconnect —
     * with `rotation` put back to 0 so the square never freezes at an angle.
     *
     * Stopping is idempotent and starting while it already runs is a no-op, so
     * a state flapping between two rows cannot stack two animators on the view.
     * Linear on purpose: a stop square that eases in and out reads as a pulse,
     * and the point here is "still working", not decoration.
     */
    private fun setMasterDnsBarSpinning(spinning: Boolean, view: ImageView) {
        if (!spinning) {
            masterDnsBarSpin?.cancel()
            masterDnsBarSpin = null
            masterDnsBarSpinView = null
            view.rotation = 0f
            return
        }
        // A rebuilt bar brings a new ImageView. Reusing the old animator would
        // leave the new square frozen, so only the same view may keep spinning.
        val running = masterDnsBarSpin
        if (running != null && running.isStarted && masterDnsBarSpinView === view) return
        if (running != null) {
            running.cancel()
            masterDnsBarSpin = null
        }
        val animator = ObjectAnimator.ofFloat(view, View.ROTATION, 0f, 360f).apply {
            // One turn per second, constant speed, forever — View.rotation is a
            // transform, so this rotates the rasterised vector instead of
            // redrawing it every frame.
            duration = 1000L
            interpolator = LinearInterpolator()
            repeatCount = android.animation.ValueAnimator.INFINITE
            repeatMode = android.animation.ValueAnimator.RESTART
        }
        animator.addListener(object : AnimatorListenerAdapter() {
            override fun onAnimationEnd(animation: Animator) {
                if (masterDnsBarSpin === animation) {
                    masterDnsBarSpin = null
                    masterDnsBarSpinView = null
                }
                view.rotation = 0f
            }
        })
        masterDnsBarSpin = animator
        masterDnsBarSpinView = view
        animator.start()
    }

    /**
     * Runs the connection test on tap while connected: one request through the
     * tunnel via the same [pingAnyEndpoint] the MAIN page uses, then shows the
     * measured time and the exit IP. Nothing runs while disconnected.
     */
    private fun onMasterDnsBarInfoTapped() {
        // Gated on the engine, like the bar itself: otherwise tapping the DNS
        // bar while MAIN is up ran the probe through the MAIN tunnel and
        // reported its result on the DNS bar.
        if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) return
        if (verifyInFlight) return
        Thread {
            val result = pingAnyEndpoint()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                // The result is a one-shot message, so it is a toast. The info
                // line is reserved for the exit address above.
                toastShort(if (result != null) {
                    Strings.tf("Connection succeeded in %s ms", result.second.toLong())
                } else {
                    Strings.t("Connection failed")
                })
                renderMasterDnsBar()
            }
        }.apply { isDaemon = true; start() }
    }

    /**
     * The config editor — add (null) or edit (existing). A house-style page:
     * back button + title, one card per field, Save at the bottom. Fields per
     * the request: remark, domain, encryption key, method (0-5), resolvers
     * (prefilled from the bundled default), Fast mode, advanced TOML.
     */
    private var masterDnsEditorPage: View? = null
    private var masterDnsEditorFields: MutableMap<String, EditText> = mutableMapOf()

    /**
     * 3.4.64: run when the editor page is replaced, so what the page
     * registered — its scan-event receiver — is released with it.
     */
    private var masterDnsEditorCleanup: (() -> Unit)? = null

    /** The tuning base, parsed once: ~74 fields read and compiled from assets. */
    private val masterDnsTuningFields: List<MasterDnsTuning.Field> by lazy {
        MasterDnsTuning.parse(
            assets.open(MasterDnsTuning.TUNING_BASE_ASSET).bufferedReader().use { it.readText() },
        )
    }

    private fun editMasterDnsConfig(
        existing: MasterDnsConfigs.Config?,
        prefillResolvers: String? = null,
        /**
         * 3.4.51: the LOCKED profile's page is this same editor in locked view.
         *
         * Reimplementing the DNS block for it would have meant two sets of
         * resolver controls that could disagree — the prompt is explicit that
         * the existing ones are reused. So the page comes from here, and this
         * flag decides what is built and what is left out.
         */
        lockedView: Boolean = false,
    ) {
        // 3.4.51 red line: a locked profile is NOT editable and never opened as
        // one. Until the admin password unlocks it, the page it opens offers the
        // locked view below — its terms, its DNS rows, Unlock and Delete — and
        // never the rest of the editor.
        if (existing != null && existing.isLocked && !lockedView) {
            showLockedProfilePage(existing)
            return
        }
        // 3.4.61: a locked page no longer asks the engine family what may be
        // edited — every engine hides the same five identity rows (DNS engine,
        // Remark, Domain, Encryption key, Method) and leaves Fast, Parallel MTU,
        // Advance and the resolver group live. Credentials keep their own gate,
        // because only some SlipNet modes have a credential pair at all.
        val lockedCreds = lockedView && existing != null && SlipNetLock.canEditCreds(existing)
        masterDnsEditorPage?.let(pageHost::removeView)
        // The previous editor's receiver must not outlive its page.
        masterDnsEditorCleanup?.invoke()
        masterDnsEditorCleanup = null
        masterDnsEditorFields = mutableMapOf()
        masterDnsAdvanceValues = mutableMapOf()
        // The previous editor's hooks point at a detached page.
        masterDnsProfileRefresh = null
        masterDnsAdvanceRebuild = null
        masterDnsProfileDropdown = null
        rebuildCottenSection = null
        masterDnsCottenNumberFields.clear()
        masterDnsMethodValue = existing?.method ?: 1
        // An import is the user's own list, so it always opens as Custom.
        masterDnsResolverSource = if (!prefillResolvers.isNullOrBlank()) {
            MasterDnsResolvers.SOURCE_CUSTOM
        } else {
            MasterDnsResolvers.normalize(existing?.resolverSource, existing?.resolvers.orEmpty())
        }
        masterDnsEditorExisting = existing

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(24))
        }

        // Header: back + title. A locked profile gets its own header — the lock
        // glyph, its title, and Save in the top bar (the only action it has).
        if (lockedView) {
            content.addView(LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                addView(createHeaderBackButton { closeMasterDnsEditor() }, LinearLayout.LayoutParams(dp(44), dp(44)))
                addView(ImageView(this@MainActivity).apply {
                    setImageResource(R.drawable.ic_lock_24dp)
                    setColorFilter(MUTED)
                    scaleType = ImageView.ScaleType.FIT_CENTER
                }, LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginStart = dp(2) })
                addView(label(Strings.t("Locked Profile"), 20f, INK, TypefaceStyle.MEDIUM).apply {
                    setPaddingRelative(dp(6), 0, 0, 0)
                }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                if (lockedView) {
                    addView(label(Strings.t("Save"), 15f, primary, TypefaceStyle.MEDIUM).apply {
                        isClickable = true
                        isFocusable = true
                        setPadding(dp(14), dp(10), dp(14), dp(10))
                        setOnClickListener { saveLockedProfileEdits(existing) }
                    })
                }
            })
        } else {
            content.addView(LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                addView(createHeaderBackButton { closeMasterDnsEditor() }, LinearLayout.LayoutParams(dp(44), dp(44)))
                addView(label(
                    if (existing == null) Strings.t("Add config") else Strings.t("Edit config"),
                    20f, INK, TypefaceStyle.MEDIUM,
                ).apply { setPaddingRelative(dp(4), 0, 0, 0) })
            })
        }

        // Basic / Advance segmented tabs. Only one body is visible at a time.
        val basicBody = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val advanceBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        val basicTab = masterDnsTabButton(Strings.t("Basic Setting"))
        val advanceTab = masterDnsTabButton(Strings.t("Advance Setting"))
        // Filled in once the Advance builder exists further down; a tap that
        // arrives before the deferred build runs builds the tab synchronously.
        var ensureAdvanceBuilt: () -> Unit = {}

        fun select(basic: Boolean) {
            basicBody.visibility = if (basic) View.VISIBLE else View.GONE
            advanceBody.visibility = if (basic) View.GONE else View.VISIBLE
            masterDnsStyleTab(basicTab, basic)
            masterDnsStyleTab(advanceTab, !basic)
            if (!basic) ensureAdvanceBuilt()
        }
        basicTab.setOnClickListener { select(true) }
        advanceTab.setOnClickListener { select(false) }
        // Plain TabRow: the selected tab is marked by a 2dp underline, not by a
        // coloured pill. A hairline runs the full width underneath.
        // 3.4.61: a locked profile has both tabs. Only its identity is hidden;
        // Fast, Parallel MTU and every Advance row are the owner's to change.
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(basicTab, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(advanceTab, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = dp(14) })
        content.addView(View(this).apply { setBackgroundColor(DIVIDER) },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)))
        select(true)

        // ---- Basic tab ----

        /**
         * A caption that always sits ABOVE the box.
         *
         * The previous editor set a TextInputLayout hint AND an EditText hint,
         * so an empty field drew two labels on top of each other and read as
         * if it were filled — which is how Save came to reject a Remark that
         * only ever held a hint. One caption, outside the box, cannot do that.
         */
        fun caption(text: String): TextView = label(text, 12f, MUTED, TypefaceStyle.REGULAR)

        /** Caption + control: the layout every field on both tabs now shares. */
        fun group(title: String, control: View, gapDp: Int = 12): LinearLayout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(gapDp), 0, 0)
                addView(caption(title))
                addView(control, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(4) })
            }

        /** The bare outline box: 8dp corners, no hint, no extra chrome. */
        fun outline(): com.google.android.material.textfield.TextInputLayout =
            com.google.android.material.textfield.TextInputLayout(this).apply {
                isHintEnabled = false
                boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                // 3.4.86: black in Light — this is the Basic-tab box and the box
                // field() hands the editor here. Dark keeps the fallback.
                boxStrokeColor = dnsBoxStroke(DIVIDER)
            }

        /**
         * Every Basic-tab row that the engine decides the POSITION of.
         *
         * The order is not fixed: the eight SlipNet modes read Remark and
         * Domain at the top and the resolver group in the middle, while
         * Storm/Cotten keep their original order. Building the rows once and
         * re-adding the SAME views (never a second copy) is what lets the
         * order change without losing anything typed.
         */
        val rowViews = LinkedHashMap<String, LinearLayout>()

        fun field(
            key: String, title: String, initial: String,
            inputType: Int, multiline: Boolean = false,
            host: LinearLayout = basicBody,
            ltr: Boolean = false,
        ): com.google.android.material.textfield.TextInputEditText {
            val box = outline()
            val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                setText(initial)
                setTextColor(INK)
                textSize = 14f
                this.inputType = inputType
                if (multiline) {
                    minLines = 3
                    gravity = Gravity.TOP or Gravity.START
                } else setSingleLine(true)
                // RTL: a box that holds only IPs, keys or numbers is LTR
                // content. On a Persian page its start resolves to the right
                // edge and every line hugged the wrong side; Remark and Domain
                // are left alone because a remark is written in Persian.
                if (ltr) {
                    textDirection = android.view.View.TEXT_DIRECTION_LTR
                    gravity = (if (multiline) Gravity.TOP else Gravity.CENTER_VERTICAL) or Gravity.LEFT
                }
            }
            box.addView(edit)
            masterDnsEditorFields[key] = edit
            // Any edit to a Basic field can move the derived profile.
            if (key == "mtuParallel") {
                edit.addTextChangedListener(object : android.text.TextWatcher {
                    override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                    override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {
                        masterDnsProfileRefresh?.invoke()
                    }
                    override fun afterTextChanged(s: android.text.Editable?) {}
                })
            }
            val row = group(title, box)
            // A legacyHost field stays where its container puts it; everything
            // else is parked for applyBasicRows, which owns the order.
            if (host === basicBody) rowViews[key] = row else host.addView(row)
            return edit
        }

        // DNS engine (3.4.46): the first field of the Basic tab. Choosing an
        // engine rebuilds only the section below it, so the form stays open and
        // nothing typed above is lost. The other engine's settings are kept.
        // 3.4.51: a NEW profile opens on MasterDNS (row 0). It is the same
        // client as StormDNS, so an untouched dropdown saves engine="masterdns"
        // and behaves exactly like a StormDNS profile — only the label differs.
        masterDnsEngineValue = existing?.engine ?: MasterDnsConfigs.ENGINE_MASTERDNS
        // 3.4.90: a new profile opens on the default (8), an existing one on what
        // it stored — the same rule every other Basic row follows.
        masterDnsHealthyResolvers =
            existing?.healthyResolvers ?: MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT
        masterDnsCotten = existing?.cotten ?: CottenDnsSettings.DEFAULTS
        masterDnsSlipnet = existing?.slipnet ?: SlipNetSettings.DEFAULTS
        masterDnsCottenNumberFields.clear()
        // 3.4.51: the dropdown carries eleven rows — ten engine ids plus the
        // MasterDNS alias, which is the same client as StormDNS. The label
        // comes from the engine id so a new mode never needs a second list
        // kept in sync here.
        val engineLabels = MasterDnsConfigs.engines.map { MasterDnsConfigs.engineLabelFor(it) }
        val engineBox = masterDnsDropdown(
            engineLabels,
            MasterDnsConfigs.engines.indexOf(masterDnsEngineValue).coerceAtLeast(0),
        ) { pos ->
            val chosen = MasterDnsConfigs.engines.getOrElse(pos) { MasterDnsConfigs.ENGINE_STORM }
            if (chosen != masterDnsEngineValue) {
                masterDnsEngineValue = chosen
                basicBody.post { rebuildCottenSection?.invoke() }
            }
        }
        // The engine row leads both orders; it is only re-added, never rebuilt.
        val engineRow = group(Strings.t("DNS engine"), engineBox)

        // Container for the per-engine settings: empty for StormDNS, Cotten for
        // CottenDNS, the SlipNet block for the eight SlipNet modes. Rebuilt in
        // place when the engine or any control inside it changes.
        val cottenHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        // Where the shared resolver group (source + list + import) lives.
        // Storm and Cotten read it at the bottom of the form; SlipNet reads it
        // in the middle, right after DNS transport, so the SAME views are
        // re-parented into the SlipNet block instead of a second copy existing.
        val resolverHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        // The MasterDNS-only fields (SecureStore key + encryption method) live
        // in their own container: a SlipNet profile has a public key inside the
        // profile and its engines fix their own crypto, so showing them there
        // would offer choices that do nothing.
        val legacyHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        // 3.4.51: a locked profile's header facts. Nothing from the profile
        // itself is printed — the engine's name, the account it dials as, and
        // its terms are all the page may say.
        val lockedHeaderHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        if (lockedView && existing != null) {
            lockedHeaderHost.addView(label(
                Strings.t(MasterDnsConfigs.engineLabel(existing)), 13f, MUTED,
            ).apply { setPadding(0, dp(14), 0, 0) })
            val username = SlipNetLock.usernameOf(existing)
            if (username.isNotEmpty()) {
                lockedHeaderHost.addView(label(
                    Strings.tf("%s: %s", Strings.t("Username"), username), 13f, MUTED,
                ).apply { setPadding(0, dp(8), 0, 0) })
            }
            lockedHeaderHost.addView(label(
                if (existing.allowSharing) Strings.t("Re-sharing: Allowed") else Strings.t("Re-sharing: Disabled"),
                13f, MUTED,
            ).apply { setPadding(0, dp(8), 0, 0) })
            if (existing.expirationDate > 0L) {
                lockedHeaderHost.addView(label(
                    Strings.tf("Expires %s", expireDateText(existing.expirationDate)), 13f, MUTED,
                ).apply { setPadding(0, dp(8), 0, 0) })
            }
            if (existing.boundDeviceId.isNotBlank()) {
                val mine = !SlipNetLock.boundToAnotherDevice(existing, SlipNetLock.deviceId(this))
                lockedHeaderHost.addView(label(
                    if (mine) Strings.t("Locked to this device") else Strings.t("This profile is locked to another device"),
                    13f, MUTED,
                ).apply { setPadding(0, dp(8), 0, 0) })
            }
            // 3.4.64: the page's bottom Unlock and Delete buttons are gone, and
            // with them the strip that held them. Both actions are still on the
            // page — Unlock in the "Locked Profile" row at the top
            // (lockedIdentityRow) and Delete as the card's trash icon in the DNS
            // list, with the same confirm dialog.
        }
        // Filled in once every Basic row exists; the rebuild hooks below call
        // it through this forward declaration.
        var applyBasicRows: () -> Unit = {}
        rebuildCottenSection = {
            cottenHost.removeAllViews()
            masterDnsCottenNumberFields.clear()
            when {
                masterDnsEngineValue == MasterDnsConfigs.ENGINE_COTTEN ->
                    cottenHost.addView(buildCottenSection(onRebuild = { rebuildCottenSection?.invoke() }))
                MasterDnsConfigs.isSlipNet(masterDnsEngineValue) ->
                    cottenHost.addView(buildSlipNetSection(
                        // Posted: a control inside the section asks for this
                        // rebuild, and it must not be detached mid-dispatch.
                        // Delayed past the switch animation (~250ms) so no
                        // toggle ever loses its animation to a rebuild.
                        onRebuild = { basicBody.postDelayed({ rebuildCottenSection?.invoke() }, 280) },
                        resolverHost = resolverHost,
                        // 3.4.61: the block is always filtered on a locked page —
                        // what it hides is the profile's identity, and that is
                        // hidden for every engine, not only SlipNet.
                        lockedView = lockedView,
                        hiddenResolverCount = when {
                            lockedView && existing?.resolversHidden == true ->
                                SlipNetSettings.resolverTokens(existing.resolvers).size
                            else -> -1
                        },
                        allowCreds = lockedCreds,
                    ))
            }
            legacyHost.visibility =
                if (MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) View.GONE else View.VISIBLE
            applyBasicRows()
        }

        field("remark", Strings.t("Remark"), existing?.remark ?: "", InputType.TYPE_CLASS_TEXT)
        field("domain", Strings.t("Domain"), existing?.domain ?: "", InputType.TYPE_CLASS_TEXT)
        field("key", Strings.t("Encryption key"),
            existing?.let { MasterDnsConfigs.getKey(this, it.id) } ?: "",
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
            host = legacyHost)

        // Method: a real dropdown, default XOR (index 1) — the model's own
        // fallback, and what the commit that added this page promised.
        legacyHost.addView(group(
            Strings.t("Method"),
            masterDnsDropdown(masterDnsMethodLabels(), masterDnsMethodValue.coerceIn(0, 5)) { pos ->
                masterDnsMethodValue = pos
            },
        ))

        // 3.4.90: how many healthy resolvers the session waits for before it
        // connects. Three values only — the request's list — through the SAME
        // shared dropdown the engine, method and resolver-source rows use, so
        // the chevron, its rotation and its open/close behaviour come with it
        // unchanged (END_ICON_DROPDOWN_MENU owns that; nothing is added here).
        // The number reaches the engine as MTU_EARLY_START_TARGET and is the
        // cohort the session's download MTU is chosen against, which is why the
        // two larger rows exist at all.
        //
        // 3.4.91: ONE view, two pages. It starts in legacyHost for the ordinary
        // order and applyLockedRows re-parents the very same view on a locked
        // profile — a second copy would be a second EditText writing one state,
        // and the last-built one would win.
        val healthyResolversRow = run {
            val options = MasterDnsConfigs.HEALTHY_RESOLVERS_OPTIONS
            val chosen = options.indexOf(masterDnsHealthyResolvers).takeIf { it >= 0 }
                ?: options.indexOf(MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT)
            val block = group(
                Strings.t("Healthy resolvers before connect"),
                masterDnsDropdown(options.map { it.toString() }, chosen) { pos ->
                    masterDnsHealthyResolvers = options.getOrElse(pos) {
                        MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT
                    }
                },
            )
            // The hint under the dropdown, built exactly like mtuCaptionRow: the
            // same 12.5sp MUTED line at a 6dp top margin, so the two captions on
            // this tab read as one family. It is inside the row's own view, so
            // the locked page gets it with the row itself — no second copy.
            block.addView(label(
                Strings.t("A higher number means a later first connection, but better connection quality and speed."),
                12.5f, MUTED,
            ).apply {
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(6) }
            })
            block
        }
        legacyHost.addView(healthyResolversRow)

        // Parallel MTU tests: integer 1..10000, default 50 (owned by Basic).
        // 3.4.81: shows the saved number, and 50 whenever the config has none —
        // the old `?: "50"` sat behind a let that could still hand back a blank
        // or a saved value the range check would later refuse.
        val savedParallelism = existing?.let { masterDnsAdvanceOf(it)[MasterDnsTuning.MTU_PARALLELISM_KEY] }
            ?.trim()?.toIntOrNull()?.takeIf { it in 1..10000 }
        field("mtuParallel", Strings.t("Parallel MTU tests"),
            (savedParallelism ?: MasterDnsTuning.DEFAULT_MTU_PARALLELISM).toString(),
            InputType.TYPE_CLASS_NUMBER, ltr = true)
        val mtuCaptionRow = label(
            Strings.t("More parallel MTU tests can make the first connection faster, but may put pressure on the phone."),
            12.5f, MUTED,
        ).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(6) }
        }

        // Fast: a real switch, wired to STARTUP_MODE by MasterDnsEngine.
        val fastRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(12), 0, 0)
        }
        val fastText = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        fastText.addView(label(Strings.t("Fast mode"), 15f, INK, TypefaceStyle.MEDIUM))
        fastText.addView(
            label(
                Strings.t("On: scan once, then use saved valid resolvers. Off: scan every time."),
                12.5f, MUTED,
            ),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) },
        )
        fastRow.addView(fastText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        val fastSwitch = dnsSwitch(existing?.fastMode ?: true).apply {
            setOnCheckedChangeListener { _, on ->
                masterDnsFastValue = on
                // 3.4.80: the profile label reads this switch, so it has to be
                // re-derived the moment it moves, not at the next edit.
                masterDnsProfileRefresh?.invoke()
            }
        }
        masterDnsFastValue = fastSwitch.isChecked
        fastRow.addView(fastSwitch)
        fastRow.layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        )

        // Resolver source: which list actually reaches the engine. The two
        // built-ins live in assets and leave the box empty; typing, pasting or
        // importing flips this to Custom, so exactly one of the two is ever
        // authoritative. Same dropdown component as Method, chevron included.
        // 3.4.64: the labels are a mutable list because the lists the user
        // saves from a scan are added to the menu while the page is open; the
        // source each label stands for is kept beside it, in the same order.
        val resolverSourceLabels = MasterDnsResolvers.sources().map { Strings.t(MasterDnsResolvers.labelKey(it)) }.toMutableList()
        var resolverSourceOrder: List<String> = MasterDnsResolvers.sources()
        var resolverBox: com.google.android.material.textfield.TextInputLayout? = null
        var resolverEdit: com.google.android.material.textfield.TextInputEditText? = null
        var resolverGuard = false
        // 3.4.63: set once the Scan button's state exists (it is declared
        // further down). A change to the source or to the list drops the
        // position a Resume would have continued from. 3.4.64: a scan's
        // position now lives in the scan service, so this is a no-op.
        var clearResumeHook: () -> Unit = {}

        /** Placeholder inside the empty box names the built-in list it stands for. */
        fun applyResolverHint() {
            val edit = resolverEdit ?: return
            edit.hint = MasterDnsResolvers.hintKey(masterDnsResolverSource)?.let { Strings.t(it) } ?: ""
            edit.setHintTextColor(MUTED)
        }

        /** Puts the dropdown label back in step after a text-driven switch. */
        fun syncResolverLabel() {
            val index = resolverSourceOrder.indexOf(masterDnsResolverSource).coerceAtLeast(0)
            (resolverBox?.getChildAt(0) as? android.widget.AutoCompleteTextView)
                ?.setText(resolverSourceLabels.getOrElse(index) { "" }, false)
        }

        val resolverSourceDropdown = masterDnsDropdown(
            resolverSourceLabels.toList(),
            resolverSourceOrder.indexOf(masterDnsResolverSource).coerceAtLeast(0),
        ) { pos ->
            masterDnsResolverSource =
                resolverSourceOrder.getOrElse(pos) { MasterDnsResolvers.DEFAULT_SOURCE }
            // The list the page stands for has changed: a stopped scan's
            // position no longer belongs to it.
            clearResumeHook()
            when {
                MasterDnsResolvers.isBuiltIn(masterDnsResolverSource) -> {
                    // Picking a built-in discards whatever the box held: the list it
                    // stands for comes from assets, and keeping both would leave two
                    // answers to the same question.
                    resolverGuard = true
                    resolverEdit?.setText("")
                    resolverGuard = false
                }
                SavedResolverLists.find(this, masterDnsResolverSource) != null -> {
                    // Picking a saved list fills the box with it, exactly as picking
                    // 7629 stands for that list: what the user sees is what connects.
                    resolverGuard = true
                    resolverEdit?.setText(MasterDnsResolvers.read(this, masterDnsResolverSource))
                    resolverGuard = false
                }
            }
            applyResolverHint()
            // A built-in stands for thousands of resolvers, a custom box for as
            // many as it holds — that count is what gates mode/spread (D2).
            // Posted: this dropdown lives inside the block being rebuilt.
            basicBody.post { rebuildCottenSection?.invoke() }
        }
        resolverBox = resolverSourceDropdown
        val resolverSourceRow = group(Strings.t("Resolver source"), resolverSourceDropdown)

        // Resolvers: multi-line, and empty while a built-in list is selected.
        // 3.4.51: a record may hide its resolvers (field 36/37). They are kept
        // for the ENGINE and never painted here — the box opens empty, and save
        // preserves the stored list (see saveMasterDnsConfig).
        val resolverField = field("resolvers", Strings.t("DNS Resolver"),
            when {
                existing?.resolversHidden == true -> ""
                // A locked page must show the record's own list so it can be
                // edited; the source dropdown may be any built-in, not custom.
                lockedView -> existing?.resolvers.orEmpty()
                masterDnsResolverSource == MasterDnsResolvers.SOURCE_CUSTOM ->
                    prefillResolvers ?: existing?.resolvers.orEmpty()
                else -> ""
            },
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE, multiline = true,
            // IPs and ports: LTR content, so they are not right-aligned in fa.
            ltr = true)
        rowViews["resolvers"]?.addView(caption(Strings.t("IP or domain (host:port)"))
            .apply { setPadding(0, dp(2), 0, 0) })
        resolverEdit = resolverField
        applyResolverHint()
        resolverField.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: android.text.Editable?) {
                // A programmatic clear (picking a built-in) is not the user typing.
                if (resolverGuard) return
                if (s.isNullOrBlank()) return
                // The user changed the list: a stopped scan's position no
                // longer belongs to it, whatever the source ends up being.
                clearResumeHook()
                if (masterDnsResolverSource == MasterDnsResolvers.SOURCE_CUSTOM) return
                masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM
                syncResolverLabel()
                applyResolverHint()
            }
        })
        // The resolver count decides whether Resolver mode is shown at all
        // (D2), so the section is rebuilt when the box loses focus — never on
        // each keystroke, which would steal the cursor mid-word.
        resolverField.setOnFocusChangeListener { _, hasFocus ->
            if (!hasFocus && MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) {
                val now = SlipNetSettings.resolverTokens(resolverField.text?.toString().orEmpty()).size
                if (now != masterDnsResolverCountAtBuild) {
                    basicBody.post { rebuildCottenSection?.invoke() }
                }
            }
        }
        val importResolversRow = createSettingsButton(Strings.t("Import DNS resolvers from TXT")) {
            importMasterDnsResolvers()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
                .apply { topMargin = dp(10) }
        }

        // 3.4.62 – 3.4.64: Scan — the one button and the one status line for
        // both probes. Storm/Cotten run the engine's own `--scan-only` probe
        // (EngineScanner); the eight SlipNet modes run SlipNet's two-phase scan
        // (SlipNetResolverScan). Everything around the probe — the button's
        // three states, the status line, keeping a partial result and Resume —
        // is shared, so the two paths differ only in the probe and the numbers
        // it answers with.
        //
        // 3.4.64: the scan runs in ResolverScanService, not on a thread this
        // page owns. The page starts a scan, or — when it opens while one runs —
        // re-attaches to it, and reads the service's session for its state.
        // Leaving the page no longer stops a scan; only Stop does.
        val scanStatus = label("", 12f, MUTED).apply {
            visibility = View.GONE
            setPadding(0, dp(6), 0, 0)
        }
        // The buttons themselves, once built (they are declared further down;
        // the functions above them only ever run after the page is built).
        var scanButtonView: TextView? = null
        var saveScannedView: TextView? = null

        fun setScanButton(text: String) {
            val button = scanButtonView ?: return
            button.text = text
            button.contentDescription = text
        }

        fun scanStatusLine(text: String) {
            scanStatus.visibility = View.VISIBLE
            scanStatus.text = text
        }

        /** The scan the page is showing, when there is one in this process. */
        fun currentSession(): ResolverScanSession? = ResolverScanService.session

        /**
         * The healthy resolvers "Save Scanned Resolvers" would keep: only the
         * ones the scan itself called healthy.
         *
         * 3.4.66: until this build an empty scan list fell back to whatever the
         * box held, so a Custom or saved list — never scanned, or scanned
         * before any healthy resolver was found — turned the button on and its
         * whole unscanned content could be stored as a "scanned" list. The box
         * is not a scan result; "Last scan" is how an earlier result is
         * re-used.
         */
        fun healthyForSave(): List<String> = currentSession()?.healthy.orEmpty()

        /**
         * Writes [healthy] into the box as Custom — the same three steps typing
         * into it performs — or leaves the box alone when there is nothing to
         * write. Save stays the user's; this only fills the box.
         */
        fun writeHealthyIntoBox(healthy: List<String>) {
            if (healthy.isEmpty()) return
            resolverGuard = true
            resolverEdit?.setText(healthy.joinToString("\n"))
            resolverGuard = false
            masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM
            syncResolverLabel()
            applyResolverHint()
            basicBody.post { rebuildCottenSection?.invoke() }
        }

        /** Why a stopped scan stopped, as the status line's last word. */
        fun stopWord(reason: EngineScanner.StopReason?): String = when (reason) {
            EngineScanner.StopReason.STALLED -> Strings.t("stalled")
            EngineScanner.StopReason.ENGINE_EXITED -> Strings.t("engine exited early")
            else -> Strings.t("cancelled")
        }

        /**
         * The one progress line for both probes. 3.4.66: a SlipNet scan prints
         * its alive count as 3.4.63 did — «done / total · alive · healthy» —
         * while the engine's probe, which has no alive notion, keeps the two
         * numbers.
         */
        fun progressLine(done: Int, total: Int, alive: Int, healthy: Int, withAlive: Boolean): String {
            if (withAlive) {
                return Strings.tf("Scanning… %s · %s alive · %s healthy", "$done / $total", alive, healthy)
            }
            return Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)
        }

        /** Enables the save button only when there is at least one healthy resolver to keep. */
        fun renderSaveButton() {
            val has = healthyForSave().isNotEmpty()
            saveScannedView?.isEnabled = has
            saveScannedView?.alpha = if (has) 1f else 0.45f
        }

        /**
         * Paints the page from the service's session: the button's state, the
         * progress line and the save button. Safe to call at any time; it
         * reads, it never writes the session.
         */
        fun renderScanState() {
            val s = currentSession()
            when {
                s == null -> setScanButton(Strings.t("Scan resolvers"))
                s.running -> {
                    setScanButton(Strings.t("Stop"))
                    // 3.4.65: the live counts, which the service updates while
                    // the scan runs — the lists themselves are only folded in
                    // when a run ends, so they read 0 / 0 mid-scan.
                    // 3.4.66: a SlipNet scan also shows its alive count.
                    scanStatusLine(progressLine(s.done, s.total, s.aliveCount, s.healthyCount, s.tracksAlive))
                }
                s.canResume() -> setScanButton(Strings.t("Resume"))
                else -> setScanButton(Strings.t("Scan resolvers"))
            }
            renderSaveButton()
        }

        /** Rebuilds the Resolver source dropdown in place, so a freshly saved list is offered. */
        fun rebuildSourceDropdown() {
            val saved = SavedResolverLists.all(this)
            resolverSourceOrder = MasterDnsResolvers.sources(saved)
            val labels = resolverSourceOrder.map { source ->
                when {
                    MasterDnsResolvers.label(source, saved) == "Last scan" -> Strings.t("Last scan")
                    source.startsWith(SavedResolverLists.SOURCE_PREFIX) -> MasterDnsResolvers.label(source, saved)
                    else -> Strings.t(MasterDnsResolvers.labelKey(source))
                }
            }
            resolverSourceLabels.clear()
            resolverSourceLabels.addAll(labels)
            (resolverBox?.getChildAt(0) as? android.widget.AutoCompleteTextView)
                ?.setAdapter(FullListAdapter(this@MainActivity, labels))
            syncResolverLabel()
        }

        /**
         * Paints the end of a run from the service's session: the kept healthy
         * resolvers into the box, the status line, and Resume while unscanned
         * resolvers remain. A finished scan is also kept as the source
         * "Last scan".
         */
        fun renderScanEnd() {
            val s = currentSession() ?: return
            val end = ResolverScanService.lastEnd ?: return
            writeHealthyIntoBox(s.healthy)
            if (end.completed) {
                scanStatusLine(Strings.tf("%d healthy resolvers found", s.healthy.size))
                // The finished list becomes the one "Last scan" source,
                // rewritten rather than added to.
                SavedResolverLists.saveLastScan(this@MainActivity, s.healthy.joinToString("\n"))
                rebuildSourceDropdown()
            } else {
                scanStatusLine(
                    Strings.tf("Scan stopped — %d healthy resolvers kept", s.healthy.size) +
                        " · " + stopWord(end.reason)
                )
            }
            renderScanState()
        }

        /**
         * The profile the scan service rebuilds its TOML from: the editor's
         * current Domain, Method, key, Advance values and engine.
         */
        fun scanConfig(): MasterDnsConfigs.Config {
            val domain = masterDnsEditorFields["domain"]?.text?.toString()?.trim().orEmpty()
            return MasterDnsConfigs.Config(
                id = "resolver-scan",
                remark = "resolver scan",
                domain = domain,
                method = masterDnsMethodValue,
                resolvers = "",
                advanced = MasterDnsTuning.render(
                    masterDnsTuningFields, masterDnsAdvanceValues,
                    masterDnsAdvanceValues[MasterDnsTuning.MTU_PARALLELISM_KEY]?.toIntOrNull() ?: 50,
                ),
                fastMode = false,
                engine = masterDnsEngineValue,
                cotten = masterDnsCotten.normalized(),
            )
        }

        // 3.4.64: Workers — how many resolvers the scan tests at once, for both
        // probes. It changes the scan only; a connect keeps its own
        // "Parallel MTU tests" value. Kept across restarts.
        val scanWorkersPrefs = getSharedPreferences(ResolverScanTuning.PREFS, Context.MODE_PRIVATE)
        var scanWorkersSeek: android.widget.SeekBar? = null

        /** The Workers value the scan runs with, from the slider. */
        fun scanWorkers(): Int = ResolverScanTuning.clampWorkers(scanWorkersSeek?.progress?.plus(1))

        val scanWorkersValueLabel = label(
            ResolverScanTuning.parseWorkers(scanWorkersPrefs.getString(ResolverScanTuning.WORKERS_KEY, null)).toString(),
            14f, INK, TypefaceStyle.MEDIUM,
        )
        val scanWorkersRow = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(10), 0, 0)
        }

        /**
         * Starts one run of the right probe, in the scan service.
         *
         * A fresh start scans the list the page stands for from the top; a
         * Resume continues the stopped scan from its first unscanned resolver
         * and needs no list from the page. The service owns the scan from here.
         */
        fun startScan(resume: Boolean) {
            val domain = masterDnsEditorFields["domain"]?.text?.toString()?.trim().orEmpty()
            if (domain.isBlank()) {
                toastShort(Strings.t("Enter the domain first"))
                return
            }
            val s = currentSession()
            if (resume && (s == null || !s.canResume())) return
            val listText = if (resume) {
                ""
            } else if (MasterDnsResolvers.isBuiltIn(masterDnsResolverSource)) {
                MasterDnsResolvers.read(this, masterDnsResolverSource)
            } else {
                // Custom, or a saved list: the box holds it.
                resolverEdit?.text?.toString()?.trim().orEmpty().ifEmpty {
                    SavedResolverLists.resolversOf(this, masterDnsResolverSource).orEmpty()
                }
            }
            if (!resume && listText.isBlank()) {
                toastShort(Strings.t("No resolvers to scan"))
                return
            }
            val startedTotal = if (resume) {
                currentSession()?.total ?: 0
            } else if (MasterDnsConfigs.isSlipNet(masterDnsEngineValue)) {
                // The same count the service will scan: SlipNet's tokens,
                // or the engine's lines.
                SlipNetSettings.resolverTokens(listText).count { SlipNetEngine.resolverAddress(it) != null }
            } else {
                ResolverScanState.engineLines(listText).size
            }
            val keyText = masterDnsEditorFields["key"]?.text?.toString()?.trim().orEmpty()
            ResolverScanService.start(
                this, scanConfig(), keyText, listText, scanWorkers(), resume,
            )
            // The service's session appears on its own thread; the state is
            // painted again when the start lands and on every progress event.
            // The service's session is not built yet at this instant, so the
            // first line shows the list's size and zero done; the first
            // progress event replaces it with the live counts.
            scanStatusLine(
                progressLine(0, startedTotal, 0, 0, MasterDnsConfigs.isSlipNet(masterDnsEngineValue))
            )
            scanButtonView?.text = Strings.t("Stop")
            scanButtonView?.contentDescription = Strings.t("Stop")
        }

        /** Stops the running scan from the editor's button; the kept resolvers are kept. */
        fun stopScan() {
            ResolverScanService.stop(this)
        }

        /** The Workers value the scan runs with, from the slider. */
        scanWorkersRow.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(label(Strings.t("Workers"), 14f, INK, TypefaceStyle.MEDIUM),
                LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(scanWorkersValueLabel)
        })
        scanWorkersRow.addView(android.widget.SeekBar(this).apply {
            scanWorkersSeek = this
            max = ResolverScanTuning.MAX_WORKERS - ResolverScanTuning.MIN_WORKERS
            progress = ResolverScanTuning.parseWorkers(
                scanWorkersPrefs.getString(ResolverScanTuning.WORKERS_KEY, null)
            ) - ResolverScanTuning.MIN_WORKERS
            contentDescription = Strings.t("Workers")
            setOnSeekBarChangeListener(object : android.widget.SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(seekBar: android.widget.SeekBar?, progress: Int, fromUser: Boolean) {
                    val workers = ResolverScanTuning.clampWorkers(progress + ResolverScanTuning.MIN_WORKERS)
                    scanWorkersValueLabel.text = workers.toString()
                }

                override fun onStartTrackingTouch(seekBar: android.widget.SeekBar?) {}

                override fun onStopTrackingTouch(seekBar: android.widget.SeekBar?) {
                    val workers = ResolverScanTuning.clampWorkers(
                        (seekBar?.progress ?: 0) + ResolverScanTuning.MIN_WORKERS
                    )
                    scanWorkersPrefs.edit()
                        .putString(ResolverScanTuning.WORKERS_KEY, workers.toString())
                        .apply()
                }
            })
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        clearResumeHook = { }

        val scanResolversRow = createSettingsButton(Strings.t("Scan resolvers")) {
            val s = currentSession()
            when {
                s != null && s.running -> stopScan()
                s != null && s.canResume() -> startScan(resume = true)
                else -> startScan(resume = false)
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
                .apply { topMargin = dp(10) }
        }
        scanButtonView = scanResolversRow

        // 3.4.64: "Save Scanned Resolver" — keeps the healthy resolvers under a
        // name, as a list any config can then pick from Resolver source. It is
        // NOT the page's Save: that one stores the config.
        /** Asks for a name and keeps the healthy resolvers under it. */
        fun promptSaveScannedList() {
            val healthy = healthyForSave()
            if (healthy.isEmpty()) {
                toastShort(Strings.t("No resolvers to scan"))
                return
            }
            val suggested = (masterDnsEditorFields["remark"]?.text?.toString()?.trim().orEmpty().ifEmpty { "Scan" }) +
                " · " + java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(java.util.Date())
            val input = android.widget.EditText(this).apply {
                setText(suggested)
                setSingleLine()
                setHint(Strings.t("Name"))
            }
            android.app.AlertDialog.Builder(this)
                .setTitle(Strings.t("Save Scanned Resolvers"))
                .setView(input)
                .setPositiveButton(Strings.t("Save")) { _, _ ->
                    val name = input.text?.toString()?.trim().orEmpty()
                    val entry = SavedResolverLists.saveNamed(this, name, healthy.joinToString("\n"))
                    if (entry == null) {
                        toastShort(Strings.t("No resolvers to scan"))
                    } else {
                        // The saved list is offered at once, and picked: the box
                        // now stands for it.
                        masterDnsResolverSource = entry.source
                        rebuildSourceDropdown()
                        toastShort(Strings.tf("Saved %d resolvers as %s", healthy.size, entry.name))
                    }
                }
                .setNegativeButton(Strings.t("Cancel"), null)
                .show()
        }

        val saveScannedRow = createSettingsButton(Strings.t("Save Scanned Resolvers")) {
            promptSaveScannedList()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48))
                .apply { topMargin = dp(6) }
        }
        saveScannedView = saveScannedRow


        // The service reports each run's end; the page re-reads the session then.
        val scanReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action != ResolverScanService.ACTION_EVENT) return
                // 3.4.65: the service sends the same action for progress and for
                // the end of a run; the extra tells them apart.
                if (intent?.getBooleanExtra(ResolverScanService.EXTRA_PROGRESS, false) == true) renderScanState()
                else renderScanEnd()
            }
        }
        val scanFilter = IntentFilter(ResolverScanService.ACTION_EVENT)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(scanReceiver, scanFilter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(scanReceiver, scanFilter)
        }
        masterDnsEditorCleanup?.invoke()
        masterDnsEditorCleanup = { unregisterReceiver(scanReceiver) }

        // Opening the page while a scan runs re-attaches to it; a finished one
        // shows its result if the box does not already hold something else.
        if (currentSession()?.running == true) renderScanState()
        else if (ResolverScanService.lastEnd != null) renderScanEnd()
        renderSaveButton()


        // ---- the Basic tab's order, owned by the selected engine ----
        fun reparent(parent: LinearLayout, child: View?) {
            child ?: return
            (child.parent as? ViewGroup)?.removeView(child)
            parent.addView(child)
        }
        // 3.4.61: the locked page's body. Only the identity block is hidden —
        // DNS engine, Remark, Domain, Encryption key and Method are replaced by
        // one locked row carrying its own Unlock. Everything else the editor can
        // change, the locked page can change too, and Save writes it while
        // leaving the hidden identity and the lock's own terms untouched.
        val lockedIdentityRow = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(14), 0, 0)
            addView(LinearLayout(this@MainActivity).apply {
                gravity = Gravity.CENTER_VERTICAL
                addView(ImageView(this@MainActivity).apply {
                    setImageResource(R.drawable.ic_lock_24dp)
                    setColorFilter(MUTED)
                    scaleType = ImageView.ScaleType.FIT_CENTER
                }, LinearLayout.LayoutParams(dp(16), dp(16)))
                addView(label(Strings.t("Locked Profile"), 15f, INK, TypefaceStyle.MEDIUM).apply {
                    setPaddingRelative(dp(8), 0, 0, 0)
                }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(label(Strings.t("Unlock"), 15f, primary, TypefaceStyle.MEDIUM).apply {
                    isClickable = true
                    isFocusable = true
                    setPadding(dp(14), dp(8), dp(14), dp(8))
                    setOnClickListener { existing?.let { unlockSlipNetProfile(it) } }
                })
            })
            addView(label(
                Strings.t("Its settings are hidden until the profile is unlocked."),
                12.5f, MUTED, TypefaceStyle.REGULAR,
            ).apply { setPadding(0, dp(4), 0, dp(0)) })
        }
        // A list the sender hid stays hidden: the count is all this page may
        // print, and Save must not touch the stored lines.
        val hiddenResolversRow = label(
            Strings.tf("%d resolvers (hidden)", SlipNetSettings.resolverTokens(existing?.resolvers.orEmpty()).size),
            13f, MUTED, TypefaceStyle.REGULAR,
        ).apply { setPadding(0, dp(12), 0, 0) }

        val applyLockedRows: () -> Unit = {
            basicBody.removeAllViews()
            basicBody.addView(lockedHeaderHost)
            basicBody.addView(lockedIdentityRow)
            // The engine's own block: empty for Storm/Cotten, the transport and
            // credential rows for SlipNet. buildSlipNetSection already filters
            // identity out when lockedView is set.
            (cottenHost.parent as? ViewGroup)?.removeView(cottenHost)
            basicBody.addView(cottenHost)
            reparent(basicBody, rowViews["mtuParallel"])
            reparent(basicBody, mtuCaptionRow)
            reparent(basicBody, fastRow)
            // 3.4.91: the same row the ordinary page shows, re-parented — a
            // locked profile can change the number too (Parallel MTU and Fast
            // are already offered here), and saveLockedProfileEdits stores it.
            reparent(basicBody, healthyResolversRow)
            if (resolverHost.parent == null) {
                // No engine block claimed it (Storm/Cotten, or DoH): the group
                // belongs here, and only when the sender did not hide the list.
                if (existing?.resolversHidden == true) {
                    basicBody.addView(hiddenResolversRow)
                } else {
                    reparent(resolverHost, resolverSourceRow)
                    reparent(resolverHost, rowViews["resolvers"])
                    reparent(resolverHost, importResolversRow)
                    reparent(resolverHost, scanWorkersRow)
                    reparent(resolverHost, scanResolversRow)
                    reparent(resolverHost, saveScannedRow)
                    reparent(resolverHost, scanStatus)
                    basicBody.addView(resolverHost)
                }
            }
        }
        applyBasicRows = rows@{
            if (lockedView) {
                applyLockedRows()
                return@rows
            }
            val slip = MasterDnsConfigs.isSlipNet(masterDnsEngineValue)
            basicBody.removeAllViews()
            // SlipNet's editor reads Remark and Domain at the top, right under
            // the engine picker; Storm/Cotten keep the order they shipped with.
            reparent(basicBody, engineRow)
            if (slip) {
                reparent(basicBody, rowViews["remark"])
                reparent(basicBody, rowViews["domain"])
                reparent(basicBody, cottenHost)
            } else {
                reparent(basicBody, cottenHost)
                reparent(basicBody, rowViews["remark"])
                reparent(basicBody, rowViews["domain"])
                reparent(basicBody, legacyHost)
            }
            reparent(basicBody, rowViews["mtuParallel"])
            reparent(basicBody, mtuCaptionRow)
            reparent(basicBody, fastRow)
            // The three resolver rows always live inside their container, in
            // this order; only the container's place (or its absence, under
            // DoH) depends on the engine.
            reparent(resolverHost, resolverSourceRow)
            reparent(resolverHost, rowViews["resolvers"])
            reparent(resolverHost, importResolversRow)
            reparent(resolverHost, scanWorkersRow)
            reparent(resolverHost, scanResolversRow)
            reparent(resolverHost, saveScannedRow)
            reparent(resolverHost, scanStatus)
            if (!slip) {
                // SlipNet parented it inside its own block; for every other
                // engine it stays where it has always been, at the bottom.
                reparent(basicBody, resolverHost)
            }
        }
        rebuildCottenSection?.invoke()

        // ---- Advance tab (generated from the engine's tuning base) ----
        val fields = masterDnsTuningFields
        val userOverrides = existing?.let { masterDnsAdvanceOf(it) } ?: emptyMap()

        // Values BEFORE views, and this order is load-bearing.
        //
        // saveMasterDnsConfig reads this map; MasterDnsTuning.render() skips a
        // key that is absent (raw.isEmpty() -> continue) and firstInvalid()
        // ignores it too. Until now the map only filled up as a side effect of
        // the eager row builder writing each key, so deferring those rows
        // without this loop would have made "edit the Remark on Basic and Save"
        // silently discard every Advance override on the config.
        for (f in fields) {
            masterDnsAdvanceValues[f.key] =
                MasterDnsTuning.display(f.kind, userOverrides[f.key] ?: f.defaultRaw)
        }

        // Profile picker: first thing on the Advance tab, built with the page so
        // it is there the moment the tab is tapped, before any deferred rows.
        // Changing it rewrites the values below and rebuilds the rows; the
        // picker never writes anything at save time.
        val profileState = masterDnsProfileState(fields, userOverrides)
        advanceBody.addView(masterDnsProfilePicker(profileState) { kind ->
            applyMasterDnsProfile(kind, fields)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = dp(10); marginStart = dp(16); marginEnd = dp(16) })
        masterDnsProfileRefresh = { refreshMasterDnsProfileLabel(fields) }

        // ~74 rows is several hundred views. Building them all while the page
        // is still opening was the visible delay; they are appended in chunks
        // after the open animation, or in one go if the user gets there first.
        var advanceBuilt = false
        var builtUpTo = 0
        var lastSection = ""

        fun appendAdvanceUpTo(limit: Int) {
            while (builtUpTo < limit) {
                val f = fields[builtUpTo]
                if (f.section != lastSection) {
                    val first = lastSection.isEmpty()
                    lastSection = f.section
                    // Section headers are onSurface white and semi-bold, like the
                    // reference — the turquoise title was invented here.
                    advanceBody.addView(label(
                        f.section.ifBlank { Strings.t("Advance Setting") }, 14f, INK, TypefaceStyle.MEDIUM,
                    ).apply {
                        typeface = android.graphics.Typeface.create(
                            android.graphics.Typeface.DEFAULT, android.graphics.Typeface.BOLD)
                        setPadding(dp(16), 0, dp(16), 0)
                    }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                        .apply { topMargin = if (first) dp(10) else dp(24) })
                }
                advanceBody.addView(masterDnsAdvanceRow(f, masterDnsAdvanceValues[f.key] ?: f.defaultRaw),
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                        .apply { topMargin = dp(12); marginStart = dp(16); marginEnd = dp(16) })
                builtUpTo++
            }
        }

        fun addAdvanceFooter() {
            advanceBody.addView(label(
                Strings.t("Changes apply on the next connection"), 12.5f, MUTED,
            ), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = dp(14) })
        }

        fun buildAdvanceAll() {
            if (advanceBuilt) return
            appendAdvanceUpTo(fields.size)
            advanceBuilt = true
            addAdvanceFooter()
        }

        fun buildAdvanceChunk() {
            // 3.4.61: a locked page builds the Advance tab like any other — it is
            // editable, so it must not open empty.
            // The editor may have closed while the chunk chain was running.
            if (advanceBuilt || !advanceBody.isAttachedToWindow) return
            appendAdvanceUpTo(minOf(builtUpTo + 12, fields.size))
            if (builtUpTo >= fields.size) {
                advanceBuilt = true
                addAdvanceFooter()
            } else {
                advanceBody.post { buildAdvanceChunk() }
            }
        }

        // A tab tap that lands before the deferred build gets the tab built
        // synchronously instead of an empty page.
        ensureAdvanceBuilt = { buildAdvanceAll() }
        masterDnsAdvanceRebuild = {
            // Keep the picker (child 0); remove the rows and section headers.
            while (advanceBody.childCount > 1) advanceBody.removeViewAt(advanceBody.childCount - 1)
            advanceBuilt = false
            builtUpTo = 0
            lastSection = ""
            buildAdvanceAll()
        }

        content.addView(basicBody)
        content.addView(advanceBody)

        // Save: one button for both tabs, and now for both faces of the page.
        // A locked profile's Save writes what that page may change and keeps the
        // hidden identity and the lock's terms exactly as they were.
        content.addView(createSettingsButton(Strings.t("Save")) {
            if (lockedView) saveLockedProfileEdits(existing) else saveMasterDnsConfig(existing)
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(22) })

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(16), insets.systemWindowInsetTop + dp(12), dp(16), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        masterDnsEditorPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
        // Build the hidden tab once the open animation is over, so the editor
        // appears at once and that cost lands behind an already-painted page.
        advanceBody.postDelayed({ buildAdvanceChunk() }, PAGE_ANIMATION_MS)
    }

    /** Values of the advanced TOML stored on a config, keyed by TOML key. */
    private fun masterDnsAdvanceOf(config: MasterDnsConfigs.Config): Map<String, String> =
        MasterDnsTuning.overrides(config.advanced)

    /** Set while an editor is open: re-derives the picker label after any edit. */
    private var masterDnsProfileRefresh: (() -> Unit)? = null
    /** Set while an editor is open: rebuilds the Advance rows from the live values. */
    private var masterDnsAdvanceRebuild: (() -> Unit)? = null
    private var masterDnsProfileDropdown: com.google.android.material.textfield.TextInputLayout? = null
    /**
     * Rebuilds the CottenDNS section in place (3.4.46). Set while the editor is
     * open and cleared with the other editor hooks, because a lambda pointing at
     * a detached page would leak it.
     */
    private var rebuildCottenSection: (() -> Unit)? = null

    /** Edits in progress for the editor; read back by saveMasterDnsConfig. */
    private var masterDnsAdvanceValues: MutableMap<String, String> = mutableMapOf()
    private var masterDnsMethodValue: Int = 1
    /** Which resolver list the open editor would save (3.4.45). */
    private var masterDnsResolverSource: String = MasterDnsResolvers.DEFAULT_SOURCE
    private var masterDnsFastValue: Boolean = true
    /**
     * 3.4.90: the editor's live "Healthy resolvers before connect" — one of
     * [MasterDnsConfigs.HEALTHY_RESOLVERS_OPTIONS]. The dropdown writes it and
     * saveMasterDnsConfig stores it on the config; the locked page does not
     * carry the row (legacyHost is not attached there), so its own save path
     * leaves the stored value alone.
     */
    private var masterDnsHealthyResolvers: Int = MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT
    /** Which engine the open editor would save (3.4.46). */
    private var masterDnsEngineValue: String = MasterDnsConfigs.ENGINE_MASTERDNS
    /** CottenDNS settings in progress; the section rewrites this as controls move. */
    private var masterDnsCotten: CottenDnsSettings = CottenDnsSettings.DEFAULTS

    /** 3.4.51: the SlipNet block of the profile being edited. */
    private var masterDnsSlipnet: SlipNetSettings = SlipNetSettings.DEFAULTS
    /**
     * How many resolvers the box (or the selected built-in list) stood for when
     * the section was last built. Losing focus compares against it to decide
     * whether the D2 gate needs re-evaluating — typing alone never rebuilds.
     */
    private var masterDnsResolverCountAtBuild: Int = -1
    /** The PEM field an "Import Key File" pick will fill, while it is open. */
    private var masterDnsKeyImportTarget: android.widget.EditText? = null
    /** Numeric CottenMax inputs of the open editor, keyed by their settings name. */
    private val masterDnsCottenNumberFields: MutableMap<String, EditText> = mutableMapOf()
    /** The range each numeric input must satisfy, so save can reject by name. */
    private val masterDnsCottenRanges: MutableMap<String, IntRange> = mutableMapOf()

    /**
     * Bounds for every numeric CottenDNS input, in the engine's own words (see
     * the Go client's validateCottenMaxClient). The editor draws each range into
     * its caption and save rejects by name from this same table, so a control
     * can never advertise a range the validator does not enforce.
     */
    private val cottenNumberRanges: Map<String, IntRange> = linkedMapOf(
        "lowReductionPercent" to 10..90,
        "failoverAfterMs" to 100..60000,
        "safeQName" to 64..253,
        "maxQName" to 64..253,
        "maxAnswer" to 512..1232,
        "maxPathWindow" to 1..1024,
        "maxInflight" to 1..4096,
        "fecDataShards" to 2..16,
        "fecParityShards" to 1..4,
        "sessionIdleMs" to 1000..90000,
        "holdMs" to 0..1500,
        "discoverySampleRanges" to 0..4096,
        "discoveryWant" to 1..4096,
        "discoveryConcurrency" to 1..64,
        "discoveryPaceMs" to 1..60000,
        "dnsPaddingBlockSize" to 0..4096,
        "backgroundScanParallelism" to 1..100,
        "resolverDoTPort" to 1..65535,
        "resolverDoHPort" to 1..65535,
    )

    /**
     * Builds the CottenDNS settings (3.4.46). It is a member, not a local, so
     * the engine dropdown can rebuild it in place. Every control writes into
     * [masterDnsCotten] and then calls [onRebuild], which redraws the gates
     * (CottenMax block, rate-limit block) from the new state.
     */
    private fun buildCottenSection(onRebuild: () -> Unit): LinearLayout {
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        fun caption(text: String): TextView = label(text, 12f, MUTED, TypefaceStyle.REGULAR)
        fun group(title: String, control: View): LinearLayout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(12), 0, 0)
                addView(caption(title))
                addView(control, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(4) })
            }
        fun outline(): com.google.android.material.textfield.TextInputLayout =
            com.google.android.material.textfield.TextInputLayout(this).apply {
                isHintEnabled = false
                boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                boxStrokeColor = dnsBoxStroke(DIVIDER)
            }
        fun numberInput(key: String, title: String, value: Int): LinearLayout {
            val range = cottenNumberRanges[key]
            val box = outline()
            val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                setText(value.toString())
                setTextColor(INK)
                textSize = 14f
                inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_SIGNED
                setSingleLine(true)
            }
            box.addView(edit)
            masterDnsCottenNumberFields[key] = edit
            // Clamp-free: the value is validated on save with the range in the hint,
            // so the user sees exactly what the engine will accept.
            edit.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {
                    val n = s?.toString()?.toIntOrNull() ?: return
                    masterDnsCotten = withCottenNumber(masterDnsCotten, key, n)
                }
                override fun afterTextChanged(s: android.text.Editable?) {}
            })
            val wrap = group(title, box)
            if (range != null) {
                wrap.addView(caption(Strings.tf("Range %s to %s", range.first, range.last)).apply {
                    setPadding(0, dp(2), 0, 0)
                })
            }
            return wrap
        }
        fun dropdown(title: String, labels: List<String>, values: List<String>, current: String,
                     onPick: (String) -> Unit): LinearLayout {
            val idx = values.indexOf(current).coerceAtLeast(0)
            return group(title, masterDnsDropdown(labels, idx) { pos ->
                onPick(values.getOrElse(pos) { values[0] })
                // Detach on the next loop pass: the click arrives from the
                // dropdown popup, and pulling its parent apart inside the
                // callback is a use-after-detach on the menu view.
                root.post { onRebuild() }
            })
        }
        fun toggle(title: String, value: Boolean, onPick: (Boolean) -> Unit): LinearLayout {
            val labels = listOf(Strings.t("Off"), Strings.t("On"))
            return dropdown(title, labels, listOf("false", "true"), value.toString()) { v ->
                onPick(v == "true")
            }
        }
        val c = masterDnsCotten

        // --- Mode: the one switch that opens the CottenMax block.
        root.addView(dropdown(
            Strings.t("CottenDNS mode"),
            listOf(Strings.t("Legacy"), Strings.t("CottenMax")),
            CottenDnsSettings.tunnelModes, c.tunnelMode,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(tunnelMode = v) })

        // --- Basic CottenDNS fields (labels above the controls, as elsewhere).
        root.addView(dropdown(
            Strings.t("Config preset"),
            listOf(Strings.t("Use the default preset"), Strings.t("Speed"), Strings.t("Survival"),
                   Strings.t("TCP survival"), Strings.t("Master/Storm compatibility")),
            CottenDnsSettings.configPresets, c.configPreset,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(configPreset = v) })

        root.addView(dropdown(
            Strings.t("Transport"),
            listOf(Strings.t("Preset"), Strings.t("Auto"), Strings.t("UDP"), Strings.t("TCP"),
                   Strings.t("DoT"), Strings.t("DoH"), Strings.t("DoH3"), Strings.t("DoQ")),
            CottenDnsSettings.transportModes, c.transportMode,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(transportMode = v) })

        root.addView(dropdown(
            Strings.t("Delivery"),
            listOf(Strings.t("Preset"), Strings.t("TXT only"), Strings.t("TXT + CNAME"),
                   Strings.t("TXT + HTTPS"), Strings.t("TXT + AAAA"), Strings.t("All record types")),
            CottenDnsSettings.deliveryModes, c.deliveryMode,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(deliveryMode = v) })

        root.addView(dropdown(
            Strings.t("QNAME shaping"),
            listOf(Strings.t("Preset"), Strings.t("Off"), Strings.t("Moderate"), Strings.t("Aggressive")),
            CottenDnsSettings.qnameModes, c.qnameMode,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(qnameMode = v) })

        root.addView(dropdown(
            Strings.t("IP mode"),
            listOf(Strings.t("Preset"), Strings.t("Auto"), Strings.t("IPv4 + IPv6"),
                   Strings.t("IPv4 only"), Strings.t("IPv6 only")),
            CottenDnsSettings.ipModes, c.ipMode,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(ipMode = v) })

        root.addView(dropdown(
            Strings.t("Query rate limit"),
            CottenDnsSettings.rateLimits.map { if (it == "off") Strings.t("Off") else it },
            CottenDnsSettings.rateLimits, c.queryRateLimit,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(queryRateLimit = v) })

        // Scope only matters when a rate limit is on; hidden otherwise.
        if (c.queryRateLimit != CottenDnsSettings.RATE_OFF) {
            root.addView(dropdown(
                Strings.t("Rate scope"),
                listOf(Strings.t("Total"), Strings.t("Per resolver"), Strings.t("Per domain")),
                CottenDnsSettings.rateScopes, c.queryRateScope,
            ) { v -> masterDnsCotten = masterDnsCotten.copy(queryRateScope = v) })
        }

        root.addView(dropdown(
            Strings.t("Timing mask"),
            listOf(Strings.t("Off"), Strings.t("Light"), Strings.t("Strong")),
            CottenDnsSettings.timingMasks, c.timingMask,
        ) { v -> masterDnsCotten = masterDnsCotten.copy(timingMask = v) })

        root.addView(numberInput("backgroundScanParallelism",
            Strings.t("Background scan parallelism"), c.backgroundScanParallelism))

        root.addView(group(Strings.t("TLS server name"),
            outline().also { box ->
                val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                    setText(c.resolverTlsServerName); setTextColor(INK); textSize = 14f; setSingleLine(true)
                    addTextChangedListener(object : android.text.TextWatcher {
                        override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                        override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                            masterDnsCotten = masterDnsCotten.copy(resolverTlsServerName = s?.toString().orEmpty())
                        }
                        override fun afterTextChanged(s: android.text.Editable?) {}
                    })
                }
                box.addView(e)
            }))

        root.addView(group(Strings.t("TLS pin"),
            outline().also { box ->
                val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                    setText(c.resolverTlsPin); setTextColor(INK); textSize = 14f; setSingleLine(true)
                    addTextChangedListener(object : android.text.TextWatcher {
                        override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                        override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                            masterDnsCotten = masterDnsCotten.copy(resolverTlsPin = s?.toString().orEmpty())
                        }
                        override fun afterTextChanged(s: android.text.Editable?) {}
                    })
                }
                box.addView(e)
            }))

        // 3.4.50: the encrypted-resolver knobs only exist for an encrypted
        // transport (dot/doh/doh3/doq, with the preset resolved through
        // effectiveTransport()). The transport dropdown already rebuilds this
        // form, so these appear and disappear with it — and because the values
        // live in masterDnsCotten, hiding them never clears what was saved.
        if (c.usesEncryptedTransport()) {
            root.addView(numberInput("resolverDoTPort", Strings.t("DoT port"), c.resolverDoTPort))
            root.addView(numberInput("resolverDoHPort", Strings.t("DoH port"), c.resolverDoHPort))
            // A string, not a port: it goes through a text listener like TLS
            // server name, never through withCottenNumber.
            root.addView(group(Strings.t("DoH path"),
                outline().also { box ->
                    val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(c.resolverDoHPath); setTextColor(INK); textSize = 14f; setSingleLine(true)
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                                masterDnsCotten = masterDnsCotten.copy(resolverDoHPath = s?.toString().orEmpty())
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(e)
                }))
        }

        // --- CottenMax block: shown only in CottenMax mode and not in the
        //     Master/Storm compatibility preset (that preset forces legacy shape).
        if (c.showsMaxOptions) {
            root.addView(caption(Strings.t("Advanced CottenMax settings")).apply {
                setPadding(0, dp(16), 0, 0)
            })
            root.addView(dropdown(
                Strings.t("Traffic profile"),
                listOf(Strings.t("Full"), Strings.t("Low")),
                CottenMaxOptions.trafficProfileAllowed, c.max.trafficProfile,
            ) { v -> masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(trafficProfile = v)) })
            root.addView(numberInput("lowReductionPercent", Strings.t("Low-traffic reduction %"), c.max.lowReductionPercent))
            root.addView(numberInput("failoverAfterMs", Strings.t("Failover after (ms)"), c.max.failoverAfterMs))
            root.addView(numberInput("safeQName", Strings.t("Safe QNAME length"), c.max.safeQName))
            root.addView(numberInput("maxQName", Strings.t("Max QNAME length"), c.max.maxQName))
            root.addView(numberInput("maxAnswer", Strings.t("Max answer size"), c.max.maxAnswer))
            root.addView(numberInput("maxPathWindow", Strings.t("Max path window"), c.max.maxPathWindow))
            root.addView(numberInput("maxInflight", Strings.t("Max in-flight packets"), c.max.maxInflight))
            root.addView(toggle(Strings.t("Download FEC"), c.max.fecDownloadEnabled) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(fecDownloadEnabled = v))
            })
            root.addView(numberInput("fecDataShards", Strings.t("FEC data shards"), c.max.fecDataShards))
            root.addView(numberInput("fecParityShards", Strings.t("FEC parity shards"), c.max.fecParityShards))
            root.addView(numberInput("sessionIdleMs", Strings.t("Session idle (ms)"), c.max.sessionIdleMs))
            root.addView(numberInput("holdMs", Strings.t("Hold (ms)"), c.max.holdMs))
            root.addView(group(Strings.t("Standby domains"),
                outline().also { box ->
                    val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(c.max.standbyDomains); setTextColor(INK); textSize = 14f; setSingleLine(true)
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(standbyDomains = s?.toString().orEmpty()))
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(e)
                }))
            root.addView(toggle(Strings.t("Resolver discovery"), c.max.discoveryEnabled) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(discoveryEnabled = v))
            })
            root.addView(group(Strings.t("Discovery country"),
                outline().also { box ->
                    val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(c.max.discoveryCountry); setTextColor(INK); textSize = 14f; setSingleLine(true)
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(discoveryCountry = s?.toString().orEmpty()))
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(e)
                }))
            root.addView(numberInput("discoverySampleRanges", Strings.t("Discovery sample ranges"), c.max.discoverySampleRanges))
            root.addView(toggle(Strings.t("Discovery cache"), c.max.discoveryCacheEnabled) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(discoveryCacheEnabled = v))
            })
            root.addView(group(Strings.t("Network ID"),
                outline().also { box ->
                    val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(c.max.discoveryNetworkId); setTextColor(INK); textSize = 14f; setSingleLine(true)
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(discoveryNetworkId = s?.toString().orEmpty()))
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(e)
                }))
            root.addView(group(Strings.t("Discovery candidates"),
                outline().also { box ->
                    val e = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(c.max.discoveryCandidates); setTextColor(INK); textSize = 14f; setSingleLine(true)
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c2: Int) {
                                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(discoveryCandidates = s?.toString().orEmpty()))
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(e)
                }))
            root.addView(numberInput("discoveryWant", Strings.t("Discovery resolvers wanted"), c.max.discoveryWant))
            root.addView(numberInput("discoveryConcurrency", Strings.t("Discovery concurrency"), c.max.discoveryConcurrency))
            root.addView(numberInput("discoveryPaceMs", Strings.t("Discovery pace (ms)"), c.max.discoveryPaceMs))
            // 3.4.50: padding is a CottenMax packet-shaping knob, so it lives with
            // the other Max fields (same place WhiteDNS puts it: after Discovery
            // pace, before Label count jitter). Legacy no longer exposes it; a
            // value already saved still reaches the TOML for encrypted transports.
            root.addView(numberInput("dnsPaddingBlockSize", Strings.t("DNS padding block size"), c.max.dnsPaddingBlockSize))
            root.addView(toggle(Strings.t("Label count jitter"), c.max.labelCountJitter) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(labelCountJitter = v))
            })
            root.addView(toggle(Strings.t("QNAME loss guard"), c.max.qnameLossGuard) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(qnameLossGuard = v))
            })
            root.addView(toggle(Strings.t("Fall back to DoH from DoH3"), c.max.doh3FallbackToDoh) { v ->
                masterDnsCotten = masterDnsCotten.copy(max = masterDnsCotten.max.copy(doh3FallbackToDoh = v))
            })
        }

        // --- Gate hint: CottenMax cannot run with a hard rate budget (engine rule).
        if (c.hasUnsupportedMaxRateBudget) {
            root.addView(caption(Strings.t("CottenMax can not run with a hard query rate limit. Set the rate limit to Off or use Legacy.")).apply {
                setTextColor(ERROR_TEXT)
                setPadding(0, dp(12), 0, 0)
            })
        }
        return root
    }

    /** Writes one numeric input back into the settings it belongs to. */
    /**
     * 3.4.51: the SlipNet block of the DNS editor.
     *
     * Same shape as [buildCottenSection] — the controls write straight into
     * [masterDnsSlipnet] through a lambda, so nothing is lost when another
     * engine is picked and this section is torn down. Only the fields that
     * belong to the selected engine family are shown: the common DNS/MTU block,
     * NoizDNS's stealth switch, VayDNS's nine knobs, Soar's discovery group, and
     * the SSH group for the four `*_ssh` modes.
     *
     * There is deliberately NO encryption-method control here: these engines fix
     * their own crypto (Noise+KCP for DNSTT/NoizDNS/VayDNS, X25519+ChaCha20-
     * Poly1305 for Soar), so a selector would be a knob that does nothing.
     */
    /** The outline ring every DNS switch's track carries. */
    private val dnsSwitchStroke: Int
        get() = Sculpt.blend(DIVIDER, MUTED, 0.55f)

    /** Checked/unchecked pair for a tint list. */
    private fun dnsStates(on: Int, off: Int): android.content.res.ColorStateList =
        android.content.res.ColorStateList(
            arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf()),
            intArrayOf(on, off),
        )

    /**
     * The one DNS switch in the app, after PingNG's.
     *
     * Every DNS page builds its switches here — the Locked Profile block, the
     * StormDNS/MasterDNS editor's Fast mode, the Advanced settings rows and the
     * Export Profile dialog — so they cannot drift apart again. PingNG draws a
     * plain Material 3 `Switch` at `Modifier.scale(0.8f)`, which leaves the
     * layout box alone and shrinks the control inside it; `scaleX`/`scaleY` are
     * the same thing in View terms. The state colours are the values measured
     * off PingNG's own switches: an ON track that matches the segmented
     * button's fill with a dark thumb, and the platform's Material 3 OFF pair.
     * The outline ring around the track is this app's own.
     *
     * It has to live at class level: the callers sit in four different builders,
     * and a helper local to one of them is exactly how the pages drifted apart.
     */
    private fun dnsSwitch(checked: Boolean): com.google.android.material.materialswitch.MaterialSwitch =
        com.google.android.material.materialswitch.MaterialSwitch(this).apply {
            isChecked = checked
            scaleX = DnsControlStyle.SWITCH_SCALE
            scaleY = DnsControlStyle.SWITCH_SCALE
            thumbTintList = dnsStates(
                DnsControlStyle.SWITCH_THUMB_ON,
                DnsControlStyle.SWITCH_THUMB_OFF,
            )
            trackTintList = dnsStates(
                DnsControlStyle.SWITCH_TRACK_ON,
                DnsControlStyle.SWITCH_TRACK_OFF,
            )
            // The real track outline: MaterialSwitch ships a track-decoration
            // drawable for exactly this, so the OFF ring is a stroke around
            // the track rather than a box drawn behind the whole control.
            trackDecorationTintList = dnsStates(
                Sculpt.lighten(palette.primary, 0.25f),
                dnsSwitchStroke,
            )
        }

    /**
     * The SlipNet block of the profile editor, in SlipNet's own field order.
     *
     * The eight DNS modes are read top to bottom exactly as SlipNet's single
     * column editor presents them (EditProfileScreen.kt, the normal-profile
     * branch); the one row MSN-GUARD adds — the per-profile MTU — comes last,
     * just before the form's shared Parallel/Fast rows and Save.
     *
     * [resolverHost] holds the form's shared Resolver source / list / import
     * rows. SlipNet reads that group in the MIDDLE of its block, so the SAME
     * views are re-parented in here — never a second copy — and go back to the
     * bottom of the form for Storm/Cotten. That is why switching engines, or
     * rebuilding for a visibility rule, never loses what was typed.
     *
     * Values live in [masterDnsSlipnet] and are written on every change, so
     * rows are only added when they are shown: a hidden row can never carry
     * stale text back into the saved profile.
     */
    private fun buildSlipNetSection(
        onRebuild: () -> Unit,
        resolverHost: LinearLayout,
        /**
         * 3.4.51: the LOCKED page's view of the same block.
         *
         * The prompt's rule is that a locked profile still gets its DNS and
         * credential rows — the ones it can legitimately fix — and nothing else:
         * no public key, no SSH key material, no SSH host/port, no MTU. Rather
         * than write a parallel editor, the SAME builder filters its own rows
         * here, so the locked page and the full editor can never drift apart.
         */
        lockedView: Boolean = false,
        /** Locked view only: how many resolvers are stored but hidden, or -1. */
        hiddenResolverCount: Int = -1,
        /** Locked view only: whether the credential rows may be shown at all. */
        allowCreds: Boolean = true,
    ): LinearLayout {
        val engine = masterDnsEngineValue
        val s = masterDnsSlipnet
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        // ---- 3.4.51 polish: this section's own contrast ramp -----------------
        // The shared palette is tuned for the big dial screens, where a near
        // black divider reads as a deliberate hairline. Inside a dense settings
        // page it reads as NO border: the outline boxes carried #1C2429 strokes
        // on a #04070B canvas, so a field had no visible edge, and the captions
        // sat at the same value as the dimmest helper text. These three locals
        // lift only this section; the rest of the app keeps its palette.
        val dnsStroke = dnsSwitchStroke
        val dnsMuted = Sculpt.lighten(MUTED, 0.22f)
        val dnsAccent = if (palette == AppAppearance.ORBIT) palette.neonBlue else palette.primary

        // dnsStates() and dnsSwitch() are class members now: the StormDNS
        // editor, the Advanced settings rows and the Export Profile dialog all
        // build the very same switch, so the one definition cannot live here.

        fun caption(text: String): TextView = label(text, 12f, dnsMuted, TypefaceStyle.REGULAR)
        /** The locked page's two block headings, in the editor's section style. */
        fun sectionTitle(text: String): TextView =
            label(text, 14f, dnsAccent, TypefaceStyle.MEDIUM).apply { setPadding(0, dp(18), 0, 0) }
        fun group(title: String, control: View): LinearLayout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(12), 0, 0)
                if (title.isNotEmpty()) addView(caption(title))
                addView(control, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = if (title.isEmpty()) 0 else dp(4) })
            }
        fun outline(): com.google.android.material.textfield.TextInputLayout =
            com.google.android.material.textfield.TextInputLayout(this).apply {
                isHintEnabled = false
                boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                boxStrokeColor = dnsBoxStroke(dnsStroke)
            }

        /** Free-text field; [onChange] sees every keystroke. */
        fun text(
            title: String,
            initial: String,
            multiline: Boolean = false,
            password: Boolean = false,
            onChange: (String) -> Unit,
        ): LinearLayout {
            val box = outline()
            // A locked page shows the credentials it may edit masked, with the
            // platform's own show/hide eye — the same control the password
            // prompt uses, not a new one.
            if (password && lockedView) {
                box.endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_PASSWORD_TOGGLE
            }
            val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                setText(initial)
                setTextColor(INK)
                textSize = 14f
                inputType = when {
                    multiline -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
                    password -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    else -> InputType.TYPE_CLASS_TEXT
                }
                if (multiline) {
                    minLines = 3
                    gravity = Gravity.TOP or Gravity.START
                } else setSingleLine(true)
                // RTL: hosts, domains, DoH URLs and keys are LTR content, so the
                // direction is pinned for both shapes; only single-line fields
                // also move to the left edge — a wrapped PEM block keeps its
                // start edge so it does not look ragged.
                textDirection = android.view.View.TEXT_DIRECTION_LTR
                if (!multiline) gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL
            }
            box.addView(edit)
            edit.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(c: CharSequence?, a: Int, b: Int, d: Int) {}
                override fun onTextChanged(c: CharSequence?, a: Int, b: Int, d: Int) {
                    onChange(c?.toString().orEmpty())
                }
                override fun afterTextChanged(e: android.text.Editable?) {}
            })
            return group(title, box)
        }

        /** Integer field with its accepted range as a caption. */
        fun number(
            title: String,
            value: Int,
            range: IntRange,
            hint: String = "",
            onChange: (Int) -> Unit,
        ): LinearLayout {
            val box = outline()
            val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                setText(value.toString())
                setTextColor(INK)
                textSize = 14f
                inputType = InputType.TYPE_CLASS_NUMBER
                setSingleLine(true)
                // RTL: a number is LTR content. With the page in Persian the box
                // resolves its own start to the right edge, so "100" and a port
                // looked mirrored against the label; pin direction and edge.
                textDirection = android.view.View.TEXT_DIRECTION_LTR
                gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL
            }
            box.addView(edit)
            // The caption states the range, so an out-of-range keystroke must
            // never reach the state: normalized() clamps it later, which leaves
            // the field showing one number while the profile holds another.
            box.isErrorEnabled = true
            edit.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(c: CharSequence?, a: Int, b: Int, d: Int) {}
                override fun onTextChanged(c: CharSequence?, a: Int, b: Int, d: Int) {
                    val raw = c?.toString().orEmpty()
                    if (raw.isBlank()) {
                        box.error = null
                        return
                    }
                    val n = raw.toIntOrNull() ?: return
                    if (n !in range) {
                        box.error = Strings.tf("Range %s to %s", range.first, range.last)
                        return
                    }
                    box.error = null
                    onChange(n)
                }
                override fun afterTextChanged(e: android.text.Editable?) {}
            })
            val wrap = group(title, box)
            val note = hint.ifBlank { Strings.tf("Range %s to %s", range.first, range.last) }
            wrap.addView(caption(note).apply { setPadding(0, dp(2), 0, 0) })
            return wrap
        }

        /** Dropdown over a value list; the label list is shown, the value is stored. */
        fun choice(
            title: String,
            labels: List<String>,
            values: List<String>,
            selected: String,
            onChange: (String) -> Unit,
        ): LinearLayout {
            val index = values.indexOf(selected).coerceAtLeast(0)
            val box = masterDnsDropdown(labels, index) { pos ->
                onChange(values.getOrElse(pos) { values.first() })
            }
            return group(title, box)
        }

        fun toggle(title: String, checked: Boolean, note: String = "", onChange: (Boolean) -> Unit): LinearLayout {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            row.addView(label(title, 13f, INK, TypefaceStyle.REGULAR), LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f,
            ))
            val sw = dnsSwitch(checked).apply {
                setOnCheckedChangeListener { _, value -> onChange(value) }
            }
            row.addView(sw)
            val wrap = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(12), 0, 0)
                addView(row)
            }
            if (note.isNotEmpty()) wrap.addView(caption(note).apply { setPadding(0, dp(2), 0, 0) })
            return wrap
        }

        /**
         * SlipNet-style segmented picker: every option is a button on one line,
         * the active one filled. Presentation only — the value handed back is
         * the same id the dropdown used to store.
         */
        fun segmented(
            title: String,
            labels: List<String>,
            selectedIndex: Int,
            onPick: (Int) -> Unit,
        ): LinearLayout {
            var sel = selectedIndex
            val buttons = ArrayList<TextView>()
            val line = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val radius = DnsControlStyle.BUTTON_CORNER_DP
            fun paint() {
                buttons.forEachIndexed { i, b ->
                    val active = i == sel
                    val fill = if (active) DnsControlStyle.SELECTED_BACKGROUND else SURFACE_VARIANT
                    b.background = roundedBackground(fill, radius, fill)
                    b.setTextColor(if (active) DnsControlStyle.SELECTED_TEXT else INK)
                    // Re-register the focus ring with this row's own fill and
                    // radius: the shared button helper stamped a 16dp rectangle
                    // at creation, and a focused pill must not fall back to it.
                    b.highlightOnFocus(radius, fill, fill)
                }
            }
            labels.forEachIndexed { i, name ->
                val b = createSettingsButton(name) {
                    if (sel != i) {
                        sel = i
                        paint()
                        onPick(i)
                    }
                }.apply {
                    // PingNG's plain Material 3 button: a 13sp label with 24dp
                    // horizontal padding inside a 40dp pill. The shared helper
                    // keeps sizing the rest of the app, so the DNS overrides
                    // live here instead of in it.
                    textSize = DnsControlStyle.BUTTON_TEXT_SP
                    setPadding(
                        dp(DnsControlStyle.BUTTON_H_PADDING_DP),
                        dp(DnsControlStyle.BUTTON_V_PADDING_DP),
                        dp(DnsControlStyle.BUTTON_H_PADDING_DP),
                        dp(DnsControlStyle.BUTTON_V_PADDING_DP),
                    )
                    layoutParams = LinearLayout.LayoutParams(0, dp(DnsControlStyle.BUTTON_HEIGHT_DP), 1f).apply {
                        if (i > 0) marginStart = dp(DnsControlStyle.BUTTON_GAP_DP)
                    }
                }
                buttons.add(b)
                line.addView(b)
            }
            paint()
            return group(title, line)
        }

        /**
         * DNS Query Size — SlipNet's picker, not a bare number field.
         *
         * One sheet, not two. The presets and Custom are radio rows on the same
         * dialog, the stored size is already ticked when it opens, and nothing
         * is written until OK — so Cancel really means no change, and a Custom
         * value outside the row's range keeps the sheet open and says why
         * instead of saving something else.
         */
        fun querySizePicker(
            title: String,
            value: Int,
            fullValue: Int,
            range: IntRange,
            onChange: (Int) -> Unit,
        ): LinearLayout {
            var current = value
            val box = outline()
            val fieldView = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                isFocusable = false
                isClickable = true
                isCursorVisible = false
                textSize = 14f
                setSingleLine(true)
                setTextColor(INK)
            }
            fun text(): String =
                if (current == fullValue) Strings.t("Full") else current.toString()
            fun summary(): String =
                if (current == fullValue) Strings.t("Full capacity — fastest, largest queries")
                else Strings.tf("%d bytes per query", current)
            fieldView.setText(text())
            box.addView(fieldView)
            val note = caption(summary())
            val wrap = group(title, box)
            wrap.addView(note.apply { setPadding(0, dp(2), 0, 0) })

            // Full always applies: it is the engine's own "no cap" sentinel.
            // A numeric preset appears only when this row's range can take it,
            // because offering Soar a 50 that silently became 64 was a lie on
            // the row.
            val presets = intArrayOf(fullValue, 100, 80, 60, 50)
                .distinct()
                .filter { it == fullValue || it in range }

            fun showPicker() {
                val radios = ArrayList<android.widget.RadioButton>()
                val customIndex = presets.size
                var chosen = when {
                    current == fullValue -> 0
                    presets.contains(current) -> presets.indexOf(current)
                    else -> customIndex
                }
                val sheet = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(20), dp(2), dp(20), 0)
                }
                sheet.addView(label(
                    Strings.tf("Bytes per query (%s to %s).", range.first, range.last),
                    12f, dnsMuted, TypefaceStyle.REGULAR,
                ).apply { setPadding(0, 0, 0, dp(6)) })

                // The platform's own ripple, so a tappable row looks tappable.
                fun rippleRow(view: View) {
                    val out = android.util.TypedValue()
                    view.context.theme.resolveAttribute(
                        android.R.attr.selectableItemBackground, out, true,
                    )
                    view.setBackgroundResource(out.resourceId)
                }

                val customEdit = com.google.android.material.textfield.TextInputEditText(this).apply {
                    inputType = InputType.TYPE_CLASS_NUMBER
                    // As many digits as this row's own ceiling needs: 3 for
                    // Soar's 253, 4 for the payload row's 1500. A flat 3 would
                    // make this row's own maximum untypable.
                    filters = arrayOf(
                        android.text.InputFilter.LengthFilter(range.last.toString().length.coerceAtLeast(2)),
                    )
                    setSingleLine(true)
                    textSize = 14f
                    setTextColor(INK)
                    hint = Strings.tf("%s–%s", range.first, range.last)
                    setHintTextColor(dnsMuted)
                    setPadding(dp(10), dp(6), dp(10), dp(6))
                    background = roundedBackground(palette.surfaceVariant, 8, dnsStroke)
                    // Empty unless the stored size is a real number that is not
                    // one of the presets — 0 is never offered as a custom value.
                    if (current != fullValue && !presets.contains(current)) setText(current.toString())
                }
                val customError = label("", 12f, palette.error, TypefaceStyle.REGULAR).apply {
                    visibility = View.GONE
                    setPadding(0, dp(2), 0, 0)
                }

                fun paint() {
                    radios.forEachIndexed { i, radio -> radio.isChecked = i == chosen }
                    // Only the Custom radio unlocks its field.
                    customEdit.isEnabled = chosen == customIndex
                    customEdit.alpha = if (customEdit.isEnabled) 1f else 0.45f
                }

                fun addRow(index: Int, heading: String, subtitle: String?, control: View?) {
                    val row = LinearLayout(this)
                    row.orientation = LinearLayout.HORIZONTAL
                    row.gravity = Gravity.CENTER_VERTICAL
                    row.isClickable = true
                    row.isFocusable = true
                    row.setPadding(dp(2), dp(8), dp(2), dp(8))
                    rippleRow(row)
                    val radio = android.widget.RadioButton(this).apply {
                        isClickable = false
                        isFocusable = false
                        buttonTintList = dnsStates(dnsAccent, dnsStroke)
                    }
                    radios.add(radio)
                    row.addView(radio)
                    val column = LinearLayout(this)
                    column.orientation = LinearLayout.VERTICAL
                    column.addView(label(heading, 14f, INK, TypefaceStyle.REGULAR))
                    if (subtitle != null) {
                        column.addView(label(subtitle, 12f, dnsMuted, TypefaceStyle.REGULAR))
                    }
                    if (control != null) column.addView(control)
                    row.addView(column, LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f,
                    ))
                    row.setOnClickListener {
                        chosen = index
                        customError.visibility = View.GONE
                        paint()
                    }
                    sheet.addView(row)
                }

                val subtitleFor = mapOf(
                    fullValue to Strings.t("Full capacity — fastest, largest queries"),
                    100 to Strings.t("large, good balance"),
                    80 to Strings.t("medium, less conspicuous"),
                    60 to Strings.t("small, stealthier"),
                    50 to Strings.t("minimum, most stealthy"),
                )
                presets.forEachIndexed { i, preset ->
                    addRow(
                        i,
                        if (preset == fullValue) Strings.t("Full") else preset.toString(),
                        subtitleFor[preset],
                        null,
                    )
                }
                addRow(customIndex, Strings.t("Custom"), null, customEdit)
                sheet.addView(customError)
                paint()

                val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                    .setTitle(title)
                    .setView(sheet)
                    .setNegativeButton(Strings.t("Cancel"), null)
                    .setPositiveButton(Strings.t("OK"), null)
                    .create()
                dialog.setOnShowListener {
                    // Installing this after show() replaces the dialog's own
                    // dismiss-first listener: that is what lets an invalid
                    // Custom value keep the sheet open and explain itself.
                    dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                        val picked = if (chosen == customIndex) {
                            val n = customEdit.text?.toString()?.trim()?.toIntOrNull()
                            if (n == null || n !in range) {
                                customError.text = Strings.tf(
                                    "Bytes per query (%s to %s).", range.first, range.last,
                                )
                                customError.visibility = View.VISIBLE
                                null
                            } else n
                        } else presets[chosen]
                        if (picked != null) {
                            current = picked
                            fieldView.setText(text())
                            note.text = summary()
                            onChange(current)
                            dialog.dismiss()
                        }
                    }
                    dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setOnClickListener {
                        // Nothing was written before OK, so Cancel is only a close.
                        dialog.dismiss()
                    }
                }
                dialog.show()
                // The sheet is built from plain views, so it does not inherit the
                // activity's window direction: on a phone whose system locale is not
                // Persian the sheet opened LTR even with the app in fa. mirrorDialog
                // pins the dialog's own layout direction to the app language.
                mirrorDialog(dialog)
            }

            fieldView.setOnClickListener { showPicker() }
            // SlipNet marks an opening row with a chevron; without one this row
            // reads as a plain number field and nobody taps it. It rides the
            // TextInputLayout's own end icon so the ripple, tint and inset are
            // the platform's, and it forwards the tap to the same picker.
            box.endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_CUSTOM
            box.setEndIconDrawable(R.drawable.ic_chevron_right)
            box.setEndIconTintList(android.content.res.ColorStateList.valueOf(dnsMuted))
            box.setEndIconOnClickListener { showPicker() }
            // The whole row opens the picker, not only the box inside it.
            wrap.setOnClickListener { showPicker() }
            return wrap
        }

        val ssh = MasterDnsConfigs.isSshMode(engine)
        val noiz = engine == MasterDnsConfigs.ENGINE_SAYEDNS || engine == MasterDnsConfigs.ENGINE_SAYEDNS_SSH
        val vay = MasterDnsConfigs.isVaydns(engine)
        val soar = MasterDnsConfigs.isSoar(engine)

        // ---- live-updating holder: every control below writes through this ----
        fun update(block: (SlipNetSettings) -> SlipNetSettings) {
            masterDnsSlipnet = block(masterDnsSlipnet).normalized()
        }

        /**
         * A rebuild detaches every row, including the control that just fired,
         * so it runs from the main loop after that control finished dispatching.
         * Typing in a text field never calls this — only dropdowns and switches
         * that change what is visible do.
         */
        fun rebuildSoon() {
            // The caller's hook already posts (see rebuildCottenSection), so the
            // control that asked for this finishes dispatching first.
            onRebuild()
        }

        // ---- the visibility rules, one named decision each (D1-D7) ----
        // D1: DoH answers from dohUrl alone, so the resolver group is pointless
        // there (SlipNetEngine.dnsAddress returns dohUrl before reading a list).
        val doh = !soar && s.dnsTransport == SlipNetSettings.TRANSPORT_DOH
        val boxTokenCount = SlipNetSettings.resolverTokens(
            masterDnsEditorFields["resolvers"]?.text?.toString().orEmpty(),
        ).size
        // D2: a built-in list stands for thousands of resolvers; a custom box
        // for exactly as many as it holds. SlipNet's test is "the string holds
        // a comma", which is the same question.
        val resolverCount =
            if (MasterDnsResolvers.isBuiltIn(masterDnsResolverSource)) Int.MAX_VALUE else boxTokenCount
        val manyResolvers = !doh && !soar && resolverCount > 1
        val showSpread = manyResolvers && s.resolverMode == SlipNetSettings.MODE_ROUND_ROBIN
        // D5: VayDNS has no authoritative mode — the engine never calls
        // SetAuthoritativeMode for it, and SlipNet's editor has no such row.
        val showAuthoritative = !soar && !vay
        // D4: with authoritative on, auto-tune is not offered.
        val showAutoTune = !soar && !(showAuthoritative && s.dnsttAuthoritative)
        // D3: auto-tune already picks the payload size.
        val showPayload = !soar && !s.dnsAutoTune
        // D6: same for VayDNS's name length and rate limit.
        val showVaySizing = !s.dnsAutoTune
        // Remembered so losing focus on the resolver box can tell whether the
        // D2 gate needs re-evaluating (typing itself must never rebuild).
        masterDnsResolverCountAtBuild = boxTokenCount

        // ---- rows, built once and placed below in SlipNet's order ----
        val rows = ArrayList<View>()

        val publicKeyRow = text(
            Strings.t("Public key"), s.publicKey, multiline = true,
        ) { raw -> update { it.copy(publicKey = raw.trim()) } }
        publicKeyRow.addView(caption(if (soar) {
            Strings.t("Soar: Ed25519 public key from `soar-server pubkey` (base64 or hex).")
        } else {
            Strings.t("64 hex characters (the server's Noise public key).")
        }).apply { setPadding(0, dp(2), 0, 0) })

        // SlipNet's line: four transport buttons side by side, not a dropdown.
        val transportRow = segmented(
            Strings.t("DNS transport"), listOf("UDP", "TCP", "DoT", "DoH"),
            SlipNetSettings.TRANSPORTS.indexOf(s.dnsTransport).coerceAtLeast(0),
        ) { picked ->
            update { it.copy(dnsTransport = SlipNetSettings.TRANSPORTS.getOrElse(picked) { SlipNetSettings.TRANSPORT_UDP }) }
            rebuildSoon()
        }

        // DoH server presets: SlipNet's own 29, then "Custom URL…". Picking one
        // only writes dohUrl — no new model field and no new link column.
        val dohLabels = SlipNetSettings.DOH_PRESETS.map { it.first } + Strings.t("Custom URL…")
        val dohIndex = SlipNetSettings.dohPresetIndex(s.dohUrl)
            .let { if (it < 0) dohLabels.lastIndex else it }
        val dohServerRow = group(Strings.t("DoH server"), masterDnsDropdown(dohLabels, dohIndex) { pos ->
            val preset = SlipNetSettings.DOH_PRESETS.getOrNull(pos)
            update { cur ->
                when {
                    preset != null -> cur.copy(dohUrl = preset.second)
                    // "Custom URL…" over a hand-typed address keeps it.
                    SlipNetSettings.dohPresetIndex(cur.dohUrl) < 0 -> cur
                    else -> cur.copy(dohUrl = "")
                }
            }
            // No rebuild: this dropdown only writes dohUrl, and both DoH rows
            // stay on screen regardless of which preset is chosen.
        })

        val dohUrlRow = text(Strings.t("DoH URL"), s.dohUrl) { raw ->
            update { it.copy(dohUrl = raw.trim()) }
        }
        dohUrlRow.addView(caption(Strings.tf("Blank means %s", SlipNetSettings.DEFAULT_DOH_URL))
            .apply { setPadding(0, dp(2), 0, 0) })

        // SlipNet's two buttons. Reliable = fanout, Fast = round-robin: same
        // stored ids, presentation only.
        val resolverModeRow = segmented(
            Strings.t("Resolver mode"), listOf(Strings.t("Reliable"), Strings.t("Fast")),
            SlipNetSettings.RESOLVER_MODES.indexOf(s.resolverMode).coerceAtLeast(0),
        ) { picked ->
            update { it.copy(resolverMode = SlipNetSettings.RESOLVER_MODES.getOrElse(picked) { SlipNetSettings.MODE_FANOUT }) }
            rebuildSoon()
        }

        val spreadRow = number(Strings.t("Round-robin spread"), s.rrSpreadCount, 1..64) { n ->
            update { it.copy(rrSpreadCount = n) }
        }

        val authoritativeRow = toggle(
            Strings.t("Authoritative mode"), s.dnsttAuthoritative,
            note = Strings.t("Aggressive query rate — only for your own server."),
        ) { on ->
            update { it.copy(dnsttAuthoritative = on) }
            // D4 only: this switch decides whether Auto-tune is offered at all.
            val was = showAuthoritative && s.dnsttAuthoritative
            val now = showAuthoritative && on
            if (was != now) rebuildSoon()
        }

        // Declared before the auto-tune switch so that switch can hide it in
        // place instead of asking for a full rebuild.
        val payloadRow = querySizePicker(
            Strings.t("DNS Query Size"), s.dnsPayloadSize, 0, 0..1500,
        ) { n -> update { it.copy(dnsPayloadSize = n) } }

        val autoTuneRow = toggle(
            Strings.t("Auto-tune sizes"), s.dnsAutoTune,
            note = Strings.t("Probe the resolvers first and adopt the largest name that answers."),
        ) { on ->
            update { it.copy(dnsAutoTune = on) }
            // D3/D6: the query-size rows follow this switch. The row on screen
            // hides at once so the finger sees the result; the delayed rebuild
            // then puts back the ones that were never built (auto-tune on skips
            // them), and the switch finishes its own animation first.
            payloadRow.visibility = if (on) View.GONE else View.VISIBLE
            rebuildSoon()
        }

        val stealthRow = toggle(
            Strings.t("Stealth mode"), s.noizdnsStealth,
            note = Strings.t("Trades speed for DPI resistance: jitter, slow polling, cover traffic."),
        ) { on -> update { it.copy(noizdnsStealth = on) } }

        // ---- VayDNS ----
        val vayCompatRow = toggle(
            Strings.t("DNSTT compatibility"), s.vaydnsDnsttCompat,
        ) { on -> update { it.copy(vaydnsDnsttCompat = on) } }

        val recordTypeRow = choice(
            Strings.t("Record type"),
            SlipNetSettings.RECORD_TYPES.map { it.uppercase() },
            SlipNetSettings.RECORD_TYPES, s.vaydnsRecordType,
        ) { picked -> update { it.copy(vaydnsRecordType = picked) } }

        val maxQnameRow = number(
            Strings.t("Max QNAME length"), s.vaydnsMaxQnameLen, 0..255,
            hint = Strings.tf("0 uses the engine default of %s.", SlipNetSettings.DEFAULT_VAYDNS_MAX_QNAME),
        ) { n -> update { it.copy(vaydnsMaxQnameLen = n) } }

        val rpsRow = number(Strings.t("Queries per second"), s.vaydnsRps, 0..100000,
            hint = Strings.t("0 means unlimited.")) { n -> update { it.copy(vaydnsRps = n) } }

        val idleRow = number(Strings.t("Idle timeout (s)"), s.vaydnsIdleTimeout, 0..86400,
            hint = Strings.t("smux session idle timeout. 0 uses the engine default.")) { n ->
            update { it.copy(vaydnsIdleTimeout = n) }
        }

        val keepaliveRow = number(Strings.t("Keepalive (s)"), s.vaydnsKeepalive, 0..86400,
            hint = Strings.t("smux keepalive interval. 0 uses the engine default.")) { n ->
            update { it.copy(vaydnsKeepalive = n) }
        }

        val udpTimeoutRow = number(Strings.t("UDP timeout (ms)"), s.vaydnsUdpTimeout, 0..60000,
            hint = Strings.t("Per-query response timeout. 0 uses the engine default.")) { n ->
            update { it.copy(vaydnsUdpTimeout = n) }
        }

        val maxLabelsRow = number(Strings.t("Max data labels"), s.vaydnsMaxNumLabels, 0..64,
            hint = Strings.t("0 means unlimited.")) { n -> update { it.copy(vaydnsMaxNumLabels = n) } }

        val clientIdRow = number(Strings.t("Client ID size"), s.vaydnsClientIdSize, 0..8,
            hint = Strings.t("Bytes. 0 uses the engine default of 2.")) { n ->
            update { it.copy(vaydnsClientIdSize = n) }
        }

        // ---- Soar ----
        val discoveryRow = toggle(
            Strings.t("Resolver discovery"), s.soarDiscovery,
            note = Strings.t("Let Soar probe resolver candidates itself."),
        ) { on ->
            update { it.copy(soarDiscovery = on) }
            rebuildSoon()
        }

        val discoveryListRow = choice(
            Strings.t("Discovery list"),
            listOf(Strings.t("Soar lists"), Strings.t("App list"), Strings.t("Custom")),
            SlipNetSettings.DISCOVERY_LISTS, s.soarDiscoveryList,
        ) { picked ->
            update { it.copy(soarDiscoveryList = picked) }
            rebuildSoon()
        }

        // SlipNet shows the country for its bundled lists only, and the custom
        // box for the custom list only.
        val countryRow = choice(
            Strings.t("Discovery country"),
            listOf(Strings.t("Global"), "IR", "RU", "CN"),
            SlipNetSettings.SOAR_COUNTRIES, s.soarCountry,
        ) { picked -> update { it.copy(soarCountry = picked) } }

        val customCandidatesRow = text(
            Strings.t("Custom candidates"), s.soarDiscoveryCustom, multiline = true,
        ) { raw -> update { it.copy(soarDiscoveryCustom = raw) } }.apply {
            addView(caption(Strings.t("IP or IP:port, one per line. Hostnames are refused."))
                .apply { setPadding(0, dp(2), 0, 0) })
        }

        val tcp53Row = choice(
            Strings.t("TCP/53 mode"),
            listOf(Strings.t("Auto"), Strings.t("On"), Strings.t("Only"), Strings.t("Off")),
            SlipNetSettings.TCP_MODES, s.soarTcpMode,
        ) { picked -> update { it.copy(soarTcpMode = picked) } }

        val querySizeRow = querySizePicker(
            Strings.t("DNS Query Size"), s.soarQuerySize,
            SlipNetSettings.MAX_SOAR_QUERY,
            SlipNetSettings.MIN_SOAR_QUERY..SlipNetSettings.MAX_SOAR_QUERY,
        ) { n -> update { it.copy(soarQuerySize = n) } }

        // ---- SOCKS front (the modes that actually dial one) ----
        val socksUsernameRow = text(
            Strings.t("SOCKS username"), s.socksUsername,
        ) { raw -> update { it.copy(socksUsername = raw.trim()) } }

        val socksPasswordRow = text(
            Strings.t("SOCKS password"), s.socksPassword, password = true,
        ) { raw -> update { it.copy(socksPassword = raw) } }

        // ---- SSH hop (the *_ssh modes only) ----
        val sshUsernameRow = text(Strings.t("SSH username"), s.sshUsername) { raw ->
            update { it.copy(sshUsername = raw.trim()) }
        }
        val sshPasswordRow = text(Strings.t("SSH password"), s.sshPassword, password = true) { raw ->
            update { it.copy(sshPassword = raw) }
        }
        val sshPortRow = number(Strings.t("SSH port"), s.sshPort, 1..65535) { n ->
            update { it.copy(sshPort = n) }
        }
        val sshHostRow = text(Strings.t("SSH host"), s.sshHost) { raw ->
            update { it.copy(sshHost = raw.trim()) }
        }.apply {
            addView(caption(Strings.t("As seen from the DNS server; 127.0.0.1 means the same box."))
                .apply { setPadding(0, dp(2), 0, 0) })
        }

        val sshAuthRow = choice(
            Strings.t("SSH authentication"),
            // Deliberately spelled out: a bare "Password" label in this file is
            // what the Foxy parity guard forbids, and "Password auth" is the
            // clearer wording in an SSH context anyway.
            listOf(Strings.t("Password auth"), Strings.t("Key auth")),
            SlipNetSettings.AUTH_TYPES, s.sshAuthType,
        ) { picked ->
            update { it.copy(sshAuthType = picked) }
            rebuildSoon()
        }

        val sshKeyRow = text(
            Strings.t("Private key (PEM)"), s.sshPrivateKey, multiline = true,
        ) { raw -> update { it.copy(sshPrivateKey = raw) } }.let { keyGroup ->
            val keyBox = keyGroup.getChildAt(1)
                as com.google.android.material.textfield.TextInputLayout
            val keyEdit = keyBox.editText  // Use Material accessor; getChildAt(0) is an internal FrameLayout
            val importButton = createSettingsButton(Strings.t("Import Key File")) {
                if (keyEdit != null) {
                    masterDnsKeyImportTarget = keyEdit
                    importMasterDnsPrivateKey()
                }
            }.apply {
                layoutParams = LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(44),
                ).apply { topMargin = dp(6) }
            }
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(keyGroup)
                addView(importButton)
            }
        }

        val sshPassphraseRow = text(
            Strings.t("Key passphrase"), s.sshKeyPassphrase, password = true,
        ) { raw -> update { it.copy(sshKeyPassphrase = raw) } }

        // SlipNet's own warning (EditProfileScreen.kt:2785): a stock
        // soar-server refuses a dial into 127.0.0.1. Display only.
        val soarSshWarningRow = label(
            Strings.tf("The Soar server connects to SSH at 127.0.0.1:%s. Run soar-server with -allow-private and -allow-ports including the SSH port, or it refuses the connection.", s.sshPort),
            12f, MUTED, TypefaceStyle.REGULAR,
        ).apply { setPadding(0, dp(12), 0, 0) }

        // MSN-GUARD's own addition, last as agreed: the per-profile MTU.
        val mtuRow = number(
            Strings.t("Tunnel MTU"), s.tunMtu,
            SlipNetSettings.MIN_TUN_MTU..SlipNetSettings.MAX_TUN_MTU,
        ) { n -> update { it.copy(tunMtu = n) } }

        // ---- the block, in SlipNet's order ----
        // The resolver rows may still be parented to the form body (the
        // Storm/Cotten order); detach before they move in here.
        (resolverHost.parent as? ViewGroup)?.removeView(resolverHost)

        if (lockedView) {
            root.addView(sectionTitle(Strings.t("DNS Settings")))
            root.addView(label(
                Strings.t("You can change DNS settings. Other profile details are locked."),
                12f, MUTED, TypefaceStyle.REGULAR,
            ).apply { setPadding(0, dp(4), 0, 0) })
        }

        // The public key is the profile's identity, never a locked profile's to edit.
        if (!lockedView) rows.add(publicKeyRow)
        if (!soar) {
            rows.add(transportRow)
            // D1: DoH reads dohUrl, so the preset picker and URL replace the
            // resolver group on the same line of the form.
            if (doh) {
                rows.add(dohServerRow)
                rows.add(dohUrlRow)
            }
        }
        if (!doh) {
            if (lockedView && hiddenResolverCount >= 0) {
                // The list was hidden by whoever sent this profile: the count is
                // all a locked page may print, and Save must not touch it.
                rows.add(label(
                    Strings.tf("%d resolvers (hidden)", hiddenResolverCount),
                    13f, MUTED, TypefaceStyle.REGULAR,
                ).apply { setPadding(0, dp(12), 0, 0) })
            } else {
                rows.add(resolverHost)
            }
        }
        if (manyResolvers) rows.add(resolverModeRow)
        if (showSpread) rows.add(spreadRow)
        if (vay) {
            // VayDNS: its own group, then the sizing rows SlipNet also has.
            rows.add(vayCompatRow)
            rows.add(recordTypeRow)
            if (showAutoTune) rows.add(autoTuneRow)
            if (showPayload) rows.add(payloadRow)
            if (showVaySizing) {
                rows.add(maxQnameRow)
                rows.add(rpsRow)
            }
            rows.add(idleRow)
            rows.add(keepaliveRow)
            rows.add(udpTimeoutRow)
            rows.add(maxLabelsRow)
            rows.add(clientIdRow)
        } else if (soar) {
            rows.add(discoveryRow)
            if (s.soarDiscovery) {
                rows.add(discoveryListRow)
                if (s.soarDiscoveryList == SlipNetSettings.LIST_SOAR) rows.add(countryRow)
                if (s.soarDiscoveryList == SlipNetSettings.LIST_CUSTOM) rows.add(customCandidatesRow)
            }
            rows.add(tcp53Row)
            rows.add(querySizeRow)
        } else {
            // DNSTT and NoizDNS share this block; Stealth is NoizDNS's alone.
            if (showAuthoritative) rows.add(authoritativeRow)
            if (showAutoTune) rows.add(autoTuneRow)
            if (showPayload) rows.add(payloadRow)
            if (noiz) rows.add(stealthRow)
        }
        // D7: Soar's bridge takes no SOCKS credentials, and the SSH modes dial
        // through SlipNetSsh instead — neither reads this pair.
        if (!ssh && !soar && allowCreds) {
            if (lockedView) root.addView(sectionTitle(Strings.t("Credentials")))
            rows.add(socksUsernameRow)
            rows.add(socksPasswordRow)
        }
        if (ssh && allowCreds) {
            if (soar && !lockedView) rows.add(soarSshWarningRow)
            if (lockedView) root.addView(sectionTitle(Strings.t("Credentials")))
            rows.add(sshUsernameRow)
            rows.add(sshPasswordRow)
            // 3.4.51: the port, the host, the auth mode and the key material are
            // not a locked profile's to change — only which account it dials as.
            if (!lockedView) {
                rows.add(sshPortRow)
                rows.add(sshHostRow)
                rows.add(sshAuthRow)
                if (s.sshAuthType == SlipNetSettings.AUTH_KEY) {
                    rows.add(sshKeyRow)
                    rows.add(sshPassphraseRow)
                }
            }
        }
        // 3.4.61: the tunnel MTU is a performance knob, not identity, so a
        // locked page may change it too — the five hidden rows are the identity
        // block and nothing else.
        rows.add(mtuRow)

        rows.forEach { root.addView(it) }
        return root
    }

    private fun withCottenNumber(
        settings: CottenDnsSettings, key: String, value: Int,
    ): CottenDnsSettings {
        if (key == "backgroundScanParallelism") {
            return settings.copy(backgroundScanParallelism = value)
        }
        if (key == "resolverDoTPort") return settings.copy(resolverDoTPort = value)
        if (key == "resolverDoHPort") return settings.copy(resolverDoHPort = value)
        val m = settings.max
        val next = when (key) {
            "lowReductionPercent" -> m.copy(lowReductionPercent = value)
            "failoverAfterMs" -> m.copy(failoverAfterMs = value)
            "safeQName" -> m.copy(safeQName = value)
            "maxQName" -> m.copy(maxQName = value)
            "maxAnswer" -> m.copy(maxAnswer = value)
            "maxPathWindow" -> m.copy(maxPathWindow = value)
            "maxInflight" -> m.copy(maxInflight = value)
            "fecDataShards" -> m.copy(fecDataShards = value)
            "fecParityShards" -> m.copy(fecParityShards = value)
            "sessionIdleMs" -> m.copy(sessionIdleMs = value)
            "holdMs" -> m.copy(holdMs = value)
            "discoverySampleRanges" -> m.copy(discoverySampleRanges = value)
            "discoveryWant" -> m.copy(discoveryWant = value)
            "discoveryConcurrency" -> m.copy(discoveryConcurrency = value)
            "discoveryPaceMs" -> m.copy(discoveryPaceMs = value)
            "dnsPaddingBlockSize" -> m.copy(dnsPaddingBlockSize = value)
            else -> return settings
        }
        return settings.copy(max = next)
    }
    private var masterDnsEditorExisting: MasterDnsConfigs.Config? = null

    /** The six DATA_ENCRYPTION_METHOD values, Basic's dropdown source. */
    private fun masterDnsMethodLabels(): List<String> = listOf(
        Strings.t("None"), "XOR", "ChaCha20", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
    )

    /**
     * One tab: title + a 2dp underline that marks the selection.
     *
     * A plain TabRow, not a coloured pill — the pill was invented here and is
     * not what the reference does.
     */
    private fun masterDnsTabButton(title: String): LinearLayout {
        val text = label(title, 14f, MUTED, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER
        }
        val indicator = View(this).apply {
            setBackgroundColor(palette.primary)
            visibility = View.INVISIBLE
        }
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            isClickable = true
            isFocusable = true
            addView(text, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46)))
            addView(indicator, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(2)))
        }
    }

    private fun masterDnsStyleTab(tab: LinearLayout, active: Boolean) {
        (tab.getChildAt(0) as? TextView)?.setTextColor(if (active) INK else MUTED)
        tab.getChildAt(1)?.visibility = if (active) View.VISIBLE else View.INVISIBLE
    }

    /**
     * An ArrayAdapter that never narrows its list.
     *
     * AutoCompleteTextView runs the adapter's Filter on the field's current
     * text before showing the popup, and ArrayAdapter keeps only the rows whose
     * text starts with that value. A menu pre-filled with "AES-128-GCM" was
     * therefore a one-row menu, and the click reported that row's position in
     * the one-row list — 0 — so picking AES-128-GCM stored 0 (None). This
     * filter publishes every row, so the popup always offers every choice.
     */
    private class FullListAdapter(
        context: android.content.Context, items: List<String>,
    ) : android.widget.ArrayAdapter<String>(
        context, android.R.layout.simple_list_item_1, items.toList(),
    ) {
        private val rows: List<String> = items.toList()

        private val passThrough = object : android.widget.Filter() {
            override fun performFiltering(constraint: CharSequence?): android.widget.Filter.FilterResults =
                android.widget.Filter.FilterResults().apply { values = rows; count = rows.size }

            override fun publishResults(constraint: CharSequence?, results: android.widget.Filter.FilterResults?) {
                // Every row is already in the adapter; swapping here would only
                // re-enter the filter.
            }

            override fun convertResultToString(resultValue: Any?): CharSequence =
                resultValue?.toString().orEmpty()
        }

        override fun getFilter(): android.widget.Filter = passThrough
    }

    /**
     * The DNS pages' lifted contrast ramp (3.4.51 polish).
     *
     * The shared palette's divider is a hairline tuned for the big dial
     * screens; on a dense settings page it reads as "no border" and the boxes
     * have no visible edge. Same derivation as the local ramp inside the DNS
     * section builder, repeated here because this dropdown is class-level and
     * cannot see those locals.
     */
    private val dnsPageStroke: Int get() = Sculpt.blend(DIVIDER, MUTED, 0.55f)
    private val dnsPageMuted: Int get() = Sculpt.lighten(MUTED, 0.22f)

    /**
     * A tappable dropdown: caption outside, outline box, chevron that opens the
     * menu. The value shown is the full label; [onPick] receives the index into
     * [labels], resolved from the row the user actually tapped rather than from
     * a filtered position.
     */
    private fun masterDnsDropdown(
        labels: List<String>, selectedIndex: Int, onPick: (Int) -> Unit,
    ): com.google.android.material.textfield.TextInputLayout {
        val box = com.google.android.material.textfield.TextInputLayout(this).apply {
            isHintEnabled = false
            boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
            setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
            boxStrokeColor = dnsBoxStroke(dnsPageStroke)
            endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_DROPDOWN_MENU
            setEndIconTintList(android.content.res.ColorStateList.valueOf(dnsPageMuted))
        }
        val field = android.widget.AutoCompleteTextView(this).apply {
            setAdapter(FullListAdapter(this@MainActivity, labels))
            setText(labels.getOrElse(selectedIndex) { "" }, false)
            inputType = InputType.TYPE_NULL
            isCursorVisible = false
            setTextColor(INK)
            textSize = 14f
            // Zero threshold: the popup opens even when the stored value is
            // empty (no "1 - Random" yet), which the default of 2 blocked.
            setThreshold(0)
            setOnItemClickListener { parent, _, pos, _ ->
                // Store the row the user sees. pos indexes the full list once
                // the filter is neutralised, but resolving by value keeps the
                // two in step even if the menu is ever reordered.
                val picked = parent?.getItemAtPosition(pos)?.toString()
                val index = picked?.let { labels.indexOf(it) } ?: -1
                dismissDropDown()
                if (index >= 0) {
                    setText(labels[index], false)
                    onPick(index)
                }
            }
        }
        box.addView(field)
        // No custom toggle here. END_ICON_DROPDOWN_MENU installs its own touch
        // listener on the field and its own icon click; both flip the one shared
        // isEndIconChecked state and both close an open menu. A second custom
        // toggle on top of that fought the delegate: one tap ran both, closed
        // then re-opened the menu. Letting the delegate own it keeps the field
        // tap and the chevron identical, and the chevron rotation comes with it.
        return box
    }

    /**
     * The values the editor would save right now, as one read model: every
     * Advance field's current text or control value, and the Basic parallelism.
     */
    private fun masterDnsProfileValues(): Pair<Map<String, String>, String> {
        // "mtuParallel" is the editor's field key for MTU_TEST_PARALLELISM_RESOLVERS.
        val parallelism = masterDnsEditorFields["mtuParallel"]
            ?.text?.toString()?.trim().orEmpty()
        return masterDnsAdvanceValues.toMap() to parallelism
    }

    /**
     * Initial picker state: what the stored config is on, derived from its own
     * overrides. A new config has none, so it derives as FAST.
     *
     * 3.4.80: two corrections, both about the label agreeing with what will
     * actually run. A config that never went through the editor has empty
     * `advanced`, so its live parallelism is the base default (32) — falling back
     * to FAST's 50 here labelled such a config Fast while it ran 32. And a config
     * whose Fast switch is off never runs Fast, whatever its values say.
     */
    private fun masterDnsProfileState(
        fields: List<MasterDnsTuning.Field>,
        userOverrides: Map<String, String>,
    ): MasterDnsProfiles.Kind {
        if (!masterDnsFastValue) return MasterDnsProfiles.Kind.CUSTOM
        // 3.4.81: the middle term used to read the parallelism key out of the
        // field list, but MasterDnsTuning.parse() skips that key on purpose, so
        // it could only ever answer the constant. One source for the default.
        val liveParallelism = userOverrides[MasterDnsProfiles.PARALLELISM_KEY]
            ?: MasterDnsTuning.DEFAULT_MTU_PARALLELISM.toString()
        return MasterDnsProfiles.derive(
            fields,
            fields.associate { f -> f.key to (userOverrides[f.key] ?: f.defaultRaw) },
            liveParallelism,
        )
    }

    /**
     * The profile picker row. It reuses the shared dropdown delegate, and it
     * shows the derived profile; CUSTOM is listed but not selectable.
     */
    private fun masterDnsProfilePicker(
        initial: MasterDnsProfiles.Kind,
        onPick: (MasterDnsProfiles.Kind) -> Unit,
    ): View {
        // Custom is a state, not a choice: it is listed so a hand-edited config
        // can say what it is, and picking it does nothing.
        val labels = listOf(
            Strings.t("Fast — high speed, high data usage"),
            Strings.t("Balanced — normal data usage, moderate speed"),
            Strings.t("Custom"),
        )
        val index = when (initial) {
            MasterDnsProfiles.Kind.NORMAL -> 1
            MasterDnsProfiles.Kind.CUSTOM -> 2
            MasterDnsProfiles.Kind.FAST -> 0
        }
        val box = masterDnsDropdown(labels, index) { pos ->
            when (pos) {
                0 -> onPick(MasterDnsProfiles.Kind.FAST)
                1 -> onPick(MasterDnsProfiles.Kind.NORMAL)
                else -> Unit
            }
        }
        masterDnsProfileDropdown = box
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(label(Strings.t("Setting profile"), 12f, MUTED, TypefaceStyle.REGULAR))
            addView(box, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(4) })
        }
    }

    /**
     * Writes a profile into the editor's live state, then rebuilds the Advance
     * rows from it. Only the profile's own keys change; the parallelism field is
     * set through its EditText so the Basic tab shows it too.
     */
    private fun applyMasterDnsProfile(kind: MasterDnsProfiles.Kind, fields: List<MasterDnsTuning.Field>) {
        if (kind == MasterDnsProfiles.Kind.CUSTOM) return
        for (f in fields) {
            masterDnsAdvanceValues[f.key] = MasterDnsProfiles.valueFor(kind, f)
        }
        val parallelism = if (kind == MasterDnsProfiles.Kind.NORMAL) MasterDnsProfiles.NORMAL_PARALLELISM
        else MasterDnsProfiles.FAST_PARALLELISM
        // The Basic tab owns this key, so it is set through its own field.
        masterDnsEditorFields["mtuParallel"]?.setText(parallelism)
        masterDnsAdvanceRebuild?.invoke()
        refreshMasterDnsProfileLabel(fields)
    }

    /** Re-derives the label from the live values; called after every edit. */
    private fun refreshMasterDnsProfileLabel(fields: List<MasterDnsTuning.Field>) {
        val (values, parallelism) = masterDnsProfileValues()
        // 3.4.80: Fast is a claim about what will run. With the Fast switch off
        // nothing runs Fast, so the label must not say it even when every value
        // still matches the base.
        val kind = if (!masterDnsFastValue) MasterDnsProfiles.Kind.CUSTOM
        else MasterDnsProfiles.derive(fields, values, parallelism)
        val box = masterDnsProfileDropdown ?: return
        val shown = when (kind) {
            MasterDnsProfiles.Kind.FAST -> Strings.t("Fast — high speed, high data usage")
            MasterDnsProfiles.Kind.NORMAL -> Strings.t("Balanced — normal data usage, moderate speed")
            MasterDnsProfiles.Kind.CUSTOM -> Strings.t("Custom")
        }
        (box.editText as? android.widget.AutoCompleteTextView)?.setText(shown, false)
    }

    /**
     * One Advance row: title + a control chosen by the key's kind. Booleans
     * become a switch, the two enum keys a dropdown, the rest a number/text
     * box. The change lands in [masterDnsAdvanceValues]; nothing is written to
     * the TOML until Save, and invalid input is rejected there.
     */
    private fun masterDnsAdvanceRow(f: MasterDnsTuning.Field, shown: String): View {
        // The row title is the key made readable, not the raw KEY_WITH_UNDERSCORES.
        val title = f.key.replace('_', ' ')
        val caption = label(title, 12f, MUTED, TypefaceStyle.REGULAR)
        fun belowCaption() = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(4) }

        return when (f.kind) {
            // A settings row, built like every other one: the key above the
            // box, the switch alone at the end of it (3.4.65).
            MasterDnsTuning.Kind.BOOL -> {
                masterDnsAdvanceValues[f.key] = shown
                val sw = dnsSwitch(shown.equals("true", ignoreCase = true)).apply {
                    setOnCheckedChangeListener { _, on ->
                        masterDnsAdvanceValues[f.key] = if (on) "true" else "false"
                        masterDnsProfileRefresh?.invoke()
                    }
                }
                // 3.4.65: the same shape as every other row on either tab — the
                // key as the caption OUTSIDE the box, the control inside the one
                // bare outline box. This row used to carry the key at 14sp
                // INSIDE the box with a setPadding(16, 0, 8, 0) of its own, so
                // its text began at a different x than the numeric fields beside
                // it and the 0.8-scaled toggle stopped short of the box's right
                // edge. No padding override: the box's own geometry is what every
                // other row uses, and the switch sits at the end of it.
                val box = com.google.android.material.textfield.TextInputLayout(this).apply {
                    isHintEnabled = false
                    boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                    setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                    // 3.4.86: an Advance-tab switch row's box — black in Light.
                    boxStrokeColor = dnsBoxStroke(DIVIDER)
                }
                // The switch alone: dnsSwitch() scales the whole view around its
                // centre, so a label carried beside it inside the row is what
                // dragged the toggle away from the end (measured in the export
                // dialog, 3.4.56). The label is the caption above the box now.
                box.addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL or Gravity.END
                    addView(sw)
                })
                LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(caption)
                    addView(box, belowCaption())
                }
            }
            MasterDnsTuning.Kind.BALANCING, MasterDnsTuning.Kind.COMPRESSION -> {
                val options = if (f.kind == MasterDnsTuning.Kind.BALANCING)
                    MasterDnsTuning.BALANCING_OPTIONS else MasterDnsTuning.COMPRESSION_OPTIONS
                // "1 — Random" on screen, the bare number in the TOML.
                val labels = options.map { "${it.first} - ${Strings.t(it.second)}" }
                val current = shown.trim().toIntOrNull()?.let { n -> options.indexOfFirst { it.first == n } } ?: -1
                masterDnsAdvanceValues[f.key] = shown.trim()
                LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(caption)
                    addView(masterDnsDropdown(labels, current) { pos ->
                        masterDnsAdvanceValues[f.key] = options[pos].first.toString()
                        masterDnsProfileRefresh?.invoke()
                    }, belowCaption())
                }
            }
            else -> {
                val value = MasterDnsTuning.display(f.kind, shown)
                masterDnsAdvanceValues[f.key] = value
                val type = if (f.kind == MasterDnsTuning.Kind.TEXT) InputType.TYPE_CLASS_TEXT
                    else InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
                // LOG_LEVEL is one of a fixed set the engine recognises, so it is a
                // dropdown; the value shown carries no TOML quotes.
                if (f.key == MasterDnsTuning.LOG_LEVEL_KEY) {
                    val levels = MasterDnsTuning.LOG_LEVELS
                    LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(caption)
                        addView(masterDnsDropdown(levels, levels.indexOf(value)) { pos ->
                            masterDnsAdvanceValues[f.key] = levels[pos]
                            masterDnsProfileRefresh?.invoke()
                        }, belowCaption())
                    }
                } else {
                    val box = com.google.android.material.textfield.TextInputLayout(this).apply {
                        isHintEnabled = false
                        boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                        setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                        // 3.4.86: an Advance-tab number/text box — black in Light.
                        boxStrokeColor = dnsBoxStroke(DIVIDER)
                    }
                    val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                        setText(value)
                        setSingleLine(true)
                        this.inputType = type
                        setTextColor(INK)
                        textSize = 14f
                        addTextChangedListener(object : android.text.TextWatcher {
                            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {
                                masterDnsAdvanceValues[f.key] = s?.toString().orEmpty()
                                masterDnsProfileRefresh?.invoke()
                            }
                            override fun afterTextChanged(s: android.text.Editable?) {}
                        })
                    }
                    box.addView(edit)
                    LinearLayout(this).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(caption)
                        addView(box, belowCaption())
                    }
                }
            }
        }
    }

    private fun closeMasterDnsEditor() {
        masterDnsEditorPage?.let { animatePageClose(it) { masterDnsEditorPage = null } }
    }

    /**
     * The add menu, anchored to the "+" button: a small dropdown, not a dialog.
     * The three entries are the manual editor, a pasted share link, and a
     * resolvers TXT import (which fills the editor's list; identity fields
     * still need the editor).
     *
     * The dialog this replaces kept itself on screen — the AlertDialog handle
     * was dropped and nothing ever dismissed it, so every row ran its action
     * and left the panel up over the page. A ListPopupWindow closes before the
     * action runs, and closes on an outside tap or Back on its own.
     */
    private var masterDnsAddPopup: android.widget.ListPopupWindow? = null
    private var masterDnsAddAnchor: View? = null
    private var masterDnsAddLabels: List<String> = emptyList()
    private var masterDnsAddActions: List<() -> Unit> = emptyList()

    private fun showMasterDnsAddSheet(anchor: View) {
        masterDnsAddActions = listOf(
            { editMasterDnsConfig(null) },
            { pasteMasterDnsLink() },
            { importMasterDnsConfigsFromInternet() },
        )
        val labels = listOf(
            Strings.t("Add manually"),
            Strings.t("Paste a share link"),
            Strings.t("Import Configs From Internet"),
        )
        // Built once, reused after that. The first tap paid for the adapter, the
        // first row inflation, the popup window and its measure/layout; every
        // later tap only re-anchors and shows. Rebuilt only when the label set
        // changes (the app can switch fa/zh/ru at runtime), never per tap.
        if (masterDnsAddPopup == null || labels != masterDnsAddLabels) {
            masterDnsAddLabels = labels
            masterDnsAddPopup = buildMasterDnsAddPopup(labels)
        }
        val popup = masterDnsAddPopup ?: return
        masterDnsAddAnchor = anchor
        popup.setAnchorView(anchor)
        popup.show()
    }

    private fun buildMasterDnsAddPopup(labels: List<String>): android.widget.ListPopupWindow {
        val adapter = object : android.widget.ArrayAdapter<String>(
            this, android.R.layout.simple_list_item_1, labels,
        ) {
            override fun getView(position: Int, convertView: View?, parent: android.view.ViewGroup): View {
                val row = convertView as? TextView
                    ?: layoutInflater.inflate(android.R.layout.simple_list_item_1, parent, false) as TextView
                // 48dp rows, the reference menu's item height.
                row.height = dp(48)
                row.gravity = Gravity.CENTER_VERTICAL
                row.setPadding(dp(16), 0, dp(16), 0)
                row.setTextColor(palette.ink)
                row.textSize = 14f
                row.text = labels.getOrNull(position).orEmpty()
                return row
            }
        }
        val popup = android.widget.ListPopupWindow(this).apply {
            setAdapter(adapter)
            setModal(true)
            setWidth(dp(248))
            setHeight(android.widget.ListPopupWindow.WRAP_CONTENT)
            setBackgroundDrawable(
                roundedBackground(palette.surface, 8, Sculpt.withAlpha(palette.divider, 0.9f)))
        }
        popup.setOnItemClickListener { _, _, position, _ ->
            // Close first, then act: the menu must never outlive the pick.
            popup.dismiss()
            val action = masterDnsAddActions.getOrNull(position)
            masterDnsAddAnchor?.post { action?.invoke() }
        }
        return popup
    }

    /** Reads a share link — or several, inside a text — from the clipboard. */
    private fun pasteMasterDnsLink() {
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = clipboard.primaryClip?.getItemAt(0)?.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) {
            toastShort(Strings.t("Clipboard is empty"))
            return
        }
        when (val target = DnsClipboardImport.detect(text)) {
            DnsClipboardImport.Target.Dns -> importMasterDnsLinks(text, openPage = false)
            is DnsClipboardImport.Target.Settings -> showSettingsLinkCard(target.link, editing = null)
            DnsClipboardImport.Target.Unrecognized -> toastShort(Strings.t(
                "Clipboard contains neither a DNS config link nor a Warp settings link"))
        }
    }

    /**
     * 3.4.47: the one import path for the clipboard and for a tapped link.
     *
     * Every valid link adds its own config AND its key; a link that carries no
     * key is refused instead of leaving a config that cannot connect. Nothing
     * connects by itself — a deep link only opens the DNS page, so the user
     * still presses the button.
     */
    private fun importMasterDnsLinks(text: String, openPage: Boolean) {
        // 3.4.51: a password bundle is unreadable until the password is typed,
        // so the prompt comes FIRST and the import runs from its callback.
        if (SlipNetCrypto.isBundle(text)) {
            askPasswordDialog(
                Strings.t("Import bundle"),
                Strings.t("Enter the bundle password"),
            ) { typed ->
                finishMasterDnsImport(
                    MasterDnsConfigs.importShareLinks(this, text) { attempt ->
                        // One prompt, one try: a wrong password is reported, not
                        // re-asked behind the user's back.
                        if (attempt == 0) typed else null
                    },
                    openPage,
                )
            }
            return
        }
        finishMasterDnsImport(MasterDnsConfigs.importShareLinks(this, text), openPage)
    }

    private fun finishMasterDnsImport(result: MasterDnsConfigs.ImportResult, openPage: Boolean) {
        // 3.4.51: an expired or foreign-bound profile is refused, and the reason
        // is what the user sees — a bare "invalid link" would hide the lock.
        result.refusal?.let { reason ->
            if (result.added == 0) {
                toastShort(reason)
                return
            }
            toastShort(reason)
        }
        if (!result.found) {
            toastShort(Strings.t("No share link found"))
            return
        }
        if (result.added > 0) {
            rebuildMasterDnsCards()
            if (openPage) showHomeTab(dns = true)
        }
        when {
            result.added > 0 && result.failed > 0 ->
                toastShort(Strings.tf("%d configs added, %d links were invalid", result.added, result.failed))
            result.added > 1 -> toastShort(Strings.tf("%d configs added", result.added))
            result.added == 1 -> toastShort(Strings.t("Config added"))
            else -> toastShort(Strings.t("Invalid share link"))
        }
    }

    /**
     * 3.5.28: the fourth entry of the DNS page's + menu.
     *
     * The picker shows every file: a settings link is text without a reliable MIME
     * type, and a link pasted into a note or a chat export is a normal way to carry
     * one. The file is read here and parsed by [AetherLink]; nothing is written
     * until the confirm card is accepted.
     */
    private fun importSettingsLink() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        startActivityForResult(intent, SETTINGS_LINK_IMPORT_REQUEST)
    }

    /** Reads the picked file and shows the card for the first link inside it. */
    private fun readSettingsLink(uri: android.net.Uri) {
        val text = try {
            contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
        } catch (_: Exception) {
            null
        }
        if (text.isNullOrBlank()) {
            toastShort(Strings.t("Could not read the file"))
            return
        }
        val link = AetherLink.linkIn(text)
        if (link == null) {
            toastShort(Strings.t("No settings link found"))
            return
        }
        showSettingsLinkCard(link, editing = null)
    }

    /**
     * The confirm card: what the link says, what it would change, and what this app
     * cannot apply — before anything is written.
     *
     * The method line is the reason this card exists: a link can move the app from
     * one transport to another, so the card says `<current> → <new>` in words, and
     * cancelling leaves every setting as it was.
     */
    private fun showSettingsLinkCard(link: String, editing: AetherLinkStore.Entry?) {
        val outcome = AetherLink.parse(link)
        if (outcome is AetherLink.Outcome.No) {
            toastShort(settingsLinkRefusal(outcome.reason))
            return
        }
        val parsed = outcome as AetherLink.Outcome.Ok
        val settings = parsed.settings
        val plan = AetherLinkSettings.plan(settings)
        if (editing == null) {
            val existing = AetherLinkStore.find(this, link)
            if (existing != null) {
                toastShort(Strings.tf("Already saved as %s", existing.label))
                return
            }
        }
        if (editing != null) {
            // Checked, never written: an edit whose settings another entry already
            // holds is refused here, and the entry is only touched after Apply.
            val wanted = AetherLinkStore.same(link)
            val clash = AetherLinkStore.all(this)
                .firstOrNull { it.id != editing.id && AetherLinkStore.same(it.link) == wanted }
            if (clash != null) {
                toastShort(Strings.t("Another saved setting already holds these values"))
                return
            }
        }

        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
        }
        val target = plan.method?.let { core -> Protocol.entries.firstOrNull { it.coreName == core } }
        when {
            target != null && target != selectedProtocol -> body.addView(label(
                selectedProtocol.label + " → " + target.label, 15f, palette.ink,
            ))
            target != null -> body.addView(label(
                Strings.tf("Method stays %s", target.label), 13f, palette.muted,
            ))
        }
        // 3.5.33: a row the core will not take is SHOWN, marked not applied,
        // with the reason — hiding it was the silent drop this replaces.
        for (row in AetherLink.preview(settings)) {
            body.addView(label(
                readableLabel(row.field) + ": " + displayToken(row.field, row.value) +
                    (if (row.applied) "" else "  — " + Strings.t("not applied")) +
                    (if (row.note.isNotEmpty()) "  (" + row.note + ")" else ""),
                13f, if (row.applied) palette.ink else palette.muted,
            ).apply {
                setPadding(0, dp(4), 0, 0)
            })
        }
        if (plan.skipped.isNotEmpty()) {
            body.addView(label(
                Strings.t("Not applied in this app") + ": " +
                    plan.skipped.joinToString(", ") { key ->
                        val value = skippedValueOf(key, settings)
                        val name = readableLabel(key)
                        if (value.isNullOrBlank()) name else name + ": " + value
                    },
                12f, palette.muted,
            ).apply { setPadding(0, dp(10), 0, 0) })
        }

        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(settings.label)
            .setView(android.widget.ScrollView(this).apply { addView(body) })
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("Apply"), null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                dialog.dismiss()
                applySettingsLink(settings, plan, editing)
            }
        }
        dialog.show()
    }

    /** Writes a confirmed card: settings first, then the method, then the entry. */
    private fun applySettingsLink(
        settings: AetherLink.Settings,
        plan: AetherLinkSettings.Plan,
        editing: AetherLinkStore.Entry?,
    ) {
        AetherLinkSettings.write(this, plan)
        val target = plan.method?.let { core -> Protocol.entries.firstOrNull { it.coreName == core } }
        if (target != null && target != selectedProtocol) updateConnectionMode(target)
        val link = AetherLink.build(settings)
        val saved = if (editing == null) {
            AetherLinkStore.add(this, link, settings.label)
        } else {
            AetherLinkStore.update(this, editing.id, link, settings.label)
            editing
        }
        rebuildMasterDnsCards()
        if (saved == null) {
            toastShort(Strings.t("These settings are already saved"))
        } else {
            ConnectionLog.record("Settings link saved: " + saved.label)
            toastShort(Strings.t("Settings link saved"))
        }
    }

    /** The refusal in words the user can act on. */
    private fun settingsLinkRefusal(reason: AetherLink.Reason): String = when (reason) {
        AetherLink.Reason.NOT_A_LINK -> Strings.t("This is not a settings link")
        AetherLink.Reason.UNREADABLE -> Strings.t("This settings link could not be read")
        AetherLink.Reason.PSIPHON_ONLY ->
            Strings.t("This link is Psiphon only — it carries no WARP tunnel")
        AetherLink.Reason.TOR_ONLY ->
            Strings.t("This link is Tor only — it carries no WARP tunnel")
        AetherLink.Reason.NO_SETTINGS -> Strings.t("This link carries no settings")
    }

    /** One word per field token, for the card and the saved rows. A token this app
     *  cannot apply keeps its own name: translating a name it never applies would
     *  dress a skipped key up as a setting. */
    private fun fieldLabel(field: String): String = Strings.t(
        when (field) {
            "method" -> "Method"
            "transport" -> "Transport"
            "ip" -> "IP version"
            "scan" -> "Scan mode"
            "sni" -> "Sni"
            // 3.5.31: the mode/value pair and the readable names of the keys the
            // editor and preview used to print raw. 3.5.33: the caption is Sni.
            "masque_sni_mode" -> "Sni mode"
            "masque_sni" -> "Sni"
            "fingerprint" -> "TLS fingerprint"
            "opener" -> "Opener"
            "gateway" -> "Gateway"
            "outer" -> "Outer gateway"
            "inner" -> "Inner gateway"
            "fragment" -> "Fragmentation"
            "fragment_size" -> "Fragment size"
            "fragment_delay" -> "Fragment delay"
            "nat64" -> "NAT64"
            "dns" -> "DNS"
            "exit_loc" -> "Exit location"
            "noize" -> "Obfuscation"
            "ech" -> "ECH"
            "ech_dns" -> "ECH DNS"
            "ech_domain" -> "ECH domain"
            "handshake_via" -> "Handshake via"
            "region" -> "Region"
            else -> return field
        },
    )

    /**
     * 3.5.31: the display spelling of a link value. Full method names and IP
     * versions, first letter capital; the link's own token is never changed by
     * this — it is only what the card and the editor show.
     */
    private fun displayToken(field: String, value: String): String = when (field) {
        "method" -> when (value) {
            "masque" -> "Masque"
            "wg" -> "Wireguard"
            "gool" -> "WoW"
            "mim" -> "Masque Over Masque"
            "wg-over-masque" -> "Wireguard Over Masque"
            else -> value
        }
        "ip" -> when (value) {
            "v4" -> "Ipv4"
            "v6" -> "Ipv6"
            "both" -> "Both"
            else -> value
        }
        "transport" -> when (value) {
            "h3" -> "H3"
            "h2" -> "H2"
            else -> value
        }
        "scan" -> when (value) {
            "turbo" -> "Turbo"
            "balanced" -> "Balanced"
            "thorough" -> "Thorough"
            "verified" -> "Verified"
            "ironclad" -> "Ironclad"
            else -> value
        }
        "opener" -> when (value) {
            "auto" -> "Auto"
            "stun" -> "Stun"
            "quic-v2" -> "Quic-V2"
            "off" -> "Off"
            else -> value
        }
        "fingerprint" -> when (value) {
            "default" -> "Default"
            "chrome" -> "Chrome"
            "firefox" -> "Firefox"
            "safari" -> "Safari"
            "android" -> "Android"
            "random" -> "Random"
            "semi-python" -> "Semi-Python"
            "go" -> "Go"
            else -> value
        }
        "masque_sni_mode" -> when (value) {
            "auto" -> "Auto"
            "manual" -> "Manual"
            "list" -> "List"
            else -> value
        }
        "sni" -> if (value == "auto") "Auto" else value
        "handshake_via" -> if (WarpParams.isForeignRef(value)) "Foreign IP" else "Direct"
        else -> value
    }

    /** [fieldLabel] with a capital first letter for anything the map does not
     *  know: raw key names never reach the screen in lower case. */
    private fun readableLabel(field: String): String =
        fieldLabel(field).replaceFirstChar { it.uppercaseChar() }

    /** The value a skipped key carried, so the preview can name it beside the key. */
    private fun skippedValueOf(key: String, settings: AetherLink.Settings): String? = when (key) {
        "ech" -> "On"
        "dns" -> settings.dns
        "exit_loc" -> settings.exitLoc
        "noize" -> settings.noize
        "handshake_via" -> settings.handshakeVia
        else -> settings.extras[key]
    }

    /** 3.5.31: the page the saved-settings editor opens; one at a time, like the DNS one. */
    private var settingsLinkEditorPage: View? = null

    private fun closeSettingsLinkEditor() {
        settingsLinkEditorPage?.let { animatePageClose(it) { settingsLinkEditorPage = null } }
    }

    /**
     * 3.5.31: a saved setting is edited on the DNS page's "Edit config" page,
     * built from that page's own controls — its header and back button, its
     * Basic / Advance tabs, its captioned outline boxes, its dropdowns with the
     * chevron inside the box, its Save button. Nothing is written before Save;
     * the back button leaves the draft untouched.
     */
    private fun editSettingsLink(entry: AetherLinkStore.Entry) {
        val current = AetherLinkStore.all(this).firstOrNull { it.id == entry.id } ?: return
        val original = (AetherLink.parse(current.link) as? AetherLink.Outcome.Ok)?.settings ?: return
        settingsLinkEditorPage?.let(pageHost::removeView)
        var draft = original

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(24))
        }

        // Header: the DNS editor's back button and title, unchanged.
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeSettingsLinkEditor() }, LinearLayout.LayoutParams(dp(44), dp(44)))
            addView(label(Strings.t("Edit config"), 20f, INK, TypefaceStyle.MEDIUM).apply {
                setPaddingRelative(dp(4), 0, 0, 0)
            })
        })

        // Basic / Advance segmented tabs: same builder, same underline, same hairline.
        val basicBody = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val advanceBody = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        val basicTab = masterDnsTabButton(Strings.t("Basic Setting"))
        val advanceTab = masterDnsTabButton(Strings.t("Advance Setting"))
        fun select(basic: Boolean) {
            basicBody.visibility = if (basic) View.VISIBLE else View.GONE
            advanceBody.visibility = if (basic) View.GONE else View.VISIBLE
            masterDnsStyleTab(basicTab, basic)
            masterDnsStyleTab(advanceTab, !basic)
        }
        basicTab.setOnClickListener { select(true) }
        advanceTab.setOnClickListener { select(false) }
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(basicTab, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(advanceTab, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = dp(14) })
        content.addView(View(this).apply { setBackgroundColor(DIVIDER) },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)))
        select(true)

        // The DNS editor's own caption, outline box and caption-above-control
        // group: same 8dp corners, same stroke, same spacing.
        fun caption(text: String): TextView = label(text, 12f, MUTED, TypefaceStyle.REGULAR)
        fun group(title: String, control: View, gapDp: Int = 12): LinearLayout =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(gapDp), 0, 0)
                addView(caption(title))
                addView(control, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(4) })
            }
        fun outline(): com.google.android.material.textfield.TextInputLayout =
            com.google.android.material.textfield.TextInputLayout(this).apply {
                isHintEnabled = false
                boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
                setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
                boxStrokeColor = dnsBoxStroke(DIVIDER)
            }
        fun field(
            key: String, initial: String?, host: LinearLayout, numeric: Boolean = false,
        ): com.google.android.material.textfield.TextInputEditText {
            val box = outline()
            val edit = com.google.android.material.textfield.TextInputEditText(box.context).apply {
                setText(initial.orEmpty())
                setTextColor(INK)
                textSize = 14f
                setSingleLine(true)
                inputType = if (numeric) InputType.TYPE_CLASS_NUMBER
                    else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
                // Addresses, names and numbers are LTR content: on a Persian
                // page the caret and the text ran the wrong way without this.
                textDirection = View.TEXT_DIRECTION_LTR
                gravity = Gravity.CENTER_VERTICAL or Gravity.LEFT
            }
            box.addView(edit)
            host.addView(group(readableLabel(key), box))
            return edit
        }
        fun choice(key: String, labels: List<String>, selected: Int, host: LinearLayout, onPick: (Int) -> Unit) {
            host.addView(group(
                readableLabel(key),
                masterDnsDropdown(labels, selected.coerceIn(0, labels.size - 1), onPick),
            ))
        }

        // ---- Basic tab ----

        // 3.5.33: Name leads the tab — the first item above every other control.
        val name = field("name", current.label, basicBody)

        // 3.5.33: the link's own country / Foreign reference puts Handshake via
        // on Foreign IP and lifts Transport to H3 (the only transport that can
        // hand a QUIC connection over); a direct link starts on Direct.
        // 3.5.35: a plain MASQUE link that names a country (or Foreign) starts on
        // Foreign IP and is lifted to H3, even when the link wrote h2 — H3 is the
        // only transport that hands the connection over. The lift is stated. A
        // chained link keeps Direct and its own transport (3.5.34's decision).
        var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)
        if (foreignChoice) {
            if (draft.transport != AetherLink.Transport.H3) {
                ConnectionLog.record("WARP transport: ${draft.transport.token} -> h3 (Foreign IP runs H3 only)")
            }
            draft = draft.copy(transport = AetherLink.Transport.H3, transportStated = true)
        }
        var refreshHandshake: () -> Unit = {}
        val methodTokens = AetherLink.Method.entries.map { it.token }
        choice("method", methodTokens.map { displayToken("method", it) }, draft.method.ordinal, basicBody) {
            draft = draft.copy(method = AetherLink.Method.entries[it])
            // 3.5.34: a method that cannot run Foreign drops the pick, so the
            // dropdown never shows a value the Save path would refuse.
            if (!WarpParams.foreignCapable(draft.method)) foreignChoice = false
            refreshHandshake()
        }
        val gateway = field("gateway", original.gateway, basicBody)
        val transportTokens = AetherLink.Transport.entries.map { it.token }
        choice("transport", transportTokens.map { displayToken("transport", it) }, draft.transport.ordinal, basicBody) {
            draft = draft.copy(transport = AetherLink.Transport.entries[it], transportStated = true)
            // 3.5.33: on H2 Foreign IP is not offered at all; the pick falls back
            // to Direct (never left stale) and says so in the log.
            if (draft.transport != AetherLink.Transport.H3 && foreignChoice) {
                foreignChoice = false
                ConnectionLog.record("WARP handshake: Foreign IP is not available on H2 — set to Direct")
            }
            refreshHandshake()
        }
        // 3.5.33: Handshake via lives in Basic Setting. Its two real choices:
        // Direct (no Psiphon helper, FOREIGN off) and Foreign IP (Psiphon helper,
        // no country pinned). Foreign IP exists only on Masque over H3.
        val handshakeHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        basicBody.addView(handshakeHost)
        refreshHandshake = {
            handshakeHost.removeAllViews()
            // 3.5.35: the OPTION is [WarpParams.foreignSupported] (capable method
            // AND h3), so the user's own H2 pick drops it — while APPLYING asks
            // [WarpParams.foreignCapable] (plain Masque) and lifts the link's
            // country to H3. Chained shapes never offer it.
            val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)
            val labels = if (canForeign) listOf(Strings.t("Direct"), Strings.t("Foreign IP"))
                else listOf(Strings.t("Direct"))
            val pick = if (canForeign && foreignChoice) 1 else 0
            val dropdown = masterDnsDropdown(labels, pick) { pos ->
                foreignChoice = canForeign && pos == 1
                refreshHandshake()
            }
            handshakeHost.addView(group(readableLabel("handshake_via"), dropdown))
            handshakeHost.addView(label(when {
                !draft.method.masque ->
                    Strings.t("Direct — Foreign IP is Masque only")
                draft.method != AetherLink.Method.MASQUE ->
                    Strings.t("Direct — Foreign IP is plain Masque only")
                !canForeign -> Strings.t("Direct — Foreign IP needs H3")
                foreignChoice -> Strings.t("Applied: Foreign IP, Psiphon picks the country, no pin")
                else -> Strings.t("Applied: Direct, no Psiphon helper")
            }, 12f, palette.muted))
        }
        val ipTokens = AetherLink.IpMode.entries.map { it.token }
        choice("ip", ipTokens.map { displayToken("ip", it) }, original.ip.ordinal, basicBody) {
            draft = draft.copy(ip = AetherLink.IpMode.entries[it])
        }
        val scanTokens = AetherLink.Scan.entries.map { it.token }
        choice("scan", scanTokens.map { displayToken("scan", it) }, original.scan.ordinal, basicBody) {
            draft = draft.copy(scan = AetherLink.Scan.entries[it])
        }

        // The name's mode leads the pair: Auto always offered, Manual brings the
        // typing box alive, and the box is dead in every other mode — the typed
        // or listed name stays visible but is not editable there.
        val sniModes = listOf("auto", "manual", "list")
        var sniMode = AetherLink.sniModeOf(original.sni)
        var sniRef: com.google.android.material.textfield.TextInputEditText? = null
        var sniManualText = if (original.sni != null && original.sni != "auto") original.sni else ""
        fun showSni() {
            val box = sniRef ?: return
            val manual = sniMode == "manual"
            box.isEnabled = manual
            box.alpha = if (manual) 1f else 0.5f
            box.setText(
                when (sniMode) {
                    "auto" -> displayToken("sni", "auto")
                    else -> sniManualText
                },
            )
        }
        choice("masque_sni_mode", sniModes.map { displayToken("masque_sni_mode", it) },
            sniModes.indexOf(sniMode), basicBody) { pos ->
            val before = sniRef?.text?.toString()
            if (sniMode == "manual" && before != null) sniManualText = before
            sniMode = sniModes.getOrElse(pos) { "auto" }
            showSni()
        }
        val sni = field("sni", sniManualText, basicBody).also { box ->
            sniRef = box
            showSni()
        }

        val printTokens = AetherLink.Print.entries.map { it.token }
        choice("fingerprint", printTokens.map { displayToken("fingerprint", it) }, original.print.ordinal, basicBody) {
            draft = draft.copy(print = AetherLink.Print.entries[it])
        }
        val openerTokens = AetherLink.Opener.entries.map { it.token }
        choice("opener", openerTokens.map { displayToken("opener", it) }, original.opener.ordinal, basicBody) {
            draft = draft.copy(opener = AetherLink.Opener.entries[it])
        }

        // ---- Advance tab ----

        val outer = field("outer", original.outer, advanceBody)
        val inner = field("inner", original.inner, advanceBody)
        choice("fragment", listOf(Strings.t("Off"), Strings.t("On")), if (original.fragment) 1 else 0, advanceBody) {
            draft = draft.copy(fragment = it == 1)
        }
        val fragmentSize = field("fragment_size", original.fragmentSize, advanceBody, numeric = true)
        val fragmentDelay = field("fragment_delay", original.fragmentDelay, advanceBody, numeric = true)
        val dnsField = field("dns", original.dns, advanceBody)
        val nat64 = field("nat64", original.nat64, advanceBody)
        val exitField = field("exit_loc", original.exitLoc, advanceBody)
        val noize = field("noize", original.noize, advanceBody)
        choice("ech", listOf(Strings.t("Off"), Strings.t("On")), if (original.ech) 1 else 0, advanceBody) {
            draft = draft.copy(ech = it == 1)
        }
        val echDns = field("ech_dns", original.echDns, advanceBody)
        val echDomain = field("ech_domain", original.echDomain, advanceBody)

        // 3.5.33: the Handshake via row lives in Basic Setting now; this
        // refreshes its choice after the Advance fields are built.
        refreshHandshake()

        // Keys this app keeps for the link's own sake travel with the link
        // verbatim: each one keeps its value in an editable box under a
        // readable caption, and never gets silently dropped by an edit.
        val extraEdits = LinkedHashMap<String, com.google.android.material.textfield.TextInputEditText>()
        for (key in original.extras.keys) {
            // The handshake route has its own row above, never a box.
            if (key == "handshake_via") continue
            extraEdits[key] = field(key, original.extras[key], advanceBody)
        }

        content.addView(basicBody)
        content.addView(advanceBody)

        // Save: one button for both tabs, the same button the DNS editor ends with.
        content.addView(createSettingsButton(Strings.t("Save")) {
            fun value(edit: com.google.android.material.textfield.TextInputEditText): String? =
                edit.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
            val typedSni = if (sniMode == "auto") "auto" else value(sni)
            if (sniMode != "auto" && typedSni == null) {
                toastShort(Strings.t("Enter a server name"))
                return@createSettingsButton
            }
            val extras = LinkedHashMap<String, String>()
            for ((key, edit) in extraEdits) value(edit)?.let { extras[key] = it }
            // 3.5.33: the editor writes the two real handshake choices — and a
            // Foreign IP pick always carries H3, the one transport it runs on.
            // Foreign IP exists only on Masque over H3, so the saved state
            // carries exactly what the dropdown offered.
            // 3.5.35: same rule as the plan and the preview ([foreignCapable]):
            // a chained method never saves Foreign, a plain Masque link does.
            val appliedForeign = foreignChoice && WarpParams.foreignCapable(draft.method)
            val candidate = draft.copy(
                label = value(name) ?: AetherLink.DEFAULT_LABEL,
                gateway = value(gateway), sni = typedSni,
                outer = value(outer), inner = value(inner),
                dns = value(dnsField), nat64 = value(nat64), exitLoc = value(exitField),
                noize = value(noize), echDns = value(echDns), echDomain = value(echDomain),
                fragmentSize = value(fragmentSize), fragmentDelay = value(fragmentDelay),
                extras = extras,
                handshakeVia = if (appliedForeign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT,
                transport = if (appliedForeign) AetherLink.Transport.H3 else draft.transport,
                transportStated = draft.transportStated || appliedForeign,
            )
            val link = AetherLink.build(candidate)
            val checked = AetherLink.parse(link) as? AetherLink.Outcome.Ok
            if (checked == null || checked.notes.any {
                    it == AetherLink.Note.VALUE_DROPPED || it == AetherLink.Note.GATEWAY_DROPPED ||
                        it == AetherLink.Note.HOP_DROPPED
                } || (candidate.method.hops == 1 && candidate.gateway != null && checked.settings.gateway == null)
            ) {
                toastShort(Strings.t("This settings link could not be read"))
                return@createSettingsButton
            }
            if (!AetherLinkStore.update(this, current.id, link, candidate.label)) {
                toastShort(Strings.t("Another saved setting already holds these values"))
                return@createSettingsButton
            }
            ConnectionLog.record(
                if (appliedForeign) "WARP handshake: Foreign IP (Psiphon helper, no country pinned)"
                else "WARP handshake: Direct (no Psiphon helper, FOREIGN off)",
            )
            // 3.5.32: a saved edit is live at once for the main button, not
            // only after the card is re-picked. 3.5.33: the handshake choice is
            // applied as a real Boolean, so Direct really clears FOREIGN.
            if (selectedSettingsLink()?.id == current.id && !TunnelStatus.isActive()) {
                AetherLinkSettings.write(this, AetherLinkSettings.plan(candidate, appliedForeign))
            }
            rebuildMasterDnsCards()
            closeSettingsLinkEditor()
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(22) })

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(16), insets.systemWindowInsetTop + dp(12), dp(16), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        settingsLinkEditorPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun settingsLinkRow(entry: AetherLinkStore.Entry): View {
        val selected = selectedSettingsLink()?.id == entry.id
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(12), dp(14))
            background = roundedBackground(
                if (selected) Sculpt.withAlpha(palette.primary, 0.16f) else palette.surface,
                16,
                if (selected) palette.primary else Sculpt.withAlpha(palette.divider, 0.9f),
                if (selected) 2 else 1,
            )
            isClickable = true
            isFocusable = true
            setOnClickListener { selectSettingsLink(entry.id) }
        }
        val parsed = AetherLink.parse(entry.link)
        val settings = (parsed as? AetherLink.Outcome.Ok)?.settings
        // Row 1: name (START, bold) + the same three round icon actions the DNS
        // cards carry (END): share, edit, delete.
        val titleRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        titleRow.addView(label(entry.label, 16f, palette.ink, TypefaceStyle.MEDIUM).apply {
            setSingleLine(true)
            ellipsize = android.text.TextUtils.TruncateAt.END
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        titleRow.addView(masterDnsIconAction(R.drawable.ic_share_24dp, Strings.t("Share")) { shareSettingsLink(entry) })
        titleRow.addView(masterDnsIconAction(R.drawable.ic_edit_24dp, Strings.t("Edit")) { editSettingsLink(entry) })
        titleRow.addView(masterDnsIconAction(R.drawable.ic_delete_24dp, Strings.t("Delete")) { confirmDeleteSettingsLink(entry) })
        card.addView(titleRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        if (settings != null) {
            val summary = listOf(
                displayToken("method", settings.method.token),
                displayToken("transport", settings.transport.token).takeIf { settings.method.masque },
                displayToken("ip", settings.ip.token),
                displayToken("scan", settings.scan.token),
                settings.gateway,
            ).filterNotNull().joinToString(" \u00b7 ")
            card.addView(label(summary, 13f, palette.muted).apply {
                setSingleLine(true)
                ellipsize = android.text.TextUtils.TruncateAt.END
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(3) })
        }
        return card
    }

    /** Shares the link as it was saved — the stored text, never a rebuild. */
    private fun shareSettingsLink(entry: AetherLinkStore.Entry) {
        val fresh = AetherLinkStore.all(this).firstOrNull { it.id == entry.id } ?: return
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, AetherLinkStore.share(fresh))
        }
        try {
            startActivity(Intent.createChooser(send, Strings.t("Share settings link")))
        } catch (_: Exception) {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("settings link", fresh.link))
            toastShort(Strings.t("Settings link copied"))
        }
    }

    /** Deleting is the only destructive action here, so it asks once. */
    private fun confirmDeleteSettingsLink(entry: AetherLinkStore.Entry) {
        com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle(Strings.t("Delete this saved setting?"))
            .setMessage(entry.label)
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("Delete")) { _, _ ->
                AetherLinkStore.remove(this, entry.id)
                rebuildMasterDnsCards()
                toastShort(Strings.t("Saved setting deleted"))
            }
            .show()
    }

    /** 3.5.28: the current settings as a link, the export half of the same format. */
    private fun exportSettingsLink() {
        val settings = AetherLinkSettings.current(this, selectedProtocol.coreName)
        val link = AetherLink.build(settings)
        showSettingsLinkCard(link, editing = null)
    }


    /** A tapped masterdns:// / stormdns:// / cottendns:// / aether:// link. */
    private fun handleShareLinkIntent(intent: Intent?) {
        val shared = intent?.data?.toString()?.trim().orEmpty()
        if (shared.isEmpty()) return
        // 3.5.28: a settings link is shown, never connected: the card is the only
        // thing a tap may produce, and it waits for its own Apply.
        if (AetherLink.isLink(shared)) {
            showSettingsLinkCard(shared, editing = null)
            return
        }
        importMasterDnsLinks(shared, openPage = true)
    }

    /** SAF picker for a resolver-list TXT; fills a new config's resolvers. */
    private fun importMasterDnsResolvers() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
        }
        startActivityForResult(intent, MASTERDNS_IMPORT_REQUEST)
    }

    /** Completes the TXT import: resolvers from the file into the editor. */
    private fun readMasterDnsResolvers(uri: android.net.Uri) {
        val text = try {
            contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: return
        } catch (_: Exception) {
            toastShort(Strings.t("Could not read the file")); return
        }
        // Keep lines that look like resolvers (IP, CIDR, v6) and the file's own
        // comment headers; drop blank noise.
        val cleaned = text.lines().map { it.trim() }
            .filter { it.isNotEmpty() }
            .joinToString("\n")
        if (cleaned.isEmpty()) {
            toastShort(Strings.t("No resolvers found in the file")); return
        }
        editMasterDnsConfig(null, prefillResolvers = cleaned)
    }

    /** SAF picker for an SSH private key; the PEM lands in the editor's field. */
    private fun importMasterDnsPrivateKey() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            // PEM files carry no reliable MIME type, so the picker shows all.
            type = "*/*"
        }
        startActivityForResult(intent, MASTERDNS_KEY_IMPORT_REQUEST)
    }

    /**
     * Fills the Private key (PEM) field from the picked file, like SlipNet's
     * "Import Key File". A file that cannot be read, or holds nothing, leaves
     * the previous value untouched and reports it.
     */
    private fun readMasterDnsPrivateKey(uri: android.net.Uri) {
        val target = masterDnsKeyImportTarget ?: return
        val text = try {
            contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
        } catch (_: Exception) {
            null
        }
        if (text.isNullOrBlank()) {
            toastShort(Strings.t("Could not read the file")); return
        }
        target.setText(text)
        masterDnsSlipnet = masterDnsSlipnet.copy(sshPrivateKey = text)
    }

    /**
     * Validates and stores the editor's state from BOTH tabs.
     *
     * The order matters: every check runs before anything is written, so a
     * rejected save never leaves a half-updated config behind. Inputs the
     * engine would choke on are refused here rather than at spawn time, where
     * the failure would only show up as a dead tunnel.
     */
    private fun saveMasterDnsConfig(existing: MasterDnsConfigs.Config?) {
        val remark = masterDnsEditorFields["remark"]?.text?.toString()?.trim().orEmpty()
        val domain = masterDnsEditorFields["domain"]?.text?.toString()?.trim().orEmpty()
        val key = masterDnsEditorFields["key"]?.text?.toString()?.trim().orEmpty()
        // The box is the whole answer only when the source is Custom; a
        // built-in list is read from assets by the engine at connect time.
        // A locked page always paints the record's own list, so an edit there
        // is an explicit list: promote the source before it is read below.
        val lockedBox = masterDnsEditorFields["resolvers"]?.text?.toString()?.trim().orEmpty()
        if (existing?.isLocked == true && lockedBox.isNotBlank() && lockedBox != existing.resolvers) {
            masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM
        }
        val source = masterDnsResolverSource
        val customResolvers = source == MasterDnsResolvers.SOURCE_CUSTOM
        val boxResolvers = lockedBox
        val mtuText = masterDnsEditorFields["mtuParallel"]?.text?.toString()?.trim().orEmpty()

        if (remark.isEmpty()) { toastShort(Strings.t("Name is required")); return }
        if (domain.isEmpty()) { toastShort(Strings.t("Domain is required")); return }
        if (domain.any { it.isWhitespace() || it == '"' || it == '\\' } || domain.contains('/')) {
            toastShort(Strings.t("Domain must not contain spaces, quotes or backslashes")); return
        }
        // 3.4.51: a SlipNet profile has no SecureStore key and no encryption
        // method — its engines fix their own crypto.
        val slipnetEngine = MasterDnsConfigs.isSlipNet(masterDnsEngineValue)
        if (!slipnetEngine && key.isEmpty()) { toastShort(Strings.t("Key is required")); return }
        if (!slipnetEngine && masterDnsMethodValue !in 0..5) {
            toastShort(Strings.t("Method must be 0 to 5")); return
        }
        // D1: under DoH the engine answers from dohUrl and never reads the
        // resolver list, so an empty box is not an error there.
        // D8: Soar with discovery on finds its own candidates, which is exactly
        // what SlipNetEngine's own check allows (empty list AND discovery off
        // is the only refused case).
        val slipDoh = slipnetEngine && !MasterDnsConfigs.isSoar(masterDnsEngineValue) &&
            masterDnsSlipnet.dnsTransport == SlipNetSettings.TRANSPORT_DOH
        val slipDiscovery = slipnetEngine && MasterDnsConfigs.isSoar(masterDnsEngineValue) &&
            masterDnsSlipnet.soarDiscovery
        if (customResolvers && !slipDoh && !slipDiscovery &&
            boxResolvers.lineSequence().none { it.trim().isNotEmpty() && !it.trim().startsWith("#") }
        ) {
            toastShort(Strings.t("Enter at least one resolver")); return
        }

        val parallelism = mtuText.toIntOrNull()
        if (parallelism == null || parallelism !in 1..10000) {
            toastShort(Strings.t("MTU_TEST_PARALLELISM must be between 1 and 10000")); return
        }

        // Advance: every non-empty value must render, or nothing is saved.
        // Parsed once per activity (masterDnsTuningFields), not re-read here.
        val fields = masterDnsTuningFields
        MasterDnsTuning.firstInvalid(fields, masterDnsAdvanceValues)?.let { bad ->
            toastShort(Strings.tf("Invalid value for %s", bad.key))
            return
        }
        val advanced = MasterDnsTuning.render(fields, masterDnsAdvanceValues, parallelism)

        // CottenDNS (3.4.46): the engine's own bounds, checked by name before
        // anything is written. The Storm path above is untouched.
        val cotten = masterDnsCotten.normalized()
        if (masterDnsEngineValue == MasterDnsConfigs.ENGINE_COTTEN) {
            if (cotten.hasUnsupportedMaxRateBudget) {
                toastShort(Strings.t("CottenMax can not run with a hard query rate limit. Set the rate limit to Off or use Legacy.")); return
            }
            for ((key, range) in cottenNumberRanges) {
                val edit = masterDnsCottenNumberFields[key] ?: continue
                val n = edit.text?.toString()?.trim()?.toIntOrNull()
                if (n == null || n !in range) {
                    toastShort(Strings.tf("Enter a number between %s and %s for %s", range.first, range.last, key))
                    return
                }
            }
        }

        val slipnet = masterDnsSlipnet.normalized()
        if (slipnetEngine) {
            if (!SlipNetSettings.isValidPublicKey(masterDnsEngineValue, slipnet.publicKey)) {
                toastShort(if (MasterDnsConfigs.isSoar(masterDnsEngineValue)) {
                    Strings.t("Enter Soar's Ed25519 public key (base64 or hex)")
                } else {
                    Strings.t("Enter the server's 64-character hex public key")
                })
                return
            }
            if (MasterDnsConfigs.isSshMode(masterDnsEngineValue) && slipnet.sshUsername.isBlank()) {
                toastShort(Strings.t("SSH username is required")); return
            }
            if (MasterDnsConfigs.isSoar(masterDnsEngineValue) &&
                slipnet.soarDiscovery && slipnet.soarDiscoveryList == SlipNetSettings.LIST_CUSTOM
            ) {
                val bad = SlipNetSettings.resolverTokens(slipnet.soarDiscoveryCustom)
                    .firstOrNull { !SlipNetSettings.isIpLiteral(it) }
                if (bad != null) {
                    toastShort(Strings.tf("\"%s\" is not an IP address", bad)); return
                }
            }
        }

        val config = MasterDnsConfigs.Config(
            id = existing?.id ?: java.util.UUID.randomUUID().toString(),
            remark = remark,
            domain = domain,
            method = masterDnsMethodValue,
            // 3.4.51: an untouched hidden list survives the save. Without this,
            // editing the name of such a profile would wipe the only resolver
            // list the engine has.
            resolvers = when {
                // Unchanged box keeps whatever the record already stored — a
                // built-in source must never wipe a list the record carried.
                existing != null && boxResolvers == existing.resolvers -> existing.resolvers
                existing?.resolversHidden == true && boxResolvers.isBlank() -> existing.resolvers
                customResolvers -> boxResolvers
                else -> ""
            },
            advanced = MasterDnsEngine.filterReserved(advanced),
            fastMode = masterDnsFastValue,
            healthyResolvers = masterDnsHealthyResolvers,
            resolverSource = source,
            engine = masterDnsEngineValue,
            cotten = cotten,
            slipnet = slipnet,
            // 3.4.51: the editor never invents a lock and never clears one —
            // only unlockSlipNetProfile clears these. An explicit new resolver
            // list lifts the "hidden" flag, because the user just typed them.
            isLocked = existing?.isLocked ?: false,
            lockPasswordHash = existing?.lockPasswordHash.orEmpty(),
            expirationDate = existing?.expirationDate ?: 0L,
            allowSharing = existing?.allowSharing ?: false,
            boundDeviceId = existing?.boundDeviceId.orEmpty(),
            resolversHidden = existing?.resolversHidden == true && boxResolvers.isBlank(),
        )
        MasterDnsConfigs.upsert(this, config)
        // SlipNet profiles never touch SecureStore; skip the write entirely so a
        // stale MasterDNS key can't linger under a reused id.
        if (!slipnetEngine && key.isNotEmpty()) MasterDnsConfigs.putKey(this, config.id, key)
        // A new config is NOT selected. Selection is an explicit tap on its card;
        // auto-selecting on save painted the card as chosen before the user had
        // touched it.
        closeMasterDnsEditor()
        rebuildMasterDnsCards()
        toastShort(Strings.t("Saved"))
    }

    /** Status LED colour + glow for the header chip. */
    private fun renderStatusLed() {
        val (fill, glow) = when (visualState) {
            OrbitDialView.State.CONNECTED -> connected to true
            OrbitDialView.State.DEGRADED -> palette.amber to true
            OrbitDialView.State.CONNECTING -> primary to true
            OrbitDialView.State.FAILED -> palette.danger to false
            OrbitDialView.State.DISCONNECTED -> MUTED to false
        }
        statusLed.background = Sculpt.sculptedBackground(
            resources.displayMetrics.density,
            if (glow) fill else Sculpt.withAlpha(MUTED, 0.4f),
            999,
            accent = if (glow) Sculpt.lighten(fill, 0.4f) else null,
        )
        // The DNS page's bottom bar shares this state; one repaint hook keeps
        // both faces honest with no second status pipeline.
        renderMasterDnsBar()
    }

    /**
     * Gives the transport slot the IP card's own height, for every occupant.
     *
     * Both numbers are measured, never written: the IP card wraps three text
     * lines, so its height follows the locale and the font scale and any constant
     * here would drift away from it. The listener runs on every layout of that
     * card (first pass, rotation, font change) and is a no-op when the height has
     * not moved, which is what keeps it from re-entering.
     *
     * The dial pays the difference and only the difference — see
     * [fitConsoleToViewport] — so the screen still fits without scrolling.
     */
    private fun bindSlotHeight(vararg slots: View) {
        exitNodeCard.addOnLayoutChangeListener { _, _, top, _, bottom, _, oldTop, _, oldBottom ->
            val height = bottom - top
            val before = slots.firstOrNull()?.layoutParams?.height ?: 0
            if (height <= 0 || before <= 0 || height == before) return@addOnLayoutChangeListener
            slots.forEach { slot ->
                (slot.layoutParams as? LinearLayout.LayoutParams)?.let { params ->
                    params.height = height
                    slot.layoutParams = params
                }
            }
            val growth = height - dp(56)
            slotExtraHeight = growth.coerceAtLeast(0)
            val box = orbitDial.height
            val step = height - before
            if (step > 0 && box > 0) {
                val target = (orbitDial.sizeScale - step.toFloat() / box)
                    .coerceAtLeast(OrbitDialView.MIN_SIZE_SCALE)
                orbitDial.post { orbitDial.sizeScale = target }
            }
        }
    }

    /**
     * Shrink the dial until the console fits the viewport, instead of scrolling.
     *
     * The main screen used to scroll on a 1080x2400 phone: the column measured
     * taller than the space between the header and the navigation bar, so the
     * action bar sat partly below the fold and the user had to drag the screen
     * to reach it. A one-tap-connect app must not hide its controls.
     *
     * The fix scales the dial, which is by far the tallest element, rather than
     * squeezing the cards or the type — those are already at their minimum
     * legible size. The scale is applied to the dial's whole measured box (ring
     * AND bleed together), so no amount of shrinking can crop the halo or the
     * pulse rings: that was the previous bug and it must not come back.
     *
     * Runs on every layout pass because the viewport changes with rotation,
     * multi-window, and the inset listener firing after the first measure. It is
     * idempotent: [OrbitDialView.sizeScale] ignores a value it already has, so a
     * settled layout costs one comparison and no relayout.
     */
    private fun fitConsoleToViewport(scroll: ScrollView, console: LinearLayout) {
        // isFillViewport must stay false for this to work. With it on, a console
        // shorter than the viewport is stretched to the viewport height, so
        // console.height would read "exactly fits" no matter how much room is
        // actually free and the dial could never grow back after a rotation.
        scroll.isFillViewport = false
        scroll.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            val viewport = scroll.height
            val natural = console.height
            val dialBox = orbitDial.height
            if (viewport <= 0 || natural <= 0 || dialBox <= 0) return@addOnLayoutChangeListener

            // Signed: > 0 means the column overflows, < 0 means room to spare.
            // The dial is the only element that scales, so the whole delta has to
            // come out of (or go into) its box.
            val delta = natural - viewport - dp(FIT_SLACK_DP)
            // ASYMMETRIC, and this is the anti-flicker rule.
            //
            // Shrinking is obligatory — an overflowing column hides controls. Growing
            // back is not: it is a cosmetic gain, and doing it for every few free
            // pixels turns any height change in the column into a shrink-then-grow
            // pair. That pair is a full relayout of everything under the dial, twice,
            // which on the phone reads as the lower half of the screen blinking. The
            // status line changing between one and two lines during a connect was
            // producing exactly that, several times per attempt.
            //
            // So the dial only grows when there is a whole line of slack to reclaim,
            // which no text change can produce on its own — only a real viewport
            // change (rotation, multi-window, the inset listener landing) can.
            if (delta < 0 && -delta < dp(GROW_SLACK_DP)) return@addOnLayoutChangeListener
            val current = orbitDial.sizeScale
            // v1.8.7, fa/zh: the localized fonts' tall line boxes made the
            // console overflow, so fitConsoleToViewport shrank the dial — the
            // "small connect button" گزارش. The block is compact now
            // (Typefaces.lineHeightMult, 34dp rail cells), and the dial must
            // never end up smaller than the English layout's, even on a short
            // screen: it floors at LOCALIZED_DIAL_FLOOR and lets the console
            // scroll instead, exactly as it did before the fit existed.
            //
            // v1.9.4: the floor rose 0.90 → 0.94. v1.9.3's AI MODE chip made
            // the chip line 8dp taller, and on fa/zh consoles the fit pass
            // answered by pushing the dial UNDER the old 0.90 floor-down
            // path — the user saw a dial smaller than any 1.8.x build. The
            // chip line has been compacted (2dp vertical padding, 2dp top
            // margin) so 0.94 fits; anything left over scrolls.
            val floor = if (localizedTypography)
                (LOCALIZED_DIAL_FLOOR - slotExtraHeight.toFloat() / dialBox)
                    .coerceAtLeast(OrbitDialView.MIN_SIZE_SCALE)
            else OrbitDialView.MIN_SIZE_SCALE
            val target = (current * (dialBox - delta).toFloat() / dialBox)
                .coerceIn(floor, 1f)

            // Tolerance, not equality: two adjacent float values would otherwise
            // keep re-triggering layout and the screen would dither forever.
            // 0.004 of the dial is well under one pixel at any density.
            if (kotlin.math.abs(target - current) > 0.004f) {
                // Posted, not applied inline: this runs inside a layout pass, and
                // requestLayout() from there is either dropped or logged as
                // "improperly called during layout" depending on the Android
                // version. The post lands it on the next frame instead.
                orbitDial.post { orbitDial.sizeScale = target }
            }
        }
    }

    private fun createConnectionConsole(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER_HORIZONTAL
        setPadding(dp(20), 0, dp(20), dp(20))
        // The dial's halo and its two pulse rings are drawn outside its own 266dp
        // box, on purpose, exactly as the mock's `inset:-24px` / `scale(1.32)` do.
        // With the default clipChildren=true Android cut them off at the box edge,
        // which is why the glow looked amputated at the bottom and the heartbeat
        // seemed to burst out of an invisible frame. Both flags are required:
        // clipChildren for the ring, clipToPadding for the 20dp side padding.
        clipChildren = false
        clipToPadding = false

        addView(orbitDial, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = dp(14)
            // Cancel the console's 20dp side padding for this one child.
            //
            // The dial measures (RING + BLEED) * 2 so its glow has canvas to land
            // on. The console's own padding would clamp that box and force the
            // ring below its intended size; negative margins give the dial the
            // full width back, so the ring keeps its size and the bleed still
            // fits. clipToPadding=false (set above) is what lets it draw there.
            leftMargin = -dp(20)
            rightMargin = -dp(20)
        })

        // v1.8.7: English keeps the v1.8.5 margins exactly. fa/zh get a
        // tighter block (title closer to the dial, detail closer to the title)
        // to hand the reclaimed height back to the dial — see
        // fitConsoleToViewport, which must net-neutral for English.
        val titleGap = if (localizedTypography) dp(10) else dp(14)
        val detailGap = if (localizedTypography) dp(1) else dp(3)
        addView(connectionTitle, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = titleGap })
        addView(connectionDetail, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = detailGap })

        val chipLine = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            chipLatency.setTextColor(Sculpt.withAlpha(MUTED, 0.95f))
            chipProtocol.setTextColor(Sculpt.withAlpha(MUTED, 0.95f))
            addView(chipLatency)
            addView(label("  ·  ", 12f, Sculpt.withAlpha(MUTED, 0.5f)))
            addView(chipProtocol)
        }
        addView(chipLine, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            // 7dp → 2dp: the chip line sits between the dial block and the
            // metric tiles, and the 5dp handed back here goes straight back
            // to the dial through fitConsoleToViewport — part of restoring
            // the pre-v1.9.3 dial size ("the connect button got smaller").
            topMargin = dp(2)
        })

        val tiles = LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(tileDown, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(9) })
            addView(tileUp, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(0); marginEnd = dp(9) })
            addView(tileSpeed, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dp(0) })
        }
        addView(tiles, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(14) })

        addView(exitNodeCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(12) })

        addView(transportRail, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            transportRailHeight,
        ).apply { topMargin = dp(12) })

        // Below the rail, not on it: the rail picks the transport, this wraps the
        // Psiphon one in WARP. Same dp(56) as the action bar so every full-width
        // control on this screen is the same height.
        addView(chainCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(56),
        ).apply { topMargin = dp(10) })

        // Smart Split occupies the same slot, and exactly one of the two is ever
        // visible: the chain card applies to Psiphon/Tor, this one to SHARD.
        // [renderChainCard] does the swap, so the home screen keeps its height
        // whichever transport is selected.
        addView(smartSplitCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(56),
        ).apply { topMargin = dp(10) })

        // Masque-over-masque, the third occupant of the same slot: MASQUE's own
        // chained mode. [renderChainCard] keeps exactly one of the three cards
        // visible, so the screen keeps its height here too.
        addView(mimCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(56),
        ).apply { topMargin = dp(10) })

        // WoW shares the fixed-height slot with the other transport cards.
        addView(goolCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(56),
        ).apply { topMargin = dp(10) })

        // WireGuard over masque, the fifth occupant of the same slot (3.2.45):
        // WireGuard's own carrier choice. [renderChainCard] keeps exactly one
        // of the five cards visible, so the screen keeps its height here too.
        addView(wgOverMasqueCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(56),
        ).apply { topMargin = dp(10) })

        // The slot is as tall as the IP card above it, for all five occupants at
        // once: the three-button cards laid out their content against dp(56), and
        // the single-line ones centre what they have. [bindSlotHeight] measures
        // the IP card and hands the same height to every occupant, so switching
        // transport never resizes the box.
        bindSlotHeight(chainCard, smartSplitCard, mimCard, goolCard, wgOverMasqueCard)

        // The LOG / SPLIT / SCAN MODE action bar used to sit here. Its three
        // destinations are now rows in Settings, next to the other things that
        // configure a session, and the space it occupied is what the transport
        // rail's second row uses — so adding SHARD cost the home screen no height.
        //
        // None of the three belonged on the first screen: SPLIT was already
        // duplicated as a Settings row, SCAN MODE only applies to MASQUE and
        // WireGuard, and LOG is where you go after something has gone wrong.

        // Fills the gap that used to sit between the action bar and the bottom
        // inset. Weight is one Path; it only animates while connected.
        addView(footerWave, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(44),
        ).apply { topMargin = dp(8) })
    }

    private fun refreshPublicIp(resetRetry: Boolean = true) {
        // IP/flag lookups belong only to the stable disconnected or connected states.
        // Connecting must remain quiet; cancelling an in-flight request also prevents
        // a late carrier result from repainting the connection screen.
        if (!exitLookupAllowed) {
            ipRetryHandler.removeCallbacks(ipRetryRunnable)
            ipRequest++
            ipRefreshPending = false
            return
        }
        // Any retry armed by a previous failure belongs to that attempt; this call
        // supersedes it.
        ipRetryHandler.removeCallbacks(ipRetryRunnable)
        if (resetRetry) {
            ipRetryAttempt = 0
            // The country counter is per-attempt too. It used to be cleared only
            // on success, so once any session had burned all four retries every
            // later failed lookup got zero retries for the rest of the app's
            // life — the budget never came back.
            countryRetryAttempt = 0
        }
        // A tunnel raised from the Quick Settings tile measured its exit before
        // this activity existed, and that broadcast is long gone — the receiver
        // only lives between onStart and onStop. The service kept the answer, so
        // adopt it rather than sitting on "measuring…" for the whole session.
        if (coreExitIp.isBlank() && isTunnelActive()) {
            MsnGuardVpnService.lastMeasuredExitIp()
                .takeIf { it.isNotBlank() }
                ?.let { coreExitIp = it }
        }
        // The core already told us, from inside the tunnel. Nothing an HTTP
        // request from this process could add is more accurate.
        if (coreExitIp.isNotBlank()) {
            ipRequest++
            exitNodeCard.render(
                coreExitIp,
                coreExitCountry.takeIf { it.isNotBlank() },
                isTunnelActive(),
            )
            renderMasterDnsBar()
            // A tap on the card with the country still missing should retry it.
            if (coreExitCountry.isBlank()) resolveExitCountry(coreExitIp)
            return
        }
        // Native TUN mode and no measurement yet: our own request would leave over
        // the carrier link and paint the carrier's country. Wait for the core
        // instead of showing a number we know to be wrong.
        if (TunnelStatus.isActive() &&
            TunnelStatus.isNativeTunMode &&
            !Tun2SocksManager.isRunning
        ) {
            ipRequest++
            exitNodeCard.render("", null, isTunnelActive(), measuring = true)
            return
        }
        if (ipRefreshInFlight) {
            ipRefreshPending = true
            return
        }
        ipRefreshInFlight = true
        val request = ++ipRequest
        exitNodeCard.render("", null, isTunnelActive())
        Thread {
            val result = runCatching {
                repeat(IP_FETCH_ATTEMPTS) { attempt ->
                    check(exitLookupAllowed && request == ipRequest) { "IP lookup superseded" }
                    runCatching { fetchPublicIp { exitLookupAllowed && request == ipRequest } }.getOrNull()?.let { return@runCatching it }
                    if (attempt + 1 < IP_FETCH_ATTEMPTS) Thread.sleep(IP_RETRY_DELAY_MS)
                }
                error("IP unavailable")
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                ipRefreshInFlight = false
                if (ipRefreshPending) {
                    ipRefreshPending = false
                    refreshPublicIp()
                    return@runOnUiThread
                }
                if (request != ipRequest) return@runOnUiThread
                val (ip, country) = result.getOrElse { "IP unavailable" to "" }
                if (ip == "IP unavailable" && !isTunnelActive() && ipRetryAttempt < IP_POST_TEARDOWN_RETRIES) {
                    // THE SHARD-DISCONNECT CASE. A teardown does not hand the
                    // carrier link back instantly: tun2socks unwinds on its own
                    // native thread, the VpnService's TUN is closed after it, and
                    // Android only restores the default network once that
                    // interface is really gone. The SHARD path is the slow one in
                    // this log — "tun2socks stopping (native thread unwinding)"
                    // is followed by a burst of BConnection/BSocksClient failures
                    // and only then "tun2socks exited", ~1s later — so our three
                    // attempts at 300 ms all land inside the gap and every one of
                    // them fails. MASQUE has no tun2socks at all: NativeCore.stop()
                    // returns and the link is back before the card even repaints,
                    // which is exactly why the bug looks protocol-specific.
                    //
                    // "IP unavailable / tap to retry" here is the app telling the
                    // user to do by hand what it should have done itself. Wait for
                    // the interface teardown to finish and ask again.
                    ipRetryAttempt++
                    exitNodeCard.render(
                        "", null, false,
                        measuring = true,
                        note = "waiting for the network to come back",
                    )
                    ipRetryHandler.postDelayed(ipRetryRunnable, IP_POST_TEARDOWN_DELAY_MS)
                    return@runOnUiThread
                }
                ipRetryAttempt = 0
                // The HTTP path learns the country too. Store it, so MAIN and
                // the DNS bar read one shared value. Before this, a country that
                // only arrived here was shown on MAIN and never kept, which left
                // the DNS line hidden for the whole session.
                if (IpFormatter.isRealCountry(country)) coreExitCountry = country
                // And the address itself. This is the ONLY exit measurement
                // MasterDNS ever gets: its engine runs on Hev and the Go child,
                // never on NativeCore, so the exit_ip event never arrives and
                // lastMeasuredExitIp() stays empty for the whole session. Without
                // this line the DNS bar had a country and no address, which is
                // "unavailable" and therefore hidden — MAIN showed 🇸🇪 13.53.108.72
                // while the DNS line stayed GONE forever. Gated on isTunnelActive()
                // so a disconnected cycle cannot leave the carrier's address here.
                if (isTunnelActive() && ip != "IP unavailable") coreExitIp = ip
                exitNodeCard.render(ip, country.takeIf { it.isNotBlank() }, isTunnelActive())
                renderMasterDnsBar()
                if (isTunnelActive() && ip != "IP unavailable") {
                    updateNotificationHealth(ip = ip)
                    // Tor is the case that needs this: Cloudflare reports loc=T1
                    // for every exit, fetchPublicIp() drops it as unmappable, and
                    // without a second lookup the card would keep a globe forever
                    // while showing a perfectly good address. Asking geojs/ipwho
                    // about the address itself returns the real country (verified
                    // on live exits: 171.25.193.25 SE, 80.67.167.81 FR,
                    // 89.58.26.216 DE, 109.70.100.4 AT).
                    if (coreExitCountry.isBlank()) resolveExitCountry(ip)
                }
                exitNodeCard.alpha = 0.45f
                exitNodeCard.animate().alpha(1f).setDuration(240)
                    .setInterpolator(motionInterpolator).start()
            }
        }.start()
    }

    private fun fetchPublicIp(allowed: () -> Boolean): Pair<String, String> {
        var failure: Throwable? = null
        for (url in IP_INFO_URLS) {
            check(allowed()) { "IP lookup superseded" }
            try {
                val connection = openTunnelConnection(url)
                try {
                    connection.connectTimeout = IP_TIMEOUT_MS
                    connection.readTimeout = IP_TIMEOUT_MS
                    connection.requestMethod = "GET"
                    check(connection.responseCode in 200..399) { "HTTP ${connection.responseCode}" }
                    val body = connection.inputStream.bufferedReader().use { it.readText().trim() }
                    val values = body.lineSequence().mapNotNull { line -> line.split('=', limit = 2).let { pair ->
                        pair.takeIf { it.size == 2 }?.let { it[0] to it[1] }
                    } }.toMap()
                    val ip = values["ip"] ?: body.takeIf { it.matches(IP_ADDRESS) }.orEmpty()
                    check(ip.isNotBlank()) { "IP unavailable" }
                    // Cloudflare answers loc=T1 for every Tor exit — T1 is its
                    // pseudo-code for the Tor network, not a country — so it maps
                    // to no flag. Dropping it here (rather than passing it on as a
                    // "known" country) is what lets the caller fall back to a geo
                    // lookup on the address, which does return the real country.
                    val loc = values["loc"].orEmpty()
                    return ip to (if (IpFormatter.isRealCountry(loc)) loc.uppercase() else "")
                } finally {
                    connection.disconnect()
                }
            } catch (error: Throwable) {
                failure = error
            }
        }
        throw failure ?: IllegalStateException("IP unavailable")
    }

    private fun openTunnelConnection(url: String): HttpURLConnection {
        // OURS, deliberately kept over upstream's
        // `PROXY mode && NativeCore.isRunning()` (proxy mode has since been removed).
        //
        // In Psiphon VPN mode the service calls addDisallowedApplication(packageName),
        // so our own process is excluded from the TUN and its traffic leaves over
        // the carrier link. Upstream's condition would skip the proxy in VPN mode
        // and the IP/ping checks would report the real Iranian IP instead of the
        // tunnel exit. Routing through the local SOCKS port whenever any tunnel is
        // active is what makes the header IP and flag correct.
        //
        // But a local SOCKS listener only exists when something is actually
        // listening. Psiphon VPN mode has one (port 1819, which tun2socks also
        // dials). WireGuard and MASQUE VPN mode do NOT: the Rust core takes the
        // `tun_fd` branch in main.rs and binds a TUN bridge instead of calling
        // socks::serve, which only runs in the `else` (proxy) branch. Sending the
        // health check to 127.0.0.1:1819 there gets connection-refused on every
        // poll, pingConnection() lands in its `?: showDegraded()` arm, and the UI
        // says "Connection degraded" while the tunnel is carrying traffic fine.
        //
        // So: use the proxy only when a proxy is really there. In native VPN mode
        // go direct.
        //
        // LIMIT OF THIS PROBE — read before trusting it. applySplitTunneling()
        // calls addDisallowedApplication(packageName) on the native path too, so
        // this request leaves over the CARRIER link, not the tunnel. It therefore
        // proves the phone has internet; it does not prove the tunnel carries
        // anything. That is exactly how a WireGuard session with a completed
        // handshake and a dead data plane still passed the gate.
        //
        // The exclusion cannot simply be dropped: on the native path the core
        // provisions its identity (account.rs, plain reqwest, unprotected
        // sockets) *after* establish(), so those calls would be routed into a TUN
        // whose tunnel does not exist yet and connect would deadlock.
        //
        // So the honest signal is elsewhere: watchForTunnelBytes() reads the byte
        // counters the core emits from inside the TUN bridge. Keep both.
        val useSocksProxy = TunnelStatus.isActive() &&
            // tun2socks is up, which only happens in Psiphon VPN mode, and it
            // implies a live SOCKS listener on this port. Otherwise the Rust core
            // is running: it only has a SOCKS listener in proxy mode, never when
            // it is driving a TUN directly.
            //
            // Proxy mode is the third case and it MUST go through the proxy: there is
            // no TUN, so an unproxied request leaves over the carrier link and would
            // paint the user's real IP on the card while the proxy works fine.
            (Tun2SocksManager.isRunning || TunnelStatus.isProxyMode || !TunnelStatus.isNativeTunMode)

        val target = URL(url)
        val connection = if (useSocksProxy) {
            target.openConnection(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort())))
        } else {
            target.openConnection()
        }
        return (connection as HttpURLConnection).apply {
            connectTimeout = IP_TIMEOUT_MS
            readTimeout = IP_TIMEOUT_MS
        }
    }

    private fun updateNotificationHealth(ip: String? = null, ping: String? = null, country: String? = null) {
        if (!TunnelStatus.isActive()) return
        startService(Intent(this, MsnGuardVpnService::class.java)
            .setAction(MsnGuardVpnService.ACTION_NOTIFICATION_HEALTH)
            .apply {
                ip?.let { putExtra(MsnGuardVpnService.EXTRA_NOTIFICATION_IP, it) }
                ping?.let { putExtra(MsnGuardVpnService.EXTRA_NOTIFICATION_PING, it) }
                country?.let { putExtra(MsnGuardVpnService.EXTRA_NOTIFICATION_COUNTRY, it) }
            })
    }

    /**
     * Forgets the core's exit measurement, so the next tunnel measures afresh.
     *
     * Called on failure and disconnect. Without this a reconnect through a
     * different endpoint would keep showing the previous exit until the new
     * measurement lands, which is the same class of lie this change removes.
     */
    private fun clearCoreExitIp() {
        coreExitIp = ""
        coreExitCountry = ""
        countryRequest++
    }

    /**
     * Resolves which country [ip] is in, and repaints the card when it lands.
     *
     * Why this is a separate HTTP call rather than part of the core's in-tunnel
     * measurement: the core can only ask DNS, and DNS exposes the RIR
     * *registration* country, not a geolocation. Those disagree badly here —
     * 104.28.214.161 is registered to ARIN in the US and geolocates to Tehran,
     * and its neighbours in the same /24 sit in PT, CA, GB and CO — because
     * Cloudflare hands out anycast egress addresses per user, not per region.
     *
     * Unlike the address itself, this question is safe to ask over any link: the
     * answer is a property of [ip], not of the route the query takes. Both
     * endpoints are Cloudflare-fronted, so they are reachable from Iran, and both
     * were verified returning IR for the two addresses above.
     */
    private var countryRetryAttempt = 0
    private val COUNTRY_RETRIES = 4
    private val COUNTRY_RETRY_DELAY_MS = 3_000L
    private val countryRetryRunnable = Runnable {
        // Retry the address that is still up. A lost lookup is only retried
        // while the tunnel is up and the address is known; otherwise nothing.
        if (coreExitCountry.isBlank() && coreExitIp.isNotBlank() && isTunnelActive()) {
            resolveExitCountry(coreExitIp)
        }
    }

    /**
     * Arms one bounded country retry, or does nothing once the budget is gone.
     *
     * Two callers need the same three lines: a lookup that came back empty, and
     * a lookup that was cancelled before it could answer. The second one is the
     * quiet failure — on the DNS page the tunnel can be up with no lookup in
     * flight and nothing armed, so the line stayed hidden with no retry coming.
     */
    private fun armCountryRetry() {
        if (countryRetryAttempt >= COUNTRY_RETRIES) return
        countryRetryAttempt++
        ipRetryHandler.removeCallbacks(countryRetryRunnable)
        ipRetryHandler.postDelayed(countryRetryRunnable, COUNTRY_RETRY_DELAY_MS)
    }

    private fun resolveExitCountry(ip: String) {
        if (ip.isBlank() || !exitLookupAllowed) return
        val request = ++countryRequest
        // The address this lookup is about. The core-measured path can compare
        // against coreExitIp, but the HTTP path (Tor and Psiphon, where the
        // address comes from cdn-cgi/trace rather than from the core) has
        // coreExitIp blank, so it needs its own record of what was asked.
        countryLookupIp = ip
        Thread {
            val country = runCatching { fetchCountryFor(ip) { exitLookupAllowed && request == countryRequest } }.getOrNull()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (!exitLookupAllowed) {
                    // Cancelled before it answered — the connect or disconnect
                    // that cancelled it does not always ask again, and on the
                    // DNS page the tunnel can be up with nothing in flight and
                    // nothing armed, so the line stayed hidden for good. Only
                    // when no newer lookup replaced this one: if one did, it
                    // owns the answer and will retry on its own failure.
                    if (request == countryRequest && countryLookupIp == ip) armCountryRetry()
                    return@runOnUiThread
                }
                // A newer measurement (or a disconnect) superseded this lookup.
                // A lookup that another path already answered is not a reason
                // to retry, so this is checked first.
                if (request != countryRequest || countryLookupIp != ip) return@runOnUiThread
                if (country.isNullOrBlank() || !IpFormatter.isRealCountry(country)) {
                    // A failed lookup used to be dropped without a word and the
                    // line stayed hidden for good. Retry a few times, spaced out.
                    armCountryRetry()
                    return@runOnUiThread
                }
                countryRetryAttempt = 0
                coreExitCountry = country
                exitNodeCard.render(ip, country, isTunnelActive())
                renderMasterDnsBar()
                // The notification names the exit country too. Psiphon reports
                // its own through onConnectedServerRegion and wins; this is the
                // fallback for transports that cannot self-report.
                updateNotificationHealth(country = country)
            }
        }.start()
    }

    /** Two-letter country code for [ip], or null when no endpoint answers. */
    private fun fetchCountryFor(ip: String, allowed: () -> Boolean): String? {
        for (template in COUNTRY_LOOKUP_URLS) {
            if (!allowed()) return null
            try {
                val connection = (URL(template.format(ip)).openConnection() as HttpURLConnection)
                    .apply {
                        connectTimeout = IP_TIMEOUT_MS
                        readTimeout = IP_TIMEOUT_MS
                        requestMethod = "GET"
                    }
                try {
                    if (connection.responseCode !in 200..299) continue
                    val body = connection.inputStream.bufferedReader().use { it.readText() }
                    COUNTRY_CODE_JSON.find(body)?.groupValues?.get(1)?.let { return it.uppercase() }
                } finally {
                    connection.disconnect()
                }
            } catch (_: Throwable) {
                // Try the next endpoint.
            }
        }
        return null
    }

    // The four main-screen selector rows (MODE / LOG / PERF / SCAN) are gone.
    // MODE became the sliding TransportRail, LOG and SCAN became sculpted entries
    // in the ActionBar, and PERF moved into Settings — it is a once-a-year knob
    // that was occupying a quarter of the home screen.

    /** 3.4.48: the line a reader's eye is on, and where it sits in the viewport. */
    private data class LogLineAnchor(val text: String, val offset: Int, val ordinal: Int)

    /**
     * 3.4.48: the line at the top of a log viewport.
     *
     * [offset] is how far above the viewport's top edge that line starts, so a
     * half-scrolled line stays half-scrolled. [ordinal] counts earlier lines with
     * the same text: a log repeats itself ("connecting", "retry"), and matching
     * the first identical line would jump to the wrong place.
     */
    private fun topVisibleLogLine(view: TextView, scrollY: Int): LogLineAnchor? {
        val layout = view.layout ?: return null
        if (layout.lineCount == 0) return null
        val body = view.text ?: return null
        val line = layout.getLineForVertical(scrollY)
        fun lineText(index: Int): String =
            body.subSequence(layout.getLineStart(index), layout.getLineEnd(index)).toString().trimEnd('\n')
        val text = lineText(line)
        if (text.isBlank()) return null
        var ordinal = 0
        for (above in 0 until line) if (lineText(above) == text) ordinal++
        return LogLineAnchor(text, scrollY - layout.getLineTop(line), ordinal)
    }

    /** 3.4.48: which line [anchor] names in the view's current text, or -1. */
    private fun lineOf(view: TextView, anchor: LogLineAnchor): Int {
        val layout = view.layout ?: return -1
        val body = view.text ?: return -1
        var seen = 0
        for (line in 0 until layout.lineCount) {
            val text = body.subSequence(layout.getLineStart(line), layout.getLineEnd(line))
                .toString().trimEnd('\n')
            if (text != anchor.text) continue
            if (seen == anchor.ordinal) return line
            seen++
        }
        return -1
    }

    private fun openLogsScreen() {
        showingLogs = true
        logsPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val header = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeLogsScreen() }, LinearLayout.LayoutParams(dp(48), dp(56)))
            addView(label(Strings.t("Logs"), 22f, INK, TypefaceStyle.MEDIUM), LinearLayout.LayoutParams(
                0,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                1f,
            ))
            // COPY and SHARE act on the whole log FILE, not on the text above.
            // What is on screen is the ring buffer (100 entries) plus
            // NativeCore.lastLog(), and both drop their oldest lines — which is
            // exactly why the beginning of a long log was unreachable. The file
            // that ConnectionLog mirrors to keeps everything up to its 256KB cap.
            addView(createLogActionButton(Strings.t("COPY")) { copyFullLog() })
            addView(createLogActionButton(Strings.t("SHARE")) { shareFullLog() })
            // Log Key is gone from this screen: the export is plain text now, so
            // there is nothing left to decrypt. LogRedactor's tokenisation is the
            // only privacy layer, and that needs no key — it is stable, so a code
            // book read from the same source answers any question about a token.
        }
        content.addView(header)
        content.addView(label(Strings.t("Tunnel and VPN events"), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-8); bottomMargin = dp(16) })
        // The five ERROR/WARN/INFO/DEBUG/TRACE chips that used to sit here are
        // gone. They wrote `log_level` to preferences, and CoreConfig does read
        // that key — but only when a config is BUILT, i.e. at the next connect.
        // Tapping one while looking at a live log therefore did nothing
        // observable, which is exactly what it looked like. The verbosity knob
        // now lives only in Settings, next to the other once-a-year knobs, and
        // this row carries three controls that act on what is on screen right
        // now.
        //
        // Declared before the row so the button lambdas can flip them.
        var paused = false
        var wrapLines = true
        val logTabs = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        var selectedLogTab = LogTab.ALL
        val tabViews = mutableMapOf<LogTab, TextView>()
        LogTab.entries.forEach { tab ->
            val tabView = label(tab.label, 13f, INK, TypefaceStyle.MEDIUM).apply {
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(8), dp(12), dp(8))
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    selectedLogTab = tab
                    tabViews.forEach { (item, view) ->
                        val active = item == tab
                        view.setTextColor(if (active) primaryContainer else INK)
                        view.background = roundedBackground(if (active) primary else SURFACE_VARIANT, 14, if (active) primary else DIVIDER)
                    }
                }
            }
            tabViews[tab] = tabView
            logTabs.addView(tabView, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            })
        }
        tabViews.forEach { (tab, view) ->
            val active = tab == selectedLogTab
            view.setTextColor(if (active) primaryContainer else INK)
            view.background = roundedBackground(if (active) primary else SURFACE_VARIANT, 14, if (active) primary else DIVIDER)
        }
        content.addView(logTabs, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(12) })

        // The log text view and its scroller are built before the tool row
        // because the row's buttons act on them directly (wrap toggles the view's
        // scrolling mode, clear forces a repaint). They are ADDED to the content
        // afterwards, so the on-screen order is still tabs → tools → log.
        val events = label(textSize = 13f, color = INK).apply {
            typeface = android.graphics.Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        var followLatest = true
        // Wrap-off needs a horizontal scroller, not just setHorizontallyScrolling:
        // that call only stops the TextView wrapping, and without a scroller
        // beside it the long lines are simply clipped at the right edge. The pair
        // is ScrollView → HorizontalScrollView → TextView, so the log pans in
        // both axes when wrap is off and behaves exactly as before when it is on.
        val hScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(events)
        }
        val scroll = ScrollView(this).apply {
            addView(hScroll)
            setOnScrollChangeListener { _, _, scrollY, _, _ ->
                val contentHeight = getChildAt(0)?.height ?: 0
                followLatest = scrollY >= contentHeight - height - dp(8)
            }
        }
        // Held here rather than inside the refresh Runnable so Clear can null it
        // and force the next tick to repaint even if the text is unchanged.
        var renderedLogs: String? = null
        logCoreBaseline = NativeCore.lastLog()

        // The three controls that replace the dead verbosity chips. Every one of
        // them changes something visible immediately, which is the whole test the
        // old row failed.
        val toolRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }

        fun paintChip(chip: TextView, on: Boolean) {
            chip.setTextColor(if (on) primaryContainer else INK)
            chip.background = roundedBackground(
                if (on) primary else SURFACE_VARIANT,
                14,
                if (on) primary else DIVIDER,
            )
        }

        fun toolChip(caption: String, onClick: (TextView) -> Unit): TextView =
            label(caption, 13f, INK, TypefaceStyle.MEDIUM).apply {
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(8), dp(12), dp(8))
                background = roundedBackground(SURFACE_VARIANT, 14, DIVIDER)
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                    onClick(this)
                }
            }

        // PAUSE freezes the view so a line can actually be read. Without it the
        // 750ms refresh yanks the scroll position away mid-read whenever the core
        // is chatty, which during a connect is always.
        val pauseChip = toolChip(Strings.t("Pause")) {
            paused = !paused
            it.text = if (paused) Strings.t("Resume") else Strings.t("Pause")
            paintChip(it, paused)
        }
        // WRAP off makes the text view scroll horizontally instead, so long
        // Psiphon JSON notices stop wrapping into six-line paragraphs.
        val wrapChip = toolChip(Strings.t("Wrap")) {
            wrapLines = !wrapLines
            paintChip(it, wrapLines)
            events.setHorizontallyScrolling(!wrapLines)
            events.requestLayout()
        }
        val clearChip = toolChip(Strings.t("Clear")) {
            // Clear only this screen's log sources. The native core has no public
            // clear API, so advance the screen baseline instead of touching any
            // gateway, identity, or transport cache.
            ConnectionLog.clear()
            logCoreBaseline = NativeCore.lastLog()
            renderedLogs = null
            Toast.makeText(this, Strings.t("App log cleared"), Toast.LENGTH_SHORT).show()
        }
        paintChip(wrapChip, true)
        toolRow.addView(pauseChip, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(4)
        })
        toolRow.addView(wrapChip, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = dp(4)
        })
        toolRow.addView(clearChip, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        content.addView(toolRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(12) })
        content.addView(scroll, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            1f,
        ))
        page.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply {
            marginStart = dp(24)
            marginEnd = dp(24)
            topMargin = dp(16)
            bottomMargin = dp(16)
        })
        page.setOnApplyWindowInsetsListener { _, insets ->
            (content.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(16)
                bottomMargin = insets.systemWindowInsetBottom + dp(16)
                content.layoutParams = this
            }
            insets
        }
        val refreshHandler = Handler(Looper.getMainLooper())
        val refresh = object : Runnable {
            override fun run() {
                // Paused keeps polling but stops touching the view, so the text
                // and the scroll position both hold still while a line is read.
                if (!paused) {
                    val updatedLogs = connectionLogText(selectedLogTab)
                    if (updatedLogs != renderedLogs) {
                        val keepAtBottom = followLatest || renderedLogs == null
                        // 3.4.48: a raw Y does not survive a refresh. setText()
                        // drops the scroll position before the new text is laid
                        // out, so the restore below ran against the OLD layout —
                        // and the ring buffer throws its oldest lines away, so the
                        // same Y would land on a different line even when it did
                        // work. Anchor the LINE the reader is on instead.
                        val keepScrollY = scroll.scrollY
                        val anchor = if (keepAtBottom) null else topVisibleLogLine(events, keepScrollY)
                        events.text = colorizeLogText(updatedLogs)
                        renderedLogs = updatedLogs
                        // Layout.text is the sequence the current layout was built
                        // from, so its identity is the honest "the new text has
                        // been laid out" test. Retrying on the next frame is not a
                        // delay: it is the same frame the layout lands in.
                        var attempts = 0
                        fun restoreLogScroll() {
                            val laid = events.layout
                            // Identity first: it is what TextView normally gives
                            // back. A copy (precomputed or wrapped text) still
                            // has the right content, so compare once before
                            // spending another frame.
                            val painted = laid != null && (laid.text === events.text ||
                                laid.text.toString() == events.text.toString())
                            if (laid == null || !painted) {
                                if (attempts++ < 4) events.post { restoreLogScroll() }
                                return
                            }
                            if (keepAtBottom) {
                                val height = scroll.getChildAt(0)?.height ?: 0
                                scroll.scrollTo(0, (height - scroll.height).coerceAtLeast(0))
                                return
                            }
                            // Looked up in the NEW text, so the lines the buffer
                            // dropped shift the anchor up by themselves.
                            val line = anchor?.let { lineOf(events, it) } ?: -1
                            val y = if (line >= 0) laid.getLineTop(line) - (anchor?.offset ?: 0) else keepScrollY
                            scroll.scrollTo(0, y.coerceAtLeast(0))
                        }
                        scroll.post { restoreLogScroll() }
                    }
                }
                if (showingLogs) refreshHandler.postDelayed(this, LOG_REFRESH_MS)
            }
        }
        page.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(view: View) = refresh.run()
            override fun onViewDetachedFromWindow(view: View) = refreshHandler.removeCallbacks(refresh)
        })
        logsPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun closeLogsScreen() {
        showingLogs = false
        logsPage?.let { animatePageClose(it) { logsPage = null } }
    }

    /**
     * Pages whose closing animation is still running.
     *
     * [animatePageClose] removes its page inside the animation's end action, so
     * for the whole animation the view is still a child of [pageHost]. Two pages
     * closing in the same frame — exactly what the Apps screen's Done button
     * does, closing itself and the Split page — then both resolved "the page
     * behind" by child-index arithmetic and landed on the same view, so
     * [mainRoot] never got its alpha and scale restored. The home screen stayed
     * dimmed, taps still worked, and only a process restart cleared it.
     */
    private val closingPages = mutableSetOf<View>()

    /**
     * The view that should carry the lit backdrop below [page].
     *
     * Searched by identity from the top of the stack rather than by index
     * arithmetic, and skipping anything already on its way out: restoring a page
     * that is about to be removed loses the restore entirely.
     */
    private fun backdropBelow(page: View): View {
        for (i in pageHost.childCount - 1 downTo 0) {
            val child = pageHost.getChildAt(i)
            if (child !== page && child !in closingPages) return child
        }
        return mainRoot
    }

    private fun animatePageOpen(page: View) {
        page.alpha = 0f
        page.translationY = dp(24).toFloat()
        page.scaleX = 0.92f
        page.scaleY = 0.92f

        val behind = backdropBelow(page)
        behind.animate()
            .alpha(0.5f)
            .scaleX(0.94f)
            .scaleY(0.94f)
            .setDuration(PAGE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()

        page.animate()
            .alpha(1f)
            .translationY(0f)
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(PAGE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()
    }

    private fun animatePageClose(page: View, onEnd: () -> Unit) {
        // Marked before the backdrop is resolved so a second page closing in the
        // same frame cannot pick this one as its backdrop.
        closingPages.add(page)
        page.animate()
            .alpha(0f)
            .translationY(dp(24).toFloat())
            .scaleX(0.92f)
            .scaleY(0.92f)
            .setDuration(LOG_CLOSE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .withEndAction {
                closingPages.remove(page)
                if (page.parent == pageHost) pageHost.removeView(page)
                onEnd()
                // The stack is only truly known once every closing page is gone:
                // the last one out restores whatever is left underneath. Without
                // this, closing two pages at once left the winner dimmed.
                if (closingPages.isEmpty()) restoreTopBackdrop()
            }
            .start()

        val behind = backdropBelow(page)
        behind.animate()
            .alpha(1f)
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(LOG_CLOSE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()
    }

    /**
     * Force the visible top of the stack back to full opacity and scale.
     *
     * The safety net for the dimmed-home-screen bug: whatever ends up on top
     * after a close is asserted lit, without animating, so no ordering of
     * overlapping page transitions can leave a dimmed view on screen.
     */
    private fun restoreTopBackdrop() {
        val top = if (pageHost.childCount > 0) {
            pageHost.getChildAt(pageHost.childCount - 1)
        } else {
            mainRoot
        }
        top.animate().cancel()
        top.alpha = 1f
        top.scaleX = 1f
        top.scaleY = 1f
        top.translationY = 0f
        top.translationX = 0f
    }

    /**
     * Fade the children in one after another.
     *
     * Animates to each child's OWN target opacity, not to 1f. A disabled row is
     * drawn at [DISABLED_ROW_ALPHA] and this animation used to overwrite that with
     * full opacity — so on the settings page every Psiphon and Tor row looked live
     * while MASQUE was selected, and tapping them did nothing because isClickable
     * was still false underneath. That mismatch is exactly the "greyed rows are not
     * grey" bug; the animation was the cause, not the availability logic.
     */
    private fun staggerListItems(container: ViewGroup) {
        for (i in 0 until container.childCount) {
            val child = container.getChildAt(i)
            val target = if (child.isEnabled) 1f else DISABLED_ROW_ALPHA
            child.alpha = 0f
            child.translationY = dp(12).toFloat()
            child.animate()
                .alpha(target)
                .translationY(0f)
                .setDuration(PAGE_ANIMATION_MS)
                .setStartDelay(80L + i * 32L)
                .setInterpolator(motionInterpolator)
                .start()
        }
    }

    private fun colorizeLogText(raw: String): CharSequence {
        val out = SpannableStringBuilder()
        raw.split('\n').forEachIndexed { index, line ->
            if (index > 0) out.append('\n')
            val start = out.length
            out.append(line)
            val color = when {
                line.contains("error", ignoreCase = true) ||
                    line.contains("failed", ignoreCase = true) ||
                    line.contains("exception", ignoreCase = true) -> palette.error
                line.contains("warn", ignoreCase = true) -> palette.amber
                line.contains("aether", ignoreCase = true) ||
                    line.contains("core", ignoreCase = true) -> palette.violetText
                line.contains("warp", ignoreCase = true) ||
                    line.contains("masque", ignoreCase = true) ||
                    line.contains("wireguard", ignoreCase = true) -> palette.mintText
                line.contains("foxy", ignoreCase = true) ||
                    line.contains("fxa", ignoreCase = true) -> palette.violet
                line.contains("psiphon", ignoreCase = true) ||
                    line.contains("tor", ignoreCase = true) -> palette.amberText
                else -> INK
            }
            out.setSpan(ForegroundColorSpan(color), start, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return out
    }

    private fun connectionLogText(tab: LogTab = LogTab.ALL): String {
        val appEvents = ConnectionLog.snapshot()
        // The core's lines never pass through ConnectionLog.record(), so they are
        // coded here instead — otherwise the one thing the screen shows in plain
        // text is the transport's own address and port layout.
        val currentCore = NativeCore.lastLog()
        val baselineLines = logCoreBaseline.lineSequence().toList()
        val currentCoreLines = currentCore.lineSequence().filter(String::isNotBlank).toList()
        val newCoreLines = if (baselineLines.isNotEmpty() && currentCore.startsWith(logCoreBaseline)) {
            currentCoreLines.drop(baselineLines.size)
        } else {
            currentCoreLines
        }
        val coreEvents = newCoreLines
            .map(LogRedactor::redact)
            .toList()
        val events = when (tab) {
            LogTab.ALL -> appEvents + coreEvents
            LogTab.APP -> appEvents
            LogTab.CORE -> coreEvents
        }
        return events.joinToString("\n").ifBlank { Strings.t("No connection events yet") }
    }

    /**
     * A small text button for the logs header.
     *
     * Not an OrbitActionBar entry: those are full-height pills with a glyph, and
     * three of them already sit at the bottom of the main screen. These live inline
     * next to the title.
     */
    private fun createLogActionButton(caption: String, onClick: () -> Unit): TextView =
        label(caption, 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply {
            letterSpacing = spacing(0.1f)
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(7), dp(12), dp(7))
            background = roundedBackground(SURFACE_VARIANT, 12, DIVIDER)
            isClickable = true
            isFocusable = true
            contentDescription = "$caption، نمایش کامل گزارش"
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                onClick()
            }
            // Set here rather than via layoutParams: the view is not attached yet
            // when this returns, so layoutParams is still null.
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(6) }
        }

    private fun appVersionOrNull(): String? =
        runCatching { packageManager.getPackageInfo(packageName, 0).versionName }.getOrNull()

    /**
     * The whole log, oldest line first, read from disk.
     *
     * Why the file and not the screen: the visible text is capped twice over — the
     * ring buffer holds 100 entries and `NativeCore.lastLog()` keeps only its own
     * recent window — so on a long session the first lines are simply gone, which
     * is precisely the case where they matter. `ConnectionLog` mirrors every line
     * to `connection.log`, self-truncating at 256KB, so that file is the complete
     * record.
     *
     * Falls back to the in-memory snapshot if the file is missing or unreadable,
     * so the button always produces something.
     */
    private fun fullLogText(): String {
        val fromDisk = runCatching {
            File(filesDir, "connection.log").takeIf { it.isFile }?.readText()
        }.getOrNull()
        // Same reason as connectionLogText(): the core writes its own buffer and
        // never goes through ConnectionLog.record(), so it is coded on the way out.
        val core = NativeCore.lastLog().lineSequence()
            .filter(String::isNotBlank)
            .map(LogRedactor::redact)
            .toList()
        val app = fromDisk?.takeIf { it.isNotBlank() } ?: ConnectionLog.snapshot().joinToString("\n")
        return buildString {
            append("MSN-GUARD ")
            append(appVersionOrNull() ?: "?")
            append(" · ")
            append(transportLabel())
            if (chainRunning()) append(" over WARP")
            append('\n')
            append(app.trimEnd())
            if (core.isNotEmpty()) {
                append("\n--- core ---\n")
                append(core.joinToString("\n"))
            }
        }
    }

    /**
     * The full log, as plain text, for both COPY and SHARE.
     *
     * It was encrypted once (AES-256-GCM, [LogCipher]) on the theory that the
     * export carries a wiring diagram of the bypass. In practice the user could
     * never read their own log without hunting down a key file — which made the
     * export useless exactly when it is needed: reporting a connection failure.
     * The [LogRedactor] already tokenises user-identifying parts, and that is
     * the privacy line that matters.
     */
    private fun plainExport(): String = fullLogText()

    /**
     * Copies the full log to the clipboard on a background thread.
     *
     * The read is off the main thread because the file can be a quarter of a
     * megabyte and this is invoked from a tap; the clipboard write itself has to be
     * on the main thread. Nothing is ever put into a TextView, which is what would
     * actually freeze the UI on a long log.
     */
    private fun copyFullLog() {
        Thread({
            val text = runCatching { plainExport() }.getOrElse { Strings.tf("Could not read the log: %s", it.message.toString()) }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                val clipboard = getSystemService(ClipboardManager::class.java)
                clipboard?.setPrimaryClip(ClipData.newPlainText(Strings.t("MSN-GUARD log"), text))
                // Always confirm, on every Android version. Android 13+ shows its
                // own clipboard chip, so this is briefly a duplicate there — but a
                // silent COPY on a long log is indistinguishable from a broken
                // button, and being told twice is better than not being told.
                Toast.makeText(
                    this,
                    Strings.tf("Log copied (%s KB)", text.length / 1024),
                    Toast.LENGTH_SHORT,
                ).show()
            }
        }, "log-copy").start()
    }

    /**
     * Shares the full log as a file.
     *
     * The escape hatch for a log too big to paste: clipboards and chat apps both
     * truncate very long text, and a 256KB log is well past what either handles.
     * Written into cacheDir/logs, which the FileProvider exposes.
     */
    private fun shareFullLog() {
        Thread({
            val result = runCatching {
                val dir = File(cacheDir, "logs").apply { mkdirs() }
                val target = File(dir, "msn-guard-log.txt")
                target.writeText(plainExport())
                target
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                result.onFailure {
                    Toast.makeText(this, "Could not write the log: ${it.message}", Toast.LENGTH_LONG).show()
                }.onSuccess { file ->
                    val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
                    startActivity(
                        Intent.createChooser(
                            Intent(Intent.ACTION_SEND)
                                .setType("text/plain")
                                .putExtra(Intent.EXTRA_SUBJECT, "MSN-GUARD log")
                                .putExtra(Intent.EXTRA_STREAM, uri)
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                            Strings.t("Share log"),
                        )
                    )
                }
            }
        }, "log-share").start()
    }

    /**
     * Shares the Log Key file. Retained for debug builds only — the export has
     * been plain text since the cipher was dropped, so on a shipped build this
     * key decrypts nothing.
     */
    private fun shareKeyFile() {
        Thread({
            val result = runCatching {
                val dir = File(cacheDir, "logs").apply { mkdirs() }
                val target = File(dir, "Log Key.txt")
                LogCipher.writeKeyFile(target)
                target
            }
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                result.onFailure {
                    Toast.makeText(this, Strings.tf("Could not write the key file: %s", it.message.toString()), Toast.LENGTH_LONG).show()
                }.onSuccess { file ->
                    val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", file)
                    startActivity(
                        Intent.createChooser(
                            Intent(Intent.ACTION_SEND)
                                .setType("text/plain")
                                .putExtra(Intent.EXTRA_SUBJECT, "MSN-GUARD Log Key")
                                .putExtra(Intent.EXTRA_STREAM, uri)
                                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                            Strings.t("Log Key"),
                        )
                    )
                }
            }
        }, "log-key").start()
    }

    /**
     * Subtitle for the backup row: how many stored values a file would carry.
     *
     * A count, not a date: nothing is written until the user picks a location, so
     * there is no "last backup" to report, and a plain number is what tells them
     * the file is not empty.
     */
    private fun backupSummary(): String {
        val count = SettingsBackup.valueCount(this)
        return if (count == 0) Strings.t("Nothing saved yet") else Strings.tf("%s settings", count)
    }

    /**
     * Writes a settings backup to a location the user chooses.
     *
     * `ACTION_CREATE_DOCUMENT` rather than an app-private file plus a share
     * sheet: the point of a backup is to survive uninstall, and anything under
     * `filesDir` or `cacheDir` is deleted with the app. The system picker puts
     * the file in Downloads or Drive, which does not need a storage permission on
     * any supported API level.
     */
    private fun exportSettings() {
        pendingBackupJson = runCatching { SettingsBackup.export(this, appVersion()) }
            .getOrElse {
                toastShort(Strings.tf("Could not read the settings: %s", it.message.toString()))
                return
            }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/json")
            .putExtra(Intent.EXTRA_TITLE, SettingsBackup.suggestedFileName(appVersion()))
        runCatching { startActivityForResult(intent, BACKUP_EXPORT_REQUEST) }
            .onFailure {
                pendingBackupJson = null
                toastShort(Strings.t("This device has no file picker"))
            }
    }

    /**
     * Reads a settings backup the user picks and applies it.
     *
     * A wildcard MIME filter, not `application/json`: files that arrived through
     * Telegram or a mail client are frequently stored as
     * `application/octet-stream` or with no type at all, and a strict filter hides
     * exactly the file the user is looking for. [SettingsBackup.restore] validates
     * the content, which is the honest place to reject a wrong pick.
     */
    private fun importSettings() {
        if (TunnelStatus.isActive() || visualState == OrbitDialView.State.CONNECTING) {
            toastShort(Strings.t("Disconnect first — a restore changes what the tunnel uses"))
            return
        }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*")
        runCatching { startActivityForResult(intent, BACKUP_IMPORT_REQUEST) }
            .onFailure { toastShort(Strings.t("This device has no file picker")) }
    }

    /** Writes [pendingBackupJson] into the document the picker returned. */
    private fun writeBackup(uri: Uri) {
        val payload = pendingBackupJson
        pendingBackupJson = null
        if (payload == null) {
            toastShort(Strings.t("The backup was not ready — try again"))
            return
        }
        val result = runCatching {
            contentResolver.openOutputStream(uri, "wt")
                ?.use { it.write(payload.toByteArray(Charsets.UTF_8)) }
                ?: error("the file could not be opened for writing")
        }
        result.onSuccess {
            ConnectionLog.record("Settings backed up (${SettingsBackup.valueCount(this)} values)")
            toastShort(Strings.t("Settings saved — this file holds no passwords"))
            settingsBackupRow?.setValue(backupSummary())
        }.onFailure {
            toastShort(Strings.tf("Could not write the backup: %s", it.message.toString()))
        }
    }

    /**
     * Applies the backup in [uri], then rebuilds the screen from the new values.
     *
     * `recreate()` is the honest way to repaint: settings are read into fields
     * and row subtitles all over this activity (the protocol rail, the chain
     * card, every summary line), and refreshing them one by one after a wholesale
     * replacement would leave whichever one was forgotten showing the old value.
     */
    private fun readBackup(uri: Uri) {
        val text = runCatching {
            contentResolver.openInputStream(uri)?.use { stream ->
                stream.bufferedReader().readText()
            } ?: error("the file could not be opened")
        }.getOrElse {
            toastShort(Strings.tf("Could not read the file: %s", it.message.toString()))
            return
        }
        val outcome = runCatching { SettingsBackup.restore(this, text) }.getOrElse {
            toastShort(it.message ?: Strings.t("This file is not a settings backup"))
            return
        }
        ConnectionLog.record(
            "Settings restored from a v${outcome.version} backup: " +
                "${outcome.restored} value(s)" +
                if (outcome.skipped > 0) ", ${outcome.skipped} skipped" else ""
        )
        toastShort(Strings.tf("Restored %s settings from v%s", outcome.restored, outcome.version))
        recreate()
    }

    /**
     * Confirms, then clears every setting.
     *
     * Confirmed because it is not undoable and the row sits one tap away from the
     * backup rows. The sheet names what survives — monthly traffic totals — so
     * the user is not left wondering whether their data counter was wiped too.
     */
    /**
     * Every bottom sheet opens in its own window, whose mirror follows the OS
     * locale, not the in-app language pick. A Persian sheet on an English
     * phone rendered left-to-right — the reported "menu is not RTL". The
     * activity root's direction does not reach across windows, so each
     * window's decor gets the explicit direction, resolved from the same
     * preference [AppLanguage.current] already answers for Strings.
     */
    private fun mirrorDialog(dialog: Dialog) {
        dialog.window?.decorView?.layoutDirection = when (AppLanguage.current()) {
            "fa" -> android.view.View.LAYOUT_DIRECTION_RTL
            else -> android.view.View.LAYOUT_DIRECTION_LTR
        }
    }

    private fun confirmResetSettings() {
        if (TunnelStatus.isActive() || visualState == OrbitDialView.State.CONNECTING) {
            toastShort(Strings.t("Disconnect first — a reset changes what the tunnel uses"))
            return
        }
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Reset to defaults"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(
            Strings.t("Every setting goes back to how the app arrived: connection mode, tunnel type, SOCKS port, countries, manual bridges, split tunnelling and anti-DPI shaping. Your monthly data total is kept. Back up first if you may want these choices again."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Cancel")) { dialog.dismiss() }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(
            Strings.t("Reset"),
            backgroundOverride = primary,
            textColorOverride = primaryContainer,
        ) {
            SettingsBackup.resetToDefaults(this)
            ConnectionLog.record("Settings reset to defaults")
            dialog.dismiss()
            toastShort(Strings.t("Settings reset to defaults"))
            recreate()
        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
        sheet.addView(buttons, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(52),
        ).apply { topMargin = dp(16) })
        dialog.setContentView(ScrollView(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /**
     * Wipes the saved WARP/MASQUE registrations so the next connect enrolls fresh
     * accounts. Deliberately allowed while connected: the service action stops the
     * tunnel before it touches a single file, so the core never sees its identity
     * vanish underneath it.
     */
    private fun confirmResetIdentities() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Reset identity"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(
            Strings.t("Deletes every saved WARP and MASQUE account on this device. The next connect registers new ones from scratch, which can move the tunnel to a different exit address. Your manual endpoint and other settings are kept. Any open tunnel is closed first."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Cancel")) { dialog.dismiss() }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(
            Strings.t("Reset"),
            backgroundOverride = primary,
            textColorOverride = primaryContainer,
        ) {
            // The service owns the tunnel and the files together. Sending the
            // action rather than deleting from the activity keeps the stop and
            // the delete in one place, in the right order, on the same thread.
            startService(Intent(this, MsnGuardVpnService::class.java)
                .setAction(MsnGuardVpnService.ACTION_RESET_IDENTITIES))
            showDisconnected(Strings.t("Identity reset"))
            dialog.dismiss()
        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
        sheet.addView(buttons, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(52),
        ).apply { topMargin = dp(16) })
        dialog.setContentView(ScrollView(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    private fun openScannerScreen(animate: Boolean = true) {
        if (visualState == OrbitDialView.State.CONNECTING ||
            visualState == OrbitDialView.State.CONNECTED ||
            TunnelStatus.isActive()
        ) return

        showingScanner = true
        scannerPage?.let(pageHost::removeView)

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }

        val header = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(CANVAS)
            addView(createHeaderBackButton { closeScannerScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Scanner options"), 22f, INK, TypefaceStyle.MEDIUM).apply {
                setPadding(dp(4), 0, 0, 0)
            })
        }
        content.addView(label(Strings.t("Choose Aether's endpoint-discovery budget and address families"), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(4); bottomMargin = dp(24) })
        val options = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val discoveryOptions = mutableMapOf<EndpointDiscovery, SelectionOption>()
        val transportOptions = mutableMapOf<MasqueTransport, SelectionOption>()
        val modeOptions = mutableMapOf<ScanMode, SelectionOption>()
        val targetOptions = mutableMapOf<ScanTarget, SelectionOption>()

        options.addView(label(if (selectedProtocol == Protocol.MASQUE) "MASQUE GATEWAY DISCOVERY" else "WIREGUARD ENDPOINT DISCOVERY", 12f, MUTED).apply { letterSpacing = spacing(0.1f) })
        EndpointDiscovery.entries.forEachIndexed { index, discovery ->
            val option = createEndpointDiscoveryOption(discovery) { chosen ->
                preferences().edit()
                    .putString(ENDPOINT_DISCOVERY, chosen.coreName)
                    .apply()
                discoveryOptions.forEach { (item, view) -> setSelectionState(view, item == chosen, animate = true) }
            }
            discoveryOptions[discovery] = option
            options.addView(option.row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(68),
            ).apply { topMargin = if (index == 0) dp(10) else dp(8) })
        }

        if (selectedProtocol == Protocol.MASQUE) {
            options.addView(label(Strings.t("MASQUE TRANSPORT"), 12f, MUTED).apply { letterSpacing = spacing(0.1f) }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(20) })
            MasqueTransport.entries.forEachIndexed { index, transport ->
                val option = createMasqueTransportOption(transport) { chosen ->
                    preferences().edit().putString(DEFAULT_MASQUE_TRANSPORT, chosen.coreName).apply()
                    transportOptions.forEach { (item, view) -> setSelectionState(view, item == chosen, animate = true) }
                }
                transportOptions[transport] = option
                options.addView(option.row, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    dp(68),
                ).apply { topMargin = if (index == 0) dp(10) else dp(8) })
            }
        }

        options.addView(label(Strings.t("SCAN MODE"), 12f, MUTED).apply { letterSpacing = spacing(0.1f) }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(20) })
        ScanMode.entries.forEachIndexed { index, mode ->
            val option = createScanModeOption(mode) { chosen ->
                preferences().edit().putString(DEFAULT_SCAN_MODE, chosen.coreName).apply()
                modeOptions.forEach { (item, view) -> setSelectionState(view, item == chosen, animate = true) }
            }
            modeOptions[mode] = option
            options.addView(option.row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(68),
            ).apply { topMargin = if (index == 0) dp(10) else dp(8) })
        }

        options.addView(label(Strings.t("IP VERSION"), 12f, MUTED).apply { letterSpacing = spacing(0.1f) }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(20) })
        ScanTarget.entries.forEachIndexed { index, target ->
            val option = createScannerOption(target) { chosen ->
                preferences().edit().putString(DEFAULT_SCAN, chosen.coreName).apply()
                targetOptions.forEach { (item, view) -> setSelectionState(view, item == chosen, animate = true) }
            }
            targetOptions[target] = option
            options.addView(option.row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(68),
            ).apply { topMargin = if (index == 0) dp(10) else dp(8) })
        }

        content.addView(options)
        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply { topMargin = dp(56) })
        page.addView(header, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(48),
            Gravity.TOP,
        ).apply { marginStart = dp(24); marginEnd = dp(24); topMargin = dp(8) })

        page.setOnApplyWindowInsetsListener { _, insets ->
            (scroll.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(56)
                bottomMargin = insets.systemWindowInsetBottom
                scroll.layoutParams = this
            }
            (header.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(8)
                header.layoutParams = this
            }
            insets
        }

        scannerPage = page
        pageHost.addView(page, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.requestApplyInsets()
        if (animate) {
            animatePageOpen(page)
            staggerListItems(options)
        }
    }

    private fun closeScannerScreen() {
        showingScanner = false
        scannerPage?.let { animatePageClose(it) { scannerPage = null } }
    }

    private fun createScannerOption(target: ScanTarget, onSelect: (ScanTarget) -> Unit): SelectionOption {
        val selected = target == defaultScan()
        val title = label(target.label, 16f, INK, TypefaceStyle.MEDIUM)
        val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
        val row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(18), 0, dp(18), 0)
            contentDescription = "اسکن پایانه‌های ${target.label}"
            isClickable = true
            isFocusable = true
            setOnClickListener { onSelect(target) }
            val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(title)
            labels.addView(label(target.description, 13f, MUTED), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })
            addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            // 12dp between the label column and the SELECTED chip: "انتخاب‌شده"
            // read as glued to the option title in Persian.
            addView(indicator, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(12) })
        }
        return SelectionOption(row, title, indicator, 18).also { setSelectionState(it, selected, animate = false) }
    }

    private fun createEndpointDiscoveryOption(
        discovery: EndpointDiscovery,
        onSelect: (EndpointDiscovery) -> Unit,
    ): SelectionOption {
        val selected = discovery == defaultEndpointDiscovery()
        val title = label(discovery.label, 16f, INK, TypefaceStyle.MEDIUM)
        val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
        val row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(18), 0, dp(18), 0)
            contentDescription = "استفاده از ${discovery.label} برای کشف دروازه MASQUE"
            isClickable = true
            isFocusable = true
            setOnClickListener { onSelect(discovery) }
            val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(title)
            labels.addView(label(discovery.description, 13f, MUTED), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })
            addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            // 12dp between the label column and the SELECTED chip: "انتخاب‌شده"
            // read as glued to the option title in Persian.
            addView(indicator, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(12) })
        }
        return SelectionOption(row, title, indicator, 18).also { setSelectionState(it, selected, animate = false) }
    }

    private fun createScanModeOption(mode: ScanMode, onSelect: (ScanMode) -> Unit): SelectionOption {
        val selected = mode == defaultScanMode()
        val title = label(mode.label, 16f, INK, TypefaceStyle.MEDIUM)
        val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
        val row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(18), 0, dp(18), 0)
            contentDescription = "استفاده از حالت اسکن ${mode.label}"
            isClickable = true
            isFocusable = true
            setOnClickListener { onSelect(mode) }
            val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(title)
            labels.addView(label(mode.description, 13f, MUTED), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })
            addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            // 12dp between the label column and the SELECTED chip: "انتخاب‌شده"
            // read as glued to the option title in Persian.
            addView(indicator, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(12) })
        }
        return SelectionOption(row, title, indicator, 18).also { setSelectionState(it, selected, animate = false) }
    }

    private fun createMasqueTransportOption(
        transport: MasqueTransport,
        onSelect: (MasqueTransport) -> Unit,
    ): SelectionOption {
        val selected = transport == defaultMasqueTransport()
        val title = label(transport.label, 16f, INK, TypefaceStyle.MEDIUM)
        val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
        val row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(18), 0, dp(18), 0)
            contentDescription = "استفاده از ${transport.label} برای اسکن MASQUE"
            isClickable = true
            isFocusable = true
            setOnClickListener { onSelect(transport) }
            val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
            labels.addView(title)
            labels.addView(label(transport.description, 13f, MUTED), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })
            addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            // 12dp between the label column and the SELECTED chip: "انتخاب‌شده"
            // read as glued to the option title in Persian.
            addView(indicator, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(12) })
        }
        return SelectionOption(row, title, indicator, 18).also { setSelectionState(it, selected, animate = false) }
    }

    private fun openModeScreen() {
        if (visualState == OrbitDialView.State.CONNECTING ||
            visualState == OrbitDialView.State.CONNECTED ||
            TunnelStatus.isActive()
        ) return

        showingMode = true
        modePage?.let(pageHost::removeView)

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }

        val header = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeModeScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Connection mode"), 22f, INK, TypefaceStyle.MEDIUM).apply {
                setPadding(dp(4), 0, 0, 0)
            })
        }
        content.addView(header, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(8) })

        content.addView(label(Strings.t("Choose how MSN-GUARD connects"), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(4); bottomMargin = dp(24) })

        val options = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        // 3.4.31: the mode page lists every transport INCLUDING MasterDNS —
        // it is a real connect choice — in enum order. Selection on this page
        // goes through updateConnectionMode, not the rail, so the rail's
        // filtered index space is not involved.
        Protocol.entries.forEachIndexed { index, protocol ->
            options.addView(createModeOption(protocol), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(76),
            ).apply { if (index > 0) topMargin = dp(12) })
        }

        content.addView(options)
        page.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))

        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }

        modePage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
        staggerListItems(options)
    }

    private fun closeModeScreen() {
        showingMode = false
        modePage?.let { animatePageClose(it) { modePage = null } }
    }

    private fun createModeOption(protocol: Protocol): LinearLayout {
        val selected = protocol == selectedProtocol
        return LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(20), 0, dp(20), 0)
            background = roundedBackground(
                if (selected) selectedSurface else SURFACE_VARIANT,
                20,
                if (selected) primary else SURFACE_VARIANT,
            )
            isClickable = protocol.androidAvailable
            isFocusable = protocol.androidAvailable
            alpha = if (protocol.androidAvailable) 1f else DISABLED_ALPHA
            setOnClickListener {
                if (!protocol.androidAvailable) return@setOnClickListener
                preferences().edit().remove(SETTINGS_LINK_SELECTED).apply()
                settingsLinkSwitchId = null
                settingsLinkSwitchGeneration++
                rebuildMasterDnsCards()
                if (protocol != selectedProtocol) updateConnectionMode(protocol)
                renderMasterDnsBar()
                closeModeScreen()
            }

            val texts = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
            texts.addView(label(protocol.label, 16f, INK, TypefaceStyle.MEDIUM).apply {
                // RTL ROW RULE (3.4.25): the mode title pins to the row's START
                // edge — right in Persian, left in English; unpinned TextViews
                // stay physically left and read reversed in RTL.
                gravity = Gravity.START
                textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_START
            })
            texts.addView(label(protocol.description, 13f, MUTED).apply {
                gravity = Gravity.START
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })

            addView(texts, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            if (selected) addView(label(Strings.t("CURRENT"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply {
                letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f)
                // The badge pins to the END edge, opposite the title, in every
                // locale (RTL ROW RULE 3.4.25).
                gravity = Gravity.END
            }) else if (!protocol.androidAvailable) addView(label(Strings.t("DESKTOP ONLY"), 11f, MUTED, TypefaceStyle.MEDIUM).apply {
                letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.05f)
                gravity = Gravity.END
            })
        }
    }


    private fun openSettingsScreen(animate: Boolean = true) {
        showingSettings = true
        settingsPage?.let(pageHost::removeView)

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }

        val header = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(CANVAS)
            addView(createHeaderBackButton { closeSettingsScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Settings"), 22f, INK, TypefaceStyle.MEDIUM).apply {
                setPadding(dp(4), 0, 0, 0)
            })
        }
        // PROFILE sits above everything, because the profile decides what every
        // row below it means. It is the only section that rebuilds the whole
        // page on a change, so it has to be read first and built first.
        content.addView(expandableSection(Strings.t("PROFILE"), id = "PROFILE") { body ->
            profileRow = navRow(Strings.t("Profile"), Profiles.activeName(this)) { chooseProfile() }
            body.addView(profileRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })
        content.addView(expandableSection(Strings.t("PROTECTION"), id = "PROTECTION") { body ->
            body.addView(createToggleRow(Strings.t("Kill switch"), Strings.t("Block all traffic if the tunnel drops"), killSwitchEnabled()) {
                preferences().edit().putBoolean(KILL_SWITCH, it).apply()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })

            // Auto-reconnect sits next to the kill switch because the two answer the
            // same question — "the tunnel just died, now what?" — and a user who wants
            // one usually wants the other. It is deliberately NOT tied to the kill
            // switch: blocking traffic and retrying are independent choices, and
            // pairing them would mean you cannot retry without blocking.
            body.addView(createToggleRow(
                Strings.t("Auto reconnect"),
                Strings.t("Reconnect automatically if the tunnel drops"),
                autoReconnectEnabled(),
            ) {
                preferences().edit().putBoolean(MsnGuardVpnService.AUTO_RECONNECT_PREF, it).apply()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })

            // BATTERY OPTIMIZATION. Not a toggle: it is a row that opens the
            // system's doze-whitelist dialog, so it reads the current state and
            // shows it as the row's value the way a toggle would.
            //
            // This is the single most-asked-for row on Huawei and Xiaomi, whose
            // vendor power managers kill a foreground service the doze whitelist
            // does not name. An auto-reconnect cannot help when the process is
            // dead, and the kill switch cannot stay up either — so on those
            // devices this row is what makes the tunnel survive a locked screen.
            batteryRow = navRow(
                Strings.t("Battery Optimization"),
                Strings.t("Background Running"),
            ) { requestBatteryOptimization() }
            body.addView(batteryRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        content.addView(expandableSection(Strings.t("ROUTING & DATA"), id = "ROUTING & DATA") { body ->
            body.addView(navRow(Strings.t("Traffic monitor"), trafficHeadline()) { openTrafficMonitorScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            splitTunnelSummaryButton = navRow(Strings.t("Split tunneling"), splitTunnelSummary()) { openSplitTunnelScreen() }
            body.addView(splitTunnelSummaryButton, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // The switch this writes existed before, fed only the removed proxy mode's
            // SOCKS bind, and was deleted because in VPN mode it changed nothing the
            // user could see. It changes something now: the service applies the
            // preference on every VPN path — SHARD, Psiphon, Tor and the chain included,
            // not just the Rust core — so a printer, NAS or router page reached by its
            // local address stays reachable while the tunnel is up.
            //
            // Off by default, and it must stay that way: sending LAN destinations around
            // the tunnel is a routing decision the user should make, and on Tor it means
            // those destinations leave the circuit.
            body.addView(createToggleRow(
                Strings.t("Local network access"),
                Strings.t("Reach printers, NAS and your router while connected"),
                lanBypassEnabled(),
            ) {
                preferences().edit().putBoolean(MsnGuardVpnService.LAN_BYPASS_PREF, it).apply()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })

            // BYPASS IRAN. Iranian IP ranges leave through the carrier link and
            // never enter the tunnel. Implemented as Android excludeRoute() on
            // the TUN, which is the only layer every transport passes through —
            // see MsnGuardVpnService.applyIranBypass for why a rule inside any
            // one transport would leave the others uncovered.
            //
            // Off by default. An Iranian destination the user was deliberately
            // tunnelling (a bank that blocks foreign source addresses, an
            // exit-country choice) stops working the moment this is on, so this
            // is the user's routing decision to make.
            body.addView(createToggleRow(
                Strings.t("Bypass Iran"),
                Strings.t("Iranian sites and apps go direct, outside the tunnel"),
                iranBypassEnabled(),
            ) {
                preferences().edit().putBoolean(MsnGuardVpnService.IRAN_BYPASS_PREF, it).apply()
                // The TUN is already up with the old route table; the exclusion
                // only takes effect on the next establish(). Reconnecting is the
                // honest way to say "this needs a second" rather than silently
                // leaving the old routing in place until the next reboot.
                if (it) toastShort(Strings.t("Reconnect to apply the new routing"))
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // PERF moved here off the home screen: a once-a-year knob does not earn
            // a quarter of the first thing the user sees.
            var perfRow: OrbitSettingsRow? = null
            perfRow = navRow(Strings.t("Performance"), perfProfile().label) {
                choosePerfProfile { perfRow?.setValue(perfProfile().label) }
            }
            body.addView(perfRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        content.addView(expandableSection(Strings.t("CONNECTION"), id = "CONNECTION") { body ->
            // Tunnel type comes FIRST in this section, above the transport picker.
            //
            // It is the most consequential switch in the app — it decides whether the
            // whole phone is tunnelled or only the apps the user points at a port —
            // and it changes what every row below it means. Burying it under Psiphon/Tor
            // detail would repeat the mistake the log-level chips made: a real decision
            // parked where nobody looks.
            tunnelTypeRow = navRow(Strings.t("Tunnel type"), tunnelTypeLabel()) { chooseTunnelType() }
            body.addView(tunnelTypeRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            // The port box: directly under the type it belongs to, and inert until SOCKS
            // is chosen. Greyed rather than hidden, so the user can see that choosing
            // SOCKS is what unlocks it instead of a row appearing out of nowhere.
            proxyPortRow = navRow(Strings.t("SOCKS port"), proxyPortValue()) { editProxyPort() }
            body.addView(proxyPortRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            tunEngineRow = navRow(Strings.t("TUN engine"), tunEngineLabel()) { chooseTunEngine() }
            body.addView(tunEngineRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            body.addView(navRow(Strings.t("MTU"), mtuSummary()) { openMtuScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            body.addView(navRow(Strings.t("Warp Setting"), warpSettingSummary()) { openWarpSettingScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // FOXY has its own top-level section above LANTERN now (like Warp and
            // Lantern, it is a whole transport, not a connection detail); the
            // dedicated page still owns the Firefox Accounts browser sign-in and
            // MSN never collects the password or code.
            // Share over LAN, directly under the port it publishes.
            //
            // Moved out of the PSIPHON section: it is not Psiphon's any more. Every
            // transport can be shared now — Psiphon in both tunnel types, MASQUE/
            // WireGuard/WoW in SOCKS mode, Tor through its own SocksPort in VPN mode —
            // so keeping it under a PSIPHON header would say the opposite of what it
            // does. It belongs next to Tunnel type and SOCKS port, which are the two
            // rows that decide what actually gets shared.
            lanSharingRow = OrbitToggleRow(
                this,
                palette,
                Strings.t("Share over LAN"),
                lanSharingSubtitle(),
                lanSharingEnabled() && lanSharingCapable(),
                frameAccent = frameAccent(),
            ) { on ->
                preferences().edit().putBoolean(CoreConfig.LAN_SHARING_PREF, on).apply()
                ConnectionLog.record(
                    if (on) {
                        Strings.t("LAN sharing enabled — applies on the next connect")
                    } else {
                        Strings.t("LAN sharing disabled — applies on the next connect")
                    }
                )
                // Log the interface survey whenever sharing is switched on. Two builds
                // in a row advertised an unreachable address and the only evidence was
                // a screenshot of the result; this records the inputs.
                if (on) {
                    ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this))
                }
                lanSharingRow?.setSubtitle(lanSharingSubtitle())
                refreshPsiphonRows()
        refreshShardRows()
                refreshShardRows()
            }
            body.addView(lanSharingRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Held in a field, not a local: the mode screen is a separate page that
            // writes the preference and pops back here, so the row that shows the
            // current mode has to be repaintable from outside this builder. Without
            // that, picking a mode only appeared after leaving and re-entering
            // settings, because this row was built once with the old value.
            connectionModeRow = navRow(Strings.t("Connection mode"), selectedProtocol.label) { openModeScreen() }
            body.addView(connectionModeRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            body.addView(navRow(Strings.t("Tunnel controls"), Strings.t("Shaping · Anti-DPI")) { openTunnelControlsScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Log verbosity: moved here from the Logs screen, where five chips looked
            // like live filters and were in fact a build-time core setting — a tap did
            // nothing until the next connect. Here the value is visible in the row and
            // the "next connection" wording sets the expectation.
            logVerbosityRow = navRow(Strings.t("Log verbosity"), logLevel().label) { chooseLogLevel() }
            body.addView(logVerbosityRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Both rows came off the home screen's action bar, which was removed to make
            // room for a six-transport rail. They sit under Log verbosity because that is
            // the row that decides what the log will contain.
            body.addView(navRow(Strings.t("Log"), Strings.t("What the tunnel did")) { openLogsScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Names the two transports it applies to. As an unlabelled action-bar button
            // it looked global, and on Psiphon, Tor or SHARD there is nothing to scan —
            // those transports find their own paths.
            scannerRow = navRow(Strings.t("Scan Mode"), scanModeSummary()) { openScannerScreen() }
            body.addView(scannerRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // Psiphon gets its own section: all three controls below are meaningless
        // unless the chain is armed, and grouping them says that structurally
        // instead of relying on the user to infer it from a mixed list.
        content.addView(expandableSection(Strings.t("PSIPHON"), id = "PSIPHON", iconRes = R.drawable.ic_psiphon, iconSizeDp = 22) { body ->
            // The mode row sits FIRST: it decides the dial model for every connect,
            // and the two CDN fields below only exist to feed it. Reading order
            // matches the packet — mode first, then what the chain carries.
            psiphonModeRow = navRow(Strings.t("Connection mode"), psiphonModeLabel()) {
                choosePsiphonMode()
            }
            body.addView(psiphonModeRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            // Only reachable in CDN Fronting mode. In Auto the rows are gone, and
            // the config builder ignores whatever they hold.
            cdnEdgeIpsRow = navRow(Strings.t("CDN edge IPs"), cdnEdgeIpsLabel()) {
                editCdnEdgeIps()
            }
            body.addView(cdnEdgeIpsRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            cdnSniRow = navRow(Strings.t("CDN SNI hostnames"), cdnSniLabel()) {
                editCdnSni()
            }
            body.addView(cdnSniRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            refreshPsiphonModeRows()

            // The switch comes after the mode row because it gates the two rows
            // under it. Toggling it repaints them in place — and the home-screen
            // card too, which is the same setting shown twice and must never
            // disagree.
            //
            // Built as an OrbitToggleRow directly rather than through createToggleRow():
            // that helper returns LinearLayout, and this row has to be re-checked and
            // re-enabled from outside the builder (the home-screen card writes the same
            // preference, and the chain is only available on the PSIPHON transport).
            psiphonChainRow = OrbitToggleRow(
                this,
                palette,
                Strings.t("Psiphon over WARP"),
                Strings.t("Tunnel Psiphon inside a WARP transport"),
                // The EFFECTIVE state, not the stored preference: the key is global, but
                // this switch is Psiphon's. Showing the raw preference made the switch
                // sit lit-and-disabled on MASQUE — green, so it read as "on", while being
                // greyed, so it read as "off". Displaying the effective value makes the
                // two agree.
                chainArmed(Protocol.PSIPHON) && selectedProtocol == Protocol.PSIPHON,
                frameAccent = frameAccent(),
            ) { armed ->
                setChainArmed(armed, Protocol.PSIPHON)
                renderChainCard()
                refreshPsiphonRows()
        refreshShardRows()
                refreshShardRows()
            }
            body.addView(psiphonChainRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })

            chainOuterRow = navRow(Strings.t("Outer transport"), chainOuterMode().label) {
                chooseChainOuterMode { chainOuterRow?.setValue(chainOuterMode().label) }
            }
            body.addView(chainOuterRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Last of the three: the transport row decides what carries Psiphon, this
            // one decides where Psiphon comes out. Reading downwards follows the packet.
            egressRegionRow = navRow(Strings.t("Preferred country"), egressRegionLabel()) {
                chooseEgressRegion { egressRegionRow?.setValue(egressRegionLabel()) }
            }
            body.addView(egressRegionRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // Tor section, mirroring the Psiphon one: the mode picker is the only
        // control, and it is meaningful regardless of what else is set.
        content.addView(expandableSection(Strings.t("TOR"), id = "TOR", iconRes = R.drawable.ic_tor, iconSizeDp = 22) { body ->
            torModeRowRef = navRow(Strings.t("Connection mode"), torMode().label) {
                chooseTorMode {
                    torModeRowRef?.setValue(torMode().label)
                    // The mode decides whether the chain can apply at all, so both the
                    // switch below and the home card have to be repainted after a pick —
                    // otherwise arming stays lit under a freshly pinned obfs4.
                    refreshPsiphonRows()
        refreshShardRows()
                refreshShardRows()
                    renderChainCard()
                }
            }
            body.addView(torModeRowRef, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            // The user's own bridges, directly under the mode row that consumes them.
            //
            // Placed here rather than behind an "advanced" screen because a user who
            // has a bridge got it from somewhere and is looking for exactly this box;
            // burying it is what makes people conclude the app cannot use their bridge.
            //
            // Gated on the TOR transport exactly like every other row in this section.
            // It was briefly left live everywhere, on the theory that pasting a bridge
            // before switching Tor on is the normal order of operations — but that made
            // it the one row on a MASQUE page that looked fully interactive while
            // configuring a transport the next connect would not use, which is the same
            // lie the greyed rows exist to prevent. Nothing is lost: the mode row above
            // is gated the same way, so a user who cannot reach this box cannot reach
            // the mode that consumes it either.
            torBridgeRowRef = navRow(Strings.t("Manual bridge"), TorManualBridges.summary(this)) {
                editTorBridges()
            }
            body.addView(torBridgeRowRef, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Tor's own chain switch, separate from Psiphon's. Placed directly under the
            // mode row because the mode is what decides whether it can apply: Direct and
            // Meek can be chained, obfs4 and Snowflake cannot, and Manual depends on
            // what the pasted lines use.
            torChainRowRef = OrbitToggleRow(
                this,
                palette,
                Strings.t("Tor over WARP"),
                Strings.t("Direct, Meek and your own bridges, inside a WARP transport"),
                // The STORED arm, not a masked effective value: the service's
                // chain decision is exactly this key, so the switch must SHOW
                // it. A user who reads "off" below while the pref is actually
                // on (chains running) would never be able to reason about the
                // two states — show the stored one and grey availability
                // instead, which names the real reason.
                chainArmed(Protocol.TOR),
                frameAccent = frameAccent(),
            ) { armed ->
                setChainArmed(armed, Protocol.TOR)
                renderChainCard()
                refreshPsiphonRows()
        refreshShardRows()
                refreshShardRows()
            }
            body.addView(torChainRowRef, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Tor's outer transport, mirroring Psiphon's row and in the same position
            // relative to its switch: which WARP tunnel carries Tor. Writes Tor's own
            // key, so pinning WoW for Psiphon leaves Tor on Auto.
            torChainOuterRow = navRow(Strings.t("Outer transport"), torChainOuterMode().label) {
                chooseTorChainOuterMode { torChainOuterRow?.setValue(torChainOuterMode().label) }
            }
            body.addView(torChainOuterRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // Same control as Psiphon's "Preferred country", same wording, same
            // preference-not-a-pin semantics — deliberately, because to the user it is
            // the same question. Underneath it is tor's ExitNodes with StrictNodes 0.
            torRegionRowRef = navRow(Strings.t("Preferred country"), torRegionLabel()) {
                chooseTorRegion { torRegionRowRef?.setValue(torRegionLabel()) }
            }
            body.addView(torRegionRowRef, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // FOXY — its own top-level section (same shape as LANTERN's), sitting
        // above it. One row into the dedicated page, which owns the Firefox
        // Accounts browser sign-in; MSN never collects the password or code.
        content.addView(expandableSection(Strings.t("FOXY"), id = "FOXY", iconRes = R.drawable.ic_foxy, iconSizeDp = 22) { body ->
            body.addView(navRow(Strings.t("Foxy Account & Setting"), foxyAccountSummary()) { openFoxySettingScreen() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // Lantern section, mirroring the Psiphon/Shard layout. Opening the
        // server picker refreshes pings automatically (no separate button):
        // Lantern keeps probing every server in the background, and each open
        // also re-reads the latest probe results and re-ranks by them.
        content.addView(expandableSection(Strings.t("LANTERN"), id = "LANTERN", iconRes = R.drawable.ic_lantern, iconSizeDp = 22) { body ->
            lanternServerRow = navRow(Strings.t("Server"), lanternServerLabel()) {
                chooseLanternServer { lanternServerRow?.setValue(lanternServerLabel()) }
            }
            body.addView(lanternServerRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })

            // The DNS region (3.3.3): the manual override of the radio-based
            // Iran detection. Takes effect on the next connect — the locale
            // string is handed to the sidecar when it starts.
            lanternDnsRow = navRow(Strings.t("Lantern DNS"), lanternDnsChoice().label) {
                chooseLanternDns { lanternDnsRow?.setValue(lanternDnsChoice().label) }
            }
            body.addView(lanternDnsRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })

            // The server pool (3.3.7): whether Lantern draws the pinned IR
            // pool or the worldwide free pool. Takes effect on the next
            // connect — RADIANCE_COUNTRY is read when the sidecar starts
            // (both the connect path and the offline picker's list boot).
            lanternPoolRow = navRow(Strings.t("Server pool"), lanternPoolChoice().label) {
                chooseLanternPool { lanternPoolRow?.setValue(lanternPoolChoice().label) }
            }
            body.addView(lanternPoolRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })
        //
        // This call used to sit right after the Psiphon rows, where torChainRowRef
        // and torRegionRowRef were still null — so the Tor rows were built and
        // never had their availability applied, and both stayed fully live on a
        // page where MASQUE or Psiphon was the selected transport.
        //
        // It also cannot sit at the top level any more: expandableSection's body
        // runs while the section is built, so refs are assigned there — but the
        // sections below (SHARD, APPEARANCE, BACKUP, ABOUT) have not been built
        // yet at this point in the function. Nothing in them is read by
        // refreshPsiphonRows, but moving the call past the last section keeps the
        // invariant the comment describes literally true: every row the call
        // touches exists by the time it runs.
        //
        // ↓ moved to after ABOUT, see below.

        // SHARD has exactly one setting, and it is not really a setting: the node
        // list. Everything else about this transport is automatic by design — the
        // user asked for a button that connects, not a config screen — so the only
        // thing worth surfacing is whether the list is current and a way to
        // refresh it by hand when someone is standing in front of a fresh block.
        //
        // No "Over WARP" row here, unlike Psiphon and Tor. It was considered and
        // rejected: SHARD's nodes are reached over TLS on 443 through Cloudflare,
        // which is what the chain exists to achieve for Psiphon, and wrapping
        // fragmented TLS inside a second tunnel both doubles the latency and
        // destroys the fragmentation's effect — the DPI sees the outer tunnel.
        content.addView(expandableSection(Strings.t("SHARD"), id = "SHARD", iconRes = R.drawable.ic_shard, iconSizeDp = 22) { body ->
            shardPoolRow = navRow(Strings.t("Node list"), shardPoolSummary()) {
                // force = true: the whole point of tapping this is to bypass the
                // six-hour interval the background job honours.
                shardPoolRow?.setValue(Strings.t("Updating…"))
                // The policy file rides the same tap. It is what decides how many paths
                // each node has, so refreshing the node list without it would leave the
                // count in the summary computed from stale edges.
                RemotePolicy.refreshIfDue(this@MainActivity, force = true)
                // The Smart Split profiles ride the same tap: the mirror is part of
                // what makes SHARD connect, and refreshing the node list without it
                // would leave a stale fragment ladder for the next Smart Split
                // connect.
                SmartSplitSub.refreshIfDue(this@MainActivity, force = true)
                ShardSubscription.refreshIfDue(this@MainActivity, force = true) { count ->
                    runOnUiThread {
                        shardPoolRow?.setValue(shardPoolSummary())
                        toastShort(
                            if (count > 0) Strings.tf("%s nodes available", count) else Strings.t("Could not update the list")
                        )
                    }
                }
            }
            body.addView(shardPoolRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })

            // Custom Cloudflare IP row: user can enter their own Cloudflare IP and apply it
            // to all SHARD configs. When set, this IP replaces the node address in the
            // outbound config, so SHARD connects through the user's chosen edge.
            shardCustomIpRow = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(12), dp(16), dp(12))
                background = Sculpt.sculptedBackground(
                    resources.displayMetrics.density,
                    Sculpt.recess(SURFACE, 0.16f),
                    14,
                    Sculpt.withAlpha(DIVIDER, 0.15f),
                )
            }
            val customIpRow = shardCustomIpRow!!
            val customIpTitle = TextView(this).apply {
                text = Strings.t("Enter Your Cloudflare IP")
                textSize = 13.5f
                typeface = Typefaces.medium(this@MainActivity)
                if (AppLanguage.current() != "en") {
                    setLineSpacing(0f, Typefaces.lineHeightMult())
                }
                setTextColor(INK)
            }
            customIpRow.addView(customIpTitle)

            val customIpSubtitle = TextView(this).apply {
                text = Strings.t("This IP will replace all node addresses in SHARD configs")
                textSize = 10.5f
                setTextColor(MUTED)
                setPadding(0, dp(2), 0, dp(8))
            }
            customIpRow.addView(customIpSubtitle)

            val inputRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val customIpInput = EditText(this).apply {
                hint = "e.g. 104.16.0.1"
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(8)
                }
                // Load current value if set
                val prefs = profiled()
                val current = prefs.getString("shard_custom_cf_ip", "")?.trim().orEmpty()
                if (current.isNotEmpty()) setText(current)
                setBackground(Sculpt.sculptedBackground(
                    resources.displayMetrics.density,
                    Sculpt.recess(SURFACE, 0.16f),
                    8,
                    Sculpt.withAlpha(DIVIDER, 0.15f),
                ))
                setPadding(dp(12), dp(10), dp(12), dp(10))
                setTextColor(INK)
                setHintTextColor(MUTED)
                setSingleLine(true)
            }
            inputRow.addView(customIpInput)

            val applyButton = TextView(this).apply {
                text = Strings.t("Apply")
                textSize = 12f
                typeface = Typefaces.medium(this@MainActivity)
                if (AppLanguage.current() != "en") {
                    setLineSpacing(0f, Typefaces.lineHeightMult())
                }
                gravity = Gravity.CENTER
                setTextColor(palette.mint)
                setPadding(dp(16), dp(10), dp(16), dp(10))
                setBackground(Sculpt.sculptedBackground(
                    resources.displayMetrics.density,
                    Sculpt.withAlpha(palette.mint, 0.12f),
                    8,
                    Sculpt.withAlpha(palette.mint, 0.3f),
                ))
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    val ip = customIpInput.text.toString().trim()
                    val prefs = profiled().edit()
                    if (ip.isEmpty()) {
                        prefs.remove("shard_custom_cf_ip")
                    } else {
                        // Basic validation: must be an IP address format
                        if (ip.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
                            val octets = ip.split(".").map { it.toIntOrNull() ?: -1 }
                            if (octets.all { it in 0..255 }) {
                                prefs.putString("shard_custom_cf_ip", ip)
                                toastShort(Strings.tf("Custom Cloudflare IP applied: %s", ip))
                            } else {
                                toastShort(Strings.t("Invalid IP address"))
                                return@setOnClickListener
                            }
                        } else {
                            toastShort(Strings.t("Invalid IP format (use IPv4)"))
                            return@setOnClickListener
                        }
                    }
                    prefs.apply()
                    if (ip.isEmpty()) toastShort(Strings.t("Custom IP cleared"))
                }
            }
            inputRow.addView(applyButton)
            customIpRow.addView(inputRow)
            body.addView(customIpRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })

            // The home-screen card's mirror, for the same reason the Psiphon chain has
            // one: someone looking for a feature they saw on the main screen looks in
            // settings, and a control that exists in only one of the two places reads as
            // a bug. Both write the same key through [setSmartSplitEnabled].
            // Built as an OrbitToggleRow directly, not through createToggleRow(): that
            // helper returns LinearLayout, and this row's subtitle has to be rewritten
            // from outside the builder — the measurement it reports changes on connect
            // and when the user clears it.
            smartSplitRow = OrbitToggleRow(
                this,
                palette,
                Strings.t("Smart Split"),
                SmartSplit.summary(this),
                SmartSplit.enabled(this),
                frameAccent = frameAccent(),
            ) { on ->
                setSmartSplitEnabled(on)
                smartSplitRow?.setSubtitle(SmartSplit.summary(this))
                renderChainCard()
            }
            body.addView(smartSplitRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })

            // The escape hatch for a wrong measurement, and the only reason the user
            // ever needs to know a measurement happened at all. A carrier that changes
            // its DPI, or a cached "not effective here" from a bad minute on the
            // network, would otherwise be sticky until the app's data is cleared.
            shardReMeasureRow = navRow(Strings.t("Re-measure network"), "") {
                SmartSplit.forgetMeasurements(this)
                smartSplitRow?.setSubtitle(SmartSplit.summary(this))
                renderChainCard()
                toastShort(Strings.t("Will re-measure on the next connect"))
            }
            body.addView(shardReMeasureRow!!, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // APPEARANCE, like BACKUP below it, is about the app rather than about a
        // tunnel, so it sits out here and not under Tunnel Controls.
        content.addView(expandableSection(Strings.t("APPEARANCE"), id = "APPEARANCE") { body ->
            // No stored reference: picking a theme calls recreate(), so the row is
            // rebuilt with the new value rather than being repainted in place.
            body.addView(navRow(Strings.t("Theme"), AppAppearance.mode(this@MainActivity).label) { chooseTheme() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            // Language sits directly under Theme: both are appearance-scale choices
            // that repaint the whole app via recreate(). No stored reference for
            // the same reason — the settings page is rebuilt, not repainted.
            body.addView(navRow(Strings.t("Language"), AppLanguage.label(currentLanguagePref())) { chooseLanguage() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // BACKUP sits outside Tunnel Controls, next to ABOUT: it is about the
        // app's own state, not about how a tunnel is shaped, and burying it in a
        // troubleshooting sub-page is where a user would never look for it after
        // reinstalling.
        content.addView(expandableSection(Strings.t("BACKUP"), id = "BACKUP") { body ->
            settingsBackupRow = navRow(Strings.t("Back up settings"), backupSummary()) { exportSettings() }
            body.addView(settingsBackupRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            body.addView(navRow(Strings.t("Restore settings"), Strings.t("From a backup file")) { importSettings() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            body.addView(navRow(Strings.t("Reset to defaults"), Strings.t("Forget every setting")) { confirmResetSettings() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        content.addView(expandableSection(Strings.t("ABOUT"), id = "ABOUT") { body ->
            body.addView(navRow(Strings.t("Check for updates"), "v${appVersion()}") {
                appUpdater.checkForUpdate()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) })
            body.addView(navRow(Strings.t("Source on GitHub"), iconRes = R.drawable.ic_github) {
                openLink("https://github.com/mbm110/MSN-GUARD")
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            body.addView(navRow(Strings.t("Telegram Channel"), iconRes = R.drawable.ic_telegram) {
                openLink("https://t.me/MSN_GUARD")
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // v2.0.9: the last row on the page. It opens its own screen rather than
            // a sheet: four addresses each with their own Copy button need room a
            // bottom sheet cannot give without scrolling away the thanks line.
            body.addView(navRow(Strings.t("Donate"), iconRes = R.drawable.ic_heart) {
                openDonateScreen()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // MSN 3.4.19: buy a coffee — the Persian button text stays Persian in
            // every language (never routed through Strings.t), like the user asked.
            body.addView(navRow("یک فنجان قهوه ☕", iconRes = R.drawable.ic_heart) {
                openCoffeeScreen()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            // 3.4.86: the LAST row of ABOUT, after the coffee row and before the
            // version label. Still the only place the id is shown, and still
            // SlipNetLock.deviceId() — the same value the device lock compares
            // against, so what is copied here is exactly what a profile bound to
            // this phone accepts. Only the position changed.
            val deviceId = SlipNetLock.deviceId(this)
            body.addView(navRow(Strings.t("Device ID"), deviceId.ifBlank { "—" }) {
                if (deviceId.isBlank()) return@navRow
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("Device ID", deviceId))
                toastShort(Strings.t("Copied to clipboard"))
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) })
            body.addView(label("MSN-GUARD ${appVersion()}", 11.5f, Sculpt.withAlpha(MUTED, 0.7f)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                letterSpacing = spacing(0.06f)
                setPadding(0, dp(22), 0, 0)
            })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        // Now every row refreshPsiphonRows touches — Psiphon's three and Tor's
        // five — has been built and its ref assigned by the sections above.
        refreshPsiphonRows()
        refreshShardRows()

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply { topMargin = dp(56) })
        page.addView(header, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            dp(48),
            Gravity.TOP,
        ).apply { marginStart = dp(24); marginEnd = dp(24); topMargin = dp(8) })

        page.setOnApplyWindowInsetsListener { _, insets ->
            (scroll.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(56)
                bottomMargin = insets.systemWindowInsetBottom
                scroll.layoutParams = this
            }
            (header.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(8)
                header.layoutParams = this
            }
            insets
        }

        settingsPage = page
        pageHost.addView(page, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.requestApplyInsets()
        if (animate) {
            animatePageOpen(page)
            // Ordering matters and is the whole fix: refreshPsiphonRows() ran at the
            // end of the builder above, so every row already carries its real
            // isEnabled state, and staggerListItems reads that state to pick each
            // row's target opacity. Re-asserting availability AFTER this call would
            // be worse than redundant — setAvailable cancels a running animation, so
            // it would snap the enabled rows to full opacity while the ungated ones
            // (labels, section headers) kept fading, which looks like a broken page.
            staggerListItems(content)
        }
    }

    private fun openTunnelControlsScreen() {
        tunnelControlsPage?.let(pageHost::removeView)

        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeTunnelControlsScreen() }, LinearLayout.LayoutParams(dp(48), dp(56)))
            addView(label(Strings.t("Tunnel controls"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        content.addView(label(Strings.t("Applied on your next connection"), 13.5f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-8); bottomMargin = dp(22) })
        // Title and current value are separate columns now, so a long value
        // (a manual endpoint) truncates on its own instead of shoving the title.
        fun addControl(title: String, value: String?, action: () -> Unit): OrbitSettingsRow =
            navRow(title, value, onClick = action).also { row ->
                content.addView(row, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(9) })
            }
        // The sub-page's own sections get expandable bodies. Each carries its own
        // state, same as the main settings page. The rows are nullable locals
        // because their click handlers read them back after a user pick — a
        // lateinit local cannot be captured before assignment without crashing.
        var obfRow: OrbitSettingsRow? = null
        var retryRow: OrbitSettingsRow? = null
        content.addView(expandableSection(Strings.t("CONNECTION SHAPING"), id = "CONNECTION SHAPING") { body ->
            obfRow = navRow(Strings.t("Obfuscation"), obfuscationProfile().label) {
                chooseObfuscation { obfRow?.setValue(obfuscationProfile().label) }
            }
            body.addView(obfRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            body.addView(navRow(Strings.t("Advanced obfuscation"), advancedObfuscationSummary()) { editAdvancedObfuscation() }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            retryRow = navRow(Strings.t("WireGuard retries"), if (retryObfuscationProfiles()) Strings.t("On") else Strings.t("Off")) {
                preferences().edit().putBoolean(RETRY_OBFUSCATION, !retryObfuscationProfiles()).apply()
                retryRow?.setValue(if (retryObfuscationProfiles()) Strings.t("On") else Strings.t("Off"))
            }
            body.addView(retryRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        content.addView(expandableSection(Strings.t("ROUTING"), id = "ROUTING") { body ->
            // v1.9.8: assign to the class fields, not local vals. A previous build
            // declared `val manualEndpointRow` here, which shadowed the field —
            // later setValue() calls hit a null field and the displayed value never
            // refreshed until the screen was rebuilt.
            manualEndpointRow = navRow(Strings.t("Manual endpoint"), manualEndpoint() ?: Strings.t("Automatic")) { editManualEndpoint() }
            body.addView(manualEndpointRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            // The inner hop of a nested transport. Hidden unless the user picked
            // one: on a single-hop protocol the row is meaningless, and showing a
            // control that cannot do anything is worse than not having it.
            innerEndpointRow = navRow(Strings.t("Inner hop endpoint"), manualInnerEndpoint() ?: Strings.t("Same as outer")) { editInnerEndpoint() }
            body.addView(innerEndpointRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            gatewayCacheRow = navRow(Strings.t("Gateway cache"), defaultEndpointDiscovery().label) { manageGatewayCache() }
            body.addView(gatewayCacheRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            // The "my exit is stuck on Iran" lever. Wipes the saved WARP/MASQUE
            // registrations so the core enrolls fresh accounts on the next connect —
            // a different device id can land on a different anycast egress.
            // Manual endpoint stays: the user pinned it by hand.
            body.addView(navRow(Strings.t("Reset identity"), Strings.t("New account")) {
                confirmResetIdentities()
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            // v2.0.0: the AI Mode row is gone.
            dnsRow = navRow(Strings.t("Custom DNS"), customDnsLabel()) {
                if (!dnsEngineSupported()) {
                    toastShort(Strings.t("Custom DNS needs the Zeptun or Hev Tun2Socks engine. Change the TUN engine first."))
                } else {
                    openDnsScreen()
                }
            }
            // Custom DNS only functions on the fake-ip engines. On BadVPN the
            // resolver goes on the TUN as a bare IP and an Iran-only server can
            // never answer from a foreign egress, so the row is inert there.
            dnsRow!!.setDisabledAppearance(!dnsEngineSupported())
            body.addView(dnsRow!!, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })

        content.addView(expandableSection(Strings.t("TROUBLESHOOTING"), id = "TROUBLESHOOTING") { body ->
            // Local rows, not class fields: nothing outside this sub-page repaints
            // them, so the fields the originals used were never written from anywhere
            // else either — keeping the same shape as locals is the minimal change.
            var tlsRow: OrbitSettingsRow? = null
            tlsRow = navRow(Strings.t("TLS fingerprint"), tlsCurvePreset().label) {
                chooseTlsCurvePreset { tlsRow?.setValue(tlsCurvePreset().label) }
            }
            body.addView(tlsRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            var verificationRow: OrbitSettingsRow? = null
            verificationRow = navRow(Strings.t("WireGuard verification"), if (wireGuardDataCheck()) Strings.t("Strict") else Strings.t("Fast")) {
                preferences().edit().putBoolean(WIREGUARD_DATA_CHECK, !wireGuardDataCheck()).apply()
                verificationRow?.setValue(if (wireGuardDataCheck()) Strings.t("Strict") else Strings.t("Fast"))
            }
            body.addView(verificationRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })
        // The "VPN CORE" section is gone. It held DNS resolvers, Destination
        // routing, and Zero Trust — all three are proxy-mode features:
        //
        //   * DNS resolvers   -> socks.rs::resolver_addresses(), and socks::serve
        //                        never runs in VPN mode (tun::bridge takes its
        //                        place). The device's real resolvers come from
        //                        applyDns() on the Builder.
        //   * Dest. routing   -> RuleSet::from_env(), read only from socks.rs.
        //   * Zero Trust      -> Cloudflare organization accounts, unused here.
        //
        // The underlying prefs and the core's env bridge are untouched, so the
        // knobs still exist for the CLI; they are simply no longer surfaced as
        // settings that silently do nothing on this device.
        content.addView(expandableSection(Strings.t("ANTI-DPI"), id = "ANTI-DPI") { body ->
            var fragRow: OrbitSettingsRow? = null
            fragRow = navRow(Strings.t("TLS fragmentation"), if (h2Fragmentation() == H2Fragmentation.ON) Strings.t("On") else Strings.t("Off")) {
                chooseH2Fragmentation {
                    fragRow?.setValue(if (h2Fragmentation() == H2Fragmentation.ON) Strings.t("On") else Strings.t("Off"))
                }
            }
            body.addView(fragRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
            // Mixed-case SNI (L×Box spec 028): randomise the casing of the SNI on
            // every ClientHello. A single toggle, because there is nothing to tune
            // — it is either changing the bytes on the wire or it is not.
            var sniRow: OrbitSettingsRow? = null
            sniRow = navRow(Strings.t("Mixed-case SNI"), if (mixedCaseSni()) Strings.t("On") else Strings.t("Off")) {
                chooseMixedCaseSni {
                    sniRow?.setValue(if (mixedCaseSni()) Strings.t("On") else Strings.t("Off"))
                }
            }
            body.addView(sniRow, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(9) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(26) })
        scroll.addView(content)
        page.addView(scroll)
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        tunnelControlsPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        content.alpha = 0f
        content.translationY = dp(12).toFloat()
        page.alpha = 0f
        page.translationX = dp(20).toFloat()
        page.animate().alpha(1f).translationX(0f).setDuration(PAGE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()
        content.animate().alpha(1f).translationY(0f).setStartDelay(70)
            .setDuration(PAGE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()
    }

    private fun closeTunnelControlsScreen(animate: Boolean = true) {
        val page = tunnelControlsPage ?: return
        tunnelControlsPage = null
        if (!animate) {
            pageHost.removeView(page)
            return
        }
        page.animate().alpha(0f).translationX(dp(20).toFloat())
            .setDuration(LOG_CLOSE_ANIMATION_MS)
            .setInterpolator(DecelerateInterpolator())
            .withEndAction { if (page.parent == pageHost) pageHost.removeView(page) }
            .start()
    }

    private fun chooseObfuscation(after: (() -> Unit)? = null) {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Obfuscation"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(Strings.t("Adjust traffic-shape padding for filtered networks"), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        val options = mutableMapOf<ObfuscationProfile, SelectionOption>()
        ObfuscationProfile.entries.forEachIndexed { index, profile ->
            val title = label(profile.label, 16f, INK, TypefaceStyle.MEDIUM)
            val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
            val row = LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                orientation = LinearLayout.HORIZONTAL
                setPadding(dp(18), 0, dp(18), 0)
                isClickable = true
                isFocusable = true
                val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
                labels.addView(title)
                labels.addView(label(profile.description, 13f, MUTED), LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(2) })
                addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(indicator, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { marginStart = dp(12) })
                setOnClickListener {
                    preferences().edit().putString(OBFUSCATION_PROFILE, profile.coreName).apply()
                    options.forEach { (item, option) -> setSelectionState(option, item == profile, animate = true) }
                    after?.invoke()
                }
            }
            val option = SelectionOption(row, title, indicator, 18)
            options[profile] = option
            setSelectionState(option, profile == obfuscationProfile(), animate = false)
            sheet.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(72),
            ).apply { topMargin = if (index == 0) 0 else dp(8) })
        }
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    private fun chooseTlsCurvePreset(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("TLS fingerprint"),
        subtitle = Strings.t("Choose TLS curve ordering for QUIC connections"),
        options = TlsCurvePreset.entries.toList(),
        selected = tlsCurvePreset(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit().putString(TLS_CURVE_PRESET, chosen.coreName).apply()
        after?.invoke()
    }

    private fun choosePerfProfile(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Performance"),
        subtitle = Strings.t("Scale scan concurrency and buffers to match your hardware"),
        options = PerfProfile.entries.toList(),
        selected = perfProfile(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit().putString(PERF_PROFILE, chosen.coreName).apply()
        after?.invoke()
    }

    /**
     * Which transport the chain pins for its outer leg, or Auto.
     *
     * Reads through [CoreConfig.chainOuterCandidates] rather than the raw preference,
     * so an unknown or stale stored value resolves to AUTO in exactly the same way
     * the service resolves it. The two must never disagree: the settings row would
     * then show a pin the connect path ignores.
     */
    private fun chainOuterMode(): ChainOuterMode {
        val candidates = CoreConfig.chainOuterCandidates(this)
        if (candidates.size > 1) return ChainOuterMode.AUTO
        return ChainOuterMode.entries.firstOrNull { it.coreName == candidates.first() }
            ?: ChainOuterMode.AUTO
    }

    private fun lanSharingEnabled(): Boolean =
        preferences().getBoolean(CoreConfig.LAN_SHARING_PREF, false)

    /**
     * Subtitle for the LAN-sharing switch.
     *
     * Carries the actual address and both ports when sharing is on, so the user does
     * not have to know or remember them — the whole point of the row is that they
     * can read it off and type it into Windows. States the exposure when off, since
     * that is the decision they are being asked to make.
     */
    private fun lanSharingSubtitle(): String {
        if (!lanSharingCapable()) {
            // Say what to change, not just that it is unavailable. The one transport
            // that cannot share in SOCKS mode is Tor, and the one combination that
            // cannot share at all is a WARP transport in VPN mode — where the core
            // binds no listener because it is driving the TUN directly.
            return if (selectedProtocol == Protocol.LANTERN) {
                Strings.t("Lantern requires whole-device VPN mode; LAN proxy sharing is not available")
            } else if (selectedProtocol == Protocol.TOR && CoreConfig.proxyOnly(this)) {
                Strings.t("Tor cannot run as a SOCKS proxy — set Tunnel type to VPN")
            } else if (selectedProtocol == Protocol.SHARD) {
                Strings.t("SHARD shares from VPN mode — set Tunnel type to VPN")
            } else {
                Strings.tf("Set Tunnel type to SOCKS proxy to share %s", selectedProtocol.label)
            }
        }
        if (!lanSharingEnabled()) {
            return Strings.t("Let other devices use this tunnel")
        }
        val host = CoreConfig.localNetworkAddress(this)
            ?: return Strings.t("No local network — turn on the hotspot or join Wi-Fi")
        // SHARD's listener is xray's own, on its own port. CoreConfig.sharedSocksPort
        // answers for the Rust core and Psiphon and would print 1819 here — a port
        // nothing is listening on during a SHARD session, so anyone who typed it
        // into another device would get a refused connection and no explanation.
        val socksPort = if (selectedProtocol == Protocol.SHARD) {
            ShardManager.SOCKS_PORT
        } else {
            CoreConfig.sharedSocksPort(this)
        }
        return Strings.tf("SOCKS5 %s · HTTP %s · no password",
            "$host:$socksPort", "$host:${CoreConfig.HTTP_PROXY_PORT}")
    }

    /**
     * Whether the selected transport can publish a listener on the LAN at all.
     *
     * Per transport, because each reaches the network differently:
     *
     *  - PSIPHON: always. Its Go controller binds the listener in both tunnel types
     *    (1819 in VPN mode, the user's port in SOCKS mode) and `ListenInterface:
     *    "any"` moves it off loopback.
     *  - TOR: only in VPN mode, which is also the only mode Tor supports. The torrc
     *    adds a second SocksPort plus an HTTPTunnelPort on 0.0.0.0, restricted to
     *    private ranges by SocksPolicy.
     *  - MASQUE / WireGuard / WoW: only in SOCKS mode. In VPN mode the core takes the
     *    `tun_fd` branch and binds nothing, so there is genuinely nothing to share —
     *    which is what the old "Psiphon only" wording was really describing.
     */
    private fun lanSharingCapable(): Boolean = when (selectedProtocol) {
        Protocol.LANTERN -> false
        Protocol.PSIPHON -> true
        Protocol.TOR -> !CoreConfig.proxyOnly(this)
        // VPN mode only, and that is not a limitation — SHARD has no proxy mode at
        // all (the service refuses it, for want of a byte counter in the path).
        // xray binds its SOCKS and HTTP inbounds to 0.0.0.0 while tun2socks keeps
        // dialling loopback, so the phone stays fully routed while a Windows machine
        // uses the same tunnel.
        Protocol.SHARD -> !CoreConfig.proxyOnly(this)
        else -> CoreConfig.proxyOnly(this)
    }

    /** Tor's outer-transport pin, read from Tor's own key. */
    private fun torChainOuterMode(): ChainOuterMode {
        val candidates = CoreConfig.chainOuterCandidates(this, forTor = true)
        if (candidates.size > 1) return ChainOuterMode.AUTO
        return ChainOuterMode.entries.firstOrNull { it.coreName == candidates.first() }
            ?: ChainOuterMode.AUTO
    }

    /**
     * Same sheet as Psiphon's, writing Tor's key.
     *
     * Deliberately a separate function rather than a parameterised one: the log line
     * and the preference key both differ, and threading a boolean through would make
     * the two call sites read as if they shared state, which is the bug this whole
     * split exists to avoid.
     */
    private fun chooseTorChainOuterMode(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Outer transport"),
        subtitle = Strings.t("Which WARP tunnel carries Tor in Tor over WARP"),
        options = ChainOuterMode.entries.toList(),
        selected = torChainOuterMode(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit()
            .putString(CoreConfig.CHAIN_OUTER_MODE_TOR_PREF, chosen.coreName)
            .apply()
        ConnectionLog.record(
            if (chosen == ChainOuterMode.AUTO) {
                "Tor-over-WARP outer transport set to Auto"
            } else {
                "Tor-over-WARP outer transport pinned to ${chosen.label}"
            }
        )
        renderChainCard()
        after?.invoke()
    }

    private fun chooseChainOuterMode(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Outer transport"),
        subtitle = Strings.t("Which WARP tunnel carries Psiphon in Psiphon over WARP"),
        options = ChainOuterMode.entries.toList(),
        selected = chainOuterMode(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit()
            .putString(CoreConfig.CHAIN_OUTER_MODE_PREF, chosen.coreName)
            .apply()
        ConnectionLog.record(
            if (chosen == ChainOuterMode.AUTO) {
                "Psiphon-over-WARP outer transport set to Auto"
            } else {
                "Psiphon-over-WARP outer transport pinned to ${chosen.label}"
            }
        )
        // The card's subtitle names the transport, so it has to be repainted.
        renderChainCard()
        after?.invoke()
    }

    /**
     * The user's Tor connection mode, defaulting to [TorManager.TorMode.AUTO].
     */
    private fun torMode(): TorManager.TorMode = TorManager.selectedMode(this)

    /**
     * Psiphon's connection mode: Auto (the ladder and Psiphon's own tactics,
     * everything as it was before this setting existed) or CDN Fronting only.
     *
     * The choice sheet mirrors Shirokhorshid's protocol-selection preference,
     * narrowed to the two options that make sense here: this app has no Conduit
     * relays of its own, and "Direct" is already what rung D of the ladder does.
     */
    private fun choosePsiphonMode(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Connection mode"),
        subtitle = Strings.t("Choose how the app connects to servers"),
        options = listOf(CoreConfig.PSIPHON_MODE_AUTO, CoreConfig.PSIPHON_MODE_CDN),
        selected = CoreConfig.psiphonConnectionMode(this),
        label = { if (it == CoreConfig.PSIPHON_MODE_CDN) Strings.t("CDN Fronting") else Strings.t("Automatic") },
        description = { mode ->
            if (mode == CoreConfig.PSIPHON_MODE_CDN) {
                Strings.t("CDN Fronting - Use CDN fronting only")
            } else {
                Strings.t("Auto - The app chooses the best protocol, including CDN fronting")
            }
        },
    ) { chosen ->
        preferences().edit()
            .putString(CoreConfig.PSIPHON_MODE_PREF, chosen)
            .apply()
        ConnectionLog.record(
            if (chosen == CoreConfig.PSIPHON_MODE_CDN) {
                "Psiphon connection mode: CDN Fronting only"
            } else {
                "Psiphon connection mode: Auto"
            }
        )
        refreshPsiphonModeRows()
        after?.invoke()
    }

    /**
     * Repaints the mode row and toggles the two CDN field rows.
     *
     * The fields are only meaningful in CDN Fronting mode, so they are hidden in
     * Auto. Hiding is deliberate rather than disabling: a disabled row invites
     * the user to tap it, and there is nothing to type until the mode is on.
     */
    // ---- Lantern server picking ----

    /** One entry of the sidecar's /servers snapshot. */
    private data class LanternServerOption(
        val tag: String,
        /** Display name: flag + numbered city (or country/tag fallback). */
        val title: String,
        val city: String,
        val country: String,
        val countryCode: String,
        val pingMs: Long,
        val probed: Boolean,
    )

    /** Small cache so the row label can render without blocking the UI thread. */
    @Volatile private var lanternServersCache: List<LanternServerOption> = emptyList()

    /** True when the last snapshot said selection is automatic (not pinned). */
    @Volatile private var lanternAutoSelected = true

    /** Tag of the server the tunnel is currently actually using, per the sidecar. */
    @Volatile private var lanternCurrentTag: String = ""

    /**
     * True while the Lantern server picker sheet is on screen. The background
     * probe thread checks it before repainting from a fresh snapshot, so a
     * sheet the user already closed is not silently parsed behind them, and
     * the ping refresh knows whether anyone is waiting for its result.
     */
    @Volatile private var lanternPickerOpen = false

    /** The open Server sheet's dialog, so a background refresh can rebuild it
     *  in place instead of forcing the user to back out and re-enter. */
    @Volatile private var lanternServerSheet: Dialog? = null

    /** The `after` callback of the currently open Lantern Server sheet. */
    private var lanternPickerAfter: (() -> Unit)? = null

    /** True while the sheet is being dismissed only to be reopened with fresh
     *  data; the dismiss handler must not treat that as the user closing it. */
    private var lanternSheetReopening = false

    /** When the current server snapshot was fetched (0 = unknown/legacy cache). */
    @Volatile private var lanternServersFetchedAt = 0L

    /**
     * Last snapshot persisted by [parseLanternSnapshot], so the picker still
     * lists servers/countries while Lantern is disconnected (the sidecar only
     * runs while connected; without this cache the sheet would show nothing).
     */
    private val lanternServersCachePref = "lantern_servers_cache_json"

    /**
     * Country name to ISO code, the fallback path when Lantern's metadata
     * carries no country_code. Keys are matched case-insensitively; the
     * aliases cover the spellings Lantern is known to emit ("USA",
     * "United States of America", ...).
     */
    private val lanternCountryCodes = mapOf(
        "Germany" to "DE", "Netherlands" to "NL", "United States" to "US",
        "United States of America" to "US", "USA" to "US", "U.S." to "US",
        "U.S.A." to "US", "America" to "US",
        "United Kingdom" to "GB", "Great Britain" to "GB", "Britain" to "GB",
        "England" to "GB", "UK" to "GB",
        "Singapore" to "SG", "Japan" to "JP", "Hong Kong" to "HK",
        "Hong Kong SAR" to "HK", "Hongkong" to "HK", "France" to "FR",
        "Canada" to "CA", "India" to "IN", "Brazil" to "BR",
        "Switzerland" to "CH", "Spain" to "ES", "Italy" to "IT",
        "Turkey" to "TR", "Turkiye" to "TR",
        "United Arab Emirates" to "AE", "UAE" to "AE", "U.A.E." to "AE",
        "Poland" to "PL", "Sweden" to "SE",
        "Norway" to "NO", "Denmark" to "DK", "Finland" to "FI",
        "Ireland" to "IE", "Belgium" to "BE", "Austria" to "AT",
        "Romania" to "RO", "Czech Republic" to "CZ", "Czechia" to "CZ",
        "Ukraine" to "UA", "Russia" to "RU", "Russian Federation" to "RU",
        "Mexico" to "MX", "Argentina" to "AR",
        "Chile" to "CL", "Colombia" to "CO", "South Africa" to "ZA",
        "Nigeria" to "NG", "Kenya" to "KE", "Egypt" to "EG",
        "Indonesia" to "ID", "Vietnam" to "VN", "Viet Nam" to "VN",
        "Thailand" to "TH",
        "Malaysia" to "MY", "South Korea" to "KR", "Republic of Korea" to "KR",
        "Korea" to "KR", "Taiwan" to "TW",
        "Australia" to "AU", "New Zealand" to "NZ", "Israel" to "IL",
        "Portugal" to "PT", "Greece" to "GR", "Hungary" to "HU",
        "Bulgaria" to "BG", "Serbia" to "RS", "Latvia" to "LV",
        "Estonia" to "EE", "Lithuania" to "LT", "Saudi Arabia" to "SA",
        "Qatar" to "QA", "Kazakhstan" to "KZ", "Azerbaijan" to "AZ",
        "Armenia" to "AM", "Georgia" to "GE", "Moldova" to "MD",
        "Slovakia" to "SK", "Slovenia" to "SI", "Croatia" to "HR",
        "Philippines" to "PH", "Pakistan" to "PK", "Bangladesh" to "BD",
        "Sri Lanka" to "LK", "Nepal" to "NP", "Kuwait" to "KW",
        "Oman" to "OM", "Bahrain" to "BH", "Jordan" to "JO",
        "Morocco" to "MA", "Tunisia" to "TN", "Algeria" to "DZ",
        "Peru" to "PE", "Uruguay" to "UY", "Venezuela" to "VE",
        "Ecuador" to "EC", "Bolivia" to "BO", "Paraguay" to "PY",
        "Iceland" to "IS", "Luxembourg" to "LU", "Malta" to "MT",
        "Cyprus" to "CY", "Albania" to "AL", "Montenegro" to "ME",
        "North Macedonia" to "MK", "Macedonia" to "MK",
        "Bosnia and Herzegovina" to "BA",
    )

    /**
     * Lowercase view of the alias table. The fallback lookup normalizes the
     * server's country name with lowercase(), so without this the whole
     * table was DEAD — every key here is stored capitalized and the lookup
     * could never hit (v3.2.27 audit: missing flags, e.g. Ashburn/USA when
     * country_code is absent).
     */
    private val lanternCountryCodesLower: Map<String, String> by lazy {
        lanternCountryCodes.entries.associate { (k, v) -> k.lowercase() to v }
    }

    /** Flag emoji from Lantern's ISO code first, country name as fallback. */
    private fun lanternFlag(countryCode: String, country: String): String {
        val normalized = countryCode.trim().uppercase()
        val code = if (normalized.length == 2 && normalized.all { it in 'A'..'Z' }) {
            normalized
        } else {
            lanternCountryCodesLower[country.trim().lowercase()] ?: return ""
        }
        val sb = StringBuilder(2)
        for (c in code) sb.append(Character.toChars(0x1F1E6 + (c - 'A')))
        return sb.toString()
    }

    /**
     * Label for the server row. Shows the pinned server when one is stored,
     * otherwise "Automatic" with the current server as the value.
     */
    private fun lanternServerLabel(): String {
        val stored = LanternEngine.storedServerSelection(this)
        if (stored.isBlank()) return Strings.t("Automatic")
        // Prefer the cached city/country name; the raw tag only shows before
        // the first snapshot lands.
        return lanternServersCache.firstOrNull { it.tag == stored }?.title ?: stored
    }

    /**
     * Parse a /servers snapshot into the picker cache: server list, auto
     * state, currently active tag. Shared by the open-and-show flow and the
     * post-refresh reload so both stay in sync.
     *
     * Offline behavior: when the sidecar is down (Lantern disconnected) the
     * caller passes null and the last persisted snapshot is reused, so the
     * picker still shows servers and countries — pings then reflect the last
     * connected session until the next connect refreshes them.
     */
    private fun parseLanternSnapshot(raw: JSONObject?, trustCurrent: Boolean = true) {
        val snapshot = raw ?: run {
            val cached = preferences().getString(lanternServersCachePref, null) ?: return
            runCatching { JSONObject(cached) }.getOrNull() ?: return
        }
        if (raw != null) {
            // An empty live snapshot (sidecar booted but Radiance has not
            // fetched its config yet) must NOT overwrite the last good cache —
            // otherwise the picker goes permanently empty offline after one
            // unlucky open (v3.2.27 audit). Keep the old cache; the live
            // refresh loop will repopulate momentarily.
            val incoming = snapshot.optJSONArray("servers")
            if (incoming == null || incoming.length() == 0) {
                val cached = preferences().getString(lanternServersCachePref, null)
                val cachedSnapshot = cached?.let { runCatching { JSONObject(it) }.getOrNull() }
                if (cachedSnapshot != null) return parseLanternSnapshot(null, trustCurrent)
                return
            }
            preferences().edit().putString(
                lanternServersCachePref,
                snapshot.put("fetched_at_epoch_ms", System.currentTimeMillis()).toString(),
            ).apply()
        }
        lanternServersFetchedAt = snapshot.optLong("fetched_at_epoch_ms", 0L)
        lanternAutoSelected = snapshot.optBoolean("auto", true)
        // The "current" marker is a LIVE fact. When the tunnel is up but the
        // live /servers read failed (a busy tunnel makes the request time out —
        // same failure class as the speed-counter bug) the cached snapshot's
        // "current" is some PREVIOUS session's server, and badging that row
        // (Italy "Current" while connected to Germany, v3.2.30 report) is a
        // lie. Offline (tunnel down) the cached value is our best knowledge and
        // stays.
        lanternCurrentTag = if (trustCurrent) snapshot.optString("current", "") else ""
        val list = snapshot.optJSONArray("servers") ?: return
        val servers = mutableListOf<LanternServerOption>()
        for (i in 0 until list.length()) {
            val entry = list.optJSONObject(i) ?: continue
            val tag = entry.optString("tag", "")
            if (tag.isBlank()) continue
            servers.add(
                LanternServerOption(
                    tag = tag,
                    title = "", // assigned below, after sort + numbering
                    city = entry.optString("city", ""),
                    country = entry.optString("country", ""),
                    countryCode = entry.optString("country_code", ""),
                    pingMs = entry.optLong("ping_ms", 0),
                    probed = entry.optBoolean("probed", false),
                ),
            )
        }
        // Fastest first; servers that never answered a probe keep their
        // relative order at the end of the list.
        servers.sortWith(compareBy({ !it.probed }, { it.pingMs }))
        // Number repeated cities in ping order, like the official app
        // ("Frankfurt 1", "Frankfurt 2", ...); a unique city stays unnumbered.
        // Within a city the numbering follows the servers' TAG order (stable
        // across refreshes), NOT the ping-sorted position — pings change every
        // probe round, and a server the user knows as "Frankfurt 2" must not
        // become "Frankfurt 1" an hour later (v3.2.27 audit).
        val totals = HashMap<String, Int>()
        for (server in servers) {
            val key = "${server.city}|${server.country}"
            totals[key] = (totals[key] ?: 0) + 1
        }
        val tagOrder = HashMap<String, Int>()
        servers.groupBy { "${it.city}|${it.country}" }.forEach { (_, group) ->
            group.sortedBy { it.tag }.forEachIndexed { idx, server ->
                tagOrder["${server.city}|${server.country}|${server.tag}"] = idx + 1
            }
        }
        val seen = HashMap<String, Int>()
        // Display order stays ping-sorted; only the WITHIN-CITY number comes
        // from the stable tag rank.
        val numbered = servers.map { server ->
            val key = "${server.city}|${server.country}"
            seen[key] = (seen[key] ?: 0) + 1
            val base = server.city.ifBlank { server.country.ifBlank { server.tag } }
            val flag = lanternFlag(server.countryCode, server.country)
            val name = when {
                server.city.isNotBlank() && (totals[key] ?: 0) > 1 ->
                    "$base ${tagOrder["$key|${server.tag}"] ?: seen[key]}"
                else -> base
            }
            server.copy(title = if (flag.isBlank()) name else "$flag $name")
        }
        lanternServersCache = numbered
        ConnectionLog.record(
            "Lantern: server list loaded (${numbered.size} servers, ${if (raw != null) "live" else "cached"})"
        )
    }

    /** Fetch the server list off the UI thread; [after] runs on the UI thread. */
    private fun loadLanternServers(after: (List<LanternServerOption>) -> Unit) {
        Thread {
            var snapshot = LanternEngine.serversSnapshot()
            if (snapshot == null && LanternEngine.isRunning) {
                // Connected but the default 2s read timed out — a busy tunnel
                // does exactly that. One retry with a longer budget before the
                // fallback, or the picker falls back to the cache and the
                // current marker lies.
                snapshot = LanternEngine.serversSnapshot(timeoutMs = 5_000)
            }
            if (snapshot == null) {
                val cacheEmpty = preferences().getString(lanternServersCachePref, null).isNullOrBlank()
                if (cacheEmpty) {
                    // First offline open with nothing cached yet: boot the
                    // Lantern core list-only (no tunnel), like the official
                    // app whose core runs while its VPN is off.
                    ConnectionLog.record("Lantern: starting the core for the offline server list")
                    // A previous sidecar may still be mid-shutdown; without this
                    // guard the IllegalStateException escaped the picker thread
                    // silently and the refresh just never happened.
                    val booted = runCatching { LanternEngine.ensureSidecar(this@MainActivity) }
                        .onFailure { ConnectionLog.record("Lantern: list boot failed: ${it.message}") }
                        .getOrDefault(false)
                    if (booted) {
                        snapshot = LanternEngine.serversSnapshot(timeoutMs = 5_000)
                        if (snapshot == null) {
                            // The control socket answers the moment the sidecar
                            // process is up, but Radiance's config fetch
                            // (user-create + POST /config-new) can take well past
                            // the 5s read on the raw Iranian link — so the sheet
                            // used to open with "Automatic" only and the servers
                            // appeared just after backing out and re-entering
                            // (field report). Wait for the config here behind a
                            // visible progress sheet, bounded so a dead network
                            // still opens the picker with its empty-state text.
                            snapshot = awaitLanternServerConfig()
                        }
                    }
                }
            }
            // Live snapshot ⇒ trust its "current". Cache while CONNECTED ⇒
            // the cached current belongs to a previous session; suppress it.
            parseLanternSnapshot(
                snapshot,
                trustCurrent = snapshot != null || !LanternEngine.isRunning,
            )
            runOnUiThread { after(lanternServersCache) }
        }.apply { isDaemon = true; start() }
    }

    /**
     * Waits for the just-booted list-only sidecar to finish its first config
     * fetch (worker-thread context — [loadLanternServers] only). Shows a small
     * centered progress sheet while waiting so the Server row's tap does not
     * look frozen, then dismisses it and returns the snapshot (null on
     * timeout — the picker then opens with its empty-state text as before).
     */
    private fun awaitLanternServerConfig(): JSONObject? {
        val loading = java.util.concurrent.atomic.AtomicReference<Dialog?>(null)
        runOnUiThread {
            val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
            val bar = ProgressBar(this).apply {
                isIndeterminate = true
                indeterminateDrawable?.setTint(primary)
            }
            dialog.setContentView(LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(32), dp(32), dp(32), dp(32))
                background = roundedBackground(SURFACE, 28, SURFACE)
                addView(bar, LinearLayout.LayoutParams(dp(44), dp(44)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                })
                // WRAP_CONTENT both ways: the caption must measure its real
                // width (see the app-scan page note — a MATCH_PARENT child in
                // a WRAP_CONTENT box lays out 44dp wide and clips the text).
                addView(label(Strings.t("Fetching Lantern servers…"), 14f, MUTED).apply {
                    gravity = Gravity.CENTER
                    setPadding(0, dp(16), 0, 0)
                }, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ))
            })
            dialog.show()
            loading.set(dialog)
        }
        try {
            // 60s, not 25: the raw Iranian link regularly needs longer than
            // the old bound, and the sheet opening empty was exactly the
            // back-out-and-re-enter the field report described. The progress
            // sheet keeps the wait visible, and a dead network still falls
            // through to the empty-state text after the bound.
            val deadline = System.currentTimeMillis() + 60_000L
            var snapshot: JSONObject? = null
            while (System.currentTimeMillis() < deadline) {
                Thread.sleep(1_500L)
                val candidate = LanternEngine.serversSnapshot(timeoutMs = 3_000)
                // The CONTROL socket answers the moment the sidecar process
                // is up, but /servers lists nothing until Radiance has
                // APPLIED its fetched config — a non-null answer with an
                // empty array was the actual first-open bug: the wait loop
                // below returned on the first empty read and the sheet opened
                // with "Automatic" only (3.2.48). The gate is a NON-EMPTY
                // list; null (control not ready yet) keeps polling.
                if (candidate != null &&
                    (candidate.optJSONArray("servers")?.length() ?: 0) > 0
                ) {
                    snapshot = candidate
                    break
                }
            }
            return snapshot
        } finally {
            // Both runOnUiThread blocks are posted from this same worker thread
            // in order, so the dismiss cannot run before the show.
            runOnUiThread { loading.get()?.dismiss() }
        }
    }

    /**
     * Server picker sheet. Opening it automatically refreshes every server's
     * ping (Radiance re-probes and re-ranks; no separate refresh button) while
     * the sheet itself shows the latest known values right away. A server that
     * never answered a probe shows "no ping" and is still selectable — the
     * official app behaves the same way — and "Automatic" always stays first.
     * With the sidecar down the sheet explains that the list refreshes on the
     * next connect and only offers Automatic.
     */
    private fun chooseLanternServer(after: (() -> Unit)? = null) {
        // Every open triggers a fresh probe round in the background; while
        // connected it runs through the live tunnel, and while disconnected
        // the core boots list-only so pings still refresh offline.
        lanternPickerOpen = true
        lanternPickerAfter = after
        Thread {
            // Connected: re-probe through the live tunnel. Disconnected: boot
            // the core list-only (official-app parity) so pings still refresh.
            val sidecarUp = LanternEngine.isRunning || runCatching {
                LanternEngine.ensureSidecar(this@MainActivity)
            }.onFailure {
                ConnectionLog.record("Lantern: picker sidecar boot failed: ${it.message}")
            }.getOrDefault(false)
            if (sidecarUp) {
                // Probe-cost guard (v3.2.27 audit): a full probe round hits
                // every server — up to 95s of requests. Through the live
                // tunnel that rides the VPN the user already pays for; a
                // list-only sidecar probes on the RAW carrier link, so on
                // mobile data the round is skipped (cached pings are shown)
                // and runs again on the next Wi-Fi open or connect.
                val probesViaTunnel = LanternEngine.isRunning
                val onWifi = isLanternProbeWifi()
                if (probesViaTunnel || onWifi) {
                    val refreshError = LanternEngine.refreshServerPings()
                    ConnectionLog.record(
                        if (refreshError == null) "Lantern: server pings refreshed"
                        else "Lantern: ping refresh failed: $refreshError",
                    )
                } else {
                    ConnectionLog.record("Lantern: ping refresh skipped on mobile data (cached pings shown)")
                }
                if (lanternPickerOpen) {
                    val fresh = LanternEngine.serversSnapshot(timeoutMs = 5_000)
                    if (fresh != null) {
                        val before = lanternServersCache.map { it.tag }.toSet()
                        parseLanternSnapshot(
                            fresh,
                            trustCurrent = fresh != null || !LanternEngine.isRunning,
                        )
                        val afterTags = lanternServersCache.map { it.tag }.toSet()
                        // Any server-list change (rare with the geo-served IR
                        // pool, but possible after a sidecar reboot)
                        // rebuilds the OPEN sheet in place — the field report's
                        // whole complaint was needing to back out and re-enter
                        // to see the new list. Ping-only changes keep the open
                        // sheet (pings re-render on the next open; a silent
                        // mid-look rebuild for a number is churn, not help).
                        if (lanternPickerOpen && before != afterTags) {
                            runOnUiThread { reopenLanternServerSheetIfOpen() }
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        // Meanwhile build the sheet from the current snapshot so it opens
        // immediately with live values.
        loadLanternServers { servers -> openLanternServerSheet(servers) }
    }

    /**
     * The DNS region picker (3.3.3). Says when it takes effect, because it
     * does not take effect now: the locale string is read when the sidecar
     * process starts, i.e. at the next connect.
     */
    private fun chooseLanternDns(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Lantern DNS"),
        subtitle = Strings.t("The DNS the Lantern tunnel resolves through · applies next connection"),
        options = LanternDnsRegion.entries.toList(),
        selected = lanternDnsChoice(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit().putString(CoreConfig.LANTERN_DNS_REGION, chosen.coreName).apply()
        ConnectionLog.record("Lantern DNS region set to ${chosen.coreName} (next connect)")
        after?.invoke()
    }

    /**
     * Builds the Server sheet from [servers]. Kept separate from
     * [chooseLanternServer] so a background refresh can REBUILD the open sheet
     * in place (see [reopenLanternServerSheetIfOpen]) — the field report's
     * complaint was that new data only appeared after backing out and
     * re-entering.
     */
    private fun openLanternServerSheet(servers: List<LanternServerOption>) {
            val options = listOf<LanternServerOption?>(null) + servers.map { it as LanternServerOption? }
            val selectedTag = LanternEngine.storedServerSelection(this)
            val selected = options.firstOrNull {
                (it == null && selectedTag.isBlank()) || (it?.tag == selectedTag)
            }
            showChoiceSheet(
                title = Strings.t("Server"),
                subtitle = if (servers.isEmpty()) {
                    Strings.t("Connect with Lantern once, then pick a server here")
                } else {
                    // Cache age: tells the user how fresh the pings are, which
                    // the audit flagged as invisible (no TTL surface at all).
                    val ageMin = if (lanternServersFetchedAt > 0L) {
                        ((System.currentTimeMillis() - lanternServersFetchedAt) / 60_000L).coerceAtLeast(0L)
                    } else 0L
                    val age = when {
                        lanternServersFetchedAt <= 0L -> ""
                        ageMin < 1L -> " · ${Strings.t("updated just now")}"
                        ageMin < 60L -> " · ${Strings.t("updated")} ${ageMin}m"
                        else -> " · ${Strings.t("updated")} ${ageMin / 60L}h"
                    }
                    Strings.t("Pick the Lantern server to use") + age
                },
                options = options,
                selected = selected,
                label = { it?.title ?: Strings.t("Automatic") },
                description = { option ->
                    if (option == null) {
                        Strings.t("Auto - Lantern picks and follows the fastest server")
                    } else {
                        val ping = if (option.probed) "${option.pingMs} ms" else Strings.t("no ping")
                        val current = if (option.tag == lanternCurrentTag) " · ${Strings.t("current")}" else ""
                        val where = option.country.ifBlank { option.city }
                        if (where.isBlank()) "$ping$current" else "$where · $ping$current"
                    }
                },
                scrollable = true,
                onDismiss = {
                    // A dismiss that happens only to rebuild the sheet with
                    // fresh data is not the user closing it.
                    if (!lanternSheetReopening) {
                        lanternPickerOpen = false
                        lanternPickerAfter = null
                    }
                    lanternServerSheet = null
                },
                onShown = { lanternServerSheet = it },
            ) { chosen ->
                val tag = chosen?.tag ?: ""
                LanternEngine.storeServerSelection(this, tag)
                // Live-apply only if the sidecar is up; otherwise the stored
                // choice is applied right after the next connect (deferred).
                val error = LanternEngine.selectServer(tag)
                val message = when {
                    chosen == null -> "Lantern: server selection set to automatic"
                    error == null -> "Lantern: server pinned to ${chosen.title} (${chosen.tag})"
                    else -> "Lantern: server choice stored, applying on next connect ($error)"
                }
                ConnectionLog.record(message)
                lanternPickerAfter?.invoke()
            }
    }

    /**
     * Rebuilds the open Server sheet with the latest [lanternServersCache].
     * No-op unless the picker is actually open; safe to call from the UI
     * thread after a background refresh changed the server set.
     */
    private fun reopenLanternServerSheetIfOpen() {
        if (!lanternPickerOpen) return
        val sheet = lanternServerSheet ?: return
        lanternSheetReopening = true
        try {
            sheet.dismiss()
        } finally {
            lanternSheetReopening = false
        }
        openLanternServerSheet(lanternServersCache)
    }

    /** Wi-Fi check for the offline probe guard: probes only on Wi-Fi when the
     *  Lantern tunnel is down (a list-only sidecar probes on the raw link). */
    private fun isLanternProbeWifi(): Boolean = try {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return false
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI)
    } catch (_: Exception) {
        false
    }

    private fun refreshPsiphonModeRows() {
        // The three rows above the chain switch are Psiphon's dial model. On any
        // other transport they are inert — WoW/MASQUE/WireGuard never read them —
        // and leaving them lit made a WoW user think they had a connection mode.
        // Greyed rather than hidden: the section still shows what Psiphon offers,
        // but nothing under it can be set while another transport is selected.
        val psiphonSelected = selectedProtocol == Protocol.PSIPHON
        psiphonModeRow?.apply {
            setValue(psiphonModeLabel())
            setAvailable(psiphonSelected)
        }
        val cdn = psiphonSelected && CoreConfig.isCdnFronting(this)
        cdnEdgeIpsRow?.apply {
            visibility = if (cdn) View.VISIBLE else View.GONE
            setAvailable(cdn)
        }
        cdnSniRow?.apply {
            visibility = if (cdn) View.VISIBLE else View.GONE
            setAvailable(cdn)
        }
    }

    private fun editCdnEdgeIps() {
        editMultilineField(
            title = Strings.t("CDN edge IPs"),
            hint = Strings.t("e.g. 23.215.0.206, 23.12.147.13/32"),
            description = Strings.t(
                "Optional extra CDN edge IPs or CIDRs separated by commas, spaces, or new lines. " +
                    "Tried before the built-in list."
            ),
            current = CoreConfig.cdnEdgeIps(this),
            pref = CoreConfig.PSIPHON_CDN_IPS_PREF,
            row = cdnEdgeIpsRow,
            after = { cdnEdgeIpsRow?.setValue(cdnEdgeIpsLabel()) },
        )
    }

    private fun editCdnSni() {
        editMultilineField(
            title = Strings.t("CDN SNI hostnames"),
            hint = Strings.t("e.g. a.akamaized.net, www.fastly.com"),
            description = Strings.t(
                "Optional extra SNI hostnames separated by commas, spaces, or new lines. " +
                    "No-SNI variants are also tested."
            ),
            current = CoreConfig.cdnSniHostnames(this),
            pref = CoreConfig.PSIPHON_CDN_SNI_PREF,
            row = cdnSniRow,
            after = { cdnSniRow?.setValue(cdnSniLabel()) },
        )
    }

    /**
     * Shared text editor for the two CDN fields. Both accept a free-form list, so
     * they share one dialog — multiline, since these are lists and a single-line
     * field would hide everything after the first entry.
     */
    private fun editMultilineField(
        title: String,
        hint: String,
        description: String,
        current: String,
        pref: String,
        row: OrbitSettingsRow?,
        after: () -> Unit,
    ) {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = EditText(this).apply {
            setText(current)
            this.hint = hint
            setTextColor(INK)
            setHintTextColor(MUTED)
            setSingleLine(false)
            setLines(4)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            setPadding(dp(18), dp(12), dp(18), dp(12))
            background = roundedBackground(SURFACE_VARIANT, 16, frameStroke(SURFACE_VARIANT))
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(title, 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(description, 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        sheet.addView(field, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { height = dp(140) })
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Clear")) {
            preferences().edit().remove(pref).apply()
            field.setText("")
            after()
        }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(Strings.t("Save")) {
            preferences().edit().putString(pref, field.text.toString()).apply()
            after()
            dialog.dismiss()
        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
        sheet.addView(buttons, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(16) })
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /**
     * Pick how Tor connects.
     *
     * Auto walks Direct → obfs4 → Meek → Snowflake on every connect, starting
     * from whichever worked last. A pinned mode is exactly that: one method, no
     * silent fallback — the service surfaces "try Auto" in its error instead.
     */
    private fun chooseTorMode(after: (() -> Unit)? = null) {
        val modes = TorManager.TorMode.entries.toList()
        showChoiceSheet(
            title = Strings.t("Connection mode"),
            subtitle = Strings.t("How Tor reaches the network. Auto tries each method until one works."),
            options = modes,
            selected = torMode(),
            label = { it.label },
            description = { mode ->
                // Manual's description carries its own state, because picking it
                // with an empty box is the one choice in this sheet that cannot
                // work — and the sheet is where the user decides.
                if (mode == TorManager.TorMode.MANUAL && !TorManualBridges.isConfigured(this)) {
                    Strings.t("Enter a bridge first, in the row below this one")
                } else if (mode == TorManager.TorMode.MANUAL) {
                    TorManualBridges.summary(this)
                } else {
                    mode.localizedDescription
                }
            },
            scrollable = false,
            // Refused rather than saved: a pinned Manual with nothing to use makes
            // tor reject its own config, so the connect would fail with a message
            // about bridges the user never saw a chance to enter. Refusing here
            // also leaves the SELECTED marker where it was, so the sheet keeps
            // telling the truth about which mode is stored.
            refuse = { chosen ->
                if (chosen == TorManager.TorMode.MANUAL && !TorManualBridges.isConfigured(this)) {
                    editTorBridges()
                    Strings.t("Enter a bridge in Manual bridge first")
                } else {
                    null
                }
            },
        ) { chosen ->
            preferences().edit().putString(TorManager.MODE_PREF, chosen.key).apply()
            ConnectionLog.record(
                if (chosen == TorManager.TorMode.AUTO) {
                    Strings.t("Tor connection mode set to Auto")
                } else {
                    "Tor connection mode pinned to ${chosen.label}"
                }
            )
            after?.invoke()
        }
    }

    /**
     * The manual bridge editor.
     *
     * A multi-line box and nothing else, because that is the shape of the thing
     * users hold: bridge lines arrive as two or three lines of text from BridgeDB
     * mail, a Telegram channel or a friend, and any per-field form would have them
     * dismantling a line by hand. [TorManualBridges.validate] enforces what tor
     * actually accepts, and its messages name the specific defect — a hostname
     * where tor demands a numeric address, an obfs4 line whose `cert=` was lost to
     * a line wrap — because "invalid bridge" tells a user nothing they can act on.
     *
     * Saving does not switch Tor to Manual. Storing a bridge and deciding to use it
     * are separate acts, and silently repinning the transport under someone who was
     * only pasting for later is the kind of surprise this app avoids; the toast
     * points at the mode row instead.
     */
    private fun editTorBridges() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = settingsField(
            value = TorManualBridges.raw(this),
            hintText = "obfs4 1.2.3.4:443 FINGERPRINT cert=… iat-mode=0",
            multiline = true,
        ).apply {
            // Bridge lines are case-sensitive base64 and hex; autocorrect and
            // auto-capitalisation would quietly corrupt a pasted cert.
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setHorizontallyScrolling(false)
            maxLines = 8
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Manual bridge"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(
            Strings.t("One bridge per line, exactly as you received it. obfs4, meek_lite, webtunnel and snowflake are supported, as is a plain IP:port."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(16) })
        sheet.addView(field, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(132),
        ))
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Clear")) {
            TorManualBridges.save(this, "")
            field.setText("")
            // A cleared box cannot back a pinned Manual mode, so the pin goes with
            // it rather than being left to fail at the next connect.
            if (torMode() == TorManager.TorMode.MANUAL) {
                preferences().edit()
                    .putString(TorManager.MODE_PREF, TorManager.TorMode.AUTO.key).apply()
                ConnectionLog.record("Manual bridges cleared — Tor mode back to Auto")
            }
            torBridgeRowRef?.setValue(TorManualBridges.summary(this))
            torModeRowRef?.setValue(torMode().label)
            refreshPsiphonRows()
        refreshShardRows()
            renderChainCard()
        }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(
            Strings.t("Save"),
            backgroundOverride = primary,
            textColorOverride = primaryContainer,
        ) {
            val text = field.text.toString()
            TorManualBridges.validate(text)?.let { problem ->
                field.error = problem
                toastShort(problem)
                return@createSettingsButton
            }
            TorManualBridges.save(this, text)
            val parsed = TorManualBridges.bridges(this)
            ConnectionLog.record(
                "Manual bridges saved: ${parsed.size} line(s), " +
                    parsed.map { it.transport ?: "plain" }.distinct().joinToString(", ")
            )
            torBridgeRowRef?.setValue(TorManualBridges.summary(this))
            // A saved change can make a pinned Manual chainable or not — a pasted
            // snowflake line cannot ride inside WARP — so both the switch and the
            // home card are repainted before the sheet closes.
            refreshPsiphonRows()
        refreshShardRows()
            renderChainCard()
            dialog.dismiss()
            if (torMode() != TorManager.TorMode.MANUAL) {
                toastShort(Strings.t("Saved — set Connection mode to Manual bridge to use it"))
            } else {
                toastShort(Strings.t("Saved — applies on the next connect"))
            }
        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
        sheet.addView(buttons, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(52),
        ).apply { topMargin = dp(16) })
        dialog.setContentView(ScrollView(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /**
     * The preferred Tor exit country, or "auto".
     */
    private fun torRegion(): String = TorRegions.selected(this) ?: TorRegions.AUTO

    /** What the settings row shows: "Automatic" or "🇩🇪 Germany". */
    private fun torRegionLabel(): String {
        val code = torRegion()
        return if (code == TorRegions.AUTO) Strings.t("Automatic") else TorRegions.label(code)
    }

    /**
     * Pick the country Tor should try to exit in.
     *
     * Worded as a preference throughout, because that is what it is: the torrc
     * gets `ExitNodes {cc}` with `StrictNodes 0`, so tor leaves the country when
     * it cannot build a circuit there. A hard pin would mean no connection at all
     * on a country whose handful of exits are down, which is a worse outcome than
     * exiting somewhere else.
     *
     * Only countries with at least five running exit relays are offered — see
     * [TorRegions]. Below that the preference is honoured so rarely that the
     * control would be theatre.
     */
    private fun chooseTorRegion(after: (() -> Unit)? = null) {
        val options = listOf(TorRegions.AUTO) + TorRegions.options()
        showChoiceSheet(
            title = Strings.t("Preferred country"),
            subtitle = Strings.t("Tor tries to exit here. If it cannot, another country is used."),
            options = options,
            selected = torRegion(),
            label = { code ->
                if (code == TorRegions.AUTO) Strings.t("Automatic") else TorRegions.label(code)
            },
            description = { code ->
                if (code == TorRegions.AUTO) {
                    Strings.t("Fastest — Tor picks from every exit relay")
                } else {
                    TorRegions.detail(code)
                }
            },
            scrollable = true,
        ) { chosen ->
            preferences().edit().putString(TorRegions.REGION_PREF, chosen).apply()
            ConnectionLog.record(
                if (chosen == TorRegions.AUTO) {
                    Strings.t("Tor exit country cleared — Tor chooses")
                } else {
                    "Tor exit country set to ${TorRegions.name(chosen)} ($chosen)"
                }
            )
            after?.invoke()
        }
    }

    private fun chooseH2Fragmentation(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("TLS fragmentation"),
        subtitle = Strings.t("Fragment the TLS ClientHello to look like ordinary HTTPS traffic"),
        options = H2Fragmentation.entries.toList(),
        selected = h2Fragmentation(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit().putString(H2_FRAGMENTATION, chosen.coreName).apply()
        after?.invoke()
    }

    /**
     * The preferred egress country, or "auto".
     *
     * Stored as the two-letter code (or [CoreConfig.EGRESS_REGION_AUTO]) so the
     * service can hand it straight to Psiphon without a lookup table on that side.
     */
    private fun egressRegion(): String =
        CoreConfig.egressRegion(this) ?: CoreConfig.EGRESS_REGION_AUTO

    /** What the settings row shows: "Automatic" or "🇩🇪 Germany". */
    private fun egressRegionLabel(): String {
        val code = egressRegion()
        return if (code == CoreConfig.EGRESS_REGION_AUTO) Strings.t("Automatic") else PsiphonRegions.label(code)
    }

    private fun psiphonModeLabel(): String =
        if (CoreConfig.isCdnFronting(this)) Strings.t("CDN Fronting") else Strings.t("Automatic")

    /**
     * CDN edge IPs subtitle. Mirrors Shirokhorshid's
     * `cdnFrontingCustomIpListPreferenceSummaryConfigured` — the count is what
     * the user actually needs to see, because a typo that silently dropped an
     * entry would otherwise look like a saved setting that does nothing.
     */
    private fun cdnEdgeIpsLabel(): String {
        val count = CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this)).size
        return if (count == 0) {
            Strings.t("Built-in CDN edges") + " (${CoreConfig.CDN_EDGE_IPS.size})"
        } else {
            Strings.t("Using N entries").replace("N", count.toString())
        }
    }

    private fun cdnSniLabel(): String {
        val list = CoreConfig.parseCdnSniList(CoreConfig.cdnSniHostnames(this))
        return when {
            list.isEmpty() -> Strings.t("No custom SNI")
            list.size == 1 -> Strings.t("Using SNI").replace("SNI", list[0])
            else -> Strings.t("Using N hostnames").replace("N", list.size.toString())
        }
    }

    /**
     * Pick the country Psiphon should try first.
     *
     * Deliberately worded as a preference everywhere in this sheet. Psiphon's
     * `EgressRegion` is a hard filter, so a country the carrier cannot reach would
     * mean no connection at all — the service works around that by giving the
     * choice one short attempt and then falling back to every country. The subtitle
     * says so, because a control that silently disobeys is worse than one that
     * explains its limits.
     *
     * Applies to every Psiphon connect, plain or over WARP: the row is live
     * whenever Psiphon is selected, and the service honours the choice either
     * way (armRegionPhase no longer gates on chainMode).
     */
    /**
     * Dark or light.
     *
     * `recreate()` rather than repainting in place: the palette is read into
     * fields and baked into ~200 drawables at construction time, plus
     * [Sculpt.lighting] which decides how every surface is lit. Walking the tree
     * to re-tint all of it would leave whatever the walk missed in the old
     * palette, and the app already uses recreate() for the same reason after a
     * settings restore.
     *
     * The tunnel is untouched by this: the VPN lives in a foreground service, not
     * in the activity, so a connected session survives the recreate. Worth being
     * sure of before shipping a switch a user might tap mid-session.
     */
    private fun chooseTheme(after: (() -> Unit)? = null) {
        showChoiceSheet(
            title = Strings.t("Theme"),
            subtitle = Strings.t("Applies straight away. A running tunnel is not interrupted."),
            options = AppAppearance.Mode.entries.toList(),
            selected = AppAppearance.mode(this),
            label = { mode -> mode.label },
            description = { mode -> mode.localizedDescription },
        ) { chosen ->
            if (chosen == AppAppearance.mode(this)) return@showChoiceSheet
            AppAppearance.setMode(this, chosen)
            ConnectionLog.record("Theme set to ${chosen.label}")
            after?.invoke()
            recreate()
        }
    }

    /**
     * What the Language row displays.
     *
     * Reads through [AppLanguage.current] rather than the raw stored string: an
     * install that has not answered the picker yet still follows the device
     * locale, so the row must say the language actually on screen, not "en".
     * Once a pick is recorded the stored code and the resolved one agree.
     */
    private fun currentLanguagePref(): String = AppLanguage.current(this)

    /**
     * Pick the UI language: English, Persian, Chinese, Russian.
     *
     * Exactly the theme's shape: write the preference, recreate(), and the
     * whole tree is rebuilt reading [Strings.t] at every label. The tunnel is
     * untouched — it lives in the service, not the activity. The service's
     * own status strings pick the new language on their next sendStatus
     * because AppLanguage reads the preference per call.
     *
     * "Follow system" was removed: the one-time picker on first launch asks
     * once and records a concrete choice, and this row offers the same three.
     * A device on a locale we do not translate shows English, which is what
     * "system" resolved to anyway.
     */
    /**
     * Picks which of the four profiles is active.
     *
     * Modelled on [chooseLanguage] deliberately: the same bottom sheet, the same
     * single-tap row, the same immediate rebuild. Switching a profile changes
     * what every row below the picker says, and recreate() is the only way to be
     * sure none of them keeps showing the profile the user just left.
     *
     * Refuses while the tunnel is up, for the same reason a restore does: the
     * running tunnel was configured by the old profile, and a hot swap would
     * leave the UI and the tunnel disagreeing about which settings are in force.
     */
    private fun chooseProfile() {
        showChoiceSheet(
            title = Strings.t("Profile"),
            subtitle = Strings.t("Each profile keeps its own settings. Disconnect first — the running tunnel uses the current profile's configuration."),
            options = Profiles.NAMES.toList(),
            selected = Profiles.NAMES[Profiles.active(this)],
            label = { it },
            description = { "" },
        ) { chosen ->
            val index = Profiles.NAMES.indexOf(chosen)
            if (index < 0 || index == Profiles.active(this)) return@showChoiceSheet
            if (TunnelStatus.isActive() || visualState == OrbitDialView.State.CONNECTING) {
                toastShort(Strings.t("Disconnect first — switching profile changes what the tunnel uses"))
                return@showChoiceSheet
            }
            val moved = Profiles.switch(this, index)
            ConnectionLog.record("Switched to $chosen ($moved settings keys)")
            // Repaint the settings screen, not the whole app. recreate() destroys
            // and rebuilds the activity from scratch, which restarts the app from
            // the user's point of view — the launcher animation, the splash, the
            // whole onCreate. The rows are the only thing that changed, and they
            // are rebuilt here.
            reloadSettingsRows()
        }
    }

    private fun chooseLanguage() {
        showChoiceSheet(
            title = Strings.t("Language"),
            subtitle = Strings.t("Applies straight away. A running tunnel is not interrupted."),
            options = AppLanguage.SUPPORTED,
            selected = currentLanguagePref(),
            label = { code -> AppLanguage.label(code) },
            // The named languages do not repeat their own name under the label —
            // that reads as a doubled title.
            description = { "" },
        ) { chosen ->
            if (chosen == currentLanguagePref()) return@showChoiceSheet
            AppLanguage.set(this, chosen)
            ConnectionLog.record("UI language set to ${AppLanguage.label(chosen)}")
            recreate()
        }
    }

    /**
     * The one-time language prompt, shown exactly once per install.
     *
     * Fresh installs and updates alike land here the first time the activity
     * opens without a recorded choice, because [AppLanguage.PREF_CHOSEN] is
     * only written by a picker. The user picks once; from then on the row in
     * Settings owns the choice.
     *
     * Shown after onCreate's view setup so the first frame is already on
     * screen — the sheet is a dialog over a live UI, not a splash. Cancelling
     * it without a choice still records a choice (the current language, which
     * is English on a locale we do not translate), so the prompt never
     * recurs and the user is never left without a working language.
     */
    /**
     * The one-time language prompt, shown exactly once per install.
     *
     * Fresh installs and updates alike land here the first time the activity
     * opens without a recorded choice, because [AppLanguage.PREF_CHOSEN] is
     * only written by a picker. The user picks once; from then on the row in
     * Settings owns the choice.
     *
     * The sheet is built with the same geometry as [showChoiceSheet] rather
     * than a hand-rolled dialog: the same SURFACE fill and corner radius,
     * the same bottom-anchored MATCH_PARENT window, and full-width rows
     * so every language name remains legible.
     */
    /**
     * The typeface for a *specific* language's label, unlike [Typefaces.regular]
     * / [Typefaces.medium], which pick by the language currently in effect.
     *
     * Used by the first-run picker, whose three rows are each a different
     * language before any of them has been chosen.
     */
    private fun faceFor(code: String): Typeface = when (code) {
        "fa" -> runCatching { ResourcesCompat.getFont(this, R.font.vazirmatn_bold) }
            .getOrNull() ?: Typeface.SANS_SERIF
        "zh" -> runCatching { ResourcesCompat.getFont(this, R.font.noto_sc_medium) }
            .getOrNull() ?: Typeface.SANS_SERIF
        else -> Typeface.create("sans-serif-medium", Typeface.NORMAL)
    }

    private fun showLanguagePickerOnce() {
        if (AppLanguage.hasChosen(this)) return
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        dialog.setCancelable(false)
        dialog.setCanceledOnTouchOutside(false)

        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(label(Strings.t("Language"), 22f, INK, TypefaceStyle.MEDIUM))
        sheet.addView(
            label(Strings.t("Choose the app's language. You can change it later in Settings."), 14f, MUTED),
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(4); bottomMargin = dp(20) },
        )

        val rows = mutableMapOf<String, SelectionOption>()
        AppLanguage.SUPPORTED.forEachIndexed { index, code ->
            val optionTitle = label(AppLanguage.label(code), 16f, INK, TypefaceStyle.MEDIUM).apply {
                // The row label renders in this language's own font, so "فارسی"
                // is crisp joined-script and "中文" has full glyph coverage even
                // on a device whose system font lacks them.
                typeface = faceFor(code)
                // RTL ROW RULE (3.4.25): the language NAME pins to the row's
                // START edge; the checkmark lands at the END edge.
                gravity = Gravity.START
                textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_START
            }
            val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM)
                .apply { letterSpacing = spacing(0.08f) }
            val row = LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                orientation = LinearLayout.HORIZONTAL
                setPadding(dp(18), 0, dp(18), 0)
                isClickable = true
                isFocusable = true
                addView(optionTitle, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ))
                addView(indicator, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { marginStart = dp(12) })
                setOnClickListener {
                    AppLanguage.set(this@MainActivity, code)
                    ConnectionLog.record("First-run language chosen: ${AppLanguage.label(code)}")
                    rows.forEach { (value, option) ->
                        setSelectionState(option, value == code, animate = true)
                        option.title.typeface = faceFor(value)
                    }
                    dialog.dismiss()
                    recreate()
                }
            }
            val option = SelectionOption(row, optionTitle, indicator, 18)
            rows[code] = option
            setSelectionState(option, code == AppLanguage.current(this), animate = false)
            // setSelectionState retypes the title through Typefaces, which pick
            // by *the active language*. In this sheet that is the wrong language
            // by construction — the labels are the three languages the user has
            // not chosen between yet, and the row's own font is the one that
            // makes its glyphs render at all. Restore it after styling.
            option.title.typeface = faceFor(code)
            sheet.addView(row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(72),
            ).apply { topMargin = if (index == 0) 0 else dp(8) })
        }

        // A user who dismisses the sheet any other way (back is disabled, but a
        // launcher crash or a theme recreate can land here) still gets a recorded
        // default rather than a recurring prompt on every launch.
        dialog.setOnDismissListener {
            if (!AppLanguage.hasChosen(this)) AppLanguage.set(this, AppLanguage.current(this))
        }
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // MSN 3.4.20: the coffee popup — the author's note on fresh installs.
    //
    // WHEN: after the user picks the first-run language, and ONLY when the
    // active language is English or Persian (explicit user requirement:
    // Chinese/Russian users must not see it). Re-checked on every foreground
    // launch; "بعداً" re-arms it 7 days from the CURRENT launch day, so the
    // app "knows" the install day without any background machinery — the
    // EXIT-STOP rule: no JobScheduler, no WorkManager, no alarms, no
    // battery. The day is a plain preference; clearing app data is a new
    // install by definition and shows it again. The ✕ at the top closes
    // the popup with exactly the «بعداً» behavior.
    // ─────────────────────────────────────────────────────────────────
    @Suppress("UNREACHABLE_CODE")
    private fun maybeShowCoffeePopup() {
        // 2026-12-06: the coffee popup is switched OFF for now. The function,
        // showCoffeePopup(), the arm/dismiss helpers, both state keys, the
        // strings and the «یک فنجان قهوه ☕» settings row all stay exactly as
        // they are — deleting this one return brings the popup back.
        return
        val lang = AppLanguage.current()
        if (lang != "en" && lang != "fa") return  // only English or Persian
        val prefs = preferences()
        // The 7-day grace: never in the first week of the app's life on this
        // device. firstInstallTime comes from the package manager — it survives
        // clearing data/logs (only an uninstall resets it), exactly the "the
        // app must remember the install day" the spec asked for.
        val installAt = packageManager.getPackageInfo(packageName, 0).firstInstallTime
        if (System.currentTimeMillis() < installAt + 7L * 24 * 60 * 60 * 1000) return
        when (prefs.getInt(COFFEE_POPUP_STATE, COFFEE_POPUP_UNDECIDED)) {
            COFFEE_POPUP_NEVER -> return
            else -> {
                val dueAt = prefs.getLong(COFFEE_POPUP_DUE_AT, 0L)
                if (dueAt > 0L && System.currentTimeMillis() < dueAt) return
            }
        }
        showCoffeePopup()
    }

    private fun showCoffeePopup() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        dialog.setCancelable(true)
        dialog.setCanceledOnTouchOutside(false)

        // The card: rounded 28dp like the first-run sheet, the ✕ on its head.
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(10), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }

        // The ✕ head row — same behavior as «بعداً»: dismiss and arm +7 days.
        val headRow = LinearLayout(this).apply { gravity = Gravity.END or Gravity.CENTER_VERTICAL }
        val closeX = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(MUTED)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding(dp(12), dp(12), dp(12), dp(4))
        }
        closeX.setOnClickListener { dismissCoffeeAsLater(dialog) }
        headRow.addView(closeX)
        card.addView(headRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        card.addView(label("☕ یک فنجان قهوه", 22f, INK, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(4), dp(2), dp(4), dp(4))
        })
        // The note is the popup's whole message; never translated, never
        // re-worded — the author's voice, exactly as the user wrote it.

        val message = label(
            "درود دوستان، بنده MSN-GUARD رو تنهایی ساختم، با کلی زحمت و صرف زمان و تست و خطا، فقط برای اینکه یه چیزی داشته باشیم که وقتی اینترنت سخت می‌شه، واقعاً کار کنه.\n" +
                "از اول هم قرارم این بوده که این برنامه همیشه رایگان بمونه. نه اشتراک می‌فروشم و نه قراره یه روز بیدار بشید ببینید یه قابلیتش قفل شده.\n" +
                "ولی نگه داشتنش خرج داره؛ وقت، سرور، تست روی گوشی‌های مختلف... اگه MSN-GUARD یه جایی به کارتون اومده، یه لبخند کوچیک رو لبتون آورده، یا یه شب که همه‌چی قطع بود وصلتون کرده، می‌تونید با یه فنجان قهوه ازم تشکر کنید ☕\n" +
                "اجباری نیست، اصلاً. همین که اینجایید و ازش استفاده می‌کنید، خودش بزرگ‌ترین حمایته. ولی اگه دوست داشتید، هر فنجون قهوه یعنی یه ساعت بیشتر وقت برای آپدیت بعدی، یه باگ کمتر، یه سرور بهتر.\n" +
                "☕ یه قهوه مهمونم کن\n" +
                "مرسی که هستید.",
            13.5f, INK,
        ).apply {
            setLineSpacing(dp(3).toFloat(), 1f)
            typeface = faceFor("fa")
        }
        card.addView(message, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) })

        // The three buttons in the Foxy action-button family, each with its
        // own colored ring: coffee = green, «بعداً» = blue, «دیگه نشون نده» =
        // quiet divider grey.
        val buttonsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(0), dp(18), dp(0), dp(0))
        }
        val coffeeBtn = foxyActionButton("یه قهوه مهمونم کن ☕", true).apply {
            setTextColor(foxyC(0xFF27C93F, 0xFF0A7340))
            background = roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFF27C93F, 0xFF17A05E), 2)
        }
        coffeeBtn.setOnClickListener {
            preferences().edit().putInt(COFFEE_POPUP_STATE, COFFEE_POPUP_NEVER).apply()
            dialog.dismiss()
            openLink("https://daramet.com/MSN.GUARD")
        }
        val laterBtn = foxyActionButton("بعداً", true).apply {
            setTextColor(palette.neonBlue)
            background = roundedBackground(Color.TRANSPARENT, 10, palette.neonBlue, 2)
        }
        laterBtn.setOnClickListener { dismissCoffeeAsLater(dialog) }
        val neverBtn = foxyActionButton("دیگه نشون نده", true).apply {
            setTextColor(foxyC(0xFFFF5F56, 0xFFDC2626))
            background = roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFFFF5F56, 0xFFDC2626), 2)
        }
        neverBtn.setOnClickListener {
            preferences().edit().putInt(COFFEE_POPUP_STATE, COFFEE_POPUP_NEVER).apply()
            dialog.dismiss()
        }
        // 3.4.22: the row order. The popup window is direction-mirrored
        // (mirrorDialog), so the FIRST child sits at the START edge — the
        // RIGHT in RTL Persian, the LEFT in LTR English. The user's spec
        // (right-to-left): coffee on the right, «بعداً» middle, «دیگه نشون
        // نده» left. So coffee is child #1 in BOTH locales, and the row
        // reads naturally in each.
        val order = listOf(coffeeBtn, laterBtn, neverBtn)
        val weights = listOf(1.45f, 0.85f, 1.2f)
        order.forEachIndexed { i, btn ->
            buttonsRow.addView(btn, LinearLayout.LayoutParams(
                0, dp(44), weights[i],
            ).apply {
                marginStart = if (i == 0) 0 else dp(8)
            })
        }
        card.addView(buttonsRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        // Long Persian message → the card scrolls; ScrollView inside a
        // WRAP_CONTENT dialog window never exceeds the screen (Android caps
        // it) — the language sheet uses the same pattern with its 72dp rows.
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        scroll.addView(card, ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(scroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
        })
        // Any dismiss path that did not record a choice (back button) behaves
        // like «بعداً»: never nag on every launch.
        dialog.setOnDismissListener {
            if (preferences().getInt(COFFEE_POPUP_STATE, COFFEE_POPUP_UNDECIDED) == COFFEE_POPUP_UNDECIDED) {
                armCoffeePopupLater()
            }
        }
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /** «بعداً» and the ✕: same behavior — dismiss and re-arm for 7 days out. */
    private fun dismissCoffeeAsLater(dialog: Dialog) {
        armCoffeePopupLater()
        dialog.dismiss()
    }

    private fun armCoffeePopupLater() {
        preferences().edit()
            .putInt(COFFEE_POPUP_STATE, COFFEE_POPUP_LATER)
            .putLong(COFFEE_POPUP_DUE_AT, System.currentTimeMillis() + 7L * 24 * 60 * 60 * 1000)
            .apply()
    }

    // ─────────────────────────────────────────────────────────────────
    // 3.4.60: the DNS introduction popup.
    //
    // Shown once per install — the first time the DNS page is opened — and
    // never again after «خواندم و متوجه شدم». The flag simply not existing is
    // what makes an upgrading device and a fresh install behave the same, so
    // there is nothing to migrate and nothing to seed.
    //
    // Persian and right-to-left in EVERY app language, by contract: the copy
    // below is a literal, not a Strings table entry, so no locale can
    // translate it and no translation row can drift. Every view that carries
    // text says RTL out loud rather than inheriting it, because the app's own
    // LTR/English direction must not leak into this dialog.
    // ─────────────────────────────────────────────────────────────────
    private fun maybeShowDnsIntroPopup() {
        if (preferences().getBoolean(DNS_INTRO_POPUP_SEEN, false)) return
        showDnsIntroPopup()
    }

    private fun showDnsIntroPopup() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        dialog.setCancelable(true)
        dialog.setCanceledOnTouchOutside(false)

        // The card: same family as the coffee popup — rounded 28dp on SURFACE,
        // ✕ on its head, and pinned RTL no matter what the app language is.
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(10), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
            layoutDirection = View.LAYOUT_DIRECTION_RTL
        }

        // The ✕ head row — same behavior as «بعدا می‌خوانم»: dismiss and do NOT
        // set the flag, so the next visit to the DNS page shows it again.
        val headRow = LinearLayout(this).apply {
            gravity = Gravity.END or Gravity.CENTER_VERTICAL
            layoutDirection = View.LAYOUT_DIRECTION_RTL
        }
        val closeX = TextView(this).apply {
            text = "✕"
            textSize = 16f
            setTextColor(MUTED)
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            setPadding(dp(12), dp(12), dp(12), dp(4))
        }
        closeX.setOnClickListener { dialog.dismiss() }
        headRow.addView(closeX)
        card.addView(headRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        card.addView(label("📡 اتصال با DNS", 22f, INK, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(4), dp(2), dp(4), dp(4))
            textDirection = View.TEXT_DIRECTION_RTL
        })

        // The body, exactly as the author wrote it: the blank line between the
        // two paragraphs is part of the copy, not spacing.
        val body =
            "دوستان،\n" +
                "روش‌های اتصال مبتنی بر DNS که در این بخش فراهم شده‌اند، تنها برای زمانی هستند که اینترنت ملی می‌شود و دسترسی به اینترنت بین‌الملل قطع می‌گردد.🌐⛔\n" +
                "\n" +
                "در آن شرایط، از آنجا که همهٔ اتصالات بین‌الملل قطع است، اتصال تنها با کمک DNS امکان‌پذیر است؛ بنابراین سرعت آن‌ها قطعاً پایین است و نباید انتظار سرعت بالا داشته باشید. 🐢\n" +
                "برای اتصال به یک کانفیگ نیاز دارید؛ یک کانفیگ اختصاصی MSN-GUARD در این بخش قرار داده شده است. ✅\n" +
                "توجه داشته باشید که برای برقراری اتصال، ابتدا باید اسکن ریزالور انجام شود که زمان‌بر است؛ لطفاً چند دقیقه صبر کنید. ⏳\n" +
                "برای سرعت بهتر، به‌جای VPN از قابلیت SOCKS استفاده کنید؛ کافی است در تنظیمات، نوع تونل را روی SOCKS بگذارید. ⚡\n"

        val message = label(body, 13.5f, INK).apply {
            setLineSpacing(dp(3).toFloat(), 1f)
            typeface = faceFor("fa")
            textDirection = View.TEXT_DIRECTION_RTL
            gravity = Gravity.RIGHT
        }
        card.addView(message, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(10) })

        // Two ring buttons in the Foxy action family, the exact colors the
        // coffee popup already uses: the green of «یه قهوه مهمونم کن» for the
        // acknowledgment, the red of «دیگه نشون نده» for «بعدا می‌خوانم».
        val buttonsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(0), dp(18), dp(0), dp(0))
            layoutDirection = View.LAYOUT_DIRECTION_RTL
        }
        val okBtn = foxyActionButton("خواندم و متوجه شدم", true).apply {
            setTextColor(foxyC(0xFF27C93F, 0xFF0A7340))
            background = roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFF27C93F, 0xFF17A05E), 2)
        }
        okBtn.setOnClickListener {
            preferences().edit().putBoolean(DNS_INTRO_POPUP_SEEN, true).apply()
            dialog.dismiss()
        }
        val laterBtn = foxyActionButton("بعدا می‌خوانم", true).apply {
            setTextColor(foxyC(0xFFFF5F56, 0xFFDC2626))
            background = roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFFFF5F56, 0xFFDC2626), 2)
        }
        laterBtn.setOnClickListener { dialog.dismiss() }
        // Child #1 sits at the START edge, which this RTL row puts on the
        // right — «خواندم و متوجه شدم» first, then «بعدا می‌خوانم», exactly the
        // order the specification names.
        listOf(okBtn, laterBtn).forEachIndexed { i, btn ->
            buttonsRow.addView(btn, LinearLayout.LayoutParams(
                0, dp(44), if (i == 0) 1.15f else 1f,
            ).apply { marginStart = if (i == 0) 0 else dp(8) })
        }
        card.addView(buttonsRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))

        // Long Persian copy → the card scrolls; same pattern as the coffee
        // popup so a short screen never cuts a paragraph.
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        scroll.addView(card, ViewGroup.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(scroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            // mirrorDialog follows the app language; this dialog is RTL even
            // when the language is English, so the window is corrected here.
            decorView.layoutDirection = View.LAYOUT_DIRECTION_RTL
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    private fun chooseEgressRegion(after: (() -> Unit)? = null) {
        val options = listOf(CoreConfig.EGRESS_REGION_AUTO) + PsiphonRegions.options(this)
        showChoiceSheet(
            title = Strings.t("Preferred country"),
            subtitle = Strings.t("Psiphon tries this country first. If it will not connect, all countries are tried."),
            options = options,
            selected = egressRegion(),
            label = { code ->
                if (code == CoreConfig.EGRESS_REGION_AUTO) Strings.t("Automatic") else PsiphonRegions.label(code)
            },
            description = { code ->
                if (code == CoreConfig.EGRESS_REGION_AUTO) {
                    Strings.t("Fastest — Psiphon picks whichever server answers first")
                } else {
                    PsiphonRegions.detail(code)
                }
            },
            scrollable = true,
        ) { chosen ->
            preferences().edit().putString(CoreConfig.EGRESS_REGION_PREF, chosen).apply()
            ConnectionLog.record(
                if (chosen == CoreConfig.EGRESS_REGION_AUTO) {
                    Strings.t("Preferred exit country cleared — Psiphon chooses")
                } else {
                    "Preferred exit country set to ${PsiphonRegions.name(chosen)} ($chosen)"
                }
            )
            after?.invoke()
        }
    }


    private fun chooseLogLevel() = showChoiceSheet(
        title = Strings.t("Log verbosity"),
        // Says when it takes effect, because it does not take effect now: the
        // value is read while the core config is assembled, i.e. at connect.
        subtitle = Strings.t("How much the core logs · applies next connection"),
        options = LogLevel.entries.toList(),
        selected = logLevel(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        preferences().edit().putString(LOG_LEVEL, chosen.coreName).apply()
        logVerbosityRow?.setValue(chosen.label)
    }

    /** Label for the Tunnel type row: what the whole-phone/one-port choice is set to. */
    private fun tunnelTypeLabel(): String =
        if (CoreConfig.proxyOnly(this)) Strings.t("SOCKS proxy") else Strings.t("VPN (whole device)")

    /** Label for the TUN engine row. */
    private fun tunEngineLabel(): String = TunEnginePref.label(TunEnginePref.get(this), this)

    /**
     * Custom DNS only works on the engines that own a fake-ip table — Zeptun
     * and Hev. On BadVPN the resolver is published on the TUN as a bare IP and
     * an Iran-only server cannot answer from a foreign egress, so the editor
     * is locked there.
     */
    private fun dnsEngineSupported(): Boolean = when (TunEnginePref.get(this)) {
        TunEnginePref.ZEPTUN, TunEnginePref.HEV -> true
        else -> false
    }

    private fun chooseTunEngine() {
        if (TunnelStatus.isActive()) {
            toastShort(Strings.t("Disconnect first to change the TUN engine"))
            return
        }
        val options = listOf(TunEnginePref.LEGACY, TunEnginePref.ZEPTUN, TunEnginePref.HEV)
        showChoiceSheet(
            title = Strings.t("TUN engine"),
            subtitle = Strings.t("Which tunnel engine carries VPN traffic \u00b7 applies next connect"),
            options = options,
            selected = TunEnginePref.get(this),
            label = { TunEnginePref.label(it, this) },
            description = { TunEnginePref.description(it) },
        ) { chosen ->
            preferences().edit().putString(TunEnginePref.KEY, chosen).apply()
            tunEngineRow?.setValue(tunEngineLabel())
            // The DNS editor is engine-gated, so its row has to follow the
            // engine here or it stays greyed-out/enabled from the old value.
            dnsRow?.setDisabledAppearance(!dnsEngineSupported())
            ConnectionLog.record("TUN engine set to " + TunEnginePref.label(chosen, this) + " \u2014 applies on the next connect")
            toastShort(Strings.t("TUN engine will apply on the next connect"))
        }
    }

    /** Value shown on the port row — the port, or why it is inert. */
    private fun proxyPortValue(): String {
        val port = CoreConfig.proxyListenPort(this)
        return if (CoreConfig.proxyOnly(this)) "$port"
        // LRM keeps "10808 · …" in that order under the RTL paragraph
        // direction Persian runs in; without it the port jumps to the far side.
        else "\u200E$port · ${Strings.t("VPN mode")}"
    }

    /**
     * The tunnel-type picker.
     *
     * Locked while a session is live, exactly like the transport rail: switching
     * from VPN to proxy mid-session would mean tearing down a TUN and rebuilding the
     * data path under the user, and the honest thing is to say "disconnect first"
     * rather than to half-apply it.
     */
    private fun chooseTunnelType() {
        if (!modeControlsEnabled || TunnelStatus.isActive()) {
            toastShort(Strings.t("Disconnect first to change the tunnel type"))
            return
        }
        showChoiceSheet(
            title = Strings.t("Tunnel type"),
            subtitle = Strings.t("How MSN-GUARD carries your traffic"),
            options = listOf(CoreConfig.TUNNEL_MODE_VPN, CoreConfig.TUNNEL_MODE_PROXY),
            selected = CoreConfig.tunnelMode(this),
            label = { if (it == CoreConfig.TUNNEL_MODE_VPN) Strings.t("VPN (whole device)") else Strings.t("SOCKS proxy") },
            description = {
                if (it == CoreConfig.TUNNEL_MODE_VPN) {
                    Strings.t("Every app goes through the tunnel")
                } else {
                    // Names the transports that cannot do it, since that is the only
                    // way the choice can fail and the user should learn it here
                    // rather than from a failed connect.
                    Strings.t("Only apps you point at the port · not Tor or SHARD")
                }
            },
        ) { chosen ->
            preferences().edit().putString(CoreConfig.TUNNEL_MODE_PREF, chosen).apply()
            tunnelTypeRow?.setValue(tunnelTypeLabel())
            // Tor has no general-purpose local listener to publish: tun2socks talks
            // to TorSocksFront, which speaks udpgw and refuses UDP ASSOCIATE, so an
            // app pointed at it would break on its first UDP flow. Say so at the
            // moment of the choice instead of letting the connect fail later.
            if (chosen == CoreConfig.TUNNEL_MODE_PROXY && selectedProtocol == Protocol.TOR) {
                toastShort(Strings.t("Tor cannot run as a SOCKS proxy — pick another transport"))
            } else if (chosen == CoreConfig.TUNNEL_MODE_PROXY && selectedProtocol == Protocol.LANTERN) {
                toastShort(Strings.t("Lantern requires VPN mode — pick VPN to connect"))
            } else if (chosen == CoreConfig.TUNNEL_MODE_PROXY && selectedProtocol == Protocol.SHARD) {
                // SHARD's refusal has a different cause — no byte counter in a proxy
                // data path — but the same remedy, and it also has a better answer:
                // Share over LAN already works in VPN mode.
                toastShort(Strings.t("SHARD runs as a VPN — use Share over LAN instead"))
            }
            // The port row is the thing that visibly reacts to this choice, so it is
            // repainted and re-enabled in the same gesture, and the LAN row with it:
            // what can be shared depends on the tunnel type now.
            // refreshPsiphonRows() ends by calling refreshTunnelTypeRows(), so this
            // one call repaints the port row, the LAN row and every gated row at once.
            refreshPsiphonRows()
        refreshShardRows()
            ConnectionLog.record(
                if (chosen == CoreConfig.TUNNEL_MODE_PROXY) {
                    "Tunnel type: SOCKS proxy on port ${CoreConfig.proxyListenPort(this)} — " +
                        "applies on the next connect"
                } else {
                    "Tunnel type: whole-device VPN — applies on the next connect"
                }
            )
        }
    }

    /**
     * Port editor for proxy mode, with an explicit Apply.
     *
     * Apply rather than save-on-type because the port only means anything once it is
     * validated: [CoreConfig.portRejection] refuses privileged and internally-used
     * ports, and a silently-rejected value would leave the user pointing Telegram at
     * a port nothing is listening on.
     */
    private fun editProxyPort() {
        if (!CoreConfig.proxyOnly(this)) {
            toastShort(Strings.t("Set Tunnel type to SOCKS proxy first"))
            return
        }
        if (TunnelStatus.isActive()) {
            toastShort(Strings.t("Disconnect first to change the port"))
            return
        }
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = settingsField(
            value = CoreConfig.proxyListenPort(this).toString(),
            hintText = "1024–65535",
        ).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("SOCKS port"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        // The address is stated here because it is the question every user of this
        // feature actually has, and getting it wrong is the most likely way for the
        // feature to look broken: an app on THIS phone must dial 127.0.0.1. 0.0.0.0
        // is a bind address, not a destination — it belongs to LAN sharing, where
        // another device connects to this phone's LAN IP.
        sheet.addView(label(
            "In the app, use host 127.0.0.1 with this port. " +
                "Applies on the next connect.",
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        val entry = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        entry.addView(field, LinearLayout.LayoutParams(0, dp(56), 1f))
        entry.addView(createSettingsButton(Strings.t("Apply")) {
            val typed = field.text.toString().trim().toIntOrNull()
            if (typed == null) {
                field.error = Strings.t("Numbers only")
                return@createSettingsButton
            }
            val rejection = CoreConfig.portRejection(typed)
            if (rejection != null) {
                field.error = rejection
                return@createSettingsButton
            }
            preferences().edit().putInt(CoreConfig.PROXY_PORT_PREF, typed).apply()
            proxyPortRow?.setValue(proxyPortValue())
            ConnectionLog.record(Strings.tf("SOCKS port set to %s — applies on the next connect", typed))
            toastShort(Strings.tf("SOCKS port set to %s", typed))
            dialog.dismiss()
        }, LinearLayout.LayoutParams(dp(112), dp(56)).apply { marginStart = dp(10) })
        sheet.addView(entry, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /**
     * Repaint the tunnel-type pair for the current setting.
     *
     * The port row's enabled state is the visible half of the type choice, so the
     * two must always be rendered together — a live-looking port box in VPN mode
     * would be a control that does nothing, which is the class of bug the log-level
     * chips already were.
     */
    private fun refreshTunnelTypeRows() {
        tunEngineRow?.setValue(tunEngineLabel())
        val proxy = CoreConfig.proxyOnly(this)
        // The transport picker itself. Locked mid-session for the same reason the
        // rail is: the running tunnel cannot change transport, and a row that opens
        // a picker whose choice is ignored until the next connect is the same bug as
        // the greyed-looking-live rows below.
        connectionModeRow?.setAvailable(modeControlsEnabled)
        tunnelTypeRow?.apply {
            setValue(tunnelTypeLabel())
            setAvailable(modeControlsEnabled)
        }
        proxyPortRow?.apply {
            setValue(proxyPortValue())
            setAvailable(proxy && modeControlsEnabled)
        }
        // Split tunneling is a property of the TUN — it works by allowing or
        // disallowing packages on the VpnService. In proxy mode there is no TUN, and
        // which apps use the proxy is decided by whoever types the port into their
        // settings, so the row cannot do anything. Greyed for the same reason the
        // port row is greyed in VPN mode: a control that does nothing is a bug.
        splitTunnelSummaryButton?.apply {
            setValue(if (proxy) Strings.t("Not used in SOCKS mode") else splitTunnelSummary())
            setAvailable(!proxy)
        }
        // Repainted here rather than only at build time: the transport can change
        // while this screen is open (the Connection mode row is right above it), and
        // the row's subtitle names the transports it applies to.
        val scannable = selectedProtocol == Protocol.MASQUE ||
            selectedProtocol == Protocol.WIREGUARD ||
            selectedProtocol == Protocol.WARP_IN_WARP
        scannerRow?.apply {
            setValue(scanModeSummary())
            setAvailable(scannable)
        }
    }

    /** Short toast; `toast(...)` does not exist in this class. */
    private fun toastShort(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    private fun manageGatewayCache() = showChoiceSheet(
        title = Strings.t("Gateway cache"),
        subtitle = Strings.t("Control saved MASQUE gateway discovery data"),
        options = listOf("Cache & refresh", "Fresh scan next time", "Clear saved gateways"),
        selected = if (defaultEndpointDiscovery() == EndpointDiscovery.CACHE) "Cache & refresh" else "Fresh scan next time",
        label = { it },
        description = {
            when (it) {
                "Cache & refresh" -> Strings.t("Try saved gateways first")
                "Fresh scan next time" -> Strings.t("Ignore saved gateways once")
                else -> Strings.t("Remove saved gateway latency data")
            }
        },
        onSelected = { chosen ->
            when (chosen) {
                "Cache & refresh" -> preferences().edit().putString(ENDPOINT_DISCOVERY, EndpointDiscovery.CACHE.coreName).apply()
                "Fresh scan next time" -> preferences().edit().putString(ENDPOINT_DISCOVERY, EndpointDiscovery.FRESH.coreName).apply()
                else -> {
                    // Mirror clearEndpointCaches(): the gateway cache JSON alone is
                    // not enough — the core's lastconn file is what actually makes
                    // it skip the scan ("cached gateway ... still works; skipping
                    // scan"), and its name is derived from the identity file
                    // (aether-masque.toml -> aether-masque-lastconn.toml). Deleting
                    // only the JSON left the user's "clear" silently inert.
                    File(filesDir, "aether-lastconn.toml").delete()
                    File(filesDir, "aether-masque-lastconn.toml").delete()
                    File(filesDir, "aether-gool-lastconn.toml").delete()
                    File(filesDir, "aether-mim-lastconn.toml").delete()
                    File(filesDir, "masque-gateway-cache.json").delete()
                    toastShort(Strings.t("Saved gateways cleared"))
                }
            }
            gatewayCacheRow?.setValue(defaultEndpointDiscovery().label)
        }
    )

    /** Row value for the custom-DNS box: the servers, or Automatic. */
    private fun customDnsLabel(): String {
        val list = readDnsField(CUSTOM_DNS)
        if (list.isEmpty()) return Strings.t("Automatic")
        return list.joinToString(", ")
    }

    /**
     * Editor for the resolvers the tunnel's own DNS answers from.
     *
     * The plumbing is entirely existing: CoreConfig.json already forwards
     * `dns_servers` to the core, which uses it for every name it resolves
     * inside the tunnel (socks.rs `resolver_addresses`), and applyDns puts
     * the same list on the TUN. This dialog is only the tap that fills it.
     *
     * Plain UDP, DoT and DoH are all accepted. Prefixes select the transport:
     * `tls://` for DoT, `https://` (or `doh:`) for DoH; bare hosts stay plain
     * UDP. Encrypted entries are handled by the Rust core, because Android
     * itself cannot speak DoT/DoH to a VpnService resolver list.
     */
    private fun editManualEndpoint() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = EditText(this).apply {
            setText(manualEndpoint().orEmpty())
            hint = Strings.t("IP:port, blank for automatic")
            setTextColor(INK)
            setHintTextColor(MUTED)
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT
            setPadding(dp(18), 0, dp(18), 0)
            background = roundedBackground(SURFACE_VARIANT, 16, frameStroke(SURFACE_VARIANT))
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Manual endpoint"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(Strings.t("Numeric IPv4 or bracketed IPv6 address with port. Bypasses discovery."), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        sheet.addView(field, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Clear")) {
                    preferences().edit().remove(MANUAL_ENDPOINT).apply()
                    field.setText("")
                    manualEndpointRow?.setValue(Strings.t("Automatic"))
                }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(Strings.t("Save")) {
                            val endpoint = field.text.toString().trim()
                            val validEndpoint = endpoint.isBlank() || Regex("^(?:\\d{1,3}(?:\\.\\d{1,3}){3}|\\[[0-9a-fA-F:]+]):([1-9]\\d{0,4})$")
                                .matchEntire(endpoint)?.groupValues?.get(1)?.toIntOrNull()?.let { it in 1..65535 } == true
                            if (!validEndpoint) {
                                field.error = Strings.t("Use numeric IP:port")
                                return@createSettingsButton
                            }
                            preferences().edit().apply {
                                if (endpoint.isBlank()) remove(MANUAL_ENDPOINT) else putString(MANUAL_ENDPOINT, endpoint)
                            }.apply()
                            manualEndpointRow?.setValue(manualEndpoint() ?: Strings.t("Automatic"))
                            dialog.dismiss()
                        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
                sheet.addView(buttons, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(16) })
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /**
     * The inner hop of WoW / MIM. Blank reverts to "same as the outer endpoint",
     * which is what every version before this did, so Clear is a real undo.
     *
     * Deliberately NOT gated on the selected protocol here. The row is offered
     * wherever the user is, because the point is to set it up before switching
     * to a nested transport — the same reason Manual endpoint is not gated.
     */
    private fun editInnerEndpoint() {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = EditText(this).apply {
            setText(manualInnerEndpoint().orEmpty())
            hint = Strings.t("IP:port, blank for automatic")
            setTextColor(INK)
            setHintTextColor(MUTED)
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT
            setPadding(dp(18), 0, dp(18), 0)
            background = roundedBackground(SURFACE_VARIANT, 16, frameStroke(SURFACE_VARIANT))
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Inner hop endpoint"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(Strings.t("The second hop of a nested tunnel (WoW, Masque over Masque). Blank means the inner tunnel uses the same address as the outer one."), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        sheet.addView(field, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))
        val buttons = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        buttons.addView(createSettingsButton(Strings.t("Clear")) {
            preferences().edit().remove(MANUAL_INNER_ENDPOINT).apply()
            field.setText("")
            innerEndpointRow?.setValue(Strings.t("Same as outer"))
        }, LinearLayout.LayoutParams(0, dp(52), 1f))
        buttons.addView(createSettingsButton(Strings.t("Save")) {
            val endpoint = field.text.toString().trim()
            val validEndpoint = endpoint.isBlank() || Regex("^(?:\\d{1,3}(?:\\.\\d{1,3}){3}|\\[[0-9a-fA-F:]+]):([1-9]\\d{0,4})$")
                .matchEntire(endpoint)?.groupValues?.get(1)?.toIntOrNull()?.let { it in 1..65535 } == true
            if (!validEndpoint) {
                field.error = Strings.t("Use numeric IP:port")
                return@createSettingsButton
            }
            preferences().edit().apply {
                if (endpoint.isBlank()) remove(MANUAL_INNER_ENDPOINT) else putString(MANUAL_INNER_ENDPOINT, endpoint)
            }.apply()
            innerEndpointRow?.setValue(manualInnerEndpoint() ?: Strings.t("Same as outer"))
            dialog.dismiss()
        }, LinearLayout.LayoutParams(0, dp(52), 1f).apply { marginStart = dp(10) })
        sheet.addView(buttons, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(16) })
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    private fun settingsField(
        value: String,
        hintText: String,
        secure: Boolean = false,
        multiline: Boolean = false,
    ) = EditText(this).apply {
        setText(value)
        hint = hintText
        setTextColor(INK)
        setHintTextColor(MUTED)
        textSize = 15f
        inputType = when {
            secure -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            multiline -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            else -> InputType.TYPE_CLASS_TEXT
        }
        setSingleLine(!multiline)
        gravity = if (multiline) Gravity.TOP else Gravity.CENTER_VERTICAL
        setPadding(dp(18), if (multiline) dp(14) else 0, dp(18), if (multiline) dp(14) else 0)
        background = roundedBackground(SURFACE_VARIANT, 16, frameStroke(SURFACE_VARIANT))
    }

    private fun showTextSettingsSheet(
        title: String,
        subtitle: String,
        fields: List<Pair<String, EditText>>,
        validator: ((List<String>) -> Pair<Int, String>?)? = null,
        onSave: (List<String>) -> Unit,
    ) {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(title, 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(subtitle, 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(16) })
        fields.forEach { (name, field) ->
            sheet.addView(label(name, 11f, MUTED).apply { letterSpacing = spacing(0.08f) }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10); bottomMargin = dp(6) })
            sheet.addView(field, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                if (field.maxLines > 1) dp(104) else dp(56),
            ))
        }
        sheet.addView(createSettingsButton("Save", backgroundOverride = primary, textColorOverride = primaryContainer) {
            val values = fields.map { it.second.text.toString().trim() }
            validator?.invoke(values)?.let { (index, message) ->
                fields[index].second.error = message
                return@createSettingsButton
            }
            onSave(values)
            dialog.dismiss()
            closeTunnelControlsScreen(false)
            openTunnelControlsScreen()
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(18) })
        dialog.setContentView(ScrollView(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    private fun editAdvancedObfuscation() {
        val jc = settingsField(preferences().getString(OBFUSCATION_JC, "").orEmpty(), "0–10").apply {
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val jmin = settingsField(preferences().getString(OBFUSCATION_JMIN, "").orEmpty(), "0–1024 bytes").apply {
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val jmax = settingsField(preferences().getString(OBFUSCATION_JMAX, "").orEmpty(), "0–1024 bytes").apply {
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        val i1 = settingsField(preferences().getString(OBFUSCATION_I1, "").orEmpty(), "<r 64>")
        val i2 = settingsField(preferences().getString(OBFUSCATION_I2, "").orEmpty(), "<r 32>")
        showTextSettingsSheet(
            Strings.t("Advanced obfuscation"),
            Strings.t("WireGuard only. Jc/Jmin/Jmax tune junk packets; I1/I2 use Aether CPS packet patterns."),
            listOf(
                Strings.t("JUNK COUNT (JC)") to jc,
                Strings.t("JUNK MIN (JMIN)") to jmin,
                Strings.t("JUNK MAX (JMAX)") to jmax,
                Strings.t("INIT PACKET I1") to i1,
                Strings.t("INIT PACKET I2") to i2,
            ),
            validator = { values ->
                val numbers = values.take(3).map { it.toIntOrNull() }
                when {
                    values.take(3).withIndex().any { (index, value) -> value.isNotBlank() && numbers[index] == null } -> 0 to Strings.t("Use whole numbers")
                    numbers[0]?.let { it !in 0..10 } == true -> 0 to Strings.t("Jc must be 0–10")
                    numbers[1]?.let { it !in 0..1024 } == true -> 1 to Strings.t("Jmin must be 0–1024")
                    numbers[2]?.let { it !in 0..1024 } == true -> 2 to Strings.t("Jmax must be 0–1024")
                    numbers[1] != null && numbers[2] != null && numbers[2]!! < numbers[1]!! -> 2 to Strings.t("Jmax must be at least Jmin")
                    values.drop(3).any { it.length > 2048 } -> 3 to Strings.t("Packet pattern is too long")
                    else -> null
                }
            },
        ) { values ->
            preferences().edit().apply {
                listOf(OBFUSCATION_JC, OBFUSCATION_JMIN, OBFUSCATION_JMAX, OBFUSCATION_I1, OBFUSCATION_I2)
                    .zip(values)
                    .forEach { (key, value) -> if (value.isBlank()) remove(key) else putString(key, value) }
            }.apply()
        }
    }

    private fun <T> showChoiceSheet(
        title: String,
        subtitle: String,
        options: List<T>,
        selected: T,
        label: (T) -> String,
        description: (T) -> String,
        onSelected: (T) -> Unit,
    ) = showChoiceSheet(title, subtitle, options, selected, label, description, scrollable = false, refuse = null, onDismiss = null, onSelected = onSelected)

    /**
     * @param scrollable caps the option list at 55% of the screen and scrolls it.
     *   Needed once a list can be long — the country picker has 25+ entries, and
     *   without this the sheet grows past the top of the screen and the rows at
     *   both ends become unreachable.
     * @param refuse consulted before a pick is accepted. Returning a message keeps
     *   the current selection, shows the message, and does not call [onSelected].
     *   Needed because the click handler moves the SELECTED marker on its own: a
     *   caller that merely declined to save would leave the sheet showing a choice
     *   the app is not using, which is the same lie as a greyed row that looks live.
     */
    private fun <T> showChoiceSheet(
        title: String,
        subtitle: String,
        options: List<T>,
        selected: T,
        label: (T) -> String,
        description: (T) -> String,
        scrollable: Boolean,
        refuse: ((T) -> String?)? = null,
        onDismiss: (() -> Unit)? = null,
        onShown: ((Dialog) -> Unit)? = null,
        onSelected: (T) -> Unit,
    ) {
        // `after` is invoked by the caller's onSelected lambda; see chooseObfuscation
        // and friends, which pass a refresh for the row that opened the sheet.
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        if (onDismiss != null) dialog.setOnDismissListener { onDismiss() }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(title, 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(subtitle, 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        // Rows live in their own container so a long list can be wrapped in a
        // ScrollView without the header and subtitle scrolling away with it.
        val optionsHost = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val rows = mutableMapOf<T, SelectionOption>()
        options.forEachIndexed { index, item ->
            // RTL ROW RULE (3.4.25): the option TITLE pins to the START edge
            // of the sheet row — right edge in Persian, left in English.
            val optionTitle = label(label(item), 16f, INK, TypefaceStyle.MEDIUM).apply {
                gravity = Gravity.START
                textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_START
            }
            val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
            val row = LinearLayout(this).apply {
                gravity = Gravity.CENTER_VERTICAL
                orientation = LinearLayout.HORIZONTAL
                setPadding(dp(18), 0, dp(18), 0)
                isClickable = true
                isFocusable = true
                val labels = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.VERTICAL }
                labels.addView(optionTitle)
                // A blank description renders as an empty line under the title
                // (the language picker showed its own name twice); skip it.
                val desc = description(item)
                if (desc.isNotBlank()) {
                    labels.addView(label(desc, 13f, MUTED).apply {
                        gravity = Gravity.START
                        textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_START
                    }, LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                    ).apply { topMargin = dp(2) })
                }
                addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                addView(indicator, LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { marginStart = dp(12) })
                setOnClickListener {
                    // Refusal comes first, and nothing moves if it fires: the
                    // marker, the callback and the stored preference all stay on
                    // the previous choice.
                    val refusal = refuse?.invoke(item)
                    if (refusal != null) {
                        toastShort(refusal)
                        return@setOnClickListener
                    }
                    onSelected(item)
                    rows.forEach { (value, option) -> setSelectionState(option, value == item, animate = true) }
                    // A tap is a decision, not an inspection: leaving the sheet open
                    // after the choice reads as "nothing happened", and the user
                    // backs out manually only to find the row still unchanged
                    // (which was the Gateway cache report). Dismiss on accept.
                    dialog.dismiss()
                }
            }
            val option = SelectionOption(row, optionTitle, indicator, 18)
            rows[item] = option
            setSelectionState(option, item == selected, animate = false)
            optionsHost.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(72)).apply {
                topMargin = if (index == 0) 0 else dp(8)
            })
        }
        if (scrollable) {
            val cap = (resources.displayMetrics.heightPixels * 0.55f).toInt()
            val scroll = ScrollView(this).apply {
                isVerticalScrollBarEnabled = false
                isFillViewport = false
                addView(optionsHost)
            }
            sheet.addView(scroll, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, cap,
            ))
            // Open on the current choice rather than at the top: with 25 countries
            // the selected one is usually off screen, and a picker that hides your
            // own setting reads as if nothing was ever chosen.
            rows[selected]?.row?.let { target ->
                scroll.post { scroll.scrollTo(0, (target.top - dp(72)).coerceAtLeast(0)) }
            }
        } else {
            sheet.addView(optionsHost, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
        }
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        onShown?.invoke(dialog)
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }


    private fun closeSettingsScreen() {
        showingSettings = false
        // Drop the row references with the page. Repainting a view whose parent has
        // been removed is harmless but pointless, and holding them would keep a
        // destroyed hierarchy alive for as long as the activity lives.
        connectionModeRow = null
        psiphonChainRow = null
        smartSplitRow = null
        chainOuterRow = null
        egressRegionRow = null
        psiphonModeRow = null
        cdnEdgeIpsRow = null
        cdnSniRow = null
        lanSharingRow = null
        torModeRowRef = null
        torChainRowRef = null
        torChainOuterRow = null
        torRegionRowRef = null
        torBridgeRowRef = null
        // Same reason as the rows above: these two point at views that are about to
        // be destroyed, and a stale reference would have the next repaint writing
        // into a detached view instead of the new page's row.
        tunnelTypeRow = null
        proxyPortRow = null
        logVerbosityRow = null
        scannerRow = null
        shardPoolRow = null
        shardCustomIpRow = null
        shardReMeasureRow = null
        settingsBackupRow = null
        settingsPage?.let { animatePageClose(it) { settingsPage = null } }
    }

    /**
     * Rebuild the settings page in place, without restarting the activity.
     *
     * A profile switch changes what every row below the PROFILE section means, so
     * the page has to be rebuilt — but [recreate] tears the whole activity down
     * and runs onCreate again, which from the user's side is the app restarting:
     * the launcher animation, the splash, the scroll position, everything. The
     * only thing that changed is the rows, so this rebuilds just those.
     *
     * Keeps the page open and the scroll position, and keeps the PROFILE section
     * expanded so the user can see the switch took.
     */
    private fun reloadSettingsRows() {
        if (!showingSettings) return
        settingsPage?.let { pageHost.removeView(it) } ?: return
        // Drop the stale row references the same way closeSettingsScreen does —
        // the views they point at are being removed from the hierarchy.
        connectionModeRow = null
        psiphonChainRow = null
        smartSplitRow = null
        chainOuterRow = null
        egressRegionRow = null
        psiphonModeRow = null
        cdnEdgeIpsRow = null
        cdnSniRow = null
        lanSharingRow = null
        torModeRowRef = null
        torChainRowRef = null
        torChainOuterRow = null
        torRegionRowRef = null
        torBridgeRowRef = null
        tunnelTypeRow = null
        proxyPortRow = null
        logVerbosityRow = null
        scannerRow = null
        shardPoolRow = null
        shardCustomIpRow = null
        shardReMeasureRow = null
        settingsBackupRow = null
        openSettingsScreen(animate = false)
    }

    /**
     * Repaint the Psiphon and Tor sections for the current armed state.
     *
     * Both rows below the Psiphon switch only affect a chained connect, so with the
     * chain off they are shown greyed and inert rather than hidden: the user can
     * still see what arming would give them, and cannot set a value that silently
     * does nothing. Also refreshes the values, since a choice sheet may have changed
     * them while this page stayed open.
     */
    private fun refreshPsiphonRows() {
        // The Psiphon switch is scoped to PSIPHON explicitly, not to whatever is
        // selected: it sits in the PSIPHON section and writes the Psiphon key, so
        // reading the generic selection here would make it mirror Tor's state while
        // Tor was selected.
        val psiphonSelected = selectedProtocol == Protocol.PSIPHON
        val chainAvailable = psiphonSelected && modeControlsEnabled
        val psiphonChained = chainArmed(Protocol.PSIPHON) && psiphonSelected
        psiphonChainRow?.apply {
            // Show the EFFECTIVE state, not the stored preference.
            //
            // Field report: with MASQUE selected, this switch was green *and* greyed
            // out. Green says "the chain is on", grey says "you cannot change it" —
            // together they claim the app is chaining through something the user
            // cannot turn off, which is not true at all. The chain simply does not
            // apply off the PSIPHON transport.
            //
            // So the switch reads off on MASQUE/WireGuard/WoW/TOR, and the stored
            // preference is left untouched underneath, so switching back to Psiphon
            // restores it.
            setChecked(psiphonChained)
            setAvailable(chainAvailable)
        }
        // The two rows below used to follow the switch's VISIBLE state one for
        // one. They no longer do, and the split is the point:
        //
        // * "Outer transport" is a property of the WARP chain, so it stays
        //   alive exactly while the chain is armed.
        // * "Preferred country" is a property of PSIPHON itself — the
        //   service honours the choice on a plain connect too (armRegionPhase
        //   reads it regardless of chainMode), so the row is live the moment
        //   Psiphon is selected, chain off or on. Field request: the row used
        //   to grey out with the chain off, which read as "the setting is
        //   dead" while the picker behind it had been fully functional for
        //   plain connects all along.
        val childrenAvailable = psiphonSelected && modeControlsEnabled
        // User request: Outer Transport for Psiphon is enabled whenever Psiphon is
        // selected (from main page or settings), on all three TUN engines, and
        // greyed otherwise — no gate on chainArmed or engine.
        chainOuterRow?.apply {
            setValue(chainOuterMode().label)
            setAvailable(childrenAvailable)
        }
        egressRegionRow?.apply {
            setValue(egressRegionLabel())
            setAvailable(chainAvailable)
        }
        // The mode row and the two CDN fields above the switch are gated here too,
        // so that every path which repaints this section also dims the dial model
        // when the transport is not Psiphon. Callers that switch the transport go
        // through updateConnectionMode, which calls this directly.
        refreshPsiphonModeRows()
        // LAN sharing is no longer Psiphon-only: MASQUE/WireGuard/WoW publish a real
        // SOCKS5 listener in SOCKS tunnel type, and Tor publishes its own SocksPort
        // in VPN mode. [lanSharingCapable] holds the per-transport rule; the row is
        // greyed only for the combinations that bind no listener at all.
        //
        // Left live while connected on purpose — flipping it mid-session is
        // legitimate and the subtitle says the change lands on the next connect.
        lanSharingRow?.apply {
            setChecked(lanSharingEnabled() && lanSharingCapable())
            setSubtitle(lanSharingSubtitle())
            setAvailable(lanSharingCapable())
        }

        // Tor's own switch, same rules, plus the mode condition: obfs4 and Snowflake
        // cannot be chained, so with either pinned the switch reads off and greyed
        // instead of promising something the service will refuse.
        val torSelected = selectedProtocol == Protocol.TOR
        val torChainable = TorManager.isChainable(this, torMode())
        torChainRowRef?.apply {
            // Stored arm again — the truthful view of what the NEXT connect
            // will do. Availability stays the combination (non-chainable mode
            // = greyed with its reason, transport not Tor = unavailable).
            setChecked(chainArmed(Protocol.TOR))
            setAvailable(torSelected && torChainable && modeControlsEnabled)
        }
        // Tor's outer transport: user request is "whenever Tor is selected" on all
        // three TUN engines. Unlike the previous rule it must not wait for the
        // chain switch to be armed — the chain switch still has the obfs4/
        // Snowflake gate, but the outer transport is what would carry Tor when
        // chaining is attempted, so the row is live the moment Tor is selected.
        // No gate on TUN engine.
        torChainOuterRow?.apply {
            setValue(torChainOuterMode().label)
            setAvailable(torSelected && modeControlsEnabled)
        }
        // Tor's exit-country picker, greyed off the TOR transport for the same
        // reason Psiphon's is: it configures a transport that is not selected, and
        // a live-looking row that changes nothing about the next connect is a lie.
        //
        // NOT gated on the chain switch, unlike Psiphon's country row. There the
        // country only reaches Psiphon through the chained config; here ExitNodes
        // is written to torrc on every Tor session, chained or not — so the only
        // conditions are "Tor is selected" and "not locked mid-session".
        torRegionRowRef?.setAvailable(torSelected && modeControlsEnabled)
        // The manual bridge box, gated exactly like the mode row that consumes it.
        //
        // It was initially left live on every transport so a bridge could be pasted
        // before selecting Tor. Field report: on a MASQUE page the row was the only
        // one in the section that looked fully interactive, which reads as "this
        // setting applies now" when it does not. Same rule as the rest of the
        // section: only on TOR, only while not locked mid-session. The stored lines
        // are untouched by the greying, so switching back to Tor shows them again.
        torBridgeRowRef?.apply {
            setValue(TorManualBridges.summary(this@MainActivity))
            setAvailable(torSelected && modeControlsEnabled)
        }
        // Tor's OWN "Connection mode" row (Direct/Meek/obfs4/Snowflake). It was the
        // last row in either section with no availability rule at all, so on a page
        // where MASQUE was selected it stayed fully live and opened a sheet that
        // configured a transport the next connect would not use. Same rule as every
        // other Tor row: only on TOR, only while not locked mid-session.
        torModeRowRef?.setAvailable(torSelected && modeControlsEnabled)
        // Chained onto this repaint rather than wired into all nine call sites
        // separately: every one of them (protocol change, connect, disconnect,
        // returning from a sheet) is also a moment the tunnel-type pair can go stale,
        // and one entry point means the two cannot drift apart.
        refreshTunnelTypeRows()
    }

    /**
     * Grey the SHARD section unless SHARD is the selected transport.
     *
     * Psiphon and Tor do this in [refreshPsiphonRows]; SHARD needs the same
     * treatment but for its own rows. Every row below the section's switch only
     * feeds the SHARD outbound, so on a MASQUE or WireGuard page a live row is
     * a row that promises a change the next connect will ignore. Greying — not
     * hiding — matches Psiphon and Tor, and keeps the rows visible so the user
     * can read the pool count and the stored custom IP while they sit greyed.
     */
    private fun refreshShardRows() {
        val shardSelected = selectedProtocol == Protocol.SHARD
        // modeControlsEnabled is only false for the brief window while a connect is
        // in flight; the rest of the time it is true and gating on it alone would
        // leave the rows live on a wrong transport.
        val available = shardSelected && modeControlsEnabled
        shardPoolRow?.apply {
            setValue(shardPoolSummary())
            setAvailable(available)
        }
        // The custom IP box is a raw LinearLayout, not an OrbitSettingsRow, so it
        // has no setAvailable(). alpha + isClickable are the grey: it stops the
        // row from answering a tap, and it is the same dim Psiphon's rows take on
        // through setAvailable. isEnabled is left true on the container because
        // the EditText inside reads it for its own visuals.
        shardCustomIpRow?.apply {
            alpha = if (available) 1.0f else 0.45f
            isClickable = !available
            isFocusable = !available
        }
        // Smart Split's card and the re-measure row both write to the same SHARD
        // outbound, so they follow the section.
        smartSplitRow?.setAvailable(available)
        shardReMeasureRow?.setAvailable(available)
    }


    private fun openTrafficMonitorScreen() {
        trafficMonitorPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeTrafficMonitorScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Traffic monitor"), 22f, INK, TypefaceStyle.MEDIUM).apply { setPadding(dp(4), 0, 0, 0) })
        })
        content.addView(label(Strings.t("Traffic carried by MSN-GUARD. Per-app attribution is not available from encrypted tunnel counters."), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(4); bottomMargin = dp(24) })
        trafficSpeedValue = addTrafficMetric(content, Strings.t("LIVE SPEED"))
        trafficSessionValue = addTrafficMetric(content, Strings.t("THIS SESSION"))
        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        trafficMonitorPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        renderTrafficMonitor()
        animatePageOpen(page)
    }

    private fun addTrafficMetric(parent: LinearLayout, title: String): TextView {
        val value = label(Strings.t("Waiting for tunnel traffic"), 18f, INK, TypefaceStyle.MEDIUM)
        parent.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(15), dp(18), dp(15))
            background = Sculpt.sculptedBackground(
                resources.displayMetrics.density,
                SURFACE_VARIANT,
                18,
                stroke = frameStroke(DIVIDER),
            )
            addView(OrbitSectionHeader(this@MainActivity, palette, title))
            addView(value, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(7) })
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(11) })
        return value
    }

    private fun closeTrafficMonitorScreen() {
        trafficMonitorPage?.let { animatePageClose(it) { trafficMonitorPage = null } }
        trafficSpeedValue = null
        trafficSessionValue = null
    }

    /**
     * The DNS screen.
     *
     * A single DNS field with its own Test button.
     */
    private fun openDnsScreen() {
        dnsPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeDnsScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("DNS"), 22f, INK, TypefaceStyle.MEDIUM).apply { setPadding(dp(4), 0, 0, 0) })
        })
        content.addView(label(
            Strings.t("Resolvers the tunnel answers DNS from. Comma-separated. Test before you save — a resolver that does not answer here will not answer through the tunnel either."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(4); bottomMargin = dp(20) })

        // The field is kept here so the Save button below can read what the
        // user actually typed. saveDnsLists() reads from SharedPreferences, and
        // nothing else ever wrote the typed text there — Save closed the page and
        // left the preferences empty, so Custom DNS read "Automatic" for a list
        // the user had just filled in and tested.
        val fields = mutableMapOf<String, EditText>()

        addDnsField(content, Strings.t("DNS"), CUSTOM_DNS,
            Strings.t("IP (default port 53), or tls://IP (DoT, 853), or https://IP/path (DoH, 443)."),
            Strings.t("1.1.1.1, tls://1.1.1.1, https://1.1.1.1/dns-query")) { fields[CUSTOM_DNS] = it }

        content.addView(createSettingsButton(Strings.t("Save")) {
            // Commit the typed text before anything else reads it.
            val editors = preferences().edit()
            for ((key, field) in fields) {
                val raw = field.text.toString().trim()
                val entries = raw.split(',', ';', ' ', '\n')
                    .map(String::trim).filter(String::isNotEmpty).distinct()
                for (entry in entries) {
                    CoreConfig.validateDnsEntry("mixed", entry)?.let { problem ->
                        field.error = "$entry: $problem"
                        return@createSettingsButton
                    }
                }
                if (entries.isEmpty()) editors.remove(key)
                else editors.putString(key, entries.joinToString(", "))
            }
            editors.apply()
            saveDnsLists()
            // The row summary is not a live view of the preferences; without this
            // it still reads "Automatic" until the page is rebuilt.
            dnsRow?.setValue(customDnsLabel())
            closeDnsScreen()
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(52),
        ).apply { topMargin = dp(8) })

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        dnsPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun closeDnsScreen() {
        dnsPage?.let { animatePageClose(it) { dnsPage = null } }
    }

    /**
     * The Donate screen (v2.0.9).
     *
     * Four crypto addresses, one card per network, each with a Copy button that
     * puts only that address on the clipboard. Kept deliberately plain: a donation
     * page is a destination, not a pitch — the user already chose to be here, so
     * the screen says thank you once, in one sentence, and gets out of the way.
     *
     * The chain labels are rendered through [Strings.t] for layout reasons (the
     * section header component measures and wraps them) but every language maps
     * them back to the same Latin string. They are network identifiers a wallet
     * matches on, and a translated name would be one the user cannot paste.
     */
    private fun openDonateScreen() {
        donatePage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeDonateScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Donate"), 22f, INK, TypefaceStyle.MEDIUM).apply { setPadding(dp(4), 0, 0, 0) })
        })
        content.addView(label(
            Strings.t("Thank you for supporting the development and upkeep of MSN-GUARD. If this app helped you get through a filtered network, a small tip keeps the servers running and the updates coming."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(4); topMargin = dp(6); bottomMargin = dp(20) })

        DONATE_ADDRESSES.forEach { (chain, address) ->
            content.addView(donateCard(chain, address), LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) })
        }

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        donatePage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun closeDonateScreen() {
        donatePage?.let { animatePageClose(it) { donatePage = null } }
    }

    // ─────────────────────────────────────────────────────────────────
    // Buy-a-coffee screen (MSN 3.4.19). Shaped like the Foxy page: a full-page
    // FrameLayout over pageHost, sculpted card, its own back handling. Both the
    // title and every Persian line stay literal — they must read Persian in all
    // four app languages, so they are never routed through Strings.t.
    // ─────────────────────────────────────────────────────────────────
    private fun openCoffeeScreen() {
        coffeePage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply { setBackgroundColor(CANVAS); isClickable = true }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeCoffeeScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
        })
        content.addView(label("یک فنجان قهوه ☕", 22f, INK, TypefaceStyle.MEDIUM).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(4), dp(6), dp(4), dp(0))
        })

        val coffeeCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
            setPadding(dp(16), dp(14), dp(16), dp(16))
        }

        // The message, always Persian, exactly as the user wrote it.
        coffeeCard.addView(label(
            "برنامه MSN-GUARD همیشه رایگانه، و رایگان می‌مونه. اگه یه جایی به کارت اومد، یه قهوه مهمونم کن ☕",
            14f, INK,
        ), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(6) })

        // The accept button — Persian literal, never translated. The blue ring
        // shape comes from the app's own roundedBackground stroke (the same
        // helper every Foxy button uses), sized like the Foxy Status action
        // button (44dp, radius 10).
        val coffeeBtn = foxyActionButton("باشه مهمونت میکنم", true).apply {
            setTextColor(palette.neonBlue)
            background = roundedBackground(Color.TRANSPARENT, 10, palette.neonBlue, 2)
        }
        coffeeBtn.setOnClickListener { openCoffeeLink() }
        coffeeCard.addView(coffeeBtn, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(44),
        ).apply { topMargin = dp(16) })

        content.addView(coffeeCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(14) })

        scroll.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24)); insets
        }
        coffeePage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun openCoffeeLink() {
        openLink("https://daramet.com/MSN.GUARD")
    }

    private fun closeCoffeeScreen() {
        coffeePage?.let { animatePageClose(it) { coffeePage = null } }
    }

    // ─────────────────────────────────────────────────────────────────
    // MTU screen — one row per transport, same pattern as every other
    // settings page in this activity (FrameLayout pageHost > ScrollView).
    // ─────────────────────────────────────────────────────────────────

    private fun mtuSummary(): String {
        // Automatic Scan owns the numbers when it is on: the settings row says
        // so at a glance, exactly like every other on/off summary here.
        if (MtuAutoScan.enabled(this)) return Strings.t("Auto scan")
        // The briefest invariant for the settings list: defaults → Default,
        // anything overridden → Custom. Full per-method numbers live inside
        // the screen where they can be read at a glance.
        val custom = MtuConfig.Method.entries.count { MtuConfig.isCustom(this, it) }
        return if (custom == 0) Strings.t("Default") else Strings.t("Custom")
    }

    private fun openMtuScreen() {
        mtuPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply { setBackgroundColor(CANVAS); isClickable = true }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeMtuScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("MTU"), 22f, INK, TypefaceStyle.MEDIUM).apply { setPadding(dp(4), 0, 0, 0) })
        })
        content.addView(label(
            Strings.t("Applies on the next connect — per transport, 68–1500. Empty returns the default."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginStart = dp(4); topMargin = dp(4); bottomMargin = dp(10)
        })

        // Master switch between the description and the methods list. ON:
        // every connect scans the path for ITS method first and applies the
        // winner; OFF: the rows below are the only voice again. The toggle
        // repaints the rows IN PLACE (alpha only) — no page rebuild, so the
        // screen never blinks. The click rail reads the live pref, so a row
        // flipped open mid-session actually opens.
        val mtuMethodRows = ArrayList<OrbitSettingsRow>()
        content.addView(createToggleRow(
            Strings.t("Automatic Scan"),
            Strings.t("Scan and apply the best MTU per method before every connect"),
            MtuAutoScan.enabled(this),
        ) { on ->
            MtuAutoScan.setEnabled(this, on)
            ConnectionLog.record(
                if (on) "MTU: Automatic Scan armed — each connect scans its method first"
                else "MTU: Automatic Scan off — manual per-method values apply"
            )
            toastShort(
                if (on) Strings.t("Automatic Scan on") else Strings.t("Automatic Scan off")
            )
            for (row in mtuMethodRows) row.alpha = if (on) 0.42f else 1f
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(6) })

        for (method in MtuConfig.Method.entries) {
            val row = navRow(
                title = method.title,
                value = MtuConfig.displayValue(this, method),
            ) {
                if (MtuAutoScan.enabled(this)) {
                    // Greyed menus must not open the dialog under a dead rail:
                    // say why in one line instead of a silent no-op.
                    toastShort(Strings.t("Automatic Scan is on — turn it off to set MTU manually"))
                } else {
                    editMtu(method)
                }
            }
            if (MtuAutoScan.enabled(this)) row.alpha = 0.42f  // the greyed, not-editable look
            mtuMethodRows.add(row)
            content.addView(row, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        }

        // Footer: how to tell whether a number actually took.
        content.addView(label(
            Strings.t("Re-open this page to verify the saved value — tun0 updates once the new number is connected."),
            12f, MUTED,
        ), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(18) })

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24))
            insets
        }
        mtuPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
    }

    private fun closeMtuScreen() {
        mtuPage?.let { animatePageClose(it) { mtuPage = null } }
        // Return path from the dedicated screen repaints the summary so that
        // "Default" → "Custom" flips without reopening settings.
        openSettingsScreen()
    }

    // Warp Setting — per-transport (Masque / WireGuard / WoW): Direct (Freedom)
    // vs Exit-Node (VLESS Lithuania sidecar). Each transport keeps its own
    // Direct/Exit choice so Masque-Direct still means freedom even when WireGuard-Exit is set.
    private fun warpSettingSummary(): String = ""

    private fun wowNat64Box(): LinearLayout {
        val locale = java.util.Locale.forLanguageTag(AppLanguage.current())
        fun country(code: String) = java.util.Locale.Builder().setRegion(code).build().getDisplayCountry(locale)
        val presets = linkedMapOf(
            "auto" to Strings.t("Auto"),
            "NL" to "🇳🇱 ${country("NL")}",
            "GB" to "🇬🇧 ${country("GB")}",
            "FI" to "🇫🇮 ${country("FI")}",
            "US" to "🇺🇸 ${country("US")}",
        )
        var saved = CoreConfig.wowNat64(this)
        val current = settingsField(value = presets[saved] ?: saved, hintText = "").apply {
            isFocusable = false
            isFocusableInTouchMode = false
            isCursorVisible = false
            isLongClickable = false
        }
        val currentLine = label("", 11.5f, MUTED)
        fun refresh() {
            val value = presets[saved] ?: saved
            current.setText(value)
            currentLine.text = Strings.t("Current") + ": " + value
        }
        fun openPicker() {
            showWowNat64(presets, saved) { spec ->
                saved = spec
                refresh()
            }
        }
        // 3.5.32: boxed with the chevron inside, the DNS dropdowns' shape.
        val selectorBox = com.google.android.material.textfield.TextInputLayout(this).apply {
            isHintEnabled = false
            boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
            setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
            boxStrokeColor = dnsBoxStroke(dnsPageStroke)
            endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_CUSTOM
            setEndIconDrawable(R.drawable.ic_chevron_right)
            setEndIconTintList(android.content.res.ColorStateList.valueOf(MUTED))
            setEndIconOnClickListener { openPicker() }
            setOnClickListener { openPicker() }
        }
        current.background = null
        current.setPadding(0, 0, 0, 0)
        selectorBox.addView(current)
        val selectorRow = selectorBox
        current.setOnClickListener { openPicker() }

        val wowBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }
        wowBox.addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFF5F56.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFF27C93F.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFFBD2E.toInt()) })
            })
            addView(label("\u25B8 " + "WoW NAT64", 11f, primary, TypefaceStyle.MEDIUM).apply { setPadding(dp(10), 0, 0, 0); letterSpacing = 0.06f })
        })
        wowBox.addView(selectorRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) })
        wowBox.addView(currentLine, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        refresh()
        wowBox.isFocusable = true
        wowBox.setOnClickListener { openPicker() }
        return wowBox
    }

    private fun validWowPrefix(spec: String): Boolean {
        if (!spec.endsWith("/96")) return false
        val address = spec.removeSuffix("/96")
        if (address.any { it !in "0123456789abcdefABCDEF:." }) return false
        val bytes = android.system.Os.inet_pton(android.system.OsConstants.AF_INET6, address)?.address ?: return false
        return bytes.size == 16 && (12 until 16).all { bytes[it] == 0.toByte() }
    }

    private fun showWowNat64(presets: Map<String, String>, saved: String, onSaved: (String) -> Unit) {
        fun rippleRow(view: View) {
            val out = android.util.TypedValue()
            view.context.theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            view.setBackgroundResource(out.resourceId)
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(2), dp(20), 0)
        }
        val rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val radios = mutableMapOf<String, android.widget.RadioButton>()
        val customTitle = when (AppLanguage.current()) {
            "fa" -> "NAT64 دلخواه"
            "zh" -> "自定义 NAT64"
            "ru" -> "Свой NAT64"
            else -> "Custom NAT64"
        }
        val choices = presets + ("custom" to customTitle)
        val custom = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            textDirection = View.TEXT_DIRECTION_LTR
            hint = "64:ff9b::/96"
            textSize = 14f
            setTextColor(INK)
            setHintTextColor(MUTED)
            setPadding(dp(10), dp(6), dp(10), dp(6))
            background = roundedBackground(SURFACE_VARIANT, 8, DIVIDER)
            if (saved !in presets) setText(saved)
        }
        var chosen = if (saved in presets) saved else "custom"
        fun paint() {
            radios.forEach { (code, radio) -> radio.isChecked = code == chosen }
            custom.error = null
            custom.isEnabled = chosen == "custom"
            custom.alpha = if (custom.isEnabled) 1f else 0.45f
        }
        for ((code, name) in choices) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                setPadding(dp(2), dp(7), dp(2), dp(7))
            }
            rippleRow(row)
            row.addView(android.widget.RadioButton(this).apply {
                isClickable = false
                isFocusable = false
            }.also { radios[code] = it })
            val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            column.addView(label(name, 14f, INK, TypefaceStyle.REGULAR))
            if (code == "custom") column.addView(custom)
            row.addView(column, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            row.setOnClickListener {
                chosen = code
                paint()
            }
            rows.addView(row)
        }
        val scroll = ScrollView(this).apply { addView(rows) }
        sheet.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(320)))
        paint()
        val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
            .setTitle("WoW NAT64")
            .setView(sheet)
            .setNegativeButton(Strings.t("Cancel"), null)
            .setPositiveButton(Strings.t("OK"), null)
            .create()
        dialog.setOnShowListener {
            dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val spec = if (chosen == "custom") custom.text.toString().trim() else chosen
                if (chosen == "custom" && !validWowPrefix(spec)) {
                    custom.requestFocus()
                    custom.error = when (AppLanguage.current()) {
                        "fa" -> "یک پیشوند معتبر IPv6 با طول ۹۶ بیت وارد کنید."
                        "zh" -> "请输入有效的 IPv6 /96 前缀。"
                        "ru" -> "Введите корректный префикс IPv6 /96."
                        else -> "Enter a valid IPv6 /96 prefix."
                    }
                    return@setOnClickListener
                }
                CoreConfig.setWowNat64(this, spec)
                onSaved(spec)
                dialog.dismiss()
            }
        }
        dialog.show()
        mirrorDialog(dialog)
    }

    private fun openWarpSettingScreen() {
        refreshWarpIdentityCards = null
        warpSettingPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply { setBackgroundColor(warpC(CANVAS.toLong(), 0xFFF1F4F7)); isClickable = true }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(24), dp(16), dp(24), dp(24)) }
        // Header
        content.addView(LinearLayout(this@MainActivity).apply { gravity = Gravity.CENTER_VERTICAL; addView(this@MainActivity.createHeaderBackButton { this@MainActivity.closeWarpSettingScreen() }, LinearLayout.LayoutParams(dp(48), dp(48))); addView(this@MainActivity.label(Strings.t("Warp Setting"), 22f, warpC(INK.toLong(), 0xFF15212A), TypefaceStyle.MEDIUM).apply { setPadding(dp(4), 0, 0, 0) }) })

        // Rail — 4 equal chips like 801, no scroll, text only (no H2/H3)
        val railTransports = listOf(
            "masque" to "MASQUE",
            "wireguard" to "WireGuard",
            "gool" to "WoW",
            "mim" to "MiM",
        )
        val defaultProto = intent?.getStringExtra("warp_proto")?.lowercase()
            ?: preferences().getString("default_protocol", "wireguard")?.lowercase() ?: "wireguard"
        var railSelected: String = when (defaultProto) {
            "masque", "mim" -> if (defaultProto == "mim") "mim" else "masque"
            "gool", "wow" -> "gool"
            "wireguard" -> "wireguard"
            else -> "masque"
        }
        // Map vault card protocol -> hasIdentity (no new files)
        fun vaultProtocolSelected(p: String): String = when (p) {
            "masque" -> "masque"; "mim" -> "mim"; "wireguard" -> "wireguard"; "gool" -> "gool"; else -> "masque"
        }
        fun hasVaultIdentity(p: String): Boolean = IdentityProvisioner.hasIdentity(this, vaultProtocolSelected(p))

        val rail = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, warpC(SURFACE_VARIANT.toLong(), 0xFFF7F3FF), 16, stroke = warpC(DIVIDER.toLong(), 0xFFD8CCF2))
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }
        // Build chips with equal weight so they fit without scrolling
        val chipViews = mutableListOf<TextView>()
        val chipProtos = mutableListOf<String>()
        for ((proto, labelText) in railTransports) {
            val chip = TextView(this).apply {
                text = labelText
                textSize = 11f
                gravity = Gravity.CENTER
                setPadding(dp(4), dp(11), dp(4), dp(11))
                typeface = Typefaces.medium(this@MainActivity)
                isClickable = true
                isFocusable = true
            }
            chipViews.add(chip)
            chipProtos.add(proto)
            rail.addView(chip, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                if (rail.indexOfChild(chip) > 0) marginStart = dp(6)
            })
        }
        content.addView(rail, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10); bottomMargin = dp(14) })
        // 3.4.67: the MASQUE SNI box lives on the two MASQUE rails only. It is
        // declared here, above refreshRail, because a local function may not
        // reference one declared below it — and the rail's repaint is the single
        // place that knows which transport is on screen.
        var masqueSniBox: LinearLayout? = null
        fun refreshRail() {
            for (i in chipViews.indices) {
                val proto = chipProtos[i]
                val chip = chipViews[i]
                val sel = proto == railSelected
                if (sel) {
                    chip.background = roundedBackground(warpC(connectedContainer.toLong(), 0xFFE7E1FF), 12, warpC(connected.toLong(), 0xFF5A43B5))
                    chip.setTextColor(warpC(connected.toLong(), 0xFF5A43B5))
                } else {
                    chip.background = roundedBackground(SURFACE_VARIANT, 12, DIVIDER)
                    chip.setTextColor(MUTED)
                }
            }
            // The row shows on every rail now: the name only reaches the two
            // rails that run this TLS handshake, but hiding it on WoW and
            // WireGuard made a stored setting look like it had vanished.
            // 3.4.68: no rail condition — the row is always there.
            masqueSniBox?.visibility = View.VISIBLE
        }
        refreshRail()

        // ── Box 1: Exit Route (per-transport like existing transportCard, but bound to railSelected)
        fun warpTransportOfRail(p: String): CoreConfig.WarpTransport = when (p) {
            "wireguard" -> CoreConfig.WarpTransport.WIREGUARD
            "gool" -> CoreConfig.WarpTransport.WOW
            else -> CoreConfig.WarpTransport.MASQUE
        }
        fun exitLabelFor(t: CoreConfig.WarpTransport): String = when (t) { CoreConfig.WarpTransport.MASQUE -> "Masque"; CoreConfig.WarpTransport.WIREGUARD -> "WireGuard"; CoreConfig.WarpTransport.WOW -> "WoW" }

        val exitBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, warpC(SURFACE_VARIANT.toLong(), 0xFFFFFFFF), 18, stroke = warpC(DIVIDER.toLong(), 0xFFD5DDE3))
        }
        val exitHeader = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        exitHeader.addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFF5F56.toInt()); setPadding(0, 0, dp(4), 0) })
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFFBD2E.toInt()); setPadding(0, 0, dp(4), 0) })
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFF27C93F.toInt()) })
        })
        exitHeader.addView(label("\u25B8 " + Strings.t("Exit Route"), 11f, primary, TypefaceStyle.MEDIUM).apply { setPadding(dp(10), 0, 0, 0); letterSpacing = 0.06f })
        exitHeader.addView(label(Strings.t("Direct \u00B7 Exit-Node"), 10f, MUTED).apply { gravity = Gravity.END; setPadding(dp(8), 0, 0, 0) }.also { (it.layoutParams as? LinearLayout.LayoutParams)?.let { lp -> lp.weight = 1f } })
        exitBox.addView(exitHeader, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        exitBox.addView(label(Strings.t("Through your V2Ray exit \u2014 per transport, others untouched."), 11.5f, MUTED), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8); bottomMargin = dp(12) })
        val exitToggleRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        lateinit var exitDirectBtn: TextView
        lateinit var exitNodeBtn: TextView
        lateinit var v2rayOverWarpBtn: TextView
        lateinit var warpOverV2rayBtn: TextView
        val chainModesRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; visibility = View.GONE }
        val exitCollapse = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(12), dp(12), dp(12), dp(12)); background = roundedBackground(warpC(SURFACE.toLong(), 0xFFF7F9FB), 14, warpC(DIVIDER.toLong(), 0xFFD5DDE3)); visibility = View.GONE }
        val exitField = settingsField(value = "", hintText = "vless | vmess | trojan | ss | socks | hysteria2 — one link", multiline = true).apply { minLines = 2; maxLines = 4 }
        val exitHint = label(Strings.t("Per transport"), 10f, MUTED)
        var applyBtn: TextView? = null
        var currentExitTransport: CoreConfig.WarpTransport = warpTransportOfRail(railSelected)
        fun refreshExitBox() {
            currentExitTransport = warpTransportOfRail(railSelected)
            val t = currentExitTransport
            val tag = exitLabelFor(t)
            val mode = CoreConfig.warpExitMode(this@MainActivity, t)
            val isCustom = mode == CoreConfig.WARP_EXIT_MODE_CUSTOM
            val chainMode = CoreConfig.warpExitChainMode(this@MainActivity, t)
            val raw = CoreConfig.warpExitCustom(this@MainActivity, t)
            exitField.setText(raw)
            exitField.hint = "vless | vmess | trojan | ss | socks | hysteria2 \u2014 one link"
            if (isCustom) {
                // Same selected-state palette as the Endpoint Scanner chips below
                // (selectedSurface fill + violet border + violet text) — user
                // request: Exit Route selected state must not stay green.
                exitNodeBtn.background = roundedBackground(selectedSurface, 12, palette.violet)
                exitNodeBtn.setTextColor(palette.violet)
                exitDirectBtn.background = roundedBackground(SURFACE, 12, DIVIDER)
                exitDirectBtn.setTextColor(MUTED)
                exitCollapse.visibility = View.VISIBLE
            } else {
                exitDirectBtn.background = roundedBackground(selectedSurface, 12, palette.violet)
                exitDirectBtn.setTextColor(palette.violet)
                exitNodeBtn.background = roundedBackground(SURFACE, 12, DIVIDER)
                exitNodeBtn.setTextColor(MUTED)
                exitCollapse.visibility = View.GONE
            }
            chainModesRow.visibility = if (isCustom) View.VISIBLE else View.GONE
            val selectedChainBg = roundedBackground(warpC(selectedSurface.toLong(), 0xFF241B3C), 12, warpC(palette.violet.toLong(), 0xFFA18DF8))
            val offChainBg = roundedBackground(warpC(SURFACE.toLong(), 0xFF10171D), 12, warpC(DIVIDER.toLong(), 0xFF33404A))
            val reverseBg = roundedBackground(warpC(connectedContainer.toLong(), 0xFF102C30), 12, warpC(connected.toLong(), 0xFF35C5C1))
            v2rayOverWarpBtn.background = if (chainMode == CoreConfig.WARP_EXIT_CHAIN_V2RAY_OVER_WARP) selectedChainBg else offChainBg
            warpOverV2rayBtn.background = if (chainMode == CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY) reverseBg else offChainBg
            v2rayOverWarpBtn.setTextColor(if (chainMode == CoreConfig.WARP_EXIT_CHAIN_V2RAY_OVER_WARP) warpC(palette.violet.toLong(), 0xFFA18DF8) else MUTED)
            warpOverV2rayBtn.setTextColor(if (chainMode == CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY) warpC(connected.toLong(), 0xFF35C5C1) else MUTED)
            exitHint.text = tag + " \u00B7 " + Strings.t(if (isCustom) "Exit-Node" else "Direct")
        }
        exitDirectBtn = TextView(this).apply {
            text = Strings.t("Direct"); textSize = 12f; gravity = Gravity.CENTER; setPadding(dp(8), dp(12), dp(8), dp(12))
            typeface = Typefaces.medium(this@MainActivity)
            isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                val t = warpTransportOfRail(railSelected)
                val (modeKey, _) = CoreConfig.warpKeys(t)
                preferences().edit().putString(modeKey, CoreConfig.WARP_EXIT_MODE_FREEDOM).commit()
                ConnectionLog.record("Warp Setting: " + exitLabelFor(t) + " \u2192 Direct")
                refreshExitBox(); requestFreshScanAfterExitSwitch(exitLabelFor(t) + " Direct")
                toastShort(Strings.t("Warp exit: ") + exitLabelFor(t) + " Direct")
                refreshRail()
            }
        }
        exitNodeBtn = TextView(this).apply {
            text = Strings.t("Exit-Node"); textSize = 12f; gravity = Gravity.CENTER; setPadding(dp(8), dp(12), dp(8), dp(12))
            typeface = Typefaces.medium(this@MainActivity)
            isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                val t = warpTransportOfRail(railSelected)
                val (modeKey, _) = CoreConfig.warpKeys(t)
                val cur = CoreConfig.warpExitCustom(this@MainActivity, t)
                if (cur.isBlank()) {
                    preferences().edit().putString(modeKey, CoreConfig.WARP_EXIT_MODE_CUSTOM).commit()
                    exitCollapse.visibility = View.VISIBLE
                    exitField.requestFocus()
                    refreshExitBox()
                    return@setOnClickListener
                }
                preferences().edit().putString(modeKey, CoreConfig.WARP_EXIT_MODE_CUSTOM).commit()
                refreshExitBox()
            }
        }
        exitToggleRow.addView(exitDirectBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        exitToggleRow.addView(exitNodeBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        exitBox.addView(exitToggleRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        fun chainButton(title: String, description: String, reverse: Boolean): TextView = TextView(this).apply {
            text = Strings.t(title) + "\n" + Strings.t(description)
            textSize = 10f
            setTextColor(MUTED)
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            setPadding(dp(10), dp(10), dp(10), dp(10))
            typeface = Typefaces.medium(this@MainActivity)
            isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                val t = warpTransportOfRail(railSelected)
                preferences().edit().putString(CoreConfig.warpExitChainModeKey(t), if (reverse) CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY else CoreConfig.WARP_EXIT_CHAIN_V2RAY_OVER_WARP).commit()
                ConnectionLog.record("Warp Setting: " + exitLabelFor(t) + " chain → " + if (reverse) "Warp Over V2ray" else "V2ray Over Warp")
                refreshExitBox()
            }
        }
        v2rayOverWarpBtn = chainButton("V2ray Over Warp", "Connection to V2ray through Warp", false)
        warpOverV2rayBtn = chainButton("Warp Over V2ray", "Connection to Warp through V2ray with Cloudflare IP", true)
        chainModesRow.addView(v2rayOverWarpBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(8) })
        chainModesRow.addView(warpOverV2rayBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        exitBox.addView(chainModesRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) })
        val exitRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        exitRow.addView(exitField, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(10) })
        val localApplyBtn = createSettingsButton(Strings.t("Save"), backgroundOverride = primary, textColorOverride = primaryContainer) {
            val raw = exitField.text.toString().trim()
            if (raw.isEmpty()) { exitField.error = Strings.t("Paste a config first"); return@createSettingsButton }
            if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@createSettingsButton }
            val t = warpTransportOfRail(railSelected)
            val (modeKey, customKey) = CoreConfig.warpKeys(t)
            preferences().edit().putString(customKey, raw).putString(modeKey, CoreConfig.WARP_EXIT_MODE_CUSTOM).commit()
            ConnectionLog.record("Warp Setting: " + exitLabelFor(t) + " custom exit saved (" + raw.take(48) + ")")
            toastShort(Strings.t("Warp exit saved \u2014 ") + exitLabelFor(t))
            requestFreshScanAfterExitSwitch(exitLabelFor(t) + " Exit-Node")
            refreshExitBox()
        }
        applyBtn = localApplyBtn
        exitRow.addView(localApplyBtn, LinearLayout.LayoutParams(dp(92), dp(46)))
        exitCollapse.addView(exitRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        val clearLink = label(Strings.t("Clear and go Direct"), 12f, MUTED).apply {
            setPadding(dp(4), dp(10), dp(4), 0); isClickable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                val t = warpTransportOfRail(railSelected)
                val (modeKey, customKey) = CoreConfig.warpKeys(t)
                preferences().edit().remove(customKey).putString(modeKey, CoreConfig.WARP_EXIT_MODE_FREEDOM).commit()
                requestFreshScanAfterExitSwitch(exitLabelFor(t) + " Direct")
                ConnectionLog.record("Warp Setting: " + exitLabelFor(t) + " cleared, back to Direct")
                refreshExitBox()
            }
        }
        exitCollapse.addView(clearLink, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        exitCollapse.addView(exitHint, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        exitBox.addView(exitCollapse, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) })
        content.addView(exitBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(14) })
        refreshExitBox()

        // ── Box 1b: Endpoint Scanner — Warp Setting only (isolated, reversible)
        // A standalone selector that decides which CIDRs the engine samples.
        // Normal = engine defaults + Scan Mode's IP Version (v4/v6/both).
        // Ptech-ipv4 = full Ptech pool (7 v4 /24s + 2 v6 /48s), like pre-split
        //             Ptech (alpha22, no AETHER_IP override).
        // Ptech-ipv6 = 2 v6 /48s only (4 WG ports) + forced AETHER_IP=v6,
        //             but Masque/MiM stay v4 (Ptech-ipv6 acts as Ptech-ipv4).
        // No protocol logic, no SHARD/WoW code, no VPN flow — just the
        // candidate addresses fed to the UDP-verify. Revert: set pref back to
        // "normal" and the engine falls through to its own prefixes.
        val scannerBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }
        scannerBox.addView(LinearLayout(this@MainActivity).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFFBD2E.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFF27C93F.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFF5F56.toInt()) })
            })
            addView(label("\u25B8 " + Strings.t("Endpoint Scanner"), 11f, primary, TypefaceStyle.MEDIUM).apply { setPadding(dp(10), 0, 0, 0); letterSpacing = 0.06f })
        })
        scannerBox.addView(label(Strings.t("Normal uses engine CIDRs + Scan Mode IP version (v4/v6/both). Ptech-ipv4 scans the full Ptech pool (7 v4 /24s + 2 v6 /48s) like pre-split Ptech. Ptech-ipv6 scans only 2 v6 /48s (WireGuard/WoW only — Masque stays v4)."), 11.5f, MUTED), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8); bottomMargin = dp(12) })
        var scannerMode = CoreConfig.warpScannerMode(this@MainActivity)
        lateinit var scannerNormalBtn: TextView
        lateinit var scannerPtechV4Btn: TextView
        lateinit var scannerPtechV6Btn: TextView
        fun refreshScannerRow() {
            val selBg = roundedBackground(selectedSurface, 12, palette.violet)
            val offBg = roundedBackground(SURFACE, 12, DIVIDER)
            scannerNormalBtn.background = if (scannerMode == CoreConfig.WARP_SCANNER_MODE_NORMAL) selBg else offBg
            scannerPtechV4Btn.background = if (scannerMode == CoreConfig.WARP_SCANNER_MODE_PTECH_V4) selBg else offBg
            scannerPtechV6Btn.background = if (scannerMode == CoreConfig.WARP_SCANNER_MODE_PTECH_V6) selBg else offBg
            scannerNormalBtn.setTextColor(if (scannerMode == CoreConfig.WARP_SCANNER_MODE_NORMAL) palette.violet else MUTED)
            scannerPtechV4Btn.setTextColor(if (scannerMode == CoreConfig.WARP_SCANNER_MODE_PTECH_V4) palette.violet else MUTED)
            scannerPtechV6Btn.setTextColor(if (scannerMode == CoreConfig.WARP_SCANNER_MODE_PTECH_V6) palette.violet else MUTED)
        }
        scannerNormalBtn = TextView(this).apply {
            text = Strings.t("Normal"); textSize = 10.5f; gravity = Gravity.CENTER; setPadding(dp(6), dp(12), dp(6), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                scannerMode = CoreConfig.WARP_SCANNER_MODE_NORMAL
                preferences().edit().putString(CoreConfig.WARP_SCANNER_MODE_PREF, CoreConfig.WARP_SCANNER_MODE_NORMAL).commit()
                ConnectionLog.record("Warp Setting: scanner → Normal (engine CIDRs)")
                refreshScannerRow(); toastShort(Strings.t("Scanner: Normal"))
            }
        }
        scannerPtechV4Btn = TextView(this).apply {
            text = Strings.t("Ptech-ipv4"); textSize = 10.5f; gravity = Gravity.CENTER; setPadding(dp(6), dp(12), dp(6), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                scannerMode = CoreConfig.WARP_SCANNER_MODE_PTECH_V4
                preferences().edit().putString(CoreConfig.WARP_SCANNER_MODE_PREF, CoreConfig.WARP_SCANNER_MODE_PTECH_V4).commit()
                ConnectionLog.record("Warp Setting: scanner → Ptech-ipv4 (7 v4 /24s + 2 v6 /48s, 4 ports)")
                refreshScannerRow(); toastShort(Strings.t("Scanner: Ptech-ipv4"))
            }
        }
        scannerPtechV6Btn = TextView(this).apply {
            text = Strings.t("Ptech-ipv6"); textSize = 10.5f; gravity = Gravity.CENTER; setPadding(dp(6), dp(12), dp(6), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener {
                if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@setOnClickListener }
                scannerMode = CoreConfig.WARP_SCANNER_MODE_PTECH_V6
                preferences().edit().putString(CoreConfig.WARP_SCANNER_MODE_PREF, CoreConfig.WARP_SCANNER_MODE_PTECH_V6).commit()
                ConnectionLog.record("Warp Setting: scanner → Ptech-ipv6 (2 v6 /48s, 4 ports — Masque stays v4)")
                refreshScannerRow(); toastShort(Strings.t("Scanner: Ptech-ipv6"))
            }
        }
        val scannerRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        scannerRow.addView(scannerNormalBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        scannerRow.addView(scannerPtechV4Btn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        scannerRow.addView(scannerPtechV6Btn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        scannerBox.addView(scannerRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(10) })
        scannerBox.addView(label(Strings.t("Revert: switch back to Normal — no CIDR override is sent, the engine scans its own prefixes + Scan Mode IP version."), 10f, MUTED))
        content.addView(scannerBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(14) })
        refreshScannerRow()

        // ── Box 1c: MASQUE SNI — Warp Setting only (3.4.67)
        // Which TLS name the MASQUE ClientHello carries. The engine reads it from
        // AETHER_MASQUE_SNI on every connect (CoreConfig.env), so picking here IS
        // the mechanism: no engine change, no restart, no extra transport.
        //
        // MASQUE SNI — one compact row, and one sheet for the whole list.
        //
        // 3.4.68: thirty names never fit as wrapping pills, so the box is now a
        // single row shaped like the DNS Query Size row — a non-focusable field
        // showing the live name, a chevron, the whole row opening the sheet —
        // and the list lives in the same kind of sheet Query Size opens: radio
        // rows, the stored name already ticked, and nothing written until OK.
        // Cancel is only a close, and an invalid Custom keeps the sheet open and
        // says why instead of saving something else.
        //
        // The row shows on every rail. The name only reaches the MASQUE carries
        // (masque, mim, gool-over-MASQUE) and WireGuard/WoW ignore it — hiding
        // the row on those rails made the setting look like it had vanished.
        var masqueSniSelected = CoreConfig.masqueSni(this@MainActivity)
        fun masqueSniLabel(name: String): String =
            if (name == CoreConfig.MASQUE_SNI_AUTO) Strings.t("Auto") else name
        var masqueSniTesting = false
        val masqueSniField = settingsField(value = masqueSniLabel(masqueSniSelected), hintText = "example.com").apply {
            isFocusable = false
            isFocusableInTouchMode = false
            isCursorVisible = false
            isLongClickable = false
        }
        val masqueSniCurrentLine = label("", 11.5f, MUTED)
        fun paintMasqueSniRow() {
            val masqueSniSelectedLabel = masqueSniLabel(masqueSniSelected)
            masqueSniField.setText(masqueSniSelectedLabel)
            masqueSniCurrentLine.text = Strings.t("Current") + ": " + masqueSniSelectedLabel
        }
        fun storeMasqueSni(name: String) {
            preferences().edit().putString(CoreConfig.MASQUE_SNI_PREF, name).commit()
            // A name picked here is printed in the log from now on, so register it
            // before the line that announces the pick.
            LogRedactor.rememberName(name)
            masqueSniSelected = name
            ConnectionLog.record("Warp Setting: MASQUE SNI \u2192 $name")
            paintMasqueSniRow()
        }
        /** The platform's own ripple, so a tappable row looks tappable. */
        fun rippleRow(view: View) {
            val out = android.util.TypedValue()
            view.context.theme.resolveAttribute(android.R.attr.selectableItemBackground, out, true)
            view.setBackgroundResource(out.resourceId)
        }
        /**
         * The picker sheet: Auto first, then the preset radio rows, then
         * Custom at the bottom of the same list.
         *
         * Same shape as [querySizePicker] on the SlipNet page, for the same
         * reason: one sheet, the stored value ticked on open, and a write only
         * on OK — so Cancel cannot change anything and a bad Custom value has
         * somewhere to explain itself.
         */
        fun showMasqueSniSheet() {
            val presets = listOf(CoreConfig.MASQUE_SNI_AUTO) + CoreConfig.MASQUE_SNI_PRESETS
            val customIndex = presets.size
            val radios = ArrayList<android.widget.RadioButton>()
            // A stored name that is not on the list opens as Custom, carrying
            // the value, exactly the way an off-preset query size does.
            var chosen = presets.indexOf(masqueSniSelected).let { if (it < 0) customIndex else it }

            val sheet = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(20), dp(2), dp(20), 0)
            }
            sheet.addView(label(
                Strings.t("The TLS name MASQUE sends in its ClientHello. Filtering blocks some of them — test one before you connect."),
                12f, MUTED, TypefaceStyle.REGULAR,
            ).apply { setPadding(0, 0, 0, dp(6)) })

            val customEdit = EditText(this).apply {
                inputType = InputType.TYPE_CLASS_TEXT
                setSingleLine(true)
                textSize = 14f
                setTextColor(INK)
                hint = "example.com"
                setHintTextColor(MUTED)
                setPadding(dp(10), dp(6), dp(10), dp(6))
                background = roundedBackground(SURFACE_VARIANT, 8, DIVIDER)
                if (chosen == customIndex) setText(masqueSniSelected)
            }
            val customError = label("", 12f, 0xFFFF5F56.toInt(), TypefaceStyle.REGULAR).apply {
                visibility = View.GONE
                setPadding(0, dp(2), 0, 0)
            }
            fun paint() {
                radios.forEachIndexed { i, radio -> radio.isChecked = i == chosen }
                // Only the Custom row unlocks its field.
                customEdit.isEnabled = chosen == customIndex
                customEdit.alpha = if (customEdit.isEnabled) 1f else 0.45f
            }

            val sniRows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            fun addRow(index: Int, name: String, control: View?, withTest: Boolean) {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    setPadding(dp(2), dp(7), dp(2), dp(7))
                }
                rippleRow(row)
                row.addView(android.widget.RadioButton(this).apply {
                    isClickable = false
                    isFocusable = false
                }.also { radios.add(it) })
                val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                column.addView(label(masqueSniLabel(name), 14f, INK, TypefaceStyle.REGULAR))
                if (control != null) column.addView(control)
                row.addView(column, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                if (withTest) {
                    // The verdict belongs to the row it was taken on: it stays
                    // until that name's next test, and a test on another name
                    // never clears it.
                    val verdict = label("", 11f, MUTED).apply { gravity = Gravity.CENTER }
                    row.addView(verdict, LinearLayout.LayoutParams(dp(16), ViewGroup.LayoutParams.WRAP_CONTENT))
                    // 3.4.70: "no gateway" is a state of its own and says nothing
                    // about this name, so it must never look like a block. The row
                    // says why, in words, under the name.
                    val gatewayNote = label(
                        Strings.t("Gateway did not answer"), 11f, MUTED, TypefaceStyle.REGULAR,
                    ).apply { visibility = View.GONE }
                    column.addView(gatewayNote)
                    row.addView(label(Strings.t("Test"), 9.5f, MUTED, TypefaceStyle.MEDIUM).apply {
                        setPadding(dp(7), dp(3), dp(7), dp(3))
                        background = roundedBackground(SURFACE_VARIANT, 9, DIVIDER)
                        isClickable = true
                        isFocusable = true
                        setOnClickListener {
                            // A check is allowed while connected: the app is kept
                            // out of its own TUN in all three split-tunnel modes
                            // (applySplitTunneling), so even a full masque-h2
                            // check leaves over the carrier's own link and
                            // measures the filter, not the tunnel. The engine
                            // takes the name inside the job, so the running
                            // session keeps its own and is never restarted.
                            if (masqueSniTesting) return@setOnClickListener
                            masqueSniTesting = true
                            verdict.setTextColor(MUTED)
                            verdict.text = "\u2026"
                            gatewayNote.visibility = View.GONE
                            Thread {
                                // The same WARP identity the service hands the
                                // engine as AETHER_CONFIG (CoreConfig.env): the
                                // core derives aether-masque.toml from it.
                                //
                                // 3.4.70: the whole ring, not the last gateway —
                                // see MasqueSniProbe. Worst case is the candidate
                                // plus the control over the ring, so this stays on
                                // a worker thread and the sheet never waits.
                                val report = MasqueSniProbe.check(
                                    filesDir,
                                    name,
                                    File(filesDir, "aether.toml"),
                                )
                                val words = when (report.verdict) {
                                    MasqueSniProbe.Verdict.HEALTHY -> "healthy"
                                    MasqueSniProbe.Verdict.BLOCKED -> "blocked"
                                    MasqueSniProbe.Verdict.NO_GATEWAY -> "no gateway"
                                }
                                ConnectionLog.record(
                                    "MASQUE SNI: $name " + words +
                                        " (${report.millis} ms) — " + MasqueSniProbe.detail(report)
                                )
                                runOnUiThread {
                                    masqueSniTesting = false
                                    when (report.verdict) {
                                        MasqueSniProbe.Verdict.HEALTHY -> {
                                            verdict.text = "\u2713"
                                            verdict.setTextColor(connected)
                                        }
                                        MasqueSniProbe.Verdict.BLOCKED -> {
                                            verdict.text = "\u2717"
                                            verdict.setTextColor(0xFFFF5F56.toInt())
                                        }
                                        MasqueSniProbe.Verdict.NO_GATEWAY -> {
                                            // Not red: nothing was learned about
                                            // this name, only that the ring is gone.
                                            verdict.text = "?"
                                            verdict.setTextColor(MUTED)
                                            gatewayNote.visibility = View.VISIBLE
                                        }
                                    }
                                }
                            }.start()
                        }
                    }, LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                    ).apply { marginStart = dp(6) })
                }
                row.setOnClickListener {
                    chosen = index
                    customError.visibility = View.GONE
                    paint()
                }
                sniRows.addView(row)
            }
            // 3.4.86: no Test button, verdict and gateway note on any preset row.
            // The probe is not removed — only the way in from this dialog, so the
            // rows are now name + radio exactly like the Custom row below.
            presets.forEachIndexed { i, preset -> addRow(i, preset, null, false) }
            addRow(customIndex, Strings.t("Custom SNI"), customEdit, false)
            // The list scrolls; the sheet is not full screen, so all thirty names
            // are reachable without hiding the buttons under a finger.
            val sniScroll = ScrollView(this).apply { addView(sniRows) }
            sheet.addView(sniScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(320)))
            sheet.addView(customError)
            paint()

            val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(Strings.t("MASQUE SNI"))
                .setView(sheet)
                .setNegativeButton(Strings.t("Cancel"), null)
                .setPositiveButton(Strings.t("OK"), null)
                .create()
            dialog.setOnShowListener {
                // Installed after show(), so this replaces the dismiss-first
                // listener: that is what lets an invalid Custom keep the sheet
                // open and explain itself.
                dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                    val picked = if (chosen == customIndex) {
                        CoreConfig.masqueSniOf(customEdit.text?.toString().orEmpty()).also {
                            if (it == null) {
                                customError.text = Strings.t("Invalid domain name")
                                customError.visibility = View.VISIBLE
                            }
                        }
                    } else presets[chosen]
                    if (picked != null) {
                        storeMasqueSni(picked)
                        dialog.dismiss()
                    }
                }
                dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setOnClickListener {
                    // Nothing was written before OK, so Cancel is only a close.
                    dialog.dismiss()
                }
            }
            dialog.show()
            // Plain views do not inherit the activity's direction: on a phone
            // whose system locale is not Persian this sheet opened LTR.
            mirrorDialog(dialog)
        }

        // 3.5.32: same shape as the DNS section's dropdowns — the outline box owns
        // the chevron (inside, at its end) and the whole box opens the sheet.
        val masqueSniBoxed = com.google.android.material.textfield.TextInputLayout(this).apply {
            isHintEnabled = false
            boxBackgroundMode = com.google.android.material.textfield.TextInputLayout.BOX_BACKGROUND_OUTLINE
            setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())
            boxStrokeColor = dnsBoxStroke(dnsPageStroke)
            endIconMode = com.google.android.material.textfield.TextInputLayout.END_ICON_CUSTOM
            setEndIconDrawable(R.drawable.ic_chevron_right)
            setEndIconTintList(android.content.res.ColorStateList.valueOf(MUTED))
            setEndIconOnClickListener { showMasqueSniSheet() }
            setOnClickListener { showMasqueSniSheet() }
        }
        masqueSniField.background = null
        masqueSniField.setPadding(0, 0, 0, 0)
        masqueSniBoxed.addView(masqueSniField)
        val masqueSniRow = masqueSniBoxed
        masqueSniField.setOnClickListener { showMasqueSniSheet() }

        val sniBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }
        sniBox.addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFF5F56.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFF27C93F.toInt()); setPadding(0, 0, dp(4), 0) })
                addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFFBD2E.toInt()) })
            })
            addView(label("\u25B8 " + Strings.t("MASQUE SNI"), 11f, primary, TypefaceStyle.MEDIUM).apply { setPadding(dp(10), 0, 0, 0); letterSpacing = 0.06f })
        })
        sniBox.addView(masqueSniRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) })
        sniBox.addView(masqueSniCurrentLine, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        paintMasqueSniRow()

        // ── TLS fingerprint, IP version and h3 opener: the same dropdown the DNS
        // section uses (a non-focusable field in a weight-1 cell, a chevron in a
        // 40×46 cell, the whole row opening a picker sheet with OK/Cancel) and the
        // same rule — nothing is written until OK. Each captions itself and shows
        // its stored value in the field.
        /** The picker every DNS-section dropdown opens: radio rows in a scroll
         *  view, the stored value ticked, and the write on OK only. */
        fun pickOneOf(
            title: String,
            note: String,
            values: List<String>,
            current: String,
            labelOf: (String) -> String,
            describe: (String) -> String,
            onOk: (String) -> Unit,
        ) {
            var chosen = values.indexOf(current).let { if (it < 0) 0 else it }
            val radios = ArrayList<android.widget.RadioButton>()
            val rows = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            fun paint() { radios.forEachIndexed { i, radio -> radio.isChecked = i == chosen } }
            values.forEachIndexed { index, value ->
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    isClickable = true
                    isFocusable = true
                    setPadding(dp(2), dp(7), dp(2), dp(7))
                }
                rippleRow(row)
                row.addView(android.widget.RadioButton(this).apply {
                    isClickable = false
                    isFocusable = false
                }.also { radios.add(it) })
                val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
                column.addView(label(labelOf(value), 14f, INK, TypefaceStyle.REGULAR))
                val detail = describe(value)
                if (detail.isNotBlank()) column.addView(label(detail, 11.5f, MUTED).apply { setPadding(0, dp(2), 0, 0) })
                row.addView(column, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
                row.setOnClickListener {
                    chosen = index
                    paint()
                }
                rows.addView(row)
            }
            paint()
            val sheet = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(20), dp(2), dp(20), 0)
            }
            if (note.isNotBlank()) {
                sheet.addView(label(note, 12f, MUTED, TypefaceStyle.REGULAR).apply {
                    setPadding(0, 0, 0, dp(6))
                })
            }
            sheet.addView(ScrollView(this).apply { addView(rows) }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(320),
            ))
            val dialog = com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(Strings.t(title))
                .setView(sheet)
                .setNegativeButton(Strings.t("Cancel"), null)
                .setPositiveButton(Strings.t("OK"), null)
                .create()
            dialog.setOnShowListener {
                dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                    onOk(values[chosen])
                    dialog.dismiss()
                }
                // Nothing was written before OK, so Cancel is only a close.
                dialog.getButton(android.app.AlertDialog.BUTTON_NEGATIVE).setOnClickListener {
                    dialog.dismiss()
                }
            }
            dialog.show()
            mirrorDialog(dialog)
        }

        // The labels and notes are the enum's own, so this row and the settings
        // row that has always edited this preference read the same words from the
        // same place — one setting, one table.
        fun fingerprintLabel(value: String): String =
            TlsCurvePreset.entries.firstOrNull { it.coreName == value }?.label ?: value
        fun fingerprintNote(value: String): String =
            TlsCurvePreset.entries.firstOrNull { it.coreName == value }?.description
                ?: Strings.t("A custom group list, passed as groups only")

        // ==== the three Warp Setting menus ARE the DNS section's dropdowns ====
        //
        // The field report: on these three rows the caption sat above the box and
        // the chevron sat in a cell of its own OUTSIDE it, while the DNS section's
        // dropdowns keep the chevron INSIDE the outline at its end. These rows are
        // now built by the same two pieces that section uses — its caption
        // (12sp, its lifted muted colour) over `masterDnsDropdown`, the one
        // control here that puts the chevron inside the box and opens its menu on
        // the field itself, with no separate OK sheet. The DNS section itself is
        // untouched: only its pattern is used.
        //
        // The one addition is the line under the box: the section's own hint
        // caption (the shape `number()` uses) carrying the description of the
        // value that is selected right now, so choosing a shape still says what
        // it does without a second picker surface.
        val warpCaptionColor = Sculpt.lighten(MUTED, 0.22f)
        fun warpChoice(
            title: String,
            labels: List<String>,
            selected: Int,
            noteOf: (Int) -> String,
            onPick: (Int) -> Unit,
        ): LinearLayout {
            var noteView: TextView? = null
            val row = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(12), 0, 0)
                addView(label(title, 12f, warpCaptionColor, TypefaceStyle.REGULAR))
            }
            val box = masterDnsDropdown(labels, selected) { pos ->
                onPick(pos)
                noteView?.text = noteOf(pos)
            }
            row.addView(
                box,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(4) },
            )
            val hint = label(noteOf(selected), 12f, warpCaptionColor, TypefaceStyle.REGULAR)
                .apply { setPadding(0, dp(2), 0, 0) }
            noteView = hint
            row.addView(hint)
            return row
        }
        var fingerprintStored = preferences().getString(
            TlsFingerprint.PREF, TlsFingerprint.DEFAULT,
        )?.trim().orEmpty().ifEmpty { TlsFingerprint.DEFAULT }
        val fpValues = if (fingerprintStored in TlsFingerprint.MODES) {
            TlsFingerprint.MODES
        } else {
            // A custom group list an older build stored stays on the list and
            // stays selected: it is the user's value, not ours to drop.
            TlsFingerprint.MODES + fingerprintStored
        }
        val fpLabels = fpValues.map { fingerprintLabel(it) }
        sniBox.addView(
            warpChoice(
                "TLS fingerprint",
                fpLabels,
                fpValues.indexOf(fingerprintStored).coerceAtLeast(0),
                noteOf = { pos -> fingerprintNote(fpValues.getOrElse(pos) { fingerprintStored }) },
            ) { pos ->
                val picked = fpValues.getOrElse(pos) { fingerprintStored }
                val before = fingerprintStored
                preferences().edit().putString(TlsFingerprint.PREF, picked).commit()
                fingerprintStored = picked
                ConnectionLog.record("Warp Setting: TLS fingerprint \u2192 $picked")
                if (before != picked) {
                    // A name proved under one handshake is not proof under another
                    // (the user's rule): drop the saved name so the next connect
                    // tests names again instead of trusting it.
                    val cache = java.io.File(
                        noBackupFilesDir, "sni-" + Profiles.active(this@MainActivity),
                    )
                    if (cache.exists() && cache.delete()) {
                        ConnectionLog.record("Warp Setting: saved name cleared for the new fingerprint")
                    }
                }
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        // 3.5.33: one spelling for every option — first letter capital, full name.
        fun ipLabel(value: String): String = when (value) {
            "v6" -> "Ipv6"
            "both" -> "Both"
            else -> "Ipv4"
        }
        var ipStored = CoreConfig.warpIpVersion(this)
        // Untouched row: the field shows what THIS rail sends today, so the first
        // look is the truth and picking that same value changes nothing.
        fun ipShown(): String = ipStored.ifEmpty {
            CoreConfig.ipScanFor(this@MainActivity, railSelected == "masque" || railSelected == "mim")
        }
        val ipValues = listOf("v4", "v6", "both")
        sniBox.addView(
            warpChoice(
                "IP version",
                ipValues.map { ipLabel(it) },
                ipValues.indexOf(ipShown()).coerceAtLeast(0),
                noteOf = { pos ->
                    when (ipValues.getOrElse(pos) { "v4" }) {
                        "v4" -> Strings.t("IPv4 endpoints only")
                        "v6" -> Strings.t("IPv6 endpoints only")
                        else -> Strings.t("IPv4 and IPv6 endpoints")
                    }
                },
            ) { pos ->
                val picked = ipValues.getOrElse(pos) { "v4" }
                preferences().edit().putString(CoreConfig.WARP_IP_VERSION_PREF, picked).commit()
                ipStored = picked
                // The engine variable is named here so the app log and the
                // engine's own scan line can be read against each other.
                ConnectionLog.record("Warp Setting: IP version \u2192 $picked (AETHER_IP=$picked)")
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        fun openerLabel(value: String): String = when (value) {
            "stun" -> Strings.t("STUN")
            "quic-v2" -> Strings.t("QUIC v2")
            "off" -> Strings.t("Off")
            else -> Strings.t("Auto")
        }
        var openerStored = preferences().getString(CoreConfig.WARP_OPENER_PREF, "")
            ?.trim()?.lowercase().orEmpty()
        val openerValues = listOf("auto", "stun", "quic-v2", "off")
        sniBox.addView(
            warpChoice(
                "Opener (h3)",
                openerValues.map { openerLabel(it) },
                openerValues.indexOf(openerStored.ifEmpty { "auto" }).coerceAtLeast(0),
                noteOf = { pos ->
                    when (openerValues.getOrElse(pos) { "auto" }) {
                        "auto" -> Strings.t("The engine's own choice")
                        "stun" -> Strings.t("A STUN connectivity check first")
                        "quic-v2" -> Strings.t("A QUIC v2 packet first")
                        else -> Strings.t("Nothing first")
                    }
                },
            ) { pos ->
                val picked = openerValues.getOrElse(pos) { "auto" }
                preferences().edit().putString(CoreConfig.WARP_OPENER_PREF, picked).commit()
                openerStored = picked
                ConnectionLog.record("Warp Setting: h3 opener \u2192 $picked (AETHER_OPENER=$picked)")
            },
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )

        content.addView(sniBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(14) })
        masqueSniBox = sniBox
        sniBox.visibility = View.VISIBLE
        content.addView(wowNat64Box(), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(14) })


        // ── Box 2: Identity Vault — 2x2 grid + method row + START + terminal
        val vaultBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }
        val vaultHeader = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        vaultHeader.addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFF27C93F.toInt()); setPadding(0, 0, dp(4), 0) })
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFF5F56.toInt()); setPadding(0, 0, dp(4), 0) })
            addView(TextView(this@MainActivity).apply { text = "\u25CF"; textSize = 7f; setTextColor(0xFFFFBD2E.toInt()) })
        })
        vaultHeader.addView(label("\u25B8 " + Strings.t("Identity Vault"), 11f, connected, TypefaceStyle.MEDIUM).apply { setPadding(dp(10), 0, 0, 0); letterSpacing = 0.06f })
        vaultHeader.addView(label("Relay  \u00B7  ECH  \u00B7  SHARD", 10f, MUTED).apply { gravity = Gravity.END; setPadding(dp(6), 0, 0, 0) }.also { (it.layoutParams as? LinearLayout.LayoutParams)?.let { lp -> lp.weight = 1f } })
        vaultBox.addView(vaultHeader, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        vaultBox.addView(label(Strings.t("Pick method, pick strategy, then Start. Green means identity stored (persists per method)."), 11.5f, MUTED), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8); bottomMargin = dp(12) })

        // Vault selection mirrors railSelected (bidirectional sync)
        var vaultSelected: String = railSelected
        var vaultMethod: String = "relay" // relay | ech | shard | plain
        val vaultProtos = listOf("masque" to "MASQUE", "mim" to "MiM", "wireguard" to "WireGuard", "gool" to "WoW")
        val vaultCards = mutableListOf<LinearLayout>()
        val vaultCardProtos = mutableListOf<String>()
        val vaultGrid = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        var rowLinear: LinearLayout? = null
        for ((idx, pair) in vaultProtos.withIndex()) {
            if (idx % 2 == 0) {
                rowLinear = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                vaultGrid.addView(rowLinear, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { if (idx > 0) topMargin = dp(10) })
            }
            val (proto, name) = pair
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(16), dp(12), dp(12))
                isClickable = true; isFocusable = true
            }
            val icon = TextView(this).apply {
                text = if (hasVaultIdentity(proto)) "\u2713" else when (proto) { "masque" -> "\u2B22"; "mim" -> "\u2B23"; else -> "\u2B21" }
                textSize = 14f; gravity = Gravity.CENTER
                setPadding(dp(2), dp(6), dp(2), dp(6))
            }
            val title = label(name, 12f, INK, TypefaceStyle.MEDIUM).apply { gravity = Gravity.CENTER }
            val sub = label(if (hasVaultIdentity(proto)) Strings.t("Key received") else Strings.t("Get key"), 10.5f, MUTED).apply { gravity = Gravity.CENTER; setPadding(0, dp(3), 0, 0) }
            card.addView(icon, LinearLayout.LayoutParams(dp(40), dp(40)).apply { bottomMargin = dp(6) })
            card.addView(title, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            card.addView(sub, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            vaultCards.add(card); vaultCardProtos.add(proto)
            rowLinear!!.addView(card, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { if (idx % 2 == 1) marginStart = dp(10) })
        }
        fun refreshVaultCards() {
            for (i in vaultCards.indices) {
                val proto = vaultCardProtos[i]
                val card = vaultCards[i]
                val isOk = hasVaultIdentity(proto)
                val isSel = !isOk && proto == vaultSelected
                (card.getChildAt(0) as? TextView)?.text =
                    if (isOk) "\u2713" else when (proto) { "masque" -> "\u2B22"; "mim" -> "\u2B23"; else -> "\u2B21" }
                when {
                    isOk -> {
                        card.background = roundedBackground(connectedContainer, 14, connected)
                        (card.getChildAt(0) as? TextView)?.let { it.background = roundedBackground(connected, 10, connected); it.setTextColor(0xFF08261C.toInt()) }
                        (card.getChildAt(2) as? TextView)?.let { it.setTextColor(connected); it.text = Strings.t("Key received") }
                    }
                    isSel -> {
                        card.background = roundedBackground(selectedSurface, 14, palette.violet)
                        (card.getChildAt(0) as? TextView)?.let { it.background = roundedBackground(palette.violet, 10, palette.violet); it.setTextColor(0xFFE6E0FF.toInt()) }
                        (card.getChildAt(2) as? TextView)?.let { it.setTextColor(MUTED); it.text = Strings.t("Get key") }
                    }
                    else -> {
                        card.background = roundedBackground(SURFACE, 14, DIVIDER)
                        (card.getChildAt(0) as? TextView)?.let { it.background = roundedBackground(SURFACE_VARIANT, 10, DIVIDER); it.setTextColor(MUTED) }
                        (card.getChildAt(2) as? TextView)?.let { it.setTextColor(MUTED); it.text = Strings.t("Get key") }
                    }
                }
            }
        }
        fun syncSelect(proto: String) {
            vaultSelected = proto
            railSelected = proto
            refreshRail(); refreshVaultCards(); refreshExitBox()
        }
        // Rail ↔ vault bidirectional
        for (i in chipViews.indices) {
            val p = chipProtos[i]
            chipViews[i].setOnClickListener { syncSelect(p) }
        }
        for (i in vaultCards.indices) {
            val p = vaultCardProtos[i]
            vaultCards[i].setOnClickListener { syncSelect(p) }
        }
        refreshWarpIdentityCards = ::refreshVaultCards
        refreshVaultCards()
        vaultBox.addView(vaultGrid, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(12) })

        val methodRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        lateinit var relayBtn: TextView
        lateinit var echBtn: TextView
        lateinit var shardBtn: TextView
        lateinit var plainBtn: TextView
        fun refreshMethodRow() {
            val selBg = roundedBackground(selectedSurface, 12, palette.violet)
            val offBg = roundedBackground(SURFACE, 12, DIVIDER)
            relayBtn.background = if (vaultMethod == "relay") selBg else offBg
            echBtn.background = if (vaultMethod == "ech") selBg else offBg
            shardBtn.background = if (vaultMethod == "shard") selBg else offBg
            plainBtn.background = if (vaultMethod == "plain") selBg else offBg
            relayBtn.setTextColor(if (vaultMethod == "relay") palette.violet else MUTED)
            echBtn.setTextColor(if (vaultMethod == "ech") palette.violet else MUTED)
            shardBtn.setTextColor(if (vaultMethod == "shard") palette.violet else MUTED)
            plainBtn.setTextColor(if (vaultMethod == "plain") palette.violet else MUTED)
        }
        relayBtn = TextView(this).apply {
            text = "Relay"; textSize = 11f; gravity = Gravity.CENTER; setPadding(dp(6), dp(12), dp(6), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener { vaultMethod = "relay"; refreshMethodRow() }
        }
        echBtn = TextView(this).apply {
            text = Strings.t("Quantum ECH"); textSize = 11f; gravity = Gravity.CENTER; setPadding(dp(8), dp(12), dp(8), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener { vaultMethod = "ech"; refreshMethodRow() }
        }
        shardBtn = TextView(this).apply {
            text = Strings.t("SHARD"); textSize = 11f; gravity = Gravity.CENTER; setPadding(dp(8), dp(12), dp(8), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener { vaultMethod = "shard"; refreshMethodRow() }
        }
        plainBtn = TextView(this).apply {
            text = Strings.t("Native Link"); textSize = 11f; gravity = Gravity.CENTER; setPadding(dp(8), dp(12), dp(8), dp(12))
            typeface = Typefaces.medium(this@MainActivity); isClickable = true; isFocusable = true
            setOnClickListener { vaultMethod = "plain"; refreshMethodRow() }
        }
        methodRow.addView(relayBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        methodRow.addView(echBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        methodRow.addView(shardBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = dp(6) })
        methodRow.addView(plainBtn, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        vaultBox.addView(methodRow, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(12) })
        refreshMethodRow()

        val term = TextView(this).apply {
            textSize = 10.5f; setTextColor(MUTED); typeface = Typeface.MONOSPACE
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = roundedBackground(SURFACE, 10, DIVIDER)
            visibility = View.GONE
        }
        lateinit var startBtn: TextView
        // One in-flight provision op. The second tap means CANCEL — flip the
        // fetcher's generation so the running fetch unwinds through its normal
        // (timeout-equal) cleanup: engine kill + previous identity restore.
        var provisioning = false
        val relayCancelled = java.util.concurrent.atomic.AtomicBoolean(false)
        var chosenCancelMethod = "relay"
        startBtn = createSettingsButton(Strings.t("START \u2014 GET IDENTITY"), backgroundOverride = primary, textColorOverride = primaryContainer) {
            if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return@createSettingsButton }
            if (provisioning) {
                if (chosenCancelMethod == "relay") relayCancelled.set(true) else WarpIdentityFetcher.cancel()
                term.text = Strings.t("Cancel requested — wait a few seconds\u2026")
                toastShort(Strings.t("Cancelling\u2026"))
                // Keep the button disabled here: the worker's completion path
                // is the only one that re-arms START — no second in-flight.
                return@createSettingsButton
            }
            val proto = vaultProtocolSelected(vaultSelected)
            val chosenMethod = vaultMethod
            chosenCancelMethod = chosenMethod
            relayCancelled.set(false)
            val methodName = when (chosenMethod) { "relay" -> "Relay"; "plain" -> Strings.t("Native Link"); "shard" -> Strings.t("SHARD"); else -> Strings.t("Quantum ECH") }
            if (hasVaultIdentity(proto)) {
                toastShort(proto + " \u2713 " + Strings.t("Key received"))
                term.text = proto + " \u2014 " + Strings.t("Key received") + " (" + methodName + ")"
                term.visibility = View.VISIBLE
                refreshVaultCards(); return@createSettingsButton
            }
            provisioning = true
            startBtn.isEnabled = true
            startBtn.text = Strings.t("PROVISIONING \u2014 TAP TO CANCEL")
            term.text = proto + " \u2014 " + methodName + " \u2014 connecting\u2026"
            term.visibility = View.VISIBLE
            val ctx = this@MainActivity
            // Live term tail while provisioning — so user sees progress, not a frozen "connecting"
            val termTail = object : Thread("vault-term-tail") {
                @Volatile var done = false
                override fun run() {
                    var last = ""
                    while (!done) {
                        try { Thread.sleep(700) } catch (_: InterruptedException) { break }
                        val tail = ConnectionLog.snapshot().lastOrNull()?.take(110) ?: continue
                        if (tail == last) continue
                        last = tail
                        runOnUiThread { if (!done) term.text = tail }
                    }
                }
            }.also { it.isDaemon = true; it.start() }
            Thread {
                val ok = try {
                    when (chosenMethod) {
                        "relay" -> IdentityRelayClient.provision(ctx, proto) { relayCancelled.get() }.also {
                            ConnectionLog.record("Identity relay: " + proto + " — " + it.error)
                        }.success
                        "shard" -> WarpIdentityFetcher.fetchViaShard(ctx, proto)
                        "plain" -> WarpIdentityFetcher.fetchDirectPlain(ctx, proto)
                        else -> WarpIdentityFetcher.fetch(ctx, proto)
                    }
                } catch (_: Exception) { false }
                runOnUiThread {
                    termTail.done = true
                    try { termTail.interrupt() } catch (_: Exception) {}
                    provisioning = false
                    startBtn.isEnabled = true
                    startBtn.text = Strings.t("START \u2014 GET IDENTITY")
                    if (ok && hasVaultIdentity(proto)) {
                        term.text = proto + " \u2713 " + Strings.t("Key received") + " \u2014 " + methodName
                        toastShort(proto + " \u2713 " + Strings.t("Key received"))
                    } else if ((chosenMethod == "relay" && relayCancelled.get()) ||
                        (chosenMethod != "relay" && WarpIdentityFetcher.wasCancelled())) {
                        // Cancel completed — say so plainly; the fetcher already
                        // restored any previous identity and stopped the engine.
                        term.text = proto + " \u2014 " + Strings.t("Cancelled") + " (" + methodName + ")"
                        toastShort(Strings.t("Provisioning cancelled"))
                    } else {
                        val last = ConnectionLog.snapshot().lastOrNull()?.take(120) ?: "failed"
                        term.text = proto + " \u2014 failed: " + last
                        toastShort(Strings.t("Failed") + ": " + last.take(48))
                    }
                    refreshVaultCards(); refreshRail()
                }
            }.start()
        }
        vaultBox.addView(startBtn, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { bottomMargin = dp(10) })
        vaultBox.addView(term, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        content.addView(vaultBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        scroll.addView(content)
        page.addView(scroll, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        page.setOnApplyWindowInsetsListener { _, insets -> content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24)); insets }
        warpSettingPage = page; pageHost.addView(page); page.requestApplyInsets(); animatePageOpen(page)
    }

    private fun closeWarpSettingScreen() {
        refreshWarpIdentityCards = null
        warpSettingPage?.let { animatePageClose(it) { warpSettingPage = null } }
        openSettingsScreen()
    }

    /**
     * Keep endpoint discovery in cache mode when the WARP egress changes.
     *
     * The MASQUE engine verifies the remembered gateway through the active
     * Exit-Node SOCKS route before reusing it. Clearing lastconn here defeats
     * that verification and forces a full scan on the first connect, which is
     * especially costly after app data was cleared. The reference path uses the
     * same cache-first rule: verify the cached gateway, then scan only when it
     * fails. The endpoint cache is still invalidated by the engine's own failed
     * verification and by the normal network-change path.
     */
    private fun requestFreshScanAfterExitSwitch(to: String) {
        preferences().edit().putString(ENDPOINT_DISCOVERY, EndpointDiscovery.CACHE.coreName).commit()
        ConnectionLog.record("Warp Setting: switched to $to — cached gateway will be verified through the new exit")
    }

    private fun editWarpCustom(transport: CoreConfig.WarpTransport = CoreConfig.WarpTransport.MASQUE) {
        if (TunnelStatus.isActive()) { toastShort(Strings.t("Disconnect first to change")); return }
        val cur = CoreConfig.warpExitCustom(this@MainActivity, transport)
        val field = settingsField(value = cur, hintText = "vless://uuid@host:port?security=reality#name").apply { inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE; minLines = 2; maxLines = 5 }
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(24), dp(24), dp(24), dp(24)); background = roundedBackground(SURFACE, 28, SURFACE) }
        sheet.addView(LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL; addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48))); addView(label(Strings.t("Custom exit"), 18f, INK, TypefaceStyle.MEDIUM)) })
        sheet.addView(label(Strings.t("Paste a VLESS URL or outbound JSON. Masque scan will be chained through it; other transports ignore it."), 13f, MUTED), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(14) })
        sheet.addView(field, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        val actions = LinearLayout(this).apply { gravity = Gravity.END; orientation = LinearLayout.HORIZONTAL }
        actions.addView(createSettingsButton(Strings.t("Clear")) { run { val (mk, ck) = CoreConfig.warpKeys(transport); val _tag = when(transport){ CoreConfig.WarpTransport.MASQUE->"Masque"; CoreConfig.WarpTransport.WIREGUARD->"WireGuard"; else->"WoW" }; preferences().edit().remove(ck).putString(mk, CoreConfig.WARP_EXIT_MODE_FREEDOM).commit(); requestFreshScanAfterExitSwitch(_tag + " Direct") }; ConnectionLog.record("Warp Setting: cleared, back to Freedom"); dialog.dismiss(); warpSettingPage?.let { pageHost.removeView(it); warpSettingPage = null }; openWarpSettingScreen() }, LinearLayout.LayoutParams(dp(90), dp(46)).apply { marginEnd = dp(8) })
        actions.addView(createSettingsButton(Strings.t("Save")) { val raw = field.text.toString().trim(); if (raw.isEmpty()) { field.error = Strings.t("Paste a config first"); return@createSettingsButton }; run { val (mk, ck) = CoreConfig.warpKeys(transport); val _tag = when(transport){ CoreConfig.WarpTransport.MASQUE->"Masque"; CoreConfig.WarpTransport.WIREGUARD->"WireGuard"; else->"WoW" }; preferences().edit().putString(ck, raw).putString(mk, CoreConfig.WARP_EXIT_MODE_CUSTOM).commit(); requestFreshScanAfterExitSwitch(_tag + " Exit-Node") }; ConnectionLog.record("Warp Setting: custom exit saved (" + raw.take(48) + ")"); toastShort(Strings.t("Warp exit saved")); dialog.dismiss(); warpSettingPage?.let { pageHost.removeView(it); warpSettingPage = null }; openWarpSettingScreen() })
        sheet.addView(actions, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(14) })
        dialog.setContentView(FrameLayout(this).apply { addView(sheet); setPadding(dp(16), 0, dp(16), dp(16)) })
        dialog.show(); mirrorDialog(dialog); dialog.window?.apply { setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT)); setDimAmount(0.62f); setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT); setGravity(Gravity.BOTTOM) }; field.requestFocus()
    }

    private fun editMtu(method: MtuConfig.Method) {
        if (TunnelStatus.isActive()) {
            toastShort(Strings.t("Disconnect first to change MTU"))
            return
        }
        val currentRaw = if (MtuConfig.isCustom(this, method)) MtuConfig.get(this, method).toString() else ""
        val field = settingsField(
            value = currentRaw,
            hintText = "${MtuConfig.MIN_MTU}–${MtuConfig.MAX_MTU} · ${method.default} (default)",
        ).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
        }
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label("${method.title} — ${Strings.t("MTU")}", 18f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(
            Strings.t("Empty restores the default. Applies on the next connect."),
            14f, MUTED,
        ), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(16) })

        // The scanner button sits between the hint and the field so it reads as
        // part of "how do I fill this in" rather than as a footer action.
        // Disabled while a scan runs: ping() blocks a worker thread and a
        // second tap would start a second binary search against the same line.
        lateinit var scanButton: TextView
        scanButton = createSettingsButton(Strings.t("Scan the best value"), icon = R.drawable.ic_settings) {
            if (mtuScanning) return@createSettingsButton
            mtuScanning = true
            scanButton.text = Strings.tf("Scanning… %s", MtuConfig.MIN_MTU)
            scanButton.isEnabled = false
            Thread {
                val r = MtuProbe.measure(this, method) { size ->
                    runOnUiThread { scanButton.text = Strings.tf("Scanning… %s", size) }
                }
                runOnUiThread {
                    mtuScanning = false
                    scanButton.isEnabled = true
                    scanButton.text = Strings.t("Scan the best value")
                    mtuScanResult = r
                    val found = r.inner
                    if (found == null) {
                        toastShort(Strings.t("This line dropped every probe — MTU unchanged"))
                    } else {
                        // NOT persisted: the scan only fills the field. Apply is the
                        // single write path — closing without it must leave the stored
                        // value alone, even though the number is now visible.
                        field.setText(found.toString())
                        val note = if (r.capped) {
                            " (WebSocket ceiling)"
                        } else {
                            " (path ${r.outerPathMtu ?: "—"}, ${r.probes} probes)"
                        }
                        ConnectionLog.record("${method.title} MTU scan found $found$note — waiting for Apply")
                        toastShort(Strings.tf("Found %s — press Apply to keep it", found))
                    }
                }
            }.start()
        }
        sheet.addView(scanButton, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { bottomMargin = dp(14) })
        mtuScanResult?.takeIf { it.method == method }?.let { res ->
            val inner = res.inner
            val line = if (res.capped) {
                Strings.tf("Last scan: %s (WebSocket ceiling)", inner)
            } else {
                Strings.tf("Last scan: %s (path %s, %s probes)", inner, res.outerPathMtu ?: "—", res.probes)
            }
            sheet.addView(label(line, 12f, MUTED), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { bottomMargin = dp(12) })
        }

        val entry = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        entry.addView(field, LinearLayout.LayoutParams(0, dp(56), 1f))
        entry.addView(createSettingsButton(Strings.t("Apply")) {
            val raw = field.text.toString().trim()
            if (raw.isEmpty()) {
                MtuConfig.reset(this, method)
                ConnectionLog.record("${method.title} MTU reset to default ${method.default}")
                toastShort(Strings.tf("%s MTU reset to %s", method.title, method.default))
                dialog.dismiss()
                mtuPage?.let { pageHost.removeView(it); mtuPage = null }
                openMtuScreen()
                return@createSettingsButton
            }
            val typed = raw.toIntOrNull()
            if (typed == null) {
                field.error = Strings.t("Numbers only")
                return@createSettingsButton
            }
            val rejection = MtuConfig.rejection(typed)
            if (rejection != null) {
                field.error = rejection
                return@createSettingsButton
            }
            MtuConfig.set(this, method, typed)
            ConnectionLog.record("${method.title} MTU set to $typed")
            toastShort(Strings.tf("%s MTU set to %s", method.title, typed))
            dialog.dismiss()
            mtuPage?.let { pageHost.removeView(it); mtuPage = null }
            openMtuScreen()
        }, LinearLayout.LayoutParams(dp(110), dp(56)).apply { marginStart = dp(10) })
        sheet.addView(entry, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
        field.requestFocus()
    }

    /**
     * One network: a section label naming the chain, the address in a monospace
     * block, and a Copy button.
     *
     * Monospace is not decorative. A proportional font makes a 40-character
     * address wrap in a way that looks breakable, and users hand-type or
     * screenshot-transcribe these far more often than they should — identical
     * glyph widths make a copied fragment readable.
     */
    private fun donateCard(chain: String, address: String): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(15), dp(18), dp(15))
            background = Sculpt.sculptedBackground(
                resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }.apply {
            addView(OrbitSectionHeader(this@MainActivity, palette, Strings.t(chain)))
            addView(label(address, 13.5f, INK).apply {
                typeface = android.graphics.Typeface.MONOSPACE
                // The address is the one thing on the page the user must be able to
                // read in full. Breaking it makes a fragment, and a fragment is not
                // an address.
                setSingleLine(true)
                setHorizontallyScrolling(true)
                setPadding(dp(0), dp(8), dp(0), dp(12))
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
            addView(createSettingsButton(
                Strings.t("Copy"),
                icon = R.drawable.ic_copy,
                textColorOverride = primary,
            ) {
                copyAddressToClipboard(chain, address)
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46),
            ))
        }

    private fun copyAddressToClipboard(chain: String, address: String) {
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        clipboard.setPrimaryClip(ClipData.newPlainText(Strings.t(chain), address))
        // Android 13+ shows its own chip, so this is a duplicate there — but a
        // silent copy on an address the user then pastes into a real wallet is
        // exactly the place being told twice beats not being told.
        toastShort(Strings.t("Address copied"))
    }

    /**
     * One labelled field + Test button for one DNS transport.
     *
     * The Test button probes the entries that are currently in the field, NOT the
     * saved preference — the point is to let the user try a server before
     * committing to it.
     */
    private fun addDnsField(
        content: LinearLayout,
        title: String,
        prefKey: String,
        description: String,
        hint: String,
        onField: (EditText) -> Unit = {},
    ) {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(15), dp(18), dp(15))
            background = Sculpt.sculptedBackground(
                resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = frameStroke(DIVIDER))
        }
        card.addView(OrbitSectionHeader(this, palette, title))
        card.addView(label(description, 13f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(6); bottomMargin = dp(10) })

        val status = label("", 12.5f, MUTED)
        val field = EditText(this).apply {
            setText(preferences().getString(prefKey, "").orEmpty())
            this.hint = hint
            setTextColor(INK)
            setHintTextColor(MUTED)
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = roundedBackground(SURFACE_VARIANT, 14, DIVIDER)
        }
        card.addView(field, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        onField(field)
        card.addView(status, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(8) })

        card.addView(createSettingsButton(Strings.t("Test")) {
            val raw = field.text.toString().trim()
            val entries = raw.split(',', ';', ' ', '\n')
                .map(String::trim).filter(String::isNotEmpty).distinct()
            if (entries.isEmpty()) {
                field.error = Strings.t("Enter at least one address first")
                return@createSettingsButton
            }
            // A probe that can never connect wastes four seconds a host, and the
            // failure reads as "unreachable" for a server that is fine — the
            // entry just is not shaped the way the transport needs. Reject those
            // here, before the network call, with the reason.
            for (entry in entries) {
                CoreConfig.validateDnsEntry("mixed", entry)?.let { problem ->
                    field.error = "$entry: $problem"
                    return@createSettingsButton
                }
            }
            status.text = Strings.t("Testing…")
            testDnsServers(prefKey, entries) { result ->
                runOnUiThread { status.text = result }
            }
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(46),
        ).apply { topMargin = dp(10) })

        // A second button that checks the thing the DNS probe cannot: whether a
        // page can actually be fetched through the tunnel. "Ping works but the
        // site does not open" looks identical to a passing DNS probe, and this
        // is the only way to tell them apart from the DNS screen.
        card.addView(createSettingsButton(
            Strings.t("Real fetch test"),
            backgroundOverride = SURFACE_VARIANT,
        ) {
            status.text = Strings.t("Fetching…")
            Thread {
                val report = StringBuilder()
                for (target in CONTENT_TEST_TARGETS) {
                    val outcome = probeContent(target.url, target.expect)
                    report.append(Strings.tf("%s → %s", target.label, outcome)).append(" · ")
                }
                val summary = report.toString().trimEnd(' ', '·')
                runOnUiThread { status.text = summary }
            }.start()
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(46),
        ).apply { topMargin = dp(8) })

        content.addView(card, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(14) })
    }

    private fun probeContent(url: String, expect: String): String {
        val conn = try {
            (java.net.URL(url).openConnection() as java.net.HttpURLConnection)
        } catch (e: java.io.IOException) {
            return Strings.tf("Unreachable (%s)", e.javaClass.simpleName)
        }
        val verdict = try {
            conn.requestMethod = "GET"
            conn.connectTimeout = 6000
            conn.readTimeout = 6000
            conn.setRequestProperty("accept-encoding", "identity")
            conn.setRequestProperty("cache-control", "no-cache")
            val code = conn.responseCode
            if (code !in 200..299) return Strings.tf("HTTP %s", code)
            val body = conn.inputStream?.bufferedReader()?.use { it.readText() } ?: ""
            if (body.isEmpty()) Strings.t("Empty response")
            else if (expect.isNotEmpty() && !body.contains(expect, ignoreCase = true)) Strings.t("Content mismatch")
            else Strings.tf("%s bytes OK", String.format("%,d", body.length))
        } catch (e: java.net.SocketTimeoutException) {
            Strings.t("Timeout")
        } catch (e: java.net.UnknownHostException) {
            Strings.t("DNS failed")
        } catch (e: javax.net.ssl.SSLException) {
            Strings.t("TLS failed")
        } catch (e: java.io.IOException) {
            Strings.tf("Unreachable (%s)", e.javaClass.simpleName)
        } finally {
            conn.disconnect()
        }
        return verdict
    }

    /**
     * Probes [entries] and reports, in words, whether they answered.
     *
     * Runs on a background thread: each probe is a network call, and doing it on
     * the UI thread would freeze the screen for the full timeout on every miss.
     */
    private fun testDnsServers(prefKey: String, entries: List<String>, report: (String) -> Unit) {
        Thread {
            val results = ArrayList<String>()
            for (entry in entries) {
                val ok = try {
                    val low = entry.lowercase()
                    when {
                        low.startsWith("tls://") || low.startsWith("dot://") -> probeDot(entry)
                        low.startsWith("https://") || low.startsWith("doh:") -> probeDoh(entry)
                        else -> probeUdp(entry)
                    }
                } catch (_: Exception) { false }
                results.add(if (ok) Strings.tf("%s: OK", entry) else Strings.tf("%s: unreachable", entry))
            }
            val okCount = results.count { it.contains("OK") }
            // "%d" reached the user untouched because the translation table only
            // substitutes %s; tf() now normalises it. Kept readable in both
            // numberings so the line still makes sense translated.
            report(Strings.tf("%d of %d answered", okCount, results.size) + " · " + results.joinToString(" · "))
        }.start()
    }

    /**
     * One probe. Returns true on any answer.
     *
     * Sends a real A query for example.com and accepts any DNS
     * response (even NXDOMAIN proves the server is answering DNS).
     */
    private fun probeDns(entry: String): Boolean = try { probeUdp(entry) } catch (_: Exception) { false }

    private fun probeDot(entry: String): Boolean {
        val body = entry.trim().removePrefix("tls://").removePrefix("dot://")
            .removePrefix("TLS://").removePrefix("DOT://").trim()
        val (host, port) = splitHostPort(body, 853)
        val query = dnsProbeQuery()
        return probeDnsStream(host, port, query, tls = true)
    }

    private fun probeDoh(entry: String): Boolean {
        // Keep the probe simple: GET https://host/path?dns=<base64url(query)>
        // is understood by all public DoH servers; POST+octet-stream is a
        // second flavour some operators disable.
        val raw = entry.trim()
        val urlText = when {
            raw.startsWith("https://", ignoreCase = true) -> raw.trim()
            raw.startsWith("doh:", ignoreCase = true) -> raw.substringAfter(":").trim()
            else -> raw.trim()
        }
        val query = dnsProbeQuery()
        val b64 = android.util.Base64.encodeToString(query, android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING)
        val urlStr = if ("?" in urlText) "$urlText&dns=$b64" else "$urlText?dns=$b64"
        return try {
            val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("accept", "application/dns-message")
            }
            val code = conn.responseCode
            conn.disconnect()
            code in 200..299
        } catch (_: Exception) { false }
    }

    private fun probeDnsStream(host: String, port: Int, query: ByteArray, tls: Boolean): Boolean {
        return try {
            val sock: java.net.Socket = if (tls) {
                val ctx = javax.net.ssl.SSLContext.getInstance("TLS")
                ctx.init(null, null, null)
                ctx.socketFactory.createSocket(host, port) as javax.net.ssl.SSLSocket
            } else java.net.Socket()
            sock.use { s ->
                s.soTimeout = 5000
                if (!tls) s.connect(java.net.InetSocketAddress(host, port), 5000)
                val out = s.getOutputStream()
                val inp = s.getInputStream()
                val framed = if (tls) {
                    // RFC 7858 framing
                    val f = ByteArray(2 + query.size)
                    f[0] = ((query.size shr 8) and 0xFF).toByte()
                    f[1] = (query.size and 0xFF).toByte()
                    query.copyInto(f, 2)
                    f
                } else query
                out.write(framed); out.flush()
                val buf = ByteArray(512)
                val n = inp.read(buf)
                n != null && n >= 2
            }
        } catch (_: Exception) { false }
    }

    private fun probeUdp(entry: String): Boolean {
        val (host, port) = splitHostPort(entry, 53)
        val query = dnsProbeQuery()
        return java.net.DatagramSocket().use { s ->
            s.soTimeout = 4000
            s.connect(java.net.InetAddress.getByName(host), port)
            s.send(java.net.DatagramPacket(query, query.size))
            val buf = ByteArray(512)
            val resp = java.net.DatagramPacket(buf, buf.size)
            s.receive(resp)
            resp.length >= 12
        }
    }

    /** A minimal standard-query A lookup for example.com, on the wire. */
    private fun dnsProbeQuery(): ByteArray {
        // Header is 12 bytes: id, flags, 1 question, 0 answers, 0 authority,
        // 0 additional. Question is: 7 "example" 3 "com" 0, type A, class IN.
        val q = ByteArray(29)
        q[0] = 0x12; q[1] = 0x34          // id
        q[2] = 0x01; q[3] = 0x00          // standard query, recursion desired
        q[4] = 0x00; q[5] = 0x01          // QDCOUNT = 1
        q[12] = 7
        "example".toByteArray().copyInto(q, 13)
        q[20] = 3
        "com".toByteArray().copyInto(q, 21)
        q[24] = 0                         // root label
        q[25] = 0x00; q[26] = 0x01        // QTYPE = A
        q[27] = 0x00; q[28] = 0x01        // QCLASS = IN
        return q
    }

    /** Splits "host", "host:port", "[v6]:port" into the host and a port. */
    private fun splitHostPort(entry: String, defaultPort: Int): Pair<String, Int> {
        val v6 = entry.startsWith('[')
        val host: String
        val port: Int
        if (v6) {
            val close = entry.indexOf(']')
            host = entry.substring(1, close)
            port = entry.drop(close + 1).removePrefix(":").toIntOrNull() ?: defaultPort
        } else {
            val colon = entry.lastIndexOf(':')
            if (colon > 0 && entry.substring(colon + 1).toIntOrNull() != null) {
                host = entry.substring(0, colon)
                port = entry.substring(colon + 1).toInt()
            } else {
                host = entry
                port = defaultPort
            }
        }
        return host to port
    }

    private fun saveDnsLists() {
        val list = readDnsField(CUSTOM_DNS)
        preferences().edit().apply {
            putOrRemove(CUSTOM_DNS, list)
        }.apply()
        ConnectionLog.record(
            if (list.isEmpty()) Strings.t("Custom DNS cleared — the default resolvers answer")
            else Strings.t("Custom DNS saved:") + " " + list.joinToString(", ")
        )
    }

    private fun readDnsField(prefKey: String): List<String> =
        preferences().getString(prefKey, "").orEmpty()
            .split(',', ';', ' ', '\n').map(String::trim)
            .filter(String::isNotEmpty).distinct()

    private fun SharedPreferences.Editor.putOrRemove(key: String, values: List<String>) {
        if (values.isEmpty()) remove(key) else putString(key, values.joinToString(", "))
    }

    private fun renderTrafficMonitor() {
        trafficSpeedValue?.text = "↓ ${formatTraffic(trafficSpeedRx)}/s   ↑ ${formatTraffic(trafficSpeedTx)}/s"
        trafficSessionValue?.text = "↓ ${formatTraffic(trafficRx)}   ↑ ${formatTraffic(trafficTx)}"
    }

    /**
     * One-line session total, shown as the Traffic monitor row's value on the
     * home screen. v2.0.8: reports the current session only — the monthly
     * counter was removed from the UI (the whole month-tracking layer went with
     * it), so a session figure is the only honest headline left.
     */
    private fun trafficHeadline(): String =
        if (trafficRx + trafficTx == 0L) Strings.t("No data yet")
        else "\u200E" + formatTraffic(trafficRx + trafficTx)

    private fun formatTraffic(bytes: Long): String = when {
        bytes < 1_024 -> "$bytes B"
        bytes < 1_048_576 -> "${bytes / 1_024} KB"
        bytes < 1_073_741_824 -> "${bytes / 1_048_576} MB"
        else -> String.format(java.util.Locale.US, "%.2f GB", bytes / 1_073_741_824.0)
    }

    private fun openSplitTunnelScreen() {
        splitTunnelPage?.let(pageHost::removeView)
        val settings = SplitTunnelSettings(this)
        val selected = settings.packages().toMutableSet()
        splitTunnelDraftMode = settings.mode()
        splitTunnelDraftPackages = selected
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val header = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeSplitTunnelScreen() }, LinearLayout.LayoutParams(dp(48), dp(56)))
            addView(label(Strings.t("Split tunneling"), 22f, INK, TypefaceStyle.MEDIUM), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(createSettingsButton(Strings.t("Done"), backgroundOverride = primary, textColorOverride = primaryContainer) {
                settings.save(settings.mode(), selected)
                closeSplitTunnelScreen()
            }, LinearLayout.LayoutParams(dp(88), dp(40)).apply { marginEnd = dp(4) })
        }
        content.addView(header)
        content.addView(label(Strings.t("Choose which apps use MSN-GUARD. Changes apply next connection."), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-8); bottomMargin = dp(20) })
        content.addView(label(Strings.t("MODE"), 12f, MUTED).apply { letterSpacing = spacing(0.1f) })
        val modeOptions = mutableMapOf<SplitTunnelSettings.Mode, SelectionOption>()
        SplitTunnelSettings.Mode.entries.forEachIndexed { index, mode ->
            val option = createSplitModeOption(mode, settings.mode()) { chosen ->
                modeOptions.forEach { (m, opt) -> setSelectionState(opt, m == chosen, animate = true) }
                splitTunnelDraftMode = chosen
                splitTunnelDraftPackages = selected
                settings.save(chosen, selected.toHashSet())
                if (chosen == SplitTunnelSettings.Mode.ALL) {
                    closeSplitTunnelScreen()
                } else {
                    openSplitTunnelAppsScreen(chosen, selected)
                }
            }
            modeOptions[mode] = option
            content.addView(option.row, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(58),
            ).apply { topMargin = if (index == 0) dp(10) else dp(8) })
        }

        page.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply {
            marginStart = dp(24)
            marginEnd = dp(24)
            topMargin = dp(16)
            bottomMargin = dp(16)
        })
        page.setOnApplyWindowInsetsListener { _, insets ->
            (content.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(16)
                bottomMargin = insets.systemWindowInsetBottom + dp(16)
                content.layoutParams = this
            }
            insets
        }
        splitTunnelPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        animatePageOpen(page)
        staggerListItems(content)
    }

    private fun openSplitTunnelAppsScreen(mode: SplitTunnelSettings.Mode, selected: MutableSet<String>) {
        splitTunnelAppsPage?.let(pageHost::removeView)
        splitTunnelDraftMode = mode
        splitTunnelDraftPackages = selected
        val settings = SplitTunnelSettings(this)
        val page = FrameLayout(this).apply {
            setBackgroundColor(CANVAS)
            isClickable = true
        }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val appList = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeSplitTunnelAppsScreen() }, LinearLayout.LayoutParams(dp(48), dp(56)))
            addView(label(Strings.t("Apps"), 22f, INK, TypefaceStyle.MEDIUM), LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(createSettingsButton(Strings.t("Done"), backgroundOverride = primary, textColorOverride = primaryContainer) {
                settings.save(mode, selected.toHashSet())
                closeSplitTunnelAppsScreen()
                closeSplitTunnelScreen()
            }, LinearLayout.LayoutParams(dp(88), dp(40)).apply { marginEnd = dp(4) })
        })
        content.addView(label(Strings.t(if (mode == SplitTunnelSettings.Mode.INCLUDE) "Select apps to include" else "Select apps to exclude"), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-8); bottomMargin = dp(16) })

        val searchField = EditText(this).apply {
            hint = Strings.t("Search apps…")
            setHintTextColor(MUTED)
            setTextColor(INK)
            textSize = 15f
            setSingleLine(true)
            background = roundedBackground(SURFACE_VARIANT, 12, DIVIDER)
            setPadding(dp(16), dp(10), dp(16), dp(10))
            val searchIcon = getDrawable(android.R.drawable.ic_menu_search)?.apply {
                setTint(MUTED)
                setBounds(0, 0, dp(20), dp(20))
            }
            setCompoundDrawablesRelativeWithIntrinsicBounds(searchIcon, null, null, null)
            compoundDrawablePadding = dp(10)
        }
        content.addView(searchField, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(16); marginStart = dp(4); marginEnd = dp(4) })

        val progressBar = ProgressBar(this).apply {
            isIndeterminate = true
            indeterminateDrawable?.setTint(primary)
        }
        val loading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(progressBar, LinearLayout.LayoutParams(dp(44), dp(44)))
            // Explicit WRAP_CONTENT width, and that alone is the fix for the
            // caption appearing on device as "Scanni" — the string was never
            // misspelled, it was being laid out 44dp wide.
            //
            // addView() with no params hands out generateDefaultLayoutParams(),
            // which for a VERTICAL LinearLayout is MATCH_PARENT x WRAP_CONTENT.
            // This box is WRAP_CONTENT itself (see the FrameLayout below), so its
            // width spec is AT_MOST, and measureVertical() then takes the
            // alternativeMaxWidth branch: `!allFillParent && widthMode != EXACTLY`
            // makes the box's width come from alternativeMaxWidth, where a
            // MATCH_PARENT child contributes its margins only (0) instead of its
            // measured text width. The only real contribution left was the 44dp
            // spinner, so the box became 44dp, and the second pass remeasured the
            // caption at EXACTLY 44dp — about six characters at 14sp, i.e. exactly
            // "Scanni" on the first line with the rest wrapped out of sight.
            //
            // WRAP_CONTENT keeps the caption out of that branch: it is measured
            // AT_MOST the page width, counts its real width toward the box, and a
            // longer translation still wraps normally instead of being clipped.
            addView(label(Strings.t("Scanning installed apps…"), 14f, MUTED).apply {
                gravity = Gravity.CENTER
                setPadding(0, dp(16), 0, 0)
            }, LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ))
        }
        val listScroll = ScrollView(this).apply {
            alpha = 0f
            visibility = View.INVISIBLE
            addView(appList)
        }
        content.addView(FrameLayout(this).apply {
            addView(loading, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER,
            ))
            addView(listScroll, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        }, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            0,
            1f,
        ))
        page.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply {
            marginStart = dp(24)
            marginEnd = dp(24)
            topMargin = dp(16)
            bottomMargin = dp(16)
        })
        page.setOnApplyWindowInsetsListener { _, insets ->
            (content.layoutParams as FrameLayout.LayoutParams).apply {
                topMargin = insets.systemWindowInsetTop + dp(16)
                bottomMargin = insets.systemWindowInsetBottom + dp(16)
                content.layoutParams = this
            }
            insets
        }
        splitTunnelAppsPage = page
        pageHost.addView(page)
        page.requestApplyInsets()
        page.alpha = 0f
        page.translationX = dp(20).toFloat()
        page.animate().alpha(1f).translationX(0f)
            .setDuration(PAGE_ANIMATION_MS)
            .setInterpolator(motionInterpolator)
            .start()
        loadUserApps { apps ->
            if (splitTunnelAppsPage !== page) return@loadUserApps
            
            settings.cleanup(apps.map { it.packageName }.toSet())
            selected.clear()
            selected.addAll(settings.packages())

            val sortedApps = apps.sortedWith(compareByDescending<ApplicationInfo> { it.packageName in selected }
                .thenBy { packageManager.getApplicationLabel(it).toString().lowercase() })

            sortedApps.forEach { app ->
                appList.addView(createSplitTunnelAppOption(app, mode, selected, settings, appList), LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    dp(72),
                ).apply { bottomMargin = dp(8) })
            }
            loading.animate().alpha(0f).scaleX(0.9f).scaleY(0.9f).setDuration(220)
                .setInterpolator(motionInterpolator)
                .withEndAction {
                    loading.visibility = View.GONE
                    listScroll.visibility = View.VISIBLE
                    listScroll.animate().alpha(1f).setDuration(250).start()
                    staggerListItems(appList)
                }.start()

            searchField.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    val query = s?.toString()?.lowercase() ?: ""
                    for (i in 0 until appList.childCount) {
                        val row = appList.getChildAt(i)
                        val name = (row.tag as? String)?.lowercase() ?: ""
                        val pkg = (row.contentDescription as? String)?.lowercase() ?: ""
                        row.visibility = if (query.isEmpty() || name.contains(query) || pkg.contains(query)) View.VISIBLE else View.GONE
                    }
                }
                override fun afterTextChanged(s: android.text.Editable?) {}
            })
        }
    }

    private fun createSplitTunnelAppOption(
        app: ApplicationInfo,
        mode: SplitTunnelSettings.Mode,
        selected: MutableSet<String>,
        settings: SplitTunnelSettings,
        container: ViewGroup,
    ): LinearLayout {
        val packageName = app.packageName
        lateinit var row: LinearLayout
        fun updateSelection(checked: Boolean, animate: Boolean) {
            row.background = roundedBackground(
                if (checked) selectedSurface else SURFACE_VARIANT,
                16,
                if (checked) primary else SURFACE_VARIANT,
            )
            if (animate) {
                row.animate().cancel()
                row.animate().scaleX(0.98f).scaleY(0.98f)
                    .setDuration(80)
                    .setInterpolator(DecelerateInterpolator())
                    .withEndAction {
                        row.animate().scaleX(1f).scaleY(1f)
                            .setDuration(160)
                            .setInterpolator(DecelerateInterpolator())
                            .start()
                    }
                    .start()
            }
        }
        val checkbox = CheckBox(this).apply {
            isChecked = packageName in selected
            contentDescription = "انتخاب ${packageManager.getApplicationLabel(app)}"
            setOnCheckedChangeListener { _, checked ->
                if (checked) {
                    selected += packageName
                    if (container.indexOfChild(row) != 0) {
                        container.removeView(row)
                        container.addView(row, 0)
                    }
                } else {
                    selected -= packageName
                }
                settings.save(mode, selected.toHashSet())
                updateSelection(checked, animate = true)
            }
        }
        row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), 0, dp(8), 0)
            isClickable = true
            isFocusable = true
            tag = packageManager.getApplicationLabel(app).toString()
            contentDescription = packageName
            setOnClickListener { checkbox.isChecked = !checkbox.isChecked }
            addView(ImageView(this@MainActivity).apply {
                setImageDrawable(app.loadIcon(packageManager))
                scaleType = ImageView.ScaleType.CENTER_INSIDE
            }, LinearLayout.LayoutParams(dp(40), dp(40)))
            val labels = LinearLayout(this@MainActivity).apply { 
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), 0, 0, 0)
            }
            labels.addView(label(packageManager.getApplicationLabel(app).toString(), 16f, INK, TypefaceStyle.MEDIUM))
            labels.addView(label(packageName, 11f, MUTED).apply { 
                ellipsize = android.text.TextUtils.TruncateAt.END
                setSingleLine(true)
            })
            addView(labels, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(checkbox, LinearLayout.LayoutParams(dp(48), dp(48)))
        }
        updateSelection(checkbox.isChecked, animate = false)
        return row
    }

    private fun createSplitModeOption(
        mode: SplitTunnelSettings.Mode,
        selected: SplitTunnelSettings.Mode,
        onSelect: (SplitTunnelSettings.Mode) -> Unit,
    ): SelectionOption {
        val title = label(mode.localizedLabel, 16f, INK, TypefaceStyle.MEDIUM)
        val indicator = label(Strings.t("SELECTED"), 11f, PRIMARY_TEXT, TypefaceStyle.MEDIUM).apply { letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.08f) }
        val row = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), 0, dp(18), 0)
            isClickable = true
            isFocusable = true
            setOnClickListener { onSelect(mode) }
            addView(title, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(indicator)
        }
        return SelectionOption(row, title, indicator, 18).also { setSelectionState(it, mode == selected, animate = false) }
    }

    private fun setSelectionState(option: SelectionOption, selected: Boolean, animate: Boolean) {
        option.row.background = roundedBackground(
            if (selected) selectedSurface else SURFACE_VARIANT,
            option.radius,
            if (selected) primary else SURFACE_VARIANT,
        )
        option.title.typeface = if (selected) {
            Typefaces.medium(this)
        } else {
            Typefaces.regular(this)
        }
        if (AppLanguage.current() != "en") {
            option.title.setLineSpacing(0f, Typefaces.lineHeightMult())
        }
        option.indicator.animate().cancel()
        if (selected) {
            option.indicator.visibility = View.VISIBLE
            option.indicator.alpha = if (animate) 0f else 1f
            if (animate) option.indicator.animate().alpha(1f).setDuration(160).start()
        } else if (animate) {
            option.indicator.animate().alpha(0f).setDuration(120).withEndAction {
                option.indicator.visibility = View.INVISIBLE
            }.start()
        } else {
            option.indicator.alpha = 0f
            option.indicator.visibility = View.INVISIBLE
        }
    }

    private fun closeSplitTunnelScreen() {
        persistSplitTunnelDraft()
        splitTunnelPage?.let { animatePageClose(it) { splitTunnelPage = null } }
        splitTunnelSummaryButton?.setValue(splitTunnelSummary())
    }

    private fun closeSplitTunnelAppsScreen() {
        persistSplitTunnelDraft()
        splitTunnelAppsPage?.let { animatePageClose(it) { splitTunnelAppsPage = null } }
        splitTunnelSummaryButton?.setValue(splitTunnelSummary())
    }

    private fun persistSplitTunnelDraft() {
        val mode = splitTunnelDraftMode ?: return
        val packages = splitTunnelDraftPackages ?: return
        SplitTunnelSettings(this).save(mode, packages.toHashSet())
    }

    private fun loadUserApps(onLoaded: (List<ApplicationInfo>) -> Unit) {
        cachedUserApps?.let(onLoaded) ?: Thread {
            val apps = installedUserApps()
            cachedUserApps = apps
            runOnUiThread { if (!isFinishing && !isDestroyed) onLoaded(apps) }
        }.start()
    }

    @Suppress("DEPRECATION")
    private fun installedUserApps(): List<ApplicationInfo> = packageManager.queryIntentActivities(
        Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
        0,
    )
        .asSequence()
        .map { it.activityInfo.applicationInfo }
        .filter { it.packageName != packageName }
        .distinctBy { it.packageName }
        .sortedBy { packageManager.getApplicationLabel(it).toString().lowercase() }
        .toList()

    override fun onBackPressed() {
        if (com.msnguard.vpn.foxy.FoxyBrowserLogin.handleBack()) return
        if (!handleBack()) super.onBackPressed()
    }

    private fun handleBack(): Boolean {
        when {
            splitTunnelAppsPage != null -> closeSplitTunnelAppsScreen()
            splitTunnelPage != null -> closeSplitTunnelScreen()
            trafficMonitorPage != null -> closeTrafficMonitorScreen()
            masterDnsEditorPage != null -> closeMasterDnsEditor()
            dnsPage != null -> closeDnsScreen()
            donatePage != null -> closeDonateScreen()
            coffeePage != null -> closeCoffeeScreen()
            tunnelControlsPage != null -> closeTunnelControlsScreen()
            warpSettingPage != null -> closeWarpSettingScreen()
            foxySettingPage != null -> closeFoxySettingScreen()
            mtuPage != null -> closeMtuScreen()
            showingLogs -> closeLogsScreen()
            showingScanner -> closeScannerScreen()
            showingMode -> closeModeScreen()
            showingSettings -> closeSettingsScreen()
            else -> return false
        }
        return true
    }

    private fun updateConnectionMode(protocol: Protocol) {
        if (selectedProtocol == protocol) return
        // Picking another method while a Shard delay test is running stops that
        // test here and leaves the new method's connect alone.
        if (protocol != Protocol.SHARD) ShardManager.cancelTest("method switched")
        selectedProtocol = protocol
        // Remember the last MAIN pick separately from the active transport. The
        // DNS page writes MASTERDNS here when a card is tapped, so this key is the
        // only surviving record of what the rail said — MAIN's dial reads it.
        val edit = preferences().edit().putString(DEFAULT_PROTOCOL, protocol.coreName)
        if (protocol != Protocol.MASTERDNS) edit.putString(LAST_MAIN_PROTOCOL, protocol.coreName)
        edit.apply()
        // The chain's outer leg follows the rail, so re-record it whenever the
        // pick changes while the card is armed. Without this, arming on MASQUE and
        // then switching to WireGuard would still tunnel Psiphon through MASQUE.
        if (chainArmed()) setChainArmed(true)
        renderChainCard()
        // The settings page may still be behind the mode screen the user just used.
        // Repaint its rows now rather than on the next rebuild: this is exactly the
        // bug the field report caught — the mode row kept the previous value until
        // settings was left and re-entered.
        connectionModeRow?.setValue(protocol.label)
        refreshPsiphonRows()
        // refreshPsiphonRows() now repaints the mode row and the two CDN fields as
        // well, so the dial model dims on a non-Psiphon transport on the same
        // refresh that dims the chain rows — one source of truth for the section.
        refreshShardRows()

        // Keep the rail in sync when the change came from somewhere else (the
        // mode screen, a restored preference) rather than from a rail tap.
        // Animated: the 330ms overshoot slide plus the chip's fade-to-zero-and-back
        // is the right feedback for somebody who just pressed a cell.
        // 3.4.31: the rail's index space excludes MASTERDNS (not on the rail).
        // When MasterDNS is the active transport, indexOf returns -1 and
        // select() no-ops on purpose — an unhighlighted rail is the honest
        // display for a transport that has no cell. DO NOT coerce -1 to 0:
        // that would paint MASQUE as selected while MasterDNS connects.
        transportRail.select(railProtocols.indexOf(protocol), animate = true)
        chipProtocol.animate().cancel()
        chipProtocol.animate().alpha(0f).setDuration(80)
            .setInterpolator(DecelerateInterpolator())
            .withEndAction {
                chipProtocol.text = transportLabel(protocol).uppercase()
                chipProtocol.animate().alpha(1f)
                    .setDuration(160)
                    .setInterpolator(DecelerateInterpolator())
                    .start()
            }
            .start()
    }

    /** Stop whatever tunnel is up or coming up. The single stop sequence. */
    private fun disconnectTunnelFromUi() {
        startService(Intent(this, MsnGuardVpnService::class.java).setAction(MsnGuardVpnService.ACTION_DISCONNECT))
        showDisconnected(Strings.t("Disconnecting"))
    }

    /**
     * MAIN's big dial. STOP is untouched; only the connect half is guarded.
     *
     * The rule is the user's: MAIN's button connects MAIN's eight rail
     * transports and never a DNS config, and the DNS page's play button is the
     * only way to dial DNS. `selectedProtocol` can legitimately be MASTERDNS here
     * — a DNS card writes it — so a connect would otherwise reach the service
     * with the DNS protocol and start that engine from the MAIN screen.
     *
     * The fallback is the last rail pick, not a silent no-op: the user pressed
     * connect and expects a tunnel. Only when no MAIN pick was ever recorded is
     * there nothing honest to dial, and then it says so instead of guessing.
     */
    private fun onMainDialTapped() {
        if (settingsLinkSwitchId != null) {
            settingsLinkSwitchId = null
            settingsLinkSwitchGeneration++
            pendingSettingsSession = null
            renderMasterDnsBar()
            return
        }
        // A live session of either kind goes down the old path untouched: the
        // stop half must behave exactly as it did before this guard existed, and
        // a DNS session does not set TunnelStatus, so it is named here — otherwise
        // a tap while DNS is up would rewrite the protocol before stopping.
        if (TunnelStatus.isActive() ||
            MasterDnsEngine.isRunning ||
            SlipNetEngine.isRunning ||
            visualState == OrbitDialView.State.CONNECTING
        ) {
            toggleTunnel()
            return
        }
        if (selectedSettingsLink() != null) {
            onSettingsLinkDialTapped()
            return
        }
        if (selectedProtocol == Protocol.MASTERDNS) {
            // Nothing recorded means nothing to fall back to, so pick the app's
            // own first-run default rather than refusing the tap: the user asked
            // for a tunnel and MASQUE is what a fresh install would have dialled
            // anyway. Writing it through updateConnectionMode also records it, so
            // the rail highlights it and the next tap needs no decision.
            updateConnectionMode(lastMainProtocol() ?: Protocol.MASQUE)
        }
        toggleTunnel()
    }

    private fun toggleTunnel() {
        // Cancelling mid-connect must work. Previously this only asked
        // TunnelStatus.isActive(), which is false while Psiphon is still
        // establishing (tun2socks has not started yet). The tap therefore fell
        // through to the connect path, where the service's
        // connected.compareAndSet(false, true) guard rejected it silently — so
        // the UI sat on "Connecting" until the tunnel came up on its own or the
        // user force-stopped the app.
        if (TunnelStatus.isActive() || visualState == OrbitDialView.State.CONNECTING) {
            disconnectTunnelFromUi()
            return
        }

        val config = configJson()
        // Proxy mode needs no VPN consent at all — no TUN is created, so asking for
        // it would put a system dialog in front of a feature that does not use the
        // permission. VPN mode still always asks; it is the only mode that builds a
        // TUN, and Android requires consent before establish().
        if (CoreConfig.proxyOnly(this)) {
            connect(config)
            return
        }
        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent == null) connect(config) else {
            pendingConfig = config
            startActivityForResult(permissionIntent, VPN_REQUEST)
        }
    }

    private fun connect(config: String) {
        // FOXY gate: the dedicated Settings page owns the Firefox sign-in. With
        // no stored session the service would only fail later with a bare
        // "Not signed in" — catch it here where the button lives.
        if (config.contains("\"protocol\":\"foxy\"") &&
            com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this) == null
        ) {
            toastShort(Strings.t("Open Settings → Foxy and sign in first"))
            showDisconnected()
            return
        }
        // Clear our mirrors of the core's per-tunnel byte counters before the new
        // tunnel starts. The service broadcasts a zero sample too, but the
        // verification baseline must not depend on that broadcast having been
        // delivered first, and the receiver is only registered while this screen
        // is started.
        trafficTx = 0
        trafficRx = 0
        // Reset with them, for the same reason: a baseline left over from the
        // previous session would be larger than the new tunnel's counter, so the
        // first health check would read a negative delta, take the
        // counter-restarted branch and waste a round before it could judge
        // anything.
        rxAtLastProbe = 0
        trafficSpeedTx = 0
        trafficSpeedRx = 0
        showConnecting()
        startForegroundService(Intent(this, MsnGuardVpnService::class.java)
            .setAction(MsnGuardVpnService.ACTION_CONNECT)
            .putExtra(MsnGuardVpnService.EXTRA_CONFIG, config)
            .putExtra(MsnGuardVpnService.EXTRA_SAVED_SETTINGS_SESSION, pendingSettingsSession))
        pendingSettingsSession = null
    }

    /** The dedicated Foxy settings page, swapped in over the main content. */
    private var foxySettingPage: View? = null

    /** Firefox browser sign-in button on the Foxy page. */
    private lateinit var sendCodeBtn: TextView

    /** Monthly-quota & server rows on the Foxy page; live until it closes. */
    private var quotaRow: LinearLayout? = null


    // ---------------------------------------------------------------- FOXY

    /** Real state from the token store — only truth out of the FxA session. */
    private fun foxyAccountSummary(): String = when (com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this)) {
        "active" -> Strings.t("Signed in")
        "pending" -> Strings.t("Firefox sign-in pending")
        else -> Strings.t("Sign in with Firefox")
    }

    private fun foxyChipText(): String = when (com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this)) {
        "active" -> Strings.t("ACCOUNT: signed in")
        else -> Strings.t("ACCOUNT: not signed in")
    }

    /* ── Foxy page pieces (mirror of the approved mockup, theme-colored) ── */

    /** The three-dot header used on section cards of the mockup. */
    private fun foxySectionHead(title: String): LinearLayout {
        val bar = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        bar.addView(label(title.uppercase(), 11.5f, MUTED, TypefaceStyle.MEDIUM).apply {
            // Violet Ink / Ice Light head: small tracked uppercase, nothing else.
            // 3.4.25 (audit §6.3): letter-spacing on Arabic script disconnects
            // the letters inside Persian words — OrbitSectionHeader already
            // zeroes it for non-English; the same rule applies here.
            letterSpacing = if (AppLanguage.current() == "fa") 0f else 0.11f
            setPadding(dp(2), 0, 0, 0)
        })
        return bar
    }

    /** Connection info row: a framed neon card — fill = surface, hairline stroke
     *  in the row's own neon accent (server=violet, status=blue, quota=amber).
     *
     *  3.4.25 (audit §6.1, the screenshots): the row had NO gap between title
     *  and value, so in RTL Persian the two ran together as one string
     *  (قطع شدوضعیت). The value now carries its own start margin, is capped
     *  at 55% of the row, and wraps to two lines in fa/zh/ru (single line
     *  with an ellipsis in English); the title wraps too and pins to the
     *  start edge so long Persian titles cannot push the value around. */
    private fun foxyInfoRow(title: String, value: String, valueColor: Int, accent: Int): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(12), dp(14), dp(12))
            minimumHeight = dp(52)
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, foxyC(SURFACE.toLong(), 0xFFFFFFFF), 16, stroke = accent)
        }
        // QOBEAR PATTERN (3.4.26): title takes all the slack (weight 1) and
        // pins to the row's START edge; value is WRAP_CONTENT so the title's
        // weight pushes it hard against the END edge. START/END flip with the
        // locale (needs android:supportsRtl, added in the Manifest) — title on
        // the RIGHT in Persian, value on the LEFT, exactly like the reference
        // app's Arrangement.SpaceBetween rows. One line each; the row keeps
        // its fixed 52dp height — my earlier half-width/maxLines=2 value made
        // long Persian wrap and grow the row.
        row.addView(label(title, 13f, MUTED).apply {
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.START
            textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_START
        }, LinearLayout.LayoutParams(
            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f,
        ))
        val valueLabel = label(value, 13.5f, valueColor).apply {
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.END
            textAlignment = android.view.View.TEXT_ALIGNMENT_VIEW_END
        }
        row.tag = valueLabel  // fetchFoxyQuota updates this in place
        row.addView(valueLabel, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(12) })
        return row
    }

    /** A country code → its regional-indicator flag emoji, "" if not a code. */
    private fun foxyFlag(code: String): String {
        val up = code.trim().uppercase()
        if (up.length != 2 || up[0].code !in 'A'.code..'Z'.code || up[1].code !in 'A'.code..'Z'.code) return ""
        return String(Character.toChars(0x1F1E6 + (up[0].code - 'A'.code))) +
            String(Character.toChars(0x1F1E6 + (up[1].code - 'A'.code)))
    }

    /** Violet Ink (dark) / Ice Light (light) ramp — restyles ONLY the Foxy page;
     *  every other page keeps its palette untouched. */
    private fun foxyC(dark: Long, light: Long): Int =
        if (AppAppearance.isNight(this)) dark.toInt() else light.toInt()

    /** Fields are recessed steps off the card: SURFACE on the dark card,
     *  surfaceVariant on the white one. */
    private val foxyFieldFill: Int
        get() = foxyC(SURFACE.toLong(), SURFACE_VARIANT.toLong())

    private fun foxyViolet(): Int =
        if (AppAppearance.isNight(this)) palette.violet else palette.violetText

    /** Light mode uses a soft violet rail and blue-green panels instead of the
     *  dark theme's saturated green selection surfaces. */
    private fun warpC(dark: Long, light: Long): Int =
        if (AppAppearance.isNight(this)) dark.toInt() else light.toInt()

    /** Violet-filled action button whose listener is ALWAYS attached — the click
     *  itself guards readiness, so an unready look can never mute a tap. */
    private fun foxyActionButton(title: String, ready: Boolean): TextView =
        TextView(this).apply {
            text = title
            textSize = 13.5f
            gravity = Gravity.CENTER
            // 3.4.25 (audit §6.3): zero the tracking on Persian — the buttons
            // carry translated text and letter-spacing breaks Arabic joining.
            letterSpacing = if (AppLanguage.current() == "fa") 0f else 0.02f
            textSize = 12.5f
            isClickable = true
            isFocusable = true
            setPadding(dp(12), 0, dp(12), 0)
            styleFoxyButton(this, ready)
        }

    /** The dedicated page — a faithful build of the approved mockup. */
    private fun openFoxySettingScreen() {
        foxySettingPage?.let(pageHost::removeView)
        val page = FrameLayout(this).apply { setBackgroundColor(CANVAS); isClickable = true }
        val scroll = ScrollView(this).apply { isVerticalScrollBarEnabled = false }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(16), dp(24), dp(24))
        }
        content.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { closeFoxySettingScreen() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label("\uD83E\uDD8A  " + Strings.t("Foxy Account & Setting"), 21f, INK, TypefaceStyle.MEDIUM).apply {
                setPadding(dp(4), 0, 0, 0)
                // 3.4.25 (audit §6.5): the long Persian title + emoji can clip
                // on a 360dp phone — let it take a second line instead.
                maxLines = 2
            })
        })

        val pending = com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this)

        // ── FOXY ACCOUNT card ──
        val accountCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, foxyC(SURFACE_VARIANT.toLong(), 0xFFFFFFFF), 18, stroke = foxyC(DIVIDER.toLong(), 0xFFD7DFE5))
            setPadding(dp(16), dp(14), dp(16), dp(16))
        }
        accountCard.addView(foxySectionHead("\uD83E\uDD8A " + Strings.t("Foxy Account")))

        // Firefox Accounts authentication is completed in the embedded browser.
        // MSN does not collect or store the Firefox email, password, or OTP.
        accountCard.addView(label(
            Strings.t(
                "Sign in through Firefox Accounts in the browser window. Create or use your Firefox account there, complete any email or security verification, then return to MSN. Your password and verification code never enter MSN."
            ),
            13f, foxyC(0xFFB9B9C7, 0xFF54606A),
        ), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(10)
        })

        val chip = label(Strings.t("ACCOUNT: not signed in"), 11f, foxyC(0xFFC7C7D1, 0xFF4E6069), TypefaceStyle.MEDIUM).apply {
            setPadding(dp(14), dp(8), dp(14), dp(8))
            // 3.4.25 (audit §6.3): the chip carries translated text — all-caps
            // tracking on Persian breaks the letter joining.
            letterSpacing = if (AppLanguage.current() == "fa") 0f else 0.10f
            background = roundedBackground(Color.TRANSPARENT, 14, foxyC(0xFF3A3A46, palette.divider.toLong()))
        }
        when (pending) {
            "pending" -> { chip.text = Strings.t("Waiting — check your email for the code"); chip.setTextColor(foxyViolet()); chip.background = roundedBackground(Color.TRANSPARENT, 14, foxyC(0xFF3A3A46, palette.divider.toLong())) }
            "active" -> {
                chip.text = Strings.t("ACCOUNT: signed in")
                chip.setTextColor(0xFF6B5BD6.toInt())
                chip.background = roundedBackground(0xFFE7E2FF.toInt(), 11, 0xFFC9BFFF.toInt())
            }
        }
        accountCard.addView(chip, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(12) })

        sendCodeBtn = foxyActionButton(Strings.t("Sign in with Firefox"), false)
        sendCodeBtn.setOnClickListener {
            if (com.msnguard.vpn.foxy.FoxyTunnel.signInStatus(this) == "active") {
                onFoxySignOutClicked(chip, sendCodeBtn)
            } else {
                chip.text = Strings.t("Firefox sign-in opened")
                sendCodeBtn.text = Strings.t("Opening…")
                styleFoxyButton(sendCodeBtn, false)
                com.msnguard.vpn.foxy.FoxyBrowserLogin.show(this) { result ->
                    runOnUiThread {
                        if (result.isSuccess) {
                            chip.text = Strings.t("ACCOUNT: signed in")
                            chip.setTextColor(0xFF6B5BD6.toInt())
                            chip.background = roundedBackground(0xFFE7E2FF.toInt(), 11, 0xFFC9BFFF.toInt())
                            sendCodeBtn.text = Strings.t("Sign Out")
                            styleFoxyButton(sendCodeBtn, true, 2)
                            fetchFoxyQuota(quotaRow)
                        } else {
                            chip.text = Strings.t("Firefox sign-in failed") + ": " + (result.exceptionOrNull()?.message ?: "unknown")
                            sendCodeBtn.text = Strings.t("Sign in with Firefox")
                            styleFoxyButton(sendCodeBtn, true)
                        }
                    }
                }
            }
        }
        if (pending == "active") {
            sendCodeBtn.text = Strings.t("Sign Out")
            styleFoxyButton(sendCodeBtn, true, 2)
        } else {
            styleFoxyButton(sendCodeBtn, true)
        }

        accountCard.addView(sendCodeBtn, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, dp(44),
        ).apply { topMargin = dp(16) })

        val hint = label("", 11f, MUTED).apply { setPadding(dp(2), dp(12), dp(2), 0) }
        hint.text = when (pending) {
            "active" -> Strings.t("You are signed in — traffic uses the Fastly edge. Sign Out clears the stored tokens.")
            else -> Strings.t("Firefox Accounts handles email verification and security checks in the browser. Return to MSN after sign-in.")
        }
        accountCard.addView(hint)

        // mock footer: green dot + "Traffic exits via the Fastly edge — HTTP/2 CONNECT"
        val fastlyLine = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL; setPadding(dp(2), dp(12), 0, 0) }
        fastlyLine.addView(View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply { marginEnd = dp(7) }
            background = roundedBackground(0xFF22C55E.toInt(), 4, 0xFF22C55E.toInt())
        })
        fastlyLine.addView(label(Strings.t("Traffic exits via the Fastly edge — HTTP/2 CONNECT"), 11f, foxyC(0xFF9A9AA6, 0xFF5B6D75)))
        accountCard.addView(fastlyLine)

        content.addView(accountCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(14) })

        // ── CONNECTION card (mock) ──
        val connCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = DIVIDER)
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }
        connCard.addView(foxySectionHead("\u26A1 " + Strings.t("Connection")))
        // Server row: the real location picker (the KNOWN GAP from the alpha
        // mockup — a decorative row shipped instead of a working chooser). It
        // is only usable once at least one country is cached/fetchable; until
        // then it reads "Automatic (recommended)" and the tap reports why.
        val serverRow = foxyInfoRow(Strings.t("Server"),
            com.msnguard.vpn.foxy.FoxySettings.selectedCountryCode(this)?.let { code ->
                foxyCachedCountries().firstOrNull { it.code.equals(code, true) }
                    ?.let { c -> foxyFlag(c.code) + "  " + c.name } ?: code
            } ?: Strings.t("Automatic (recommended)"),
            INK, palette.neonViolet)
        serverRow.isClickable = true
        serverRow.setOnClickListener { onFoxyServerRowClicked(serverRow) }
        connCard.addView(serverRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(8) })
        // Plain label/value rows (mock: no chevrons, not tappable). Status reads
        // the LIVE tunnel state, quota updates after sign-in.
        val foxyStatus = TunnelStatus.isActive()
        val statusRow = foxyInfoRow(Strings.t("Status"),
            if (foxyStatus) Strings.t("Connected") else Strings.t("Disconnected"),
            if (foxyStatus) foxyC(0xFF27C93F, 0xFF0A7340) else MUTED,
            palette.neonBlue)
        connCard.addView(statusRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(8) })
        quotaRow = foxyInfoRow(Strings.t("Monthly quota"), Strings.t("Shows after sign-in"), MUTED, palette.amber)
        connCard.addView(quotaRow, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(8) })
        content.addView(connCard, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(14) })

        // Foxy-only anti-censorship and performance controls. These settings
        // are consumed by FoxyTunnel/H2UpstreamSession only.
        val tuningCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = Sculpt.sculptedBackground(resources.displayMetrics.density, SURFACE_VARIANT, 18, stroke = DIVIDER)
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }
        tuningCard.addView(foxySectionHead(Strings.t("Anti-Censorship & Performance")))
        val tlsRow = foxyInfoRow(
            Strings.t("TLS fragmentation"),
            when (com.msnguard.vpn.foxy.FoxySettings.tlsSplitMode(this)) {
                com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.OFF -> Strings.t("Disabled")
                com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.FIRST_BYTE -> Strings.t("First byte")
                com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.SNI -> Strings.t("Before SNI")
            }, INK, palette.neonViolet,
        )
        tlsRow.setOnClickListener {
            val values = com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.entries.toList()
            showChoiceSheet(
                title = Strings.t("TLS fragmentation"),
                subtitle = Strings.t("These controls affect Foxy only. Changes apply on the next Foxy connection."),
                options = values,
                selected = com.msnguard.vpn.foxy.FoxySettings.tlsSplitMode(this),
                label = {
                    when (it) {
                        com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.OFF -> Strings.t("Disabled")
                        com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.FIRST_BYTE -> Strings.t("First byte")
                        com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.SNI -> Strings.t("Before SNI")
                    }
                },
                description = { "" },
            ) { chosen ->
                com.msnguard.vpn.foxy.FoxySettings.saveTlsSplitMode(this, chosen)
                (tlsRow.tag as? TextView)?.text = when (chosen) {
                    com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.OFF -> Strings.t("Disabled")
                    com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.FIRST_BYTE -> Strings.t("First byte")
                    com.msnguard.vpn.foxy.FoxySettings.TlsSplitMode.SNI -> Strings.t("Before SNI")
                }
            }
        }
        tuningCard.addView(tlsRow, LinearLayout.LayoutParams(-1, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        val streams = com.msnguard.vpn.foxy.FoxySettings.multiplexStreams(this)
        val muxRow = foxyInfoRow(Strings.t("Multiplex concurrency"), "$streams ${Strings.t("streams")}", INK, palette.neonBlue)
        muxRow.setOnClickListener {
            val values = listOf(4, 8, 16, 32, 64)
            showChoiceSheet(
                title = Strings.t("Multiplex concurrency"),
                subtitle = Strings.t("These controls affect Foxy only. Changes apply on the next Foxy connection."),
                options = values,
                selected = streams,
                label = { "$it ${Strings.t("streams")}" },
                description = { "" },
            ) { chosen ->
                com.msnguard.vpn.foxy.FoxySettings.saveMultiplexStreams(this, chosen)
                (muxRow.tag as? TextView)?.text = "$chosen ${Strings.t("streams")}"
            }
        }
        tuningCard.addView(muxRow, LinearLayout.LayoutParams(-1, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })

        // FoxyVPN 2.0.3/2.0.4 relayer: pick how Foxy's control-plane requests
        // reach Mozilla when the direct path is blocked (failover codes or a
        // dead network). The candidate relayer list itself comes from the
        // remote config; only the provider choice is stored here.
        val relayerRow = foxyInfoRow(
            Strings.t("Relayer"),
            foxyRelayerProviderLabel(com.msnguard.vpn.foxy.FoxySettings.relayerProvider(this)),
            INK, palette.amber,
        )
        relayerRow.setOnClickListener { chooseFoxyRelayer(relayerRow) }
        tuningCard.addView(relayerRow, LinearLayout.LayoutParams(-1, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(8) })
        tuningCard.addView(label(Strings.t("These controls affect Foxy only. Changes apply on the next Foxy connection."), 11f, MUTED).apply { setPadding(dp(2), dp(12), 0, 0) })
        content.addView(tuningCard, LinearLayout.LayoutParams(-1, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(14) })

        scroll.addView(content, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ))
        page.addView(scroll, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        page.setOnApplyWindowInsetsListener { _, insets ->
            content.setPadding(dp(24), insets.systemWindowInsetTop + dp(16), dp(24), insets.systemWindowInsetBottom + dp(24)); insets
        }
        foxySettingPage = page; pageHost.addView(page); page.requestApplyInsets(); animatePageOpen(page)
        staggerListItems(content)
        if (pending == "active") fetchFoxyQuota(quotaRow)
    }

    /** Logs out of the Foxy account and rebuilds the screen. */
    private fun onFoxySignOutClicked(chip: TextView, sendBtn: TextView) {
        com.msnguard.vpn.foxy.FoxyTunnel.signOut(this)
        chip.text = Strings.t("ACCOUNT: not signed in")
        chip.setTextColor(MUTED)
        chip.background = roundedBackground(Color.TRANSPARENT, 11, foxyC(0xFF3A3A46, palette.divider.toLong()))
        sendBtn.text = Strings.t("Sign in with Firefox")
        styleFoxyButton(sendBtn, true)
        toastShort(Strings.t("Foxy account signed out"))
    }

    private fun closeFoxySettingScreen() { foxySettingPage?.let { animatePageClose(it) { foxySettingPage = null } }; openSettingsScreen() }

    /** Localized label for a Foxy relayer provider constant. */
    private fun foxyRelayerProviderLabel(provider: String): String = when (provider.trim().uppercase()) {
        RELAYER_DIRECT -> Strings.t("Direct connection")
        RELAYER_CUSTOM -> Strings.t("Custom")
        else -> Strings.t("Automatic (recommended)")
    }

    /** Foxy page Relayer row: provider choice sheet; Custom opens a URL
     *  prompt (FoxyVPN 2.0.3/2.0.4 relayer port). */
    private fun chooseFoxyRelayer(relayerRow: android.view.View) {
        val providers = listOf(RELAYER_DIRECT, RELAYER_AUTOMATIC, RELAYER_CUSTOM)
        showChoiceSheet(
            title = Strings.t("Relayer"),
            subtitle = Strings.t("Relay Foxy requests through a backup server when direct access is blocked."),
            options = providers,
            selected = com.msnguard.vpn.foxy.FoxySettings.relayerProvider(this),
            label = { foxyRelayerProviderLabel(it) },
            description = { "" },
        ) { chosen ->
            if (chosen == RELAYER_CUSTOM) {
                promptFoxyCustomRelayerUrl { url ->
                    com.msnguard.vpn.foxy.FoxySettings.saveRelayer(this, chosen, url)
                    val scheme = url.substringBefore("://").ifBlank { "custom" }
                    ConnectionLog.record("Foxy: relayer set to custom ($scheme)")
                    (relayerRow.tag as? TextView)?.text = foxyRelayerProviderLabel(chosen)
                }
            } else {
                com.msnguard.vpn.foxy.FoxySettings.saveRelayer(
                    this, chosen, com.msnguard.vpn.foxy.FoxySettings.customRelayerUrl(this))
                ConnectionLog.record("Foxy: relayer set to $chosen")
                (relayerRow.tag as? TextView)?.text = foxyRelayerProviderLabel(chosen)
            }
        }
    }

    /** URL entry sheet for the Custom relayer provider; validates http/https
     *  and a non-empty host before saving. */
    private fun promptFoxyCustomRelayerUrl(onSaved: (String) -> Unit) {
        val dialog = Dialog(this).apply { requestWindowFeature(Window.FEATURE_NO_TITLE) }
        val field = EditText(this).apply {
            setText(com.msnguard.vpn.foxy.FoxySettings.customRelayerUrl(this@MainActivity))
            hint = "https://example.org"
            setTextColor(INK)
            setHintTextColor(MUTED)
            setSingleLine(true)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            setPadding(dp(18), 0, dp(18), 0)
            background = roundedBackground(SURFACE_VARIANT, 16, SURFACE_VARIANT)
        }
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(24), dp(24), dp(24))
            background = roundedBackground(SURFACE, 28, SURFACE)
        }
        sheet.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(createHeaderBackButton { dialog.dismiss() }, LinearLayout.LayoutParams(dp(48), dp(48)))
            addView(label(Strings.t("Custom relayer URL"), 22f, INK, TypefaceStyle.MEDIUM))
        })
        sheet.addView(label(Strings.t("Relay Foxy requests through a backup server when direct access is blocked."), 14f, MUTED), LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(48); topMargin = dp(-4); bottomMargin = dp(20) })
        sheet.addView(field, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))
        sheet.addView(createSettingsButton(Strings.t("Save")) {
            val url = field.text.toString().trim()
            // Empty is a real error, not "clear": provider stays CUSTOM while
            // the URL becomes "", getCandidateRelayers turns that into DIRECT
            // silently, and the settings row keeps claiming a custom relayer
            // (v3.2.27 audit). Switch back to Automatic instead of saving blank.
            if (url.isEmpty()) {
                field.error = Strings.t("Enter a valid http or https URL")
                return@createSettingsButton
            }
            if (!com.msnguard.vpn.foxy.FoxySettings.validCustomRelayerUrl(url)) {
                field.error = Strings.t("Enter a valid http or https URL")
                return@createSettingsButton
            }
            onSaved(url)
            dialog.dismiss()
        }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(16) })
        dialog.setContentView(FrameLayout(this).apply {
            setPadding(dp(16), 0, dp(16), dp(16))
            addView(sheet)
        })
        dialog.show()
        dialog.window?.apply {
            mirrorDialog(dialog)
            setBackgroundDrawable(android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT))
            setDimAmount(0.62f)
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT)
            setGravity(Gravity.BOTTOM)
        }
    }

    /** The Foxy page's Server row: open a real country chooser over the
     *  cached RemoteSettings list, falling back to a live fetch. */
    private fun foxyCachedCountries() = com.msnguard.vpn.foxy
        .ServerListClient(this).loadCachedCountries()

    private fun onFoxyServerRowClicked(serverRow: android.view.View) {
        val cached = foxyCachedCountries()
        Thread {
            var countries = cached
            if (countries.isEmpty()) {
                try {
                    countries = kotlinx.coroutines.runBlocking {
                        com.msnguard.vpn.foxy.ServerListClient(this@MainActivity).fetchCountries()
                    }
                } catch (e: Exception) {
                    ConnectionLog.record("Foxy: server list fetch failed — " + (e.message ?: "unknown"))
                }
            }
            val measured = runCatching {
                kotlinx.coroutines.runBlocking {
                    com.msnguard.vpn.foxy.FoxyCountryPing.measure(countries)
                }
            }.getOrDefault(countries)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (countries.isEmpty()) {
                    toastShort(Strings.t("Server list unavailable — check your connection"))
                    return@runOnUiThread
                }
                val selected = com.msnguard.vpn.foxy.FoxySettings.selectedCountryCode(this)
                // display-only alphabetical order — the saved value is the country
                // CODE, never the index, so connect behavior is untouched
                val sorted = measured.sortedBy { it.name.lowercase() }
                val names = arrayOf("⚙️ " + Strings.t("Automatic (recommended)")) +
                                    sorted.map { foxyFlag(it.code) + "  " + it.displayNameWithPing() }.toTypedArray()
                val checked = if (selected == null) 0 else
                    1 + sorted.indexOfFirst { it.code.equals(selected, true) }.coerceAtLeast(-1)
                AlertDialog.Builder(this)
                    .setTitle(Strings.t("Server"))
                    .setSingleChoiceItems(names, checked) { dialog, which ->
                        if (which == 0) {
                            com.msnguard.vpn.foxy.FoxySettings.saveSelectedCountryCode(this, null)
                            ConnectionLog.record("Foxy: location set to Automatic")
                        } else {
                            val country = sorted[which - 1]
                            com.msnguard.vpn.foxy.FoxySettings.saveSelectedCountryCode(this, country.code)
                            ConnectionLog.record("Foxy: location set to " + country.name + " (" + country.code + ")")
                        }
                        (serverRow.findViewById<TextView>(android.R.id.text2) // not used; kept null-safe
                            ?: (serverRow.tag as? TextView)).apply {
                            this?.text = if (which == 0) Strings.t("Automatic (recommended)")
                                else foxyFlag(sorted[which - 1].code) + "  " + sorted[which - 1].displayNameWithPing()
                        }
                        dialog.dismiss()
                    }
                    .setNegativeButton(Strings.t("Cancel"), null)
                    .show()
                    .also { mirrorDialog(it) }
            }
        }.start()
    }

    /** One place for the Violet Ink / Ice Light button, shared by every Foxy button.
     *  Tones: 0 idle (recessed, muted) · 1 violet ready · 2 black Sign Out ·
     *  3 green Signed In — a signed-in state must never look switched off. */
    private fun styleFoxyButton(btn: TextView, ready: Boolean, tone: Int = if (ready) 1 else 0) {
        btn.alpha = 1f
        when (tone) {
            1 -> {
                btn.setTextColor(0xFFFFFFFF.toInt())
                btn.background = roundedBackground(0xFF6B5BD6.toInt(), 10, 0xFF6B5BD6.toInt())
            }
            2 -> { // solid black plate in both palettes, clearly alive
                btn.setTextColor(foxyC(0xFFEAF6F3, 0xFFFFFFFF))
                btn.background = roundedBackground(foxyC(0xFF14161E, 0xFF111A1F), 10, foxyC(0xFF3A3A46, 0xFF2A3340))
            }
            3 -> { // green plate, dark label on both greens for contrast
                btn.setTextColor(foxyC(0xFF04210B, 0xFF04210B))
                btn.background = roundedBackground(foxyC(0xFF27C93F, 0xFF17A05E), 10, foxyC(0xFF27C93F, 0xFF17A05E))
            }
            else -> {
                btn.setTextColor(foxyC(0xFF6D6D78, 0xFF9A9EAE))
                btn.background = roundedBackground(foxyFieldFill, 10, DIVIDER)
            }
        }
    }

    private fun fetchFoxyQuota(row: LinearLayout?) {
        val ref = row ?: return
        Thread {
            try {
                val auth = kotlinx.coroutines.runBlocking {
                    com.msnguard.vpn.foxy.FoxyTunnel.ensureAccessToken(this@MainActivity)
                }
                val entitlement = kotlinx.coroutines.runBlocking {
                    com.msnguard.vpn.foxy.GuardianClient().fetchUserInfo(
                        com.msnguard.vpn.foxy.GUARDIAN_ENDPOINT_DEFAULT, auth.accessToken,
                    )
                }
                val remaining = entitlement.quotaRemaining
                val quotaText = when {
                    remaining == null -> Strings.t("Unlimited")
                    else -> "%.1f GB remaining".format(remaining.shr(20).toFloat() / 1024f)
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    (ref.tag as? TextView)?.text = quotaText
                }
            } catch (_: Exception) { }
        }.start()
    }

    /** Same-thread UI result writer for the Foxy state chip. */
    private fun FoxyUiResult(statusChip: TextView, message: String) {
        runOnUiThread {
            if (isFinishing || isDestroyed) return@runOnUiThread
            statusChip.text = message
            statusChip.setTextColor(0xFFFF5F56.toInt())
        }
    }


    /**
     * The config for the next connect.
     *
     * The chain marker replaces the protocol only when PSIPHON is selected and the
     * card is armed: it is Psiphon's chain marker specifically, and the service
     * dispatches on it into the Psiphon-over-WARP path.
     *
     * Tor deliberately has no marker. Its config stays plain `tor` and the service
     * asks [TorManager.chainArmed] on the way in, because the answer also depends on
     * the Tor mode (obfs4 and Snowflake cannot be chained) and that rule already
     * lives in TorManager. Encoding it in the protocol string here would put the
     * same decision in two places.
     */
    private fun configJson(): String {
        val chained = chainArmed(Protocol.PSIPHON) && selectedProtocol == Protocol.PSIPHON
        return if (chained) {
            CoreConfig.json(this, MsnGuardVpnService.CHAIN_PROTOCOL_MARKER.lowercase())
        } else {
            CoreConfig.json(this, selectedProtocol.coreName)
        }
    }
    private fun renderStatus() {
        if (!TunnelStatus.isActive() && isTunnelActive()) {
            NativeCore.lastError().takeIf(String::isNotBlank)?.let(::showFailure) ?: showDisconnected(Strings.t("Tunnel stopped unexpectedly"))
        }
    }

    /**
     * Paints the screen as connected when a tunnel is already up but this UI never
     * saw the broadcast that said so.
     *
     * Two ways in, and both are normal use rather than edge cases:
     *  - the activity was destroyed and is being recreated (rotation, process
     *    restart, launched fresh from the launcher while the service runs);
     *  - the activity was only STOPPED and is resuming. [statusReceiver] is
     *    registered in onStart and unregistered in onStop, so a tunnel raised from
     *    the Quick Settings tile while the app sat in Recents broadcasts CONNECTED
     *    to nobody. The instance survives, so onCreate does not run again, and the
     *    dial stayed on "Not connected" while the metrics underneath it counted
     *    real traffic.
     *
     * Deliberately does NOT run the verification gate. That gate exists to catch a
     * handshake that passes while no payload crosses, and it belongs to the
     * connect that is in progress; a tunnel that is already established and
     * carrying traffic has answered the question. Adopting through the gate would
     * also paint "Verifying" over a working session every time the user opens the
     * app.
     *
     * @return true when it took over the paint, so the caller can skip the
     *   disconnected-path work it would otherwise do.
     */
    private fun adoptRunningTunnel(): Boolean {
        if (!TunnelStatus.isActive()) return false
        // A connect this screen started is mid-verification: leave it alone, the
        // gate owns the paint until it proves or fails the tunnel.
        if (verifyInFlight || visualState == OrbitDialView.State.CONNECTING) return false
        // Already painted live — nothing to adopt. DEGRADED counts: the auto-ping
        // owns recovery from there and must not be reset to CONNECTED here.
        if (isTunnelActive()) return false
        showConnected(restored = true)
        // showConnected(restored = true) deliberately skips these so a mid-session
        // health check does not re-probe on every ping. Adoption is not that case:
        // the latency chip and the IP card have never been filled in for this
        // session, so ask once now and keep the poller running.
        startAutoPing()
        pingConnection()
        refreshPublicIp()
        return true
    }

    private fun showConnecting(detail: String? = null, progress: Int = -1, steps: Int = 0) {
        // The percentage arrives on its own broadcasts, most of which carry no new
        // text, so it is applied before the shared progress renderer rather than
        // through it.
        orbitDial.progressPercent = progress
        // "· 2/5" step counter: derived from the same percentage the service
        // publishes, so the dial (percent) and the line (n/N) can never disagree.
        // steps == 0 (Tor: continuous bootstrap %) → no counter.
        val base = detail ?: Strings.tf("Starting %s tunnel", transportLabel())
        val line = if (steps > 0 && progress in 1..100) {
            val step = (steps * progress + 99) / 100
            "$base · ${step.coerceIn(1, steps)}/$steps"
        } else {
            base
        }
        // 3.4.71: on the DNS rail the engine is already scanning resolvers while
        // this row still shows its start percentage — the ticker paints the real
        // counts over the detail line until the listener answers.
        if (selectedProtocol == Protocol.MASTERDNS) startDnsScanTicker()
        showConnectionProgress(Strings.t("Connecting"), line)
    }

    private fun showStarting() {
        // STARTING and SCANNING are also CONNECTING on the dial, so a stale
        // percentage from the previous attempt would still be drawn.
        orbitDial.progressPercent = -1
        showConnectionProgress(Strings.t("Starting"), "Preparing ${transportLabel()} tunnel")
    }

    private fun showScanning() {
        orbitDial.progressPercent = -1
        showConnectionProgress(Strings.t("Scanning"), Strings.t("Finding the best MASQUE gateway"))
    }

    private fun showConnectionProgress(title: String, detail: String) {
        exitLookupAllowed = false
        ipRequest++
        countryRequest++
        ipRefreshPending = false
        ipRetryHandler.removeCallbacks(ipRetryRunnable)
        latencyRequest++
        chipLatency.text = Strings.t("Latency —")
        visualState = OrbitDialView.State.CONNECTING
        orbitDial.state = visualState
        renderStatusLed()
        // The headline is text, so it takes the text-safe accent. On the dark
        // palette PRIMARY_TEXT == primary, so this is a no-op there.
        connectionTitle.setTextColor(PRIMARY_TEXT)
        connectionTitle.text = title
        connectionDetail.text = detail
        footerWave.setLit(false)
        setModeEnabled(false)
    }

    private fun showConnected(restored: Boolean = false) {
        // 3.4.71: connected — the scan numbers stop being shown, even if the
        // engine keeps scanning in the background (the early-connect case).
        // 3.4.72: a SlipNet display scan is also ended here — its numbers only
        // describe the connect, and it would otherwise keep probing after it.
        // 3.4.86: except in proxy mode, where the session is proven by its s0
        // listener while the engine is in the middle of its scan — there the
        // numbers are the only thing that tells the user the connect is still
        // working, so the ticker keeps running until the scan settles.
        val proxyScanAfterConnect =
            TunnelStatus.isProxyMode && isDnsSession() && !dnsScanFinished()
        if (proxyScanAfterConnect) startDnsScanTicker() else stopDnsScanTicker()
        DnsDisplayScan.cancel()
        visualState = OrbitDialView.State.CONNECTED
        // The screen now claims the session — tell the row it may too. This
        // covers every route here: the verification gate passing, the two
        // engine-bypass paths, and the restored-on-recreate paint.
        reportVerifyState(MsnGuardVpnService.VERIFY_PHASE_CONNECTED)
        exitLookupAllowed = true
        orbitDial.state = visualState
        orbitDial.progressPercent = -1
        renderStatusLed()
        pingFailureStreak = 0
        connectionTitle.setTextColor(palette.connectedText)
        connectionTitle.text = Strings.t("Connected")
        connectionDetail.text = when {
            // Proxy mode first: it is the one case where "tunnel is active" would be
            // read as "my phone is protected", which is exactly what it is not. The
            // port is repeated here because this is the line the user looks at right
            // after connecting, and it is what they must type into Telegram.
            //
            // The chain is named when it is running, because in SOCKS mode the two
            // sessions look identical on this line otherwise — same port, same
            // "SOCKS proxy" — while one of them is riding a WARP leg that is the
            // reason it works at all on a blocking carrier.
            CoreConfig.proxyOnly(this) && chainRunning() ->
                Strings.tf("SOCKS proxy on %s · over WARP", proxyReachLine())
            CoreConfig.proxyOnly(this) ->
                Strings.tf("SOCKS proxy on %s", proxyReachLine())
            // Say what is actually carrying traffic. With the chain armed the rail
            // reads PSIPHON or TOR, so "<transport> tunnel is active" hides the WARP
            // leg that is doing the circumvention.
            chainRunning() && restored -> Strings.tf("%s over WARP recovered", transportLabel())
            chainRunning() -> Strings.tf("%s over WARP is active", transportLabel())
            restored -> Strings.tf("%s tunnel recovered", transportLabel())
            else -> Strings.tf("%s tunnel is active", transportLabel())
        }
        // 3.4.86: this line is what the proxy-mode scan hands back to when the
        // engine's scan settles; cached here because nothing else rewrites it
        // while the session stays connected.
        connectedDetailText = connectionDetail.text?.toString()
        footerWave.setLit(true)
        chipLatency.text = Strings.t("Latency …")
        startSessionTimer(restored)
        setModeEnabled(false)
        if (!restored) {
            pingConnection()
            startAutoPing()
            refreshPublicIp()
        }
    }

    private fun showDegraded() {
        if (!isTunnelActive()) return
        visualState = OrbitDialView.State.DEGRADED
        exitLookupAllowed = false
        orbitDial.state = visualState
        renderStatusLed()
        // Amber, but the readable amber: this is text on the card, and on the
        // light palette the vivid amber sits at 4.4:1 while the text amber is 7.3:1.
        connectionTitle.setTextColor(AMBER_TEXT)
        connectionTitle.text = Strings.t("Connection degraded")
        connectionDetail.text = Strings.t("Tunnel is active; HTTP health check failed")
        footerWave.setLit(false)
        chipLatency.text = Strings.t("Latency n/a")
    }

    private fun showFailure(detail: String? = null) {
        latencyRequest++
        cancelVerification()
        // Belongs to the tunnel that just died; keeping it would show a stale exit
        // next to a failure message.
        clearCoreExitIp()
        chipLatency.text = Strings.t("Latency —")
        visualState = OrbitDialView.State.FAILED
        exitLookupAllowed = false
        orbitDial.state = visualState
        renderStatusLed()
        stopSessionTimer()
        connectionTitle.setTextColor(ERROR_TEXT)
        connectionTitle.text = Strings.t("Connection failed")
        footerWave.setLit(false)
        connectionDetail.text = detail ?: Strings.t("Check the server and try again")
        setModeEnabled(true)
        // 3.4.82 (work 2): no session, no counts.
        refreshMasterDnsResolverCards()
    }

    private fun showDisconnected(detail: String = Strings.t("Tap the dial to connect")) {
        latencyRequest++
        // 3.4.71: no session, no scan line.
        stopDnsScanTicker()
        cancelVerification()
        clearCoreExitIp()
        stopAutoPing()
        chipLatency.text = Strings.t("Latency —")
        visualState = OrbitDialView.State.DISCONNECTED
        exitLookupAllowed = true
        orbitDial.state = visualState
        renderStatusLed()
        stopSessionTimer()
        resetMetrics()
        connectionTitle.setTextColor(INK)
        connectionTitle.text = Strings.t("Not connected")
        footerWave.setLit(false)
        connectionDetail.text = detail
        setModeEnabled(true)
        // 3.4.82 (work 2): a dash, never the count the last session left.
        refreshMasterDnsResolverCards()
        refreshPublicIp()
    }

    /**
     * Session timer. [restored] means the UI reattached to a tunnel that was
     * already up — the service knows when it connected, so ask it rather than
     * restarting the clock at zero and lying to the user.
     */
    private fun startSessionTimer(restored: Boolean) {
        val serviceStart = MsnGuardVpnService.connectedSinceElapsed()
        sessionStartedAt = when {
            serviceStart > 0L -> serviceStart
            sessionStartedAt > 0L && restored -> sessionStartedAt
            else -> android.os.SystemClock.elapsedRealtime()
        }
        sessionHandler.removeCallbacks(sessionTicker)
        sessionHandler.post(sessionTicker)
    }

    private fun stopSessionTimer() {
        sessionHandler.removeCallbacks(sessionTicker)
        sessionStartedAt = 0L
        orbitDial.timerText = ""
    }

    private fun formatUptime(elapsedMs: Long): String {
        val total = (elapsedMs / 1000L).coerceAtLeast(0L)
        val hours = total / 3600L
        val minutes = (total % 3600L) / 60L
        val seconds = total % 60L
        return String.format(java.util.Locale.US, "%02d:%02d:%02d", hours, minutes, seconds)
    }

    private fun resetMetrics() {
        tileDown.setValue("0", "B")
        tileUp.setValue("0", "B")
        tileSpeed.setValue("0", "B/S")
        tileDown.resetBars()
        tileUp.resetBars()
        tileSpeed.resetBars()
        exitNodeCard.resetSpark()
    }

    /** Splits a byte count into a scaled number and its unit for the tiles. */
    private fun scaleBytes(bytes: Long): Pair<String, String> = when {
        bytes < 1_024L -> bytes.toString() to "B"
        bytes < 1_048_576L -> (bytes / 1_024L).toString() to "KB"
        bytes < 1_073_741_824L -> String.format(java.util.Locale.US, "%.1f", bytes / 1_048_576.0) to "MB"
        else -> String.format(java.util.Locale.US, "%.2f", bytes / 1_073_741_824.0) to "GB"
    }

    /**
     * Splits a byte-per-second rate into a scaled number and its unit.
     *
     * Separate from [scaleBytes] only in its unit strings, but the bottom tier is
     * the point: at Iranian mobile speeds a KB/s-floored tile spent most of its
     * time reading a flat `0` on a tunnel that was moving data, so idle and broken
     * looked identical. Showing B/S under a kilobyte keeps a live number on screen.
     */
    private fun scaleSpeed(bytesPerSecond: Long): Pair<String, String> = when {
        bytesPerSecond < 1_024L -> bytesPerSecond.toString() to "B/S"
        bytesPerSecond < 1_048_576L -> (bytesPerSecond / 1_024L).toString() to "KB/S"
        else -> String.format(java.util.Locale.US, "%.1f", bytesPerSecond / 1_048_576.0) to "MB/S"
    }

    /** Pushes the latest traffic sample into the three home-screen tiles. */
    private fun renderHomeMetrics() {
        val (downValue, downUnit) = scaleBytes(trafficRx)
        val (upValue, upUnit) = scaleBytes(trafficTx)
        tileDown.setValue(downValue, downUnit)
        tileUp.setValue(upValue, upUnit)
        val combined = trafficSpeedRx + trafficSpeedTx
        val (speedValue, speedUnit) = scaleSpeed(combined)
        tileSpeed.setValue(speedValue, speedUnit)
        // Bars are relative to a 512 KB/s ceiling — a realistic mobile-tunnel
        // full scale. The old 4 MB/s ceiling squashed every real sample into the
        // bottom 5% of the sparkline, so the bars never visibly moved.
        val ceiling = 512.0
        val kbPerSecond = combined / 1_024.0
        tileDown.push((trafficSpeedRx / 1_024.0 / ceiling).toFloat().coerceIn(0.04f, 1f))
        tileUp.push((trafficSpeedTx / 1_024.0 / ceiling).toFloat().coerceIn(0.04f, 1f))
        tileSpeed.push((kbPerSecond / ceiling).toFloat().coerceIn(0.04f, 1f))
        exitNodeCard.pushSample((kbPerSecond / ceiling).toFloat().coerceIn(0.04f, 1f))
    }

    private fun setModeEnabled(enabled: Boolean) {
        // Idempotent, because this is the hot path. Every CONNECTING broadcast ends
        // in showConnectionProgress(), which ends here, and a single connect emits a
        // dozen of them — Tor alone reports 15 bootstrap percentages. The work below
        // rebuilds both cards from scratch (four RippleDrawables for the chain card,
        // three for Smart Split, plus their badge backgrounds), so repeating it for
        // a flag that has not moved was pure repaint: the OVER WARP / Smart Split
        // area ticked its way through every connect.
        //
        // The rail is asked as well as the flag: it is the one control whose enabled
        // state can be out of step with [modeControlsEnabled] after a page rebuild,
        // and a return that left it wrong would lock or unlock it for good.
        if (modeControlsEnabled == enabled && transportRail.isEnabled == enabled) return
        transportRail.isEnabled = enabled
        // Arming or disarming mid-session would leave the running tunnel and the
        // card disagreeing, and the change only takes effect on the next connect
        // anyway. Locked while connected, like the rail.
        modeControlsEnabled = enabled
        renderChainCard()
        // The settings page can be open behind the dial while a connect completes,
        // and every gated row reads this flag. Without this repaint the rows keep
        // whatever availability they were given when the page was built, so a
        // session started from the dial left the whole page live and tapping a row
        // opened a sheet whose choice could not apply. The refs are null when the
        // page is closed, so this is a no-op then.
        refreshPsiphonRows()
        refreshShardRows()
    }

    /**
     * Which preference key holds the over-WARP switch for [protocol].
     *
     * Two keys, not one. The chain applies to Psiphon and to Tor, but they are
     * separate features with separate evidence behind them, and one shared key
     * would mean arming the chain for Psiphon silently changed how Tor connects —
     * a setting the user never touched altering a transport they did not select.
     * [TorManager.chainArmed] reads the Tor one on the service side, so the two
     * sides cannot drift.
     */
    private fun chainPrefKey(protocol: Protocol): String =
        if (protocol == Protocol.TOR) TorManager.CHAIN_ARMED_PREF else CHAIN_ARMED

    /**
     * Whether the chain applies to the current selection at all.
     *
     * Tor adds a second condition Psiphon does not have: only Direct and Meek were
     * measured working inside a proxy, so with obfs4 or Snowflake pinned there is
     * nothing the chain could carry. Mirrors [TorManager.isChainable] — the same
     * rule has to hold on both sides or the switch would offer something the
     * service refuses to do.
     */
    private fun chainApplies(): Boolean = when (selectedProtocol) {
        Protocol.PSIPHON -> true
        Protocol.TOR -> TorManager.isChainable(this, torMode())
        else -> false
    }

    /** Whether the chain choice applies to the tunnel that is running now. */
    private fun chainRunning(): Boolean = chainArmed() && chainApplies()

    /**
     * Paints the chain card for the current transport and connection state.
     *
     * Three independent reasons it can be unavailable, in the order the user can
     * act on them:
     *
     *  - a Tor mode that cannot be chained: obfs4 and Snowflake were never
     *    measured working through a proxy, so the chain is refused for them
     *    rather than offered and then ignored. Naming the mode makes the fix
     *    obvious — switch Tor to Auto, Direct or Meek.
     *  - not on PSIPHON or TOR: the chain wraps one of those two in WARP, so on
     *    MASQUE/WireGuard/WoW there is nothing to wrap. Disabled rather than
     *    hidden, so the feature stays discoverable with its precondition visible.
     *  - connected: the same lock the transport rail gets, since the choice only
     *    takes effect on the next connect.
     *
     * The armed preference is deliberately left untouched while unavailable, so
     * switching away and back restores the user's choice instead of clearing it.
     */
    private fun renderChainCard() {
        val applies = chainApplies()
        val reason = when {
            selectedProtocol == Protocol.TOR && !TorManager.isChainable(this, torMode()) ->
                // Manual is refused for a reason that lives in the pasted lines,
                // not in the mode, so the blocker names the line to fix. Saying
                // "not available with Manual bridge" would send the user looking
                // for a setting to change instead.
                if (torMode() == TorManager.TorMode.MANUAL) {
                    TorManager.manualChainBlocker(this) ?: Strings.t("not available with your bridges")
                } else {
                    Strings.tf("not available with %s", torMode().label)
                }
            !applies -> Strings.t("only for the PSIPHON and TOR transports")
            !modeControlsEnabled -> Strings.t("disconnect to change")
            else -> null
        }
        // Which transport is being wrapped, so the card cannot read
        // "PSIPHON OVER WARP" while the rail has Tor selected.
        chainCard.setInner(if (selectedProtocol == Protocol.TOR) Strings.t("Tor") else Strings.t("Psiphon"))
        // Two separate facts, and collapsing them was a bug: "locked" is not the
        // same as "does not apply". Connected on Psiphon is locked but fully
        // applicable — the chain is carrying the session — so the card must keep
        // showing CHAINED instead of dropping to N/A and going dark.
        chainCard.setUnavailable(reason, applicable = applies)
        // Name the pinned transport on the card. Without this, a pin set in settings
        // is invisible here and the card would still read "auto transport" while the
        // connect path used only WireGuard.
        //
        // Reads whichever pin belongs to the selected inner tunnel — the two keys are
        // independent, so showing Psiphon's while Tor is selected would misreport
        // what the next connect will actually do.
        val activeOuter = if (selectedProtocol == Protocol.TOR) {
            torChainOuterMode()
        } else {
            chainOuterMode()
        }
        chainCard.setOuterSummary(
            if (activeOuter == ChainOuterMode.AUTO) {
                Strings.t("auto transport")
            } else {
                Strings.tf("via %s", activeOuter.label)
            }
        )
        chainCard.setArmed(chainArmed())
        // Exactly one of the three slot cards is shown, and the swap happens
        // here so there is a single place that decides which control the user
        // sees. GONE and not merely disabled: a permanently-N/A card in the
        // SHARD or MASQUE case would be dead furniture on the app's most-used
        // screen.
        val shardSelected = selectedProtocol == Protocol.SHARD
        val masqueSelected = selectedProtocol == Protocol.MASQUE
        val wowSelected = selectedProtocol == Protocol.WARP_IN_WARP
        val wireguardSelected = selectedProtocol == Protocol.WIREGUARD
        // WoW hands its slot to the gool card: the chain card would only sit
        // there greyed ("only for the PSIPHON and TOR transports"), and the
        // gool carrier choice is what actually belongs under a WoW selection.
        chainCard.visibility = if (!shardSelected && !masqueSelected && !wowSelected && !wireguardSelected) View.VISIBLE else View.GONE
        smartSplitCard.visibility = if (shardSelected) View.VISIBLE else View.GONE
        mimCard.visibility = if (masqueSelected) View.VISIBLE else View.GONE
        goolCard.visibility = if (wowSelected) View.VISIBLE else View.GONE
        // WireGuard hands its slot to the masque-carrier card (3.2.45), exactly
        // the way WoW hands its slot to the gool card.
        wgOverMasqueCard.visibility = if (wireguardSelected) View.VISIBLE else View.GONE
        renderSmartSplitCard()
        renderMimCard()
        renderGoolCard()
        renderWgOverCard()
        // The AI MODE chip rides the chip line, but the same repaint decides
        // transport applicability and the connected lock, so it is painted here
        // too — one place, the same rules as the cards.
        // The settings page carries the same switch, so keep it in step whenever the
        // card is repainted — arming from the home screen must not leave a stale
        // "off" behind in settings.
        refreshPsiphonRows()
        refreshShardRows()

    }

    /**
     * Whether the next connect should chain the selected transport over WARP.
     *
     * Defaults to ON. The chain is the configuration that actually gets through on
     * the hostile Iranian carriers this app exists for, so a user who picks Psiphon
     * and connects should get it without having to find a second switch first —
     * which is the same one-click-connect rule the rest of the app follows.
     *
     * The default only applies until the user expresses a preference. [setChainArmed]
     * records that they did, so an explicit "off" is remembered and is NOT quietly
     * re-armed on the next launch.
     */
    private fun chainArmed(protocol: Protocol = selectedProtocol): Boolean =
        preferences().getBoolean(chainPrefKey(protocol), chainDefault(protocol))

    /**
     * The default each chain key reads back with before the user ever toggles it.
     *
     * This has to be the SAME constant the service side reads for that key, and
     * the two sides disagreed for Tor: the toggle row default on this side was
     * [CHAIN_ARMED_DEFAULT] (false then) while TorManager arms its key with true — so on
     * a fresh install the switch painted OFF, yet the service chained Tor into
     * WARP. Field report: "the switch is off but Tor still connected through
     * WARP; toggling it on and then off is the only thing that fixes it" — the
     * on/off round-trip worked precisely because it finally wrote the key, and
     * the default disagreement vanished. Borrow TorManager's default here so
     * the switch tells the truth before any toggle exists.
     */
    private fun chainDefault(protocol: Protocol): Boolean =
        if (protocol == Protocol.TOR) TorManager.CHAIN_ARMED_DEFAULT else CHAIN_ARMED_DEFAULT

    /**
     * Persist whether the next connect chains the selected transport inside WARP.
     *
     * Deliberately does NOT touch [CoreConfig.CHAIN_OUTER_PREF]. That key holds an
     * index the service writes after an outer transport actually works, and it used
     * to be written from here as a protocol *string* — reading it back with getInt
     * would have thrown ClassCastException. Which transport carries the outer leg is
     * discovered by trying them (MASQUE, then WireGuard, then WoW), not chosen here.
     */
    private fun setChainArmed(armed: Boolean, protocol: Protocol = selectedProtocol) {
        preferences().edit().putBoolean(chainPrefKey(protocol), armed).apply()
        val inner = if (protocol == Protocol.TOR) "Tor" else "Psiphon"
        if (armed) {
            ConnectionLog.record("$inner-over-WARP armed: outer auto (MASQUE first, then WireGuard, then WoW), $inner inside it")
        } else {
            ConnectionLog.record("$inner-over-WARP disarmed")
        }
    }

    /**
     * Paints the Smart Split card. Only meaningful on SHARD.
     *
     * Two reasons it can be unavailable, in the order the user can act on them:
     *
     *  - not on SHARD: the split needs the node as one of its two legs, so there
     *    is nothing to split on the other transports.
     *  - connected: the same lock the transport rail and the chain card get, since
     *    the routing table is fixed when the config is written.
     */
    private fun renderSmartSplitCard() {
        val applies = selectedProtocol == Protocol.SHARD
        val reason = when {
            !applies -> Strings.t("only for the SHARD transport")
            !modeControlsEnabled -> Strings.t("disconnect to change")
            else -> null
        }
        smartSplitCard.setUnavailable(reason, applicable = applies)
        // Whether this network has been measured, in the user's terms — never which
        // fragment profile won. See [SmartSplit] for why the profile is not shown.
        smartSplitCard.setTuningSummary(
            if (SmartSplit.cachedProfile(this) != null) Strings.t("tuned for this network") else ""
        )
        smartSplitCard.setSplitEnabled(SmartSplit.enabled(this))
    }

    /**
     * Records the Smart Split choice. Takes effect on the next connect.
     *
     * On by default. What makes that safe is that the feature gates itself on a
     * measurement: if neither fragment profile can carry a blocked SNI on this
     * network, [SmartSplit.recordNoProfile] remembers it and the session silently
     * uses the historical all-through-the-node config. So the worst case is the old
     * behaviour, reached automatically — see [SmartSplit.ENABLED_PREF].
     */
    private fun setSmartSplitEnabled(on: Boolean) {
        SmartSplit.setEnabled(this, on)
        if (on) {
            ConnectionLog.record(
                "Smart Split on: Iranian sites direct, sanctioned and Telegram via node"
            )
        } else {
            ConnectionLog.record("Smart Split off: everything via node")
        }
    }

    /**
     * Paints the masque-over-masque card for the current selection and state.
     *
     * Same two reasons to be unavailable as the other slot cards, in the order
     * the user can act on them:
     *
     *  - not on MASQUE: the second hop chains *inside* a MASQUE connect, so on
     *    the other transports there is nothing to chain into. Disabled rather
     *    than hidden while MASQUE is not selected is unnecessary here — the
     *    card itself is GONE off MASQUE — but the rule still holds for the
     *    repaint that lands while the rail is mid-animation.
     *  - connected: the same lock the transport rail gets, since the choice
     *    only takes effect on the next connect.
     */
    private fun renderMimCard() {
        val applies = selectedProtocol == Protocol.MASQUE
        val reason = when {
            !applies -> Strings.t("only for the MASQUE transport")
            !modeControlsEnabled -> Strings.t("disconnect to change")
            else -> null
        }
        mimCard.setUnavailable(reason, applicable = applies)
        mimCard.setMode(CoreConfig.masqueMode(this))
    }

    /**
     * Paints the gool card. Same rules as [renderMimCard]:
     *
     *  - not WoW: the card is GONE, so the reason is only for the repaint that
     *    lands mid-animation;
     *  - connected: the same lock the transport rail gets — the carrier choice
     *    only takes effect on the next connect.
     */
    private fun renderGoolCard() {
        val applies = selectedProtocol == Protocol.WARP_IN_WARP
        val reason = when {
            !applies -> Strings.t("only for the WoW transport")
            !modeControlsEnabled -> Strings.t("disconnect to change")
            else -> null
        }
        goolCard.render(CoreConfig.wowMode(this), reason)
    }

    private fun setWowMode(mode: CoreConfig.WowMode) {
        if (!modeControlsEnabled || selectedProtocol != Protocol.WARP_IN_WARP) return
        CoreConfig.setWowMode(this, mode)
        renderGoolCard()
        ConnectionLog.record(when (mode) {
            CoreConfig.WowMode.NAT64 -> "WoW NAT64 selected"
            CoreConfig.WowMode.MASQUE -> "Gool-over-Masque armed: wireguard registers through the masque tunnel for a foreign exit"
            CoreConfig.WowMode.OFF -> "Gool-over-Masque disarmed: classic wireguard-in-wireguard, local warp exit"
        })
    }

    /** The WireGuard card's twin of [renderGoolCard]. */
    private fun renderWgOverCard() {
        val applies = selectedProtocol == Protocol.WIREGUARD
        val reason = when {
            !applies -> Strings.t("only for the WireGuard transport")
            !modeControlsEnabled -> Strings.t("disconnect to change")
            else -> null
        }
        wgOverMasqueCard.setUnavailable(reason, applicable = applies)
        wgOverMasqueCard.setArmed(CoreConfig.wgOverMasque(this))
    }

    /**
     * Records the WireGuard carrier choice. Takes effect on the next connect,
     * like every other slot-card switch.
     *
     * OFF by default (see [CoreConfig.WG_OVER_MASQUE_PREF]): plain wireguard is
     * the state every WireGuard build shipped with; ON arms the masque carrier
     * — wireguard registered through the masque tunnel for a foreign exit.
     */
    private fun setWgOverArmed(armed: Boolean) {
        preferences().edit().putBoolean(CoreConfig.WG_OVER_MASQUE_PREF, armed).apply()
        if (armed) {
            ConnectionLog.record(
                "WireGuard-over-Masque armed: wireguard registers through the masque tunnel for a foreign exit"
            )
        } else {
            ConnectionLog.record(
                "WireGuard-over-Masque disarmed: plain wireguard, local warp exit"
            )
        }
    }

    /**
     * Records the MASQUE card's choice. Takes effect on the next connect, like
     * every other slot-card switch.
     *
     * [CoreConfig.setMasqueMode] writes both flags, so the three states are
     * mutually exclusive by construction — and OFF stays the default, see
     * [CoreConfig.MIM_ARMED_PREF] for why this card's resting state is off
     * rather than following the chain card's.
     */
    private fun setMasqueMode(mode: CoreConfig.MasqueMode) {
        CoreConfig.setMasqueMode(this, mode)
        ConnectionLog.record(
            when (mode) {
                CoreConfig.MasqueMode.OFF ->
                    "Masque mode off: a single hop"
                CoreConfig.MasqueMode.CHAINED ->
                    "Masque-over-Masque armed: outer hop from this network, inner hop dialled through it"
                CoreConfig.MasqueMode.FOREIGN ->
                    "FOREIGN IP armed: handshake assisted from a foreign hop, then this line, exit stays there"
            }
        )
    }

    private fun isTunnelActive(): Boolean = visualState == OrbitDialView.State.CONNECTED ||
        visualState == OrbitDialView.State.DEGRADED


    private fun configureSystemBars() {
        window.statusBarColor = CANVAS
        window.navigationBarColor = CANVAS
        val lightBars = !isDarkCanvas()
        val applied = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val flags = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            runCatching {
                window.insetsController?.setSystemBarsAppearance(if (lightBars) flags else 0, flags)
            }.isSuccess
        } else {
            false
        }
        if (!applied) {
            @Suppress("DEPRECATION")
            var visibility = 0
            if (lightBars) {
                visibility = visibility or View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    visibility = visibility or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
                }
            }
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = visibility
        }
    }

    private fun isDarkCanvas(): Boolean {
        val color = CANVAS
        val r = color shr 16 and 0xFF
        val g = color shr 8 and 0xFF
        val b = color and 0xFF
        return (r * 299 + g * 587 + b * 114) / 1000 < 140
    }

    private fun createHeaderBackButton(onClick: () -> Unit): ImageView = ImageView(this).apply {
        setImageResource(R.drawable.ic_back)
        contentDescription = "بازگشت"
        isClickable = true
        isFocusable = true
        val p = dp(12)
        setPadding(p, p, p, p)
        setColorFilter(INK)
        val outValue = android.util.TypedValue()
        context.theme.resolveAttribute(android.R.attr.selectableItemBackgroundBorderless, outValue, true)
        setBackgroundResource(outValue.resourceId)
        setOnClickListener { onClick() }
    }

    private fun dynamicColor(resource: Int, fallback: Int): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) getColor(resource) else fallback

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), NOTIFICATION_PERMISSION_REQUEST)
        }
    }

    /**
     * Neon letter-spacing scatters Persian's joined letters, so it is
     * clamped to zero whenever the UI language is Persian.
     */
    private fun spacing(v: Float): Float = if (AppLanguage.current() != "en") 0f else v

    private fun label(
        text: String = "",
        textSize: Float,
        color: Int,
        style: TypefaceStyle = TypefaceStyle.REGULAR,
        singleLine: Boolean = false,
    ): TextView = TextView(this).apply {
        this.text = text
        this.textSize = textSize
        setTextColor(color)
        // Persian/Chinese ship offline fonts; see Typefaces for why per-language.
        if (AppLanguage.current() != "en") {
            setLineSpacing(0f, Typefaces.lineHeightMult())
        }
        if (singleLine) {
            setSingleLine(true)
            ellipsize = android.text.TextUtils.TruncateAt.END
        }
        typeface = when (style) {
            TypefaceStyle.REGULAR -> Typefaces.regular(this@MainActivity)
            TypefaceStyle.MEDIUM -> Typefaces.medium(this@MainActivity)
        }
    }

    private fun roundedBackground(fill: Int, radius: Int, stroke: Int, strokeWidth: Int = 1): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radius).toFloat()
            setStroke(dp(strokeWidth), stroke)
        }

    /** The only background an icon needs: a circular ripple, no fill. */
    private fun circleRipple(): android.graphics.drawable.RippleDrawable =
        android.graphics.drawable.RippleDrawable(
            android.content.res.ColorStateList.valueOf(Sculpt.withAlpha(palette.muted, 0.20f)),
            null,
            android.graphics.drawable.GradientDrawable().apply {
                shape = android.graphics.drawable.GradientDrawable.OVAL
                setColor(android.graphics.Color.WHITE)
            },
        )

    /**
     * The bar's status dot: a 14dp core inside a 28dp halo of the same colour,
     * as one LayerDrawable so the state code only has to pick a colour.
     */
    private fun statusDot(color: Int): android.graphics.drawable.LayerDrawable =
        android.graphics.drawable.LayerDrawable(arrayOf(
            roundedBackground(Sculpt.withAlpha(color, 0.28f), 999, android.graphics.Color.TRANSPARENT),
            roundedBackground(color, 999, android.graphics.Color.TRANSPARENT),
        )).apply { setLayerInset(1, dp(7), dp(7), dp(7), dp(7)) }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).roundToInt()

    private fun appVersion(): String =
        packageManager.getPackageInfo(packageName, 0).versionName ?: "Unknown"

    /**
     * 3.4.85: the Foxy frame, one counter per settings page.
     *
     * The light theme draws a real frame around its surfaces, in the ramp
     * violet → blue → green → amber that the Foxy page uses for its own rows.
     * The counter lives on the activity and is read as each surface is built,
     * so the colours vary down a page and start over on the next one.
     *
     * In the dark theme [frameAccent] answers null and every call site keeps
     * the stroke it had — [frameStroke] hands the fallback straight back.
     */
    private var frameCursor = 0

    /** The next frame colour, or null when this is the dark theme. */
    private fun frameAccent(): Int? =
        if (palette.isLight) palette.frameRamp[frameCursor++ % 4] else null

    /** A settings surface's stroke: the frame colour in Light, [fallback] in Dark. */
    private fun frameStroke(fallback: Int): Int = frameAccent() ?: fallback

    /**
     * 3.4.86: the stroke of an INPUT box inside the DNS editor.
     *
     * The frame stroke above is right for cards, rows and switches, but on the
     * DNS Basic and Advance tabs a text box drawn in the same rotating colours
     * disappeared against the card behind it — the user could not tell where the
     * field started. Those boxes are plain black in the light theme and keep the
     * [fallback] they always had in dark, where the frame is not drawn at all.
     *
     * Only the DNS input boxes call this; [frameStroke] is untouched, so every
     * other surface keeps the 3.4.85 frame.
     */
    private fun dnsBoxStroke(fallback: Int): Int =
        if (palette.isLight) 0xFF000000.toInt() else fallback

    private fun createSettingsButton(
        text: String,
        icon: Int? = null,
        backgroundOverride: Int? = null,
        textColorOverride: Int? = null,
        tintIcon: Boolean = true,
        onClick: () -> Unit,
    ): TextView = label(text, 15f, textColorOverride ?: INK, TypefaceStyle.MEDIUM).apply {
        gravity = Gravity.CENTER
        setPadding(dp(18), 0, dp(18), 0)
        val buttonFill = backgroundOverride ?: SURFACE_VARIANT
        // 3.4.85: a pill with an explicit fill (START) keeps its own stroke; every
        // other one is frameless today, and in the light theme gets a frame.
        val buttonStroke = backgroundOverride ?: frameStroke(buttonFill)
        background = roundedBackground(buttonFill, 16, buttonStroke)
        isClickable = true
        isFocusable = true
        contentDescription = text
        highlightOnFocus(16, buttonFill, buttonStroke)
        icon?.let {
            setCompoundDrawablesRelativeWithIntrinsicBounds(it, 0, 0, 0)
            compoundDrawablePadding = dp(12)
            if (tintIcon) compoundDrawablesRelative[0]?.setTint(textColorOverride ?: primary)
            gravity = Gravity.CENTER_VERTICAL
        }
        setOnClickListener { onClick() }
    }

    private fun openLink(url: String) {
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    }


    private fun defaultScan(): ScanTarget {
        val name = preferences().getString(DEFAULT_SCAN, ScanTarget.BOTH.coreName)
        return ScanTarget.entries.firstOrNull { it.coreName == name } ?: ScanTarget.BOTH
    }

    private fun defaultScanMode(): ScanMode {
        val name = preferences().getString(DEFAULT_SCAN_MODE, ScanMode.BALANCED.coreName)
        // 3.5.32: an older build stored the verified mode under "stealth".
        val wanted = if (name == "stealth") "verified" else name
        return ScanMode.entries.firstOrNull { it.coreName == wanted } ?: ScanMode.BALANCED
    }

    private fun defaultEndpointDiscovery(): EndpointDiscovery {
        val name = preferences().getString(ENDPOINT_DISCOVERY, EndpointDiscovery.CACHE.coreName)
        return EndpointDiscovery.entries.firstOrNull { it.coreName == name } ?: EndpointDiscovery.CACHE
    }

    private fun defaultMasqueTransport(): MasqueTransport {
        val name = preferences().getString(DEFAULT_MASQUE_TRANSPORT, MasqueTransport.H2.coreName)
        return MasqueTransport.entries.firstOrNull { it.coreName == name } ?: MasqueTransport.H2
    }

    private fun scanSummary(): String = listOfNotNull(
        defaultScan().label,
        defaultScanMode().label,
        defaultMasqueTransport().label.takeIf { selectedProtocol == Protocol.MASQUE },
    ).joinToString(" · ")

    /**
     * The active profile's preferences.
     *
     * Routed through [profiled] so every one of the 43 settings reads and writes
     * in this class (and the 43 elsewhere) lands in the profile the user picked.
     * Keys that must stay global are named in [Profiles.KEYS_NOT_PROFILED].
     */
    private fun preferences(): SharedPreferences = profiled()

    /**
     * The obfuscation profile the sheet shows and the engine applies.
     *
     * The fallback is the transport's own default rather than a hardcoded
     * Balanced: plain WireGuard now defaults to Aggressive, so a getter that
     * still said Balanced would label the row Balanced while the core ran
     * Aggressive. Everything else — WoW, MASQUE, MIM — keeps Balanced.
     */
    private fun obfuscationProfile(): ObfuscationProfile {
        val fallback = CoreConfig.defaultObfuscationProfile(savedProtocol().coreName)
        val name = preferences().getString(OBFUSCATION_PROFILE, fallback)
        return ObfuscationProfile.entries.firstOrNull { it.coreName == name }
            ?: ObfuscationProfile.entries.firstOrNull { it.coreName == fallback }
            ?: ObfuscationProfile.BALANCED
    }

    private fun manualEndpoint(): String? = preferences().getString(MANUAL_ENDPOINT, null)?.takeIf(String::isNotBlank)

    /**
     * The pinned INNER hop, or null when the two hops should share one address.
     *
     * Only read by the nested transports (WoW, MIM); on every other protocol the
     * core ignores it, so this stays blank for a plain-WireGuard or MASQUE user.
     */
    private fun manualInnerEndpoint(): String? = preferences().getString(MANUAL_INNER_ENDPOINT, null)?.takeIf(String::isNotBlank)

    private fun retryObfuscationProfiles(): Boolean = preferences().getBoolean(RETRY_OBFUSCATION, true)

    private fun advancedObfuscationSummary(): String =
        listOf(OBFUSCATION_JC, OBFUSCATION_JMIN, OBFUSCATION_JMAX, OBFUSCATION_I1, OBFUSCATION_I2)
            .any { preferences().getString(it, "").orEmpty().isNotBlank() }
            .let { if (it) Strings.t("Custom") else Strings.t("Preset") }

    private fun tlsCurvePreset(): TlsCurvePreset = preferences()
        .getString(TLS_CURVE_PRESET, TlsCurvePreset.CHROME.coreName)
        ?.let { name -> TlsCurvePreset.entries.firstOrNull { it.coreName == name } }
        ?: TlsCurvePreset.CHROME

    private fun wireGuardDataCheck(): Boolean = preferences().getBoolean(WIREGUARD_DATA_CHECK, true)

    private fun killSwitchEnabled(): Boolean = preferences().getBoolean(KILL_SWITCH, false)

    /**
     * Whether Android's doze whitelist already exempts this app.
     *
     * A missing PowerManager reads as "not exempted" (false), which is the safe
     * direction: the row offers the fix rather than claiming nothing needs doing.
     * The opposite — claiming a whitelist that may not exist — is what hides the
     * setting from the user who needs it most.
     */
    private fun isBatteryExempted(): Boolean {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(packageName)
    }

    /**
     * Open the system dialog that asks to be exempted from battery
     * optimisation (the doze whitelist).
     *
     * Two shapes, because the direct one is not universal:
     *  - ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS with a `package:` data URI
     *    lands the user on a one-tap "Allow" for this app specifically. This is
     *    what the permission was granted for.
     *  - It throws ActivityNotFoundException on ROMs that do not ship the
     *    intent (some vendor power managers replace it wholesale), and the
     *    fallback is the full battery-optimisation list, where the user finds
     *    the app and toggles it themselves.
     */
    @SuppressLint("BatteryLife")
    private fun requestBatteryOptimization() {
        try {
            val intent = Intent(AndroidSettings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$packageName")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                val intent = Intent(AndroidSettings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(intent)
            } catch (_: Exception) {
                ConnectionLog.record("Battery optimization: no system settings activity available")
                toastShort(Strings.t("This device has no battery optimization settings"))
            }
        }
    }
    /**
     * Auto-reconnect preference, read through the service's own key and default so
     * the toggle and the retry loop can never disagree about what "on" means.
     */
    private fun autoReconnectEnabled(): Boolean = preferences().getBoolean(
        MsnGuardVpnService.AUTO_RECONNECT_PREF,
        MsnGuardVpnService.AUTO_RECONNECT_DEFAULT,
    )

    /**
     * The LAN-bypass preference has a switch again — Settings ▸ ROUTING & DATA.
     *
     * The old switch fed the removed proxy mode's SOCKS bind and was deleted
     * because in VPN mode it changed nothing the user could see. The service now
     * applies it on every VPN path (native core, SHARD, Psiphon, Tor and the
     * chains), so it does something: LAN destinations stay reachable while the
     * tunnel is up. [MsnGuardVpnService.lanBypassEnabled] is still the only
     * reader, and it still migrates the older `lan_sharing` value forward.
     */
    private fun lanBypassEnabled(): Boolean = preferences().getBoolean(
        MsnGuardVpnService.LAN_BYPASS_PREF,
        // Same legacy fallback the service migrates on, so a user who set this in
        // 1.4.x sees the switch already on instead of a switch that reads OFF over
        // routing that is on.
        preferences().getBoolean("lan_sharing", false),
    )

    /** The Bypass Iran toggle. Reads the same key the TUN builder excludes by. */
    private fun iranBypassEnabled(): Boolean = preferences().getBoolean(
        MsnGuardVpnService.IRAN_BYPASS_PREF, false,
    )

    private fun savedProtocol(): Protocol {
        // 3.4.44 (user request): the FIRST-RUN default transport is MASQUE, in
        // every language. This replaces the 3.4.28 rule that followed the install
        // language (Lantern for zh/ru) — a user who never picked anything now gets
        // MASQUE selected AND highlighted on the rail, and the dial connects it
        // with no prompt. Only the DEFAULT: the moment the user taps a transport
        // the stored name wins. Existing installs already have the key written,
        // so they are untouched by this.
        val fallback = Protocol.MASQUE
        val name = preferences().getString(DEFAULT_PROTOCOL, fallback.coreName)
        return Protocol.entries.firstOrNull { it.coreName == name && it.androidAvailable } ?: fallback
    }


    /**
     * The MAIN transport MAIN's dial should connect, or null when the user has
     * never picked one.
     *
     * Deliberately not [savedProtocol]: that one can hold MASTERDNS, because
     * tapping a DNS card writes it there. This answers the narrower question —
     * which of the eight rail transports did this user last choose.
     */
    private fun lastMainProtocol(): Protocol? {
        fun fromPref(key: String): Protocol? {
            val name = preferences().getString(key, "") ?: ""
            if (name.isBlank()) return null
            return Protocol.entries.firstOrNull {
                it.coreName == name && it != Protocol.MASTERDNS && it.androidAvailable
            }
        }
        return fromPref(LAST_MAIN_PROTOCOL) ?: fromPref(DEFAULT_PROTOCOL)
    }

    private fun View.highlightOnFocus(radius: Int, fill: Int, stroke: Int) {
        onFocusChangeListener = View.OnFocusChangeListener { view, focused ->
            view.background = roundedBackground(fill, radius, if (focused) primary else stroke, if (focused) 2 else 1)
        }
    }

    /**
     * Toggle row. Now an [OrbitToggleRow] — a sculpted card with a neon track
     * instead of the old flat grey pill. The return type stays LinearLayout so
     * every existing call site is unchanged.
     */
    private fun createToggleRow(title: String, subtitle: String, checked: Boolean, onToggle: (Boolean) -> Unit): LinearLayout =
        OrbitToggleRow(this, palette, title, subtitle, checked, frameAccent = frameAccent(), onToggle = onToggle)

    /** Section caption with a neon tick, for the settings pages. */
    private fun sectionLabel(text: String): View = OrbitSectionHeader(this, palette, text)

    /**
     * An expandable section of the settings page.
     *
     * Thin wrapper over [ExpandableSection] so call sites read as
     * `expandableSection("PSIPHON") { it.addView(row) }` and stay symmetrical
     * with the plain `sectionLabel(...)` they replace.
     *
     * Expansion state is persisted per section id, so a section a user opened
     * stays open when they leave settings and come back. All collapsed by
     * default: the settings page is long enough that pre-opening anything is
     * a judgement about which section matters, and the user is the one making
     * that judgement.
     */
    private fun expandableSection(
        title: String,
        body: (LinearLayout) -> Unit,
    ): ExpandableSection = expandableSection(title, id = title, body = body)

    /**
     * An expandable section, whose open/closed state persists under [id].
     *
     * [id] is a stable English key — not [title], which is translated, so a user
     * who switches the app's language does not lose which sections they had
     * open. Callers that have no English key pass the title and get [title],
     * which is stable within one language and is the pre-profile behaviour.
     */
    private fun expandableSection(
        title: String,
        id: String,
        iconRes: Int? = null,
        iconSizeDp: Int? = null,
        body: (LinearLayout) -> Unit,
    ): ExpandableSection {
        val key = "section_open_" + sectionId(id)
        return ExpandableSection(this, palette, title, initiallyExpanded = false,
            onExpansionChanged = { expanded ->
                profiled().edit().putBoolean(key, expanded).apply()
            },
            iconRes = iconRes,
            iconSizeDp = iconSizeDp,
            body = body,
        ).apply {
            if (profiled().getBoolean(key, false)) setExpanded(true, animate = false)
        }
    }

    /** A stable id from a section key, used as its expansion-state key. */
    private fun sectionId(title: String): String =
        title.lowercase().replace(Regex("[^a-z0-9]+"), "_").trim('_')

    /** A sculpted navigation row: title on the left, current value on the right. */
    private fun navRow(
        title: String,
        value: String? = null,
        iconRes: Int? = null,
        onClick: () -> Unit,
    ): OrbitSettingsRow = OrbitSettingsRow(
        this, palette, title, value,
        iconRes = iconRes,
        // 3.4.85: the light theme frames every settings row, one accent at a time.
        frameAccent = frameAccent(),
        onClick = onClick,
    )

    private fun logLevel(): LogLevel = preferences()
        .getString(LOG_LEVEL, LogLevel.INFO.coreName)
        ?.let { name -> LogLevel.entries.firstOrNull { it.coreName == name } }
        ?: LogLevel.INFO

    private fun perfProfile(): PerfProfile = preferences()
        .getString(PERF_PROFILE, PerfProfile.AUTO.coreName)
        ?.let { name -> PerfProfile.entries.firstOrNull { it.coreName == name } }
        ?: PerfProfile.AUTO

    private fun h2Fragmentation(): H2Fragmentation =
        CoreConfig.stringOfPref(preferences(), H2_FRAGMENTATION, H2Fragmentation.ON.coreName)
            .let { name -> H2Fragmentation.entries.firstOrNull { it.coreName == name } }
            ?: H2Fragmentation.OFF

    /** Whether the SNI hostname is re-cased on every ClientHello (spec 028). */
    private fun mixedCaseSni(): Boolean = preferences().getBoolean(MIXED_CASE_SNI, false)

    /**
     * One binary choice, because the transform has no parameters: the SNI is
     * either re-cased on each connection or sent exactly as configured.
     */
    private fun chooseMixedCaseSni(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Mixed-case SNI"),
        subtitle = Strings.t("Randomise the casing of the server name to defeat exact-match DPI"),
        options = listOf(false, true),
        selected = mixedCaseSni(),
        label = { if (it) Strings.t("On") else Strings.t("Off") },
        description = { if (it) Strings.t("Re-cased per connection") else Strings.t("Sent exactly as configured") },
    ) { chosen ->
        preferences().edit().putBoolean(MIXED_CASE_SNI, chosen).apply()
        after?.invoke()
    }

    /**
     * Psiphon's local SOCKS port, fixed.
     *
     * Still needed by openTunnelConnection(): in Psiphon VPN mode tun2socks and
     * the health check both dial this listener. No longer user-configurable —
     * the TUN is created before Psiphon starts, so the port must be known up
     * front.
     */
    /**
     * Where to point a client at this session's SOCKS listener.
     *
     * Quotes the LAN address instead of loopback when sharing is on and the phone
     * has one, because that is the address the user has to type on the OTHER
     * device — and this line is what they read immediately after connecting. Falls
     * back to loopback rather than claiming an address that cannot be reached.
     */
    private fun proxyReachLine(): String {
        val port = CoreConfig.sharedSocksPort(this)
        val host = if (CoreConfig.lanSharingEnabled(this)) {
            CoreConfig.localNetworkAddress(this) ?: "127.0.0.1"
        } else {
            "127.0.0.1"
        }
        return "$host:$port"
    }

    private fun socksPort(): Int =
        if (TunnelStatus.isActive() && TorManager.isTorActive) {
            TorManager.FRONT_SOCKS_PORT
        } else if (TunnelStatus.isActive() &&
            selectedProtocol == Protocol.LANTERN && LanternEngine.isRunning
        ) {
            LanternEngine.SOCKS_PORT
        } else if (TunnelStatus.isActive() && com.msnguard.vpn.foxy.FoxyTunnel.isRunning) {
            // FOXY's listener is its own 1830 — the aether default below is a
            // closed socket on this transport, so every reachability probe was
            // refused instantly and the gate read a working tunnel as dead.
            com.msnguard.vpn.foxy.FoxyTunnel.SOCKS_PORT
        } else if (TunnelStatus.isActive() && SlipNetEngine.isRunning) {
            // 3.4.51: SlipNet's engines sit behind the local SOCKS5 front, and
            // that front is what Hev dials — the engine's own port is raw (or a
            // SOCKS5 with no front when SSH owns the chain).
            SlipNetEngine.BRIDGE_PORT
        } else if (TunnelStatus.isActive() && MasterDnsEngine.isRunning) {
            // 3.4.31: MASTERDNS's listener is the Go engine's own port (10886
            // since 3.4.75, or the user's bind in proxy mode) — the
            // aether default below is a closed socket on this transport, so
            // the verify gate's every probe was refused with ECONNREFUSED and
            // it tore down a WORKING tunnel after 15 attempts (the field log
            // shows the engine happily carrying Telegram CONNECTs while the
            // gate failed to reach 1819). Same shape and same fix as Foxy.
            MasterDnsEngine.PORT
        } else if (TunnelStatus.isActive() && WarpExitManager.isRunning) {
            // Exit mode has two listeners: BadVPN's udpgw front for DNS/UDP, or
            // Xray's SOCKS directly for Hev/Zeptun. Probing Aether's 1819 here
            // reports the WARP carrier IP and hides the VLESS egress.
            if (WarpUdpgwFront.isRunning) WarpUdpgwFront.LISTEN_PORT else WarpExitManager.SOCKS_PORT
        } else if (TunnelStatus.isActive() && ShardSocksFront.isRunning) {
            // The front-end, not xray's own 1824. Both would work for a CONNECT, but
            // this is also the port whose byte counters feed the tiles, so probing it
            // keeps the measurement and the traffic display on the same object.
            ShardSocksFront.LISTEN_PORT
        } else if (TunnelStatus.isProxyMode) {
            // Proxy mode moves Psiphon's listener to the user's port, so the fixed
            // 1819 would be a closed socket here and every IP/ping measurement
            // would fail — the card would read "IP unavailable" over a working proxy.
            CoreConfig.proxyListenPort(this)
        } else {
            CoreConfig.SOCKS_PORT
        }

    /**
     * Subtitle for SHARD's node-list row: how many nodes, and how old the list is.
     *
     * Ages are rounded to the coarsest useful unit. The number that matters to a
     * user deciding whether to hit refresh is "hours ago" or "days ago", and a
     * precise minute count on a list the publisher rebuilds once a day would be
     * false precision.
     */
    private fun shardPoolSummary(): String {
        val count = ShardSubscription.cachedCount(this)
        val last = ShardSubscription.lastCheckMillis(this)
        if (count <= 0) return Strings.t("Tap to download")
        // Paths, not nodes: each node is tried through several CDN edges, and the
        // number of distinct routes is what actually decides whether a connect
        // finds something. Taken from the refresh rather than multiplied here,
        // because nodes that are not CDN-fronted are not fanned out at all.
        val paths = ShardSubscription.cachedPathCount(this)
        if (last <= 0L) return "$count nodes · $paths paths · built in"
        val ageMs = System.currentTimeMillis() - last
        val age = when {
            ageMs < 60 * 60 * 1000L -> "just now"
            ageMs < 24 * 60 * 60 * 1000L -> "${ageMs / (60 * 60 * 1000L)}h ago"
            else -> "${ageMs / (24 * 60 * 60 * 1000L)}d ago"
        }
        return "$count nodes · $paths paths · $age"
    }

    /**
     * Subtitle for the scanner row: the current mode, or why it does not apply.
     *
     * Naming the two transports that use it is the point — as an action-bar button
     * labelled "SCAN MODE" it looked like a global setting, and a user on Psiphon
     * could set it and reasonably expect something to change.
     */
    private fun scanModeSummary(): String = when (selectedProtocol) {
        Protocol.MASQUE, Protocol.WIREGUARD, Protocol.WARP_IN_WARP ->
            "${defaultScanMode().label} · ${defaultScan().label}"
        else -> Strings.t("Only for MASQUE and WireGuard")
    }

    private fun splitTunnelSummary(): String {
        val settings = SplitTunnelSettings(this)
        val count = settings.packages().size
        return when (settings.mode()) {
            SplitTunnelSettings.Mode.ALL -> Strings.t("All apps use MSN-GUARD")
            SplitTunnelSettings.Mode.INCLUDE ->
                if (count == 1) Strings.t("Only 1 selected app")
                else Strings.tf("Only %s selected apps", count)
            SplitTunnelSettings.Mode.EXCLUDE ->
                if (count == 1) Strings.t("Exclude 1 selected app")
                else Strings.tf("Exclude %s selected apps", count)
        }
    }

    private enum class Protocol(
        val enLabel: String,
        val coreName: String,
        val enDescription: String,
        val androidAvailable: Boolean = true,
    ) {
        /** Localized at call time so a language switch refreshes every rail/page. */
        // ORDER IS THE UI. Both the home-screen rail and the Connection mode page
        // are built from `Protocol.entries`, so this list decides what a first-time
        // user reaches for — and the first cell is what most of them will tap.
        //
        // 3.4.24 (user request): MASQUE now leads the rail — WireGuard second.
        // Nothing else moves: the slot cards bind to the SELECTED protocol, not
        // to a position, so the MiM card still appears under MASQUE and the
        // WireGuard-over-Masque card under WireGuard wherever they sit. The
        // persisted protocol pref stores the core NAME ("wireguard"/"masque"),
        // not an index, so existing users keep their selection across the swap.
        MASQUE("MASQUE", "masque", "HTTP/3 or HTTP/2 tunnel", true),
        WIREGUARD("WireGuard", "wireguard", "WireGuard tunnel", true),
        WARP_IN_WARP("WARP-on-WARP", "gool", "Double-layer tunnel", true),

        /** Public Lantern servers via Radiance; MSN-GUARD owns the Android TUN.
         *  v3.2.26: sits 4th so the 2×4 rail reads WireGuard · MASQUE · WoW ·
         *  Lantern on row one — the order the user asked for. */
        LANTERN("Lantern", "lantern", "Public Lantern servers; automatic selection", true),
        PSIPHON("Psiphon", "psiphon", "Anti-censorship tunnel", true),
        TOR("Tor", "tor", "Onion routing; slowest but hardest to block", true),

        /**
         * Firefox-account VPN reached through an HTTP/2 CONNECT edge.
         *
         * Like SHARD the Rust core is never started for it: the service branches
         * on the name before touching NativeCore. Its sign-in lives on its own
         * Settings page (email + password + emailed verification code) and the
         * data path is an app-local SOCKS listener fed into the existing
         * TunEngine — Warp Setting and the Identity Vault do not apply.
         */
        FOXY("Foxy", "foxy", "Firefox-account VPN via Fastly HTTP/2", true),

        /**
         * Public proxy nodes, picked automatically.
         *
         * Its core name is not a core transport at all: the Rust core is never
         * started for SHARD. The service branches on it before touching
         * NativeCore, the same way the Psiphon and Tor names do.
         */
        SHARD("SHARD", "shard", "Public nodes, auto-selected; no setup", true),

        /**
         * TCP through DNS TXT queries — survives networks where every other
         * transport is blocked (3.4.31). Its config lives on the DNS page; the
         * connect reads the selected config from there.
         *
         * Like SHARD/FOXY the Rust core is never started: the service branches
         * on the name, boots the Go DNS engine, and drives the TUN through Hev.
         */
        MASTERDNS("MasterDNS", "masterdns", "TCP over DNS; needs your own server", true);

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class ScanTarget(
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

    private enum class ScanMode(
        val enLabel: String,
        val coreName: String,
        val enDescription: String,
    ) {
        TURBO("Turbo", "turbo", "Fastest scan; first verified route wins"),
        BALANCED("Balanced", "balanced", "Default mix of speed and coverage"),
        THOROUGH("Thorough", "thorough", "Deep scan; selects best latency"),
        VERIFIED("Verified", "verified", "Quiet, patient probing; a route counts only after it is proven"),
        IRONCLAD("Ironclad", "ironclad", "Strict CONNECT-IP verification before selection");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class MasqueTransport(
        val enLabel: String,
        val coreName: String,
        val enDescription: String,
    ) {
        H3("HTTP/3", "h3", "QUIC first; falls back to HTTP/2 if UDP is blocked"),
        H2("HTTP/2", "h2", "TCP with TLS fragmentation; use on restricted networks");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class EndpointDiscovery(
        val enLabel: String,
        val coreName: String,
        val enDescription: String,
    ) {
        CACHE("Cache & refresh", "cache", "Use verified gateways first, then discover more"),
        FRESH("Fresh scan", "fresh", "Start a new scan every connection");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class ObfuscationProfile(val enLabel: String, val coreName: String, val enDescription: String) {
        OFF("Off", "off", "No traffic-shape padding"),
        LIGHT("Light", "light", "Lower overhead on mild filtering"),
        BALANCED("Balanced", "balanced", "Recommended filtering resistance"),
        AGGRESSIVE("Aggressive", "aggressive", "Highest resistance; slower setup");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class TlsCurvePreset(val enLabel: String, val coreName: String, val enDescription: String) {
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

    private enum class LogLevel(val enLabel: String, val coreName: String, val enDescription: String) {
        ERROR("Error", "error", "Only errors"),
        WARN("Warn", "warn", "Warnings and errors"),
        INFO("Info", "info", "Default verbosity"),
        DEBUG("Debug", "debug", "Tunnel internals"),
        TRACE("Trace", "trace", "Full per-packet detail");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class PerfProfile(val enLabel: String, val coreName: String, val enDescription: String) {
        AUTO("Auto", "auto", "Detect hardware and scale accordingly"),
        LOW("Low", "low", "Routers and constrained devices"),
        MEDIUM("Medium", "medium", "Moderate hardware"),
        HIGH("High", "high", "Desktop and powerful devices");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class H2Fragmentation(val enLabel: String, val coreName: String, val enDescription: String) {
        ON("On", "on", "Fragment TLS handshake to evade DPI"),
        OFF("Off", "off", "Standard TLS handshake");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private enum class LogTab(val enLabel: String) {
        ALL("All"),
        APP("App"),
        CORE("Core");

        val label: String get() = Strings.t(enLabel)
    }

    /**
     * The Lantern DNS region (3.3.3), the user's manual override of the
     * radio-based detection. NOT cosmetic: the coreName is stored in the pref
     * and LanternEngine maps it to the locale string Radiance starts with —
     * which is what selects the direct-path DNS (AliDNS / Yandex / Quad9).
     * The three families are everything the reference project defines
     * (verified: no Europe/America/Asia variants exist), so these four
     * choices — Iran default, Auto = the 3.3.2 detection — are the complete,
     * honest list.
     */
    private enum class LanternDnsRegion(val enLabel: String, val coreName: String, val enDescription: String) {
        IRAN("Iran", "iran", "The DNS at 223.5.5.5 withstands Iranian filtering and DPI; the default"),
        AUTO("Auto (SIM detection)", "auto", "In Iran from the SIM or network country; abroad the device locale, like the reference app"),
        RUSSIA("Russia (Yandex DNS)", "russia", "Yandex 77.88.8.8 — the reference's Russian-carrier DNS"),
        INTERNATIONAL("International (Quad9)", "international", "Quad9 9.9.9.9 DoH — for use outside Iran; Iranian DPI resets it");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    /** The chosen [LanternDnsRegion]; falls back to IRAN for unknown values. */
    private fun lanternDnsChoice(): LanternDnsRegion =
        LanternDnsRegion.entries.firstOrNull { it.coreName == CoreConfig.lanternDnsRegion(this) }
            ?: LanternDnsRegion.IRAN

    /**
     * The Lantern SERVER POOL the user draws from (3.3.7). IRAN is the
     * default and must stay it: the sidecar presents no country identity, so
     * Lantern geo-serves the pinned IR pool — the 3x Frankfurt + 1x
     * Amsterdam tracks the field logs proved fast; the 3.2.49 global draw was
     * slower on the user's line. GLOBAL presents a non-IR identity
     * (RADIANCE_COUNTRY → x-lantern-client-country) and draws the worldwide
     * free pool instead. Applies at the next connect, like the DNS region.
     */
    private enum class LanternPool(val enLabel: String, val coreName: String, val enDescription: String) {
        IRAN("Iran", "iran", "Lantern's Iran pool — 3x Frankfurt + 1x Amsterdam; the fast servers for Iranian lines"),
        GLOBAL("Global", "global", "The worldwide free pool (Milan, Ashburn, and more); more locations but slower on Iranian lines");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    /** The chosen [LanternPool]; falls back to IRAN for unknown values. */
    private fun lanternPoolChoice(): LanternPool =
        LanternPool.entries.firstOrNull { it.coreName == CoreConfig.lanternPool(this) }
            ?: LanternPool.IRAN

    /**
     * The pool chooser. Persisting the choice alone changes nothing running:
     * RADIANCE_POOL is read when the sidecar process starts, so the switch
     * lands on the next connect (and the next offline picker boot).
     *
     * MSN 3.4.12: the switch is no longer cosmetic mid-session. The stored
     * preference still rules the next boot, but a LIVE session now (1)
     * evicts the other pool's servers from the running manager via /pool so
     * the picker stops showing them, and (2) restarts the engine when the
     * tunnel is up — RADIANCE_POOL only applies at sidecar boot, and without
     * the restart the old pool's filter would keep shaping the tunnel (the
     * 3.4.11 field report: Global picked, the four Iran rows never left).
     */
    private fun chooseLanternPool(after: (() -> Unit)? = null) = showChoiceSheet(
        title = Strings.t("Server pool"),
        subtitle = Strings.t("Which server pool Lantern draws from · applies next connection"),
        options = LanternPool.entries.toList(),
        selected = lanternPoolChoice(),
        label = { it.label },
        description = { it.description },
    ) { chosen ->
        val previous = lanternPoolChoice()
        preferences().edit().putString(CoreConfig.LANTERN_POOL, chosen.coreName).apply()
        ConnectionLog.record("Lantern server pool set to ${chosen.coreName} (next connect)")
        if (chosen != previous) {
            // Evict the other pool's rows from the live manager so the very
            // next picker refresh (same settings screen) shows the truth.
            val switchErr = LanternEngine.switchServerPool(chosen.coreName)
            if (switchErr != null) {
                ConnectionLog.record("Lantern: server pool switch failed: $switchErr")
            }
            lanternServersCache = emptyList() // the snapshot behind the old rows is stale
            if (TunnelStatus.isActive()) {
                // RADIANCE_POOL only applies at sidecar boot: restart the
                // engine on the new pool now rather than hinting the next
                // connect. Reconnect uses the same proven connect path (VPN
                // consent already granted for this session).
                ConnectionLog.record("Lantern: restarting the engine for pool ${chosen.coreName}")
                startService(Intent(this, MsnGuardVpnService::class.java)
                    .setAction(MsnGuardVpnService.ACTION_RECONNECT))
            } else {
                // 3.4.13 field log 3.4.12: with NO tunnel up, the list-only
                // sidecar is still running on the OLD pool's env — a fresh
                // draw of the new pool (e.g. the worldwide sample after a
                // switch to Global) is rejected by the still-armed old pin
                // (SR-REJECT), /pool has nothing left to keep, and the
                // Server sheet opens EMPTY. Kill the list-only sidecar
                // here; the prefetch below re-boots it on the new pool's
                // env right away so the next picker open is instant.
                ConnectionLog.record("Lantern: pool changed offline — restarting the list-only sidecar on the new pool")
                LanternEngine.stopIdleListOnly()
                // Prefetch: boot the sidecar on the NEW pool and pull the
                // fresh list now, in the background. When the user then
                // opens the Server sheet it answers from the ready manager
                // (no empty-state round trip), and the parse rebuilds the
                // cache the sheet reads.
                Thread {
                    val booted = runCatching {
                        LanternEngine.ensureSidecar(this@MainActivity)
                    }.getOrDefault(false)
                    if (booted) {
                        // Silent bounded wait (NO dialog — the user is in
                        // Settings, not waiting on a picker): same
                        // non-empty-list gate as awaitLanternServerConfig,
                        // without its progress sheet.
                        var snapshot = LanternEngine.serversSnapshot(timeoutMs = 5_000)
                        val deadline = System.currentTimeMillis() + 45_000L
                        while (System.currentTimeMillis() < deadline) {
                            val count = snapshot?.optJSONArray("servers")?.length() ?: 0
                            if (count > 0) break
                            Thread.sleep(1_500L)
                            snapshot = LanternEngine.serversSnapshot(timeoutMs = 3_000)
                        }
                        if (snapshot != null && (snapshot.optJSONArray("servers")?.length() ?: 0) > 0) {
                            parseLanternSnapshot(snapshot, trustCurrent = true)
                            ConnectionLog.record(
                                "Lantern: ${lanternServersCache.size} servers pre-fetched for pool ${chosen.coreName}"
                            )
                        } else {
                            ConnectionLog.record("Lantern: pool prefetch returned no list yet")
                        }
                    }
                }.apply { isDaemon = true; start() }
            }
        }
        after?.invoke()
    }

    /**
     * How the chain picks the WARP transport that carries Psiphon.
     *
     * AUTO is the default and should stay it: it tries MASQUE, then WireGuard, then
     * WoW, and remembers the winner per device, so it is right on any carrier without
     * being told anything. The pinned entries exist for a user who already knows what
     * their carrier allows and would rather not sit through the search — a pin does
     * NOT fall back, since spending a minute on a transport known to be blocked is
     * the exact cost it is meant to avoid.
     */
    private enum class ChainOuterMode(
        val coreName: String,
        val enLabel: String,
        val enDescription: String,
    ) {
        AUTO(
            CoreConfig.CHAIN_OUTER_AUTO,
            "Auto",
            "Try WireGuard, then MASQUE, then WoW — remembers what works",
        ),
        MASQUE("masque", "MASQUE", "HTTP/3, falling back to HTTP/2 with TLS fragmentation"),
        WIREGUARD("wireguard", "WireGuard", "Single WARP tunnel; blocked on some carriers"),
        WOW("gool", "WoW", "WARP on WARP — slowest, for the most filtered networks");

        val label: String get() = Strings.t(enLabel)
        val description: String get() = Strings.t(enDescription)
    }

    private data class SelectionOption(
        val row: LinearLayout,
        val title: TextView,
        val indicator: TextView,
        val radius: Int,
    )

    private enum class TypefaceStyle { REGULAR, MEDIUM }

    private companion object {
        /**
         * 3.4.58: the sheet the + menu's third entry downloads. One place, so
         * moving it is a one-line change.
         */
        const val WEB_SHEET_URL = "https://mbm110.github.io/hello/configs.txt"

        /**
         * 3.4.58: marks that the carried profile has had its one attempt. The
         * key is new in this build on purpose: an update keeps the pref file,
         * so installs that predate 3.4.58 are seeded too, while a deleted
         * profile never returns.
         */
        const val CARRY_FLAG = "profile_carrier_seeded"

        const val VPN_REQUEST = 100
        const val NOTIFICATION_PERMISSION_REQUEST = 101
        const val BACKUP_EXPORT_REQUEST = 102
        const val BACKUP_IMPORT_REQUEST = 103
        /** SAF picker for a MasterDNS resolver-list TXT (3.4.31). */
        const val MASTERDNS_IMPORT_REQUEST = 104
        /** SAF picker for a settings link file (3.5.28); 105 is the SSH key. */
        const val SETTINGS_LINK_IMPORT_REQUEST = 106
        /** SAF picker for an SSH private key (3.4.51, SlipNet's Import Key File). */
        const val MASTERDNS_KEY_IMPORT_REQUEST = 105

        /**
         * One page to fetch for the "does it actually work" test on the DNS
         * screen. [expect] is a string a genuine response must contain; a body
         * without it means something answered that was not the site.
         *
         * These are chosen to be cheap, stable and outside the censored set: a
         * plain 204 proves reachability, and the generated page proves the
         * response body is really read, not just opened.
         */
        val CONTENT_TEST_TARGETS = listOf(
            ContentTestTarget("Cloudflare 204", "https://cloudflare.com/cdn-cgi/trace", ""),
            ContentTestTarget("Google 204", "https://connectivitycheck.gstatic.com/generate_204", ""),
            ContentTestTarget("Example", "https://example.com", "Example Domain"),
        )
        const val LOG_REFRESH_MS = 750L
        const val STATUS_POLL_MS = 2_000L
        const val PAGE_ANIMATION_MS = 220L
        const val LOG_CLOSE_ANIMATION_MS = 160L
        const val PING_TIMEOUT_MS = 5_000
        /**
         * Per-probe timeout while Tor carries the traffic.
         *
         * A three-hop circuit is simply slower than a single VPN hop: measured
         * on this project's own server, ten fresh circuits fetching
         * `generate_204` had a 1.19s median and a 1.62s worst case, and the
         * field log's successful probes ran 2.2–3.4s. 12s leaves headroom for a
         * bad circuit without letting a genuinely dead tunnel hang the sweep.
         */
        const val TOR_PING_TIMEOUT_MS = 12_000
        /**
         * How long a freshly handshaken tunnel gets to prove it passes traffic.
         * 18s covers a slow MASQUE gateway pick and Psiphon's own warm-up while
         * still failing fast enough that the user is not staring at a dead dial.
         */
        const val VERIFY_TIMEOUT_MS = 18_000L
        /**
         * 3.4.71: how often a DNS connect asks its own listener for a TCP accept.
         *
         * WhiteDNS's cadence, taken as the rule: half a second, and no deadline.
         * The listener coming up late is the normal case here — the engine is
         * still scanning resolvers — so a give-up time is exactly the bug this
         * build removes.
         */
        const val DNS_LISTENER_POLL_MS = 500L
        /** One accept test's connect timeout; a live local listener answers at once. */
        const val DNS_LISTENER_TIMEOUT_MS = 800L
        /** After this long of silence the log says so once — and keeps waiting. */
        const val DNS_LISTENER_NOTE_MS = 10_000L
        /** 3.4.71: the scan line is repainted at most this often, like the editor's scan. */
        const val DNS_SCAN_REFRESH_MS = 250L
        /**
         * Verification budget while Tor carries the traffic.
         *
         * Sized against the worst-case sweep, not against a guess: four probe
         * endpoints at [TOR_PING_TIMEOUT_MS] each is 48s if every one of them
         * times out, so a budget below that can fail after a single attempt.
         * That is what the 1.4.1 log showed — `No reachability after 1 probe(s)`
         * on a Tor tunnel that had bootstrapped to 100% — and it tore down a
         * working tunnel. 60s allows a full sweep plus a retry.
         */
        const val TOR_VERIFY_TIMEOUT_MS = 60_000L
        const val VERIFY_RETRY_DELAY_MS = 1_200L
        /**
         * Extra patience per refused probe while the native core is between
         * cycles of its own reconnect loop (see the gate loop for why a refused
         * listener during a live core is a cycle, not a death). One WG reconnect
         * cycle is 12–16s (dataplane validate + retry); a WoW cycle with an
         * endpoint rescan can run 30s+, and the 3.2.0 field log needed ~95s of
         * core hunting across 5 endpoint pairs before a stable IPv6 pair
         * carried traffic.
         */
        const val VERIFY_RECONNECT_EXTENSION_MS = 20_000L
        /**
         * Cap on those extensions, so a truly stuck core still fails honestly
         * instead of parking the dial on "Verifying" forever. 3.3.4, the
         * user's call after the 3.3.3 field log watched 8/8 fire on WireGuard:
         * 4 × 20s = 80s of patience on top of the base budget — the connect
         * either lands inside it or the gate gives up and the two-strike
         * eviction (failFakeConnection → consecutiveFakeWireguard ≥ 2 →
         * fresh scan) takes over sooner. Trade-off, stated plainly: a core
         * whose own rescan needs more than ~80s now surfaces as a handshake-
         * without-traffic failure instead of a long green-in-waiting.
         */
        const val VERIFY_RECONNECT_EXTENSIONS = 4
        /**
         * Grace period after the dial goes green before the core's own byte
         * counters are checked. 12s is past the point where a working tunnel has
         * carried something (DNS alone does it) but short enough that the user
         * is not left trusting a dead tunnel. See watchForTunnelBytes.
         */
        const val BYTE_WATCH_MS = 12_000L
        /**
         * Bytes that must cross the TUN before a native tunnel counts as verified.
         *
         * Above the core's own keepalive/health-probe traffic (a DNS query every
         * three seconds, tens of bytes a round) and far below what loading any
         * real page moves, so it separates "the tunnel is alive" from "the
         * tunnel is only talking to itself".
         */
        const val VERIFY_MIN_RX_BYTES = 4_096L

        /**
         * Donation addresses, v2.0.9.
         *
         * Order is display order: Ethereum first because it is the one most users
         * hold, then Bitcoin, then the two cheap-transfer chains. The label is a
         * Strings key — every language maps the chain names back to the same Latin
         * string, because they are network identifiers a wallet matches on.
         */
        val DONATE_ADDRESSES = listOf(
            "Ethereum Chain" to "0xA9e165Db72a6f1B3261dfcFb7cc9ADD725Ea2f25",
            "Bitcoin" to "bc1q4ntxszj643n0ujj3uuncljk8uyprug4swprxlg",
            "Tron Chain" to "TN58EHrD9AvtVEx4FSka5kitwpgXdXbri9",
            "Solana Chain" to "3wPEfTm1bCbrU9aqie7xMgAXJK1qXGktRn2yjtjb6LPt",
        )
        /**
         * Breathing room kept between the console's bottom edge and the viewport
         * when [fitConsoleToViewport] sizes the dial. Without it the action bar
         * ends up flush against the navigation bar, which reads as clipped even
         * though it is fully on screen.
         */
        const val FIT_SLACK_DP = 6
        /**
         * Dial floor for fa/zh, v1.8.7. The localized fonts' tall line boxes
         * used to make fitConsoleToViewport shrink the dial well below the
         * English layout's settled size; the user's requirement is that the
         * connect dial in Persian and Chinese be as large as the English one.
         * Raised 0.90 → 0.94 in v1.9.4: v1.9.3's AI MODE chip had made the
         * chip line 8dp taller, pushing the dial below 0.90 — the "connect
         * button got smaller" report. The chip line is compact again (2dp
         * padding/margins), so 0.94 holds; anything left over scrolls.
         */
        const val LOCALIZED_DIAL_FLOOR = 0.94f
        /**
         * Spare room required before the dial is allowed to grow back.
         *
         * Bigger than one line of the status text (13.5sp ≈ 18dp) on purpose: the
         * gap between "must shrink" and "may grow" is what stops a text change from
         * ping-ponging the dial and relayouting the whole column twice. See
         * [fitConsoleToViewport].
         */
        const val GROW_SLACK_DP = 28
        /**
         * Consecutive failed health checks tolerated on an established session
         * before the tunnel is declared dead and torn down. Three misses at the
         * 5s auto-ping interval ≈ 15s of genuinely no reachable endpoint, which
         * a transient carrier hiccup does not survive but a blackholed tunnel does.
         */
        const val MAX_PING_FAILURES = 3
        /**
         * Bytes the TUN must have carried since the previous health check for a
         * failed probe to be read as "busy" rather than "dead".
         *
         * Sized between two measured quantities:
         *
         *  * FLOOR — the core's own keepalive is a DNS query every three seconds,
         *    tens of bytes a round, so under a kilobyte per 5s ping interval.
         *    A failed probe contributes almost nothing itself: the endpoints are
         *    `generate_204`-style, so a timed-out fetch is headers at most. 64 KB
         *    is far above both, which is what stops a blackholed tunnel from
         *    excusing itself with its own housekeeping traffic.
         *  * CEILING — real use moves vastly more. In the load measurement one
         *    tor instance sustained 1375 KB/s, i.e. ~6.8 MB per interval, and
         *    even a single page load is hundreds of kilobytes.
         *
         * So the gap is about two orders of magnitude wide in both directions,
         * and the exact value inside it does not matter much.
         */
        const val BUSY_TUNNEL_RX_BYTES = 65_536L

        /**
         * Health-check endpoints, tried in order until one answers.
         *
         * Google stays first — it is reachable from Iran and returns an empty
         * 204, which is the cheapest possible probe. The rest exist so a single
         * endpoint having a bad day cannot paint "Connection degraded" over a
         * working tunnel.
         */
        val PING_URLS = arrayOf(
            "https://www.google.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
            "https://www.gstatic.com/generate_204",
            // DNS-free last resort. Every entry above needs a working resolver,
            // so a tunnel that carries packets but has broken DNS would look
            // completely dead and get torn down by the verification gate. A raw
            // IP literal proves the data plane on its own.
            "https://1.1.1.1/cdn-cgi/trace",
        )
        val IP_INFO_URLS = arrayOf(
            "https://www.cloudflare.com/cdn-cgi/trace",
            "https://one.one.one.one/cdn-cgi/trace",
            "https://1.1.1.1/cdn-cgi/trace",
            "https://api64.ipify.org",
            "https://api.ipify.org",
        )
        val IP_ADDRESS = Regex("^[0-9A-Fa-f:.]+$")
        /**
         * Geolocation endpoints for an address the core measured. `%s` is the IP.
         *
         * Both are HTTPS, keyless and Cloudflare-fronted (so reachable from Iran),
         * and both were verified from an uncensored host returning IR for
         * 104.28.214.161 and 104.28.214.167 — the real WARP exits that a
         * registration-based lookup wrongly called US.
         */
        val COUNTRY_LOOKUP_URLS = arrayOf(
            "https://get.geojs.io/v1/ip/country/%s.json",
            "https://ipwho.is/%s?fields=country_code",
        )
        /** Matches `"country":"IR"` and `"country_code":"IR"` alike. */
        val COUNTRY_CODE_JSON = Regex("\"country(?:_code)?\"\\s*:\\s*\"([A-Za-z]{2})\"")
        const val IP_TIMEOUT_MS = 5_000
        const val IP_FETCH_ATTEMPTS = 3
        const val IP_RETRY_DELAY_MS = 300L
        /**
         * Retries after a teardown, and the gap between them.
         *
         * 1.2 s × 4 covers roughly five seconds, which is comfortably past the
         * ~1 s tun2socks unwind measured in the field log while still ending
         * rather than retrying forever on a phone that genuinely has no
         * connectivity — there, "IP unavailable" is the truth and should be shown.
         */
        const val IP_POST_TEARDOWN_RETRIES = 4
        const val IP_POST_TEARDOWN_DELAY_MS = 1_200L
        const val SETTINGS = "settings"
        const val DEFAULT_SCAN = "default_scan"

        // MSN 3.4.20: the coffee popup's state machine. Plain preferences, no
        // background machinery (EXIT-STOP). UNDECIDED + no due date = first
        // launch after a fresh install; LATER carries the 7-day re-arm
        // timestamp; NEVER is permanent until the app data is cleared.
        const val COFFEE_POPUP_STATE = "coffee_popup_state"
        const val COFFEE_POPUP_DUE_AT = "coffee_popup_due_at"

        /**
         * 3.4.60: one-shot flag for the DNS introduction popup. A NEW key on
         * purpose — absent means "not shown yet", so an upgraded install and a
         * fresh one both see it once, and it is entirely independent of the
         * coffee popup's state.
         */
        const val DNS_INTRO_POPUP_SEEN = "dns_intro_popup_seen"
        const val COFFEE_POPUP_UNDECIDED = 0
        const val COFFEE_POPUP_LATER = 1
        const val COFFEE_POPUP_NEVER = 2
        const val DEFAULT_SCAN_MODE = "default_scan_mode"
        const val ENDPOINT_DISCOVERY = "endpoint_discovery"
        const val DEFAULT_MASQUE_TRANSPORT = "default_masque_transport"
        const val OBFUSCATION_PROFILE = "obfuscation_profile"
        const val OBFUSCATION_JC = "obfuscation_jc"
        const val OBFUSCATION_JMIN = "obfuscation_jmin"
        const val OBFUSCATION_JMAX = "obfuscation_jmax"
        const val OBFUSCATION_I1 = "obfuscation_i1"
        const val OBFUSCATION_I2 = "obfuscation_i2"
        const val MANUAL_ENDPOINT = "manual_endpoint"
        const val MANUAL_INNER_ENDPOINT = "manual_inner_endpoint"
        const val CUSTOM_DNS = "dns_servers"
        const val RETRY_OBFUSCATION = "retry_obfuscation_profiles"
        const val TLS_CURVE_PRESET = "tls_curve_preset"
        const val WIREGUARD_DATA_CHECK = "wireguard_data_check"
        const val KILL_SWITCH = "kill_switch"
        /** Whether Psiphon-over-WARP is armed for the next connect. */
        const val CHAIN_ARMED = "chain_armed"

        /**
         * Psiphon-over-WARP is armed by default.
         *
         * It is the combination that survives the carriers this app targets, and the
         * standing requirement here is one-click connect — a user who selects Psiphon
         * should not have to discover a second switch to get the working
         * configuration. An explicit choice by the user always wins over this: the
         * key is written on every toggle, so "off" persists.
         */
        // On by default again as of 3.4.69, with the outer ladder now led by
        // MASQUE. The earlier "off" was there because the chain used to start on
        // WireGuard: on a fresh Iranian install that meant Psiphon was chained to
        // the one transport the carrier had already broken, so it failed as a
        // pair. MASQUE-first gives the chain a rung that gets through, so
        // selecting Psiphon now means the working pair on the first tap — the
        // one-click rule this app is built around — and the simple, unchained
        // Psiphon stays one switch away. An explicit choice is still remembered:
        // the key is written on every toggle, so "off" persists.
        const val CHAIN_ARMED_DEFAULT = true

        const val DEFAULT_PROTOCOL = "default_protocol"

        /**
         * The last MAIN transport the user picked.
         *
         * DEFAULT_PROTOCOL is not enough: tapping a DNS card writes MASTERDNS
         * into it, so the rail's own choice is overwritten by the card. This key
         * is written only by a non-DNS pick, which is what MAIN's dial falls back
         * to when a DNS card is the selected transport.
         */
        const val LAST_MAIN_PROTOCOL = "last_main_protocol"

        const val LOG_LEVEL = "log_level"
        const val PERF_PROFILE = "perf_profile"
        const val H2_FRAGMENTATION = "h2_fragmentation"
        const val MIXED_CASE_SNI = "mixed_case_sni"
        // The FALLBACK_* colours that used to live here are gone: they were the
        // last copy of the retired green-grey palette, unreferenced since the
        // Orbit palette landed, and with a second palette in play a stray hex
        // constant is a light-theme bug waiting to be reintroduced. ERROR went
        // the same way — it is AppAppearance.Palette.error now, so it changes with
        // the theme instead of staying a dark-theme pink on a white card.
        const val DISABLED_ALPHA = 0.48f
    }
}

private class ChevronView(context: Context, private val color: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeWidth = resources.displayMetrics.density * 1.8f
        this.color = this@ChevronView.color
    }

    override fun onDraw(canvas: Canvas) {
        val middleX = width / 2f
        val middleY = height / 2f - resources.displayMetrics.density
        val arm = resources.displayMetrics.density * 4f
        canvas.drawLine(middleX - arm, middleY - arm / 2, middleX, middleY + arm / 2, paint)
        canvas.drawLine(middleX, middleY + arm / 2, middleX + arm, middleY - arm / 2, paint)
    }
}

/**
 * One target for the DNS screen's real-fetch test: a URL plus the string a
 * truthful response must contain.
 */
private data class ContentTestTarget(val label: String, val url: String, val expect: String)
