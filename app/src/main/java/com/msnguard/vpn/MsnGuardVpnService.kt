package com.msnguard.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.service.quicksettings.TileService
import android.net.IpPrefix
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.io.File
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import ca.psiphon.PsiphonTunnel
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.msnguard.vpn.profiled
import com.msnguard.vpn.shard.toShardNode

/**
 * Protocol sets shared between a rung's config and its winner-detection.
 *
 * Declared top-level (not in the companion) so the ladder property initializer
 * can reference them without depending on companion init order.
 *
 * Every name here was verified to exist as a substring in libgojni.so. The
 * INPROXY-* names are deliberately absent: they are assembled at runtime and do
 * not appear as literals, so passing one risks failing config validation.
 */
private val PROTOCOLS_FRONTED = listOf(
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
)

/**
 * Direct-dial protocols, i.e. everything that connects straight to a Psiphon
 * server IP. Used only for winner detection — the direct rung passes no
 * protocol limit at all and lets Psiphon pick.
 */
private val PROTOCOLS_DIRECT = listOf(
    "QUIC-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "CONJURE-OSSH",
    "OSSH",
    "SSH",
)

/**
 * The CDN-fronted protocol family, used as a hard `LimitTunnelProtocols` when
 * the user picks CDN Fronting mode.
 *
 * Carried from Shirokhorshid's `CDN_FRONTING_TUNNEL_PROTOCOLS`. These three
 * differ from the plain FRONTED-MEEK set in [PROTOCOLS_FRONTED] by dialling a
 * *CDN* edge (Akamai/Fastly) instead of a Psiphon-owned fronting address —
 * that is what makes them the mode that survives a carrier null-routing every
 * Psiphon server IP. All three are TCP, so the whole set survives the chain
 * mode protocol narrowing too.
 */
private val PROTOCOLS_CDN_FRONTING = listOf(
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
)

/**
 * Every protocol that can cross a SOCKS5 upstream proxy — i.e. TCP only.
 *
 * Used as a HARD limit (`LimitTunnelProtocols`, not the `InitialLimit…`
 * preference) whenever Psiphon runs over WARP. Two separate reasons it has to be
 * a hard limit:
 *
 *  - `InitialLimitTunnelProtocols` is only a preference: once the candidate
 *    budget is spent Psiphon reverts to its full set, which includes the
 *    `INPROXY-WEBRTC-*` entries the bundled server list advertises.
 *  - in-proxy is WebRTC, so it needs raw UDP sockets. A SOCKS5 upstream cannot
 *    carry those, and the field log proves what happens: STUN goes out over the
 *    carrier instead of the tunnel ("Failed get server reflexive address udp4
 *    stun:… timeout while waiting for XORMappedAddr"), ICE gathering takes 34s
 *    instead of ~130ms, and the broker round trip resolves DNS *untunneled*
 *    (`UntunneledResolveIP` → `context deadline exceeded`) on exactly the link
 *    Hamrah-e-Aval null-routes.
 *
 * QUIC-OSSH is absent for the same reason — it is UDP. Psiphon already declines
 * to dial it when an upstream proxy is set (measured: 0 attempts across a full
 * run, against 3 when dialling directly), so naming it here would be a
 * contradiction rather than an option.
 */
private val PROTOCOLS_CHAINABLE = listOf(
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    // The CDN-fronted family, all TCP. Without them in this list, CDN Fronting
    // mode dies the moment the chain (Psiphon over WARP) is armed: the hard
    // protocol limit below is reapplied after the mode and would narrow the
    // family to nothing, and the tunnel would have no protocol left to try.
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "OSSH",
    "SSH",
)

/**
 * Public DNS resolvers on NON-standard ports, for Psiphon's own resolver.
 *
 * Why this exists, from a field log where Psiphon could not connect at all:
 * every dial died on the same line —
 * `checkDNSAnswerIP#1767: IP is bogon`. The resolver got an *answer*, and the
 * answer was a private-range address, i.e. the operator's DNS hijack. Psiphon
 * correctly refused it, so tactics never loaded and not one of the five bundled
 * FRONTED-MEEK entries could be resolved. `Tunnels: {"count":0}`.
 *
 * The resolvers we put on the TUN (`applyDns`, 1.1.1.1 / 8.8.8.8) do NOT help
 * here. Psiphon's resolver builds its own UDP socket and calls `bindToDevice` on
 * it (upstream `resolver.go`), so it leaves *outside* the TUN, straight onto the
 * operator link where UDP/53 is hijacked no matter which address is targeted.
 *
 * The port is the whole point. The hijack observed intercepts UDP/53; the same
 * providers answering on another port were reached cleanly from an uncensored
 * host. So these are ordinary public resolvers reached where the interception
 * does not sit:
 *
 *  - 208.67.222.222:5353 / 208.67.220.220:5353 — OpenDNS's alternate port
 *  - 9.9.9.9:9953 — Quad9's alternate port
 *
 * Scope, so nobody expects too much of this: it fixes name resolution only. On a
 * network that also blocks the transport itself there is nothing to resolve to,
 * and a chained run never even reaches this code — the outer WARP leg has to be
 * up first, and if it is up then DNS was never the problem. Plain Psiphon is
 * where this pays off.
 */
private val PSIPHON_ALTERNATE_DNS = listOf(
    "208.67.222.222:5353",
    "9.9.9.9:9953",
    "208.67.220.220:5353",
)

/**
 * One rung of the Psiphon escalation ladder.
 *
 * Each rung is a complete, self-contained Psiphon config variant plus the time
 * we are willing to spend on it before moving to the next rung. The ladder is
 * ordered by *expected time to first connection on a hostile carrier*, not by
 * how clever the technique is — the cheapest thing that plausibly works goes
 * first so the common case stays fast.
 */
private class PsiphonStrategy(
    val name: String,
    val label: String,
    val timeoutSeconds: Int,
    /**
     * Protocols this rung asks Psiphon to try first.
     *
     * This is only a *preference*: Psiphon falls back to its full protocol set
     * once InitialLimitTunnelProtocolsCandidateCount candidates are exhausted.
     * So the protocol that ends up carrying the tunnel is often not from this
     * list, which is exactly why winner detection reads the live ActiveTunnel
     * notice instead of assuming the active rung won.
     */
    val preferredProtocols: List<String>,
    val configure: (JSONObject) -> Unit,
)

class MsnGuardVpnService : VpnService(), NativeCore.CoreCallback, PsiphonTunnel.HostService {
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    /** Serializes Lantern's TUN/Hev start and stop transitions. */
    private val lanternLifecycleLock = Any()

    /**
     * The exit-country geo verdict gets its own thread, NOT [worker].
     *
     * [worker] is occupied for the WHOLE session: startTunnel submits
     * NativeCore.start() to it and that call blocks until the tunnel exits,
     * so a verdict queued there runs only after the session is already dead.
     * The v1.9.4 field log showed every "Exit is IR" arriving 15-72s late —
     * always after the user had switched transports — and the rotation then
     * firing on a corpse (the quick reconnect no-opped because connected was
     * already false). On this executor the verdict lands 2-10s after the
     * exit is measured, while the tunnel is still alive to be rotated.
     */
    private val exitGeoExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val connected = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)
    private val vpnModeActive = AtomicBoolean(false)
    /**
     * The port aether's SOCKS listener is on for the current session, or null
     * when no aether session is running. Set by [waitForSocksReady], read by
     * the watchdog's [socksListenerAccepting] probe.
     */
    @Volatile
    private var socksListenerPortForWatchdog: Int? = null

    /**
     * 3.4.75: true while a DNS session in VPN mode is carried by tun2proxy.
     *
     * The watchdog has to check that engine and only that engine: SlipNet keeps
     * Hev, and a session that started before this flag was set (or one that
     * never reached the routing step) must not be called dead for a process
     * that was never part of it.
     */
    @Volatile private var dnsTunnelIsTun2Proxy = false

    /** Ticks since the watchdog started; only non-DNS sessions consume it. */
    @Volatile private var watchdogTick = 0

    /** Proxy-mode DNS restart: current delay, doubling, and an arming latch. */
    @Volatile private var dnsRestartDelayMs = 0L
    @Volatile private var dnsRestartArmed = false

    /**
     * Set when aether's listener had not come up before [waitForSocksReady]'s
     * deadline while the job was still alive. That is a slow scan, not a
     * failure, and the moment the listener finally answers the watchdog has to
     * publish CONNECTED — otherwise the tunnel works and the UI sits on
     * "Connecting" forever. Read and cleared by [startWatchdog].
     */
    private val socksConnectPending = AtomicBoolean(false)

    private var tun: ParcelFileDescriptor? = null
        set(value) {
            field = value
            // The real moment Android got the interface: every transport ends
            // `Builder…establish()` with an assignment to this field, so it is
            // the one place that sees establish() for all eight methods.
            if (value != null) TunnelDiagnostics.onTunEstablished()
        }
    private var lastTrafficSampleMs = 0L
    private var currentTx = 0L
    private var currentRx = 0L
    private var prevTx = 0L
    private var prevRx = 0L
    private var prevSpeedSampleMs = 0L
    private var currentSpeedTx = 0L
    private var currentSpeedRx = 0L
    private var accountedTx = 0L
    private var accountedRx = 0L

    /**
     * Whether this session has already recorded its transport as working.
     *
     * A latch, not a state: the recording is idempotent and only the first crossing
     * of the byte threshold matters, so once set every later traffic sample costs a
     * single boolean test instead of a preferences write. Reset per tunnel in
     * [resetSessionTraffic].
     */
    private var plainTransportRecorded = false
    private var storedConfig: String? = null
    /** 3.5.49 item 27: the V2 card id the running session was started for. */
    @Volatile private var pinnedV2Id: String? = null

    /**
     * 3.5.59 item 3: why the last V2 start was refused, while the refusal row
     * is up. Null on every other failure and at the start of every new start.
     */
    @Volatile private var v2RefusalReason: String? = null

    /**
     * [storedConfig] without the exit pin, kept so retries can drop a dead pin.
     *
     * storedConfig carries the pin because that config is the one actually
     * being tunneled. But every retry that reuses it re-injects the same peer,
     * so a pin whose edge died would be forced on every rotation until the
     * budget ran out — a loop the pin-clear paths alone cannot break, because
     * they clear the FILE, not the config already in memory. This copy is the
     * un-pinned original each retry falls back to after a pin is cleared.
     */
    private var unpinnedStoredConfig: String? = null
    private var currentProtocol = "Tunnel"

    /**
     * In-place node swaps performed during this SHARD session.
     *
     * Bounded, because rotation is only the right answer while the failure is one
     * node's. A pool-wide outage or a carrier that has started blocking the whole
     * transport would otherwise have the watchdog swapping nodes every 30 seconds
     * forever, which looks to the user like a tunnel that never settles and never
     * reports anything. After the ceiling the ordinary reconnect path takes over,
     * which does report and does back off.
     */
    private var shardRotations = 0

    /**
     * Consecutive probe failures on an idle SHARD session.
     *
     * Reset by any byte movement or any passing probe. Only [SHARD_STRIKES_BEFORE_ROTATE]
     * in a row justifies replacing the node, because a rotation costs every open
     * connection.
     */
    private var shardStrikes = 0

    /** Ticks skipped by [shouldSampleTraffic] while the screen is off. */
    private var sleepSampleTick = 0

    /** Watchdog ticks skipped before probing an idle SHARD session asleep. */
    private var shardIdleProbeTick = 0

    /**
     * Passive bandwidth observation for the active SHARD node.
     *
     * Deliberately separate from the watchdog's [shardLastRx]: that one is
     * sampled every 30 s to answer "did anything move at all", this one every
     * second to answer "how fast". Sharing a field would make each one's
     * interval corrupt the other's answer.
     *
     * See [observeShardThroughput]. All four are reset at the start of every
     * SHARD session so a new node is never credited with the previous one's peak.
     */
    private var shardPeakKbps = 0
    private var shardSampleRx = 0L
    private var shardSampleAt = 0L
    private var shardThroughputWrittenAt = 0L

    /** Byte counters at the previous watchdog tick, to detect movement. */
    private var shardLastTx = -1L
    private var shardLastRx = -1L

    /**
     * Byte counters at the previous watchdog tick for a native core tunnel
     * (MASQUE/WireGuard/WoW in VPN mode). The core emits its totals on the
     * "traffic" event every second; onEvent writes them to [currentTx] and
     * [currentRx] — this is the same movement test the SHARD branch runs,
     * applied to the one counter the core cannot fake from the carrier side
     * of the TUN. A native tunnel that never moves a byte between watchdog
     * ticks is exactly the "connected but nothing passes" field report.
     */
    private var nativeLastTx = -1L
    private var nativeLastRx = -1L

    /**
     * Consecutive watchdog ticks a native tunnel moved nothing, while the
     * screen was on. Reset by any byte movement, at session start, and while
     * the screen is dark (an idle phone is not a dead tunnel).
     */
    private var nativeIdleTicks = 0
    private var currentVpnIp = ""
    private var currentPing = ""

    /**
     * Country shown on the notification's second line, e.g. "Germany".
     *
     * Empty until something authoritative supplies it. The notification simply
     * omits the segment while it is empty rather than printing a placeholder —
     * an unknown exit country is not worth a line of its own.
     */
    private var currentCountry = ""

    /**
     * ISO code of the session's exit (e.g. "IR", "NL") for the notification's
     * "METHOD-ISO" subtitle. Set from any of: the core's exit_ip event, Psiphon's
     * region report, the activity's geo lookup, or [scheduleExitLabelProbe]'s
     * probe through the tunnel itself.
     */
    @Volatile private var currentCountryIso = ""

    /** Last progress value published, so a repost can reuse it. */
    @Volatile
    private var connectProgress = -1

    /**
     * Real connect steps for the active transport (0 while idle, or for Tor
     * which reports a continuous percentage). Drives the "· 2/5" suffix on
     * the main screen's connecting line.
     */
    @Volatile private var connectStepsTotal = 0

    /** Last CONNECTING detail text, so percent-only reposts keep it on screen. */
    @Volatile private var lastConnectingDetail: String? = null

    /** Polls [TorManager.progress] while Tor bootstraps. */
    private var torProgressTask: java.util.concurrent.ScheduledFuture<*>? = null

    /**
     * Liveness watchdog for an established tunnel. See [startWatchdog].
     */
    private var watchdogTask: java.util.concurrent.ScheduledFuture<*>? = null

    /**
     * True only when the *user* asked to disconnect (dial tap, notification
     * action, kill switch, revoke).
     *
     * The distinction is the whole point of auto-reconnect: a tunnel that dies
     * on its own must come back, and one the user switched off must stay off.
     * [stopRequested] cannot answer this — it is set by every teardown path,
     * including the ones auto-reconnect itself drives.
     */
    private val userInitiatedStop = AtomicBoolean(false)

    /**
     * A quick reconnect (the notification's Reconnect action) is in flight.
     *
     * Separate from [userInitiatedStop] and [stopRequested] because it answers a
     * third question those two cannot: this teardown is one the user asked for AND
     * must be followed by a start. The native core's `finally` block reads it to
     * decide not to end the service under a restart that is already scheduled.
     */
    private val reconnectRequested = AtomicBoolean(false)

    /**
     * The user paused the tunnel from the notification instead of disconnecting.
     *
     * Deliberately NOT [userInitiatedStop]: that latch means "stay off, and do not
     * auto-reconnect", which would defeat the whole purpose — the notification's
     * Reconnect action is exactly the resume path a pause is supposed to leave open.
     * This latch instead says "the tunnel is down but the session is alive", so
     * [willAutoReconnect] and the notification builder both offer the resume.
     */
    private val paused = AtomicBoolean(false)

    /**
     * Bumped by every [startTunnel]; captured by each session's worker.
     *
     * The native core's `finally` block runs when the core exits, which on a
     * reconnect is *after* the next session has already been started. Without a
     * way to tell "my own session ended" from "a newer session owns the service
     * now", that block ended the service (or armed the kill switch) underneath the
     * session that replaced it — the Reconnect-reads-as-Disconnect defect, and the
     * same race for auto-reconnect. A monotonic counter answers it exactly, with no
     * dependency on how fast the old core unwinds.
     */
    @Volatile
    private var sessionGeneration = 0

    /**
     * The session that started the Psiphon controller now running.
     *
     * PsiphonTunnel's callbacks carry no identity, so after a reconnect the OLD
     * controller's `onExiting` arrives while the NEW session is already up and gets
     * read as "the tunnel died" — which would tear down a working session and null
     * out its tunnel handle. Comparing this against [sessionGeneration] tells the
     * two apart.
     */
    @Volatile
    private var psiphonGeneration = 0

    /**
     * The blocking TUN is up because a tunnel dropped, and must stay up.
     *
     * Latched rather than derived: between auto-reconnect attempts there is no
     * tunnel and no core to ask, so the only record that traffic is supposed to
     * stay sealed is this flag. Cleared on a verified connect and on a user
     * disconnect — the two events that legitimately end the seal.
     */
    private val killSwitchSealed = AtomicBoolean(false)

    /** Consecutive auto-reconnect attempts since the last verified connect. */
    private var reconnectAttempts = 0

    /** The pending auto-reconnect, so a user action can cancel it. */
    private var reconnectTask: java.util.concurrent.ScheduledFuture<*>? = null

    // ── Preferred exit country (WARP transports) ─────────────────────────────
    //
    // All three are latched per session like proxyMode is, not read live: the
    // rotation must not change its target mid-flight because the user opened
    // settings on a connected tunnel, and the budget must not survive into a
    // fresh user-initiated connect.

    /** Latched [EXIT_COUNTRY_PREF] for the running session, or null. */
    @Volatile
    private var sessionExitCountry: String? = null

    /**
     * Did this session raise the SHARD listener used for identity provisioning?
     *
     * Set by [provisionIdentityThroughShard] when it started xray itself, and
     * read by [stopProvisioningShard] — the only code allowed to take that
     * session down. A listener the user's own SHARD session owns must survive
     * provisioning, so [IdentityProvisioner.releaseShardListener] refuses it.
     */
    @Volatile
    private var provisionedShardOurselves = false

    /** Rotations left in this session's chase of [sessionExitCountry]. */
    @Volatile
    private var exitRotationsLeft = 0

    /**
     * Whether the running session was started with the pinned preferred
     * endpoint (forced_peer injected from [EXIT_PIN_FILE] or from a
     * remote-policy seed).
     *
     * Only meaningful for the failure path: a pinned connect that dies must
     * delete the pin BEFORE the auto-reconnect retries, or the retry re-pins
     * the same dead edge and the loop never escapes. Unpinned sessions never
     * touch the pin, so their failures leave it alone.
     */
    @Volatile
    private var startedWithExitPin = false

    /**
     * The policy seed consumed by the current chase, if any.
     *
     * A rotation drops the pin and reconnects — but the seed is not the pin:
     * `exitPin()` still returns null and startTunnel would hand the SAME seed
     * to the reconnect, looping the chase on one proven-wrong endpoint. This
     * holds what was tried so the chase moves past it.
     */
    @Volatile
    private var consumedExitSeed: String? = null

    /**
     * Every policy seed this chase has spent, in order (v1.9.7).
     *
     * [consumedExitSeed] only remembers the LAST one, which was enough when
     * the policy carried a single GB seed. The AI-country list (GB/US/IT)
     * needs the chase to walk every seed once — a rotation must move to the
     * NEXT seed, not ping-pong between two. Cleared on a fresh user connect,
     * alongside [consumedExitSeed].
     */
    @Volatile
    private var exitSeedHistory: MutableList<String> = ArrayList()

    /**
     * The countries AI Mode may exit in (v1.9.7): Gemini opens from GB, US
     * and IT exits. The geo verdict accepts any of them, and the seed walk
     * tries every policy endpoint whose country is in this set — in file
     * order, GB first because the field-tested GB endpoint is the known-good
     * one.
     */
    private val AI_COUNTRIES = listOf("GB", "US", "IT")

    /** Guards against a second exit-country evaluation in one session. */
    @Volatile
    private var exitCountryEvaluated = false

    /**
     * Set by the rotation itself, consumed by the [startTunnel] it causes.
     *
     * Distinguishes "startTunnel because the exit was wrong" from
     * "startTunnel because the user asked": the first inherits the remaining
     * rotation budget, the second resets it.
     */
    private val exitRotationPending = AtomicBoolean(false)

    /** NetworkCallback to detect connectivity restoration and trigger immediate retry. */
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null

    /** ConnectivityManager reference for unregistering the callback. */
    private var connectivityManager: ConnectivityManager? = null

    /**
     * Set by the Rust-core path when its tunnel ended without the user asking.
     *
     * The core's lifecycle is a blocking call inside a `try/finally`, so unlike
     * the Psiphon and Tor paths the decision "was this a drop or a disconnect"
     * has to be carried from the body of the try into the finally block.
     */
    private var nativeExitWasUnexpected = false

    /** Composited launcher artwork for the notification. Built once. */
    private var cachedBadge: android.graphics.drawable.Icon? = null
    private var psiphonTunnel: PsiphonTunnel? = null
    private var psiphonConfigJson: String = ""
    private var psiphonVpnMode = false
    private var psiphonUdpFilteredLogged = false

    /**
     * Whether THIS session is proxy-only, latched at [startTunnel].
     *
     * Latched rather than read from preferences at each use, and that is
     * load-bearing: the user can open Settings and flip the mode while a tunnel is
     * live, and every teardown decision below has to belong to the session that is
     * actually running. Reading the preference in [stopTunnel] would tear down a
     * VPN session along the proxy path — leaving a TUN open and tun2socks running.
     */
    private var proxyMode = false
    private var psiphonVpnActivated = false
    private var activeSocksPort = 0

    /**
     * MTU the CURRENT connect's TUN was established with.
     *
     * The tun2socks engine and the TUN builder must agree on the MTU — if the
     * builder is set to a scanned 1400 while the engine keeps the 1500 default,
     * lwIP advertises an MSS the TUN cannot carry and large packets die. The
     * Psiphon onConnected path starts the engine with the signature default
     * (no local MTU variable is in scope there — plain and chained runs both
     * land on it), so it reads this field instead. Every start path that builds
     * a TUN writes it right after resolving its number; every connect resets
     * it first, so a stale value never leaks across transports. WARP paths
     * pass their number explicitly and never read it.
     */
    @Volatile
    private var currentTunMtu = Tun2SocksManager.VPN_INTERFACE_MTU

    /**
     * True while running Psiphon-over-WARP: the Rust core holds a WARP tunnel and
     * publishes a local SOCKS5 listener, and Psiphon dials out through it.
     *
     * Why this mode exists at all — measured on this VPS, not assumed. Chaining
     * costs latency (0.23s direct vs 0.32s chained on the same protocol) and buys
     * no throughput, so it is NOT a speed feature and must never be the default.
     * What it does buy is an exit IP that belongs to neither layer alone: sites
     * that refuse Cloudflare WARP addresses see a Psiphon egress, and carriers
     * that block every Psiphon dial see only a WARP flow. That is the case this
     * mode is for.
     *
     * One measured consequence shapes the config: with an upstream proxy set,
     * Psiphon never dials QUIC-OSSH (0 attempts across a full run, against 3 when
     * dialling directly). Every protocol it does use is TCP, which the core's
     * SOCKS listener carries — CMD_CONNECT only, and it was never asked for a UDP
     * associate in testing.
     */
    private var chainMode = false

    /**
     * True once an outer transport has been accepted and Psiphon started on it.
     *
     * Distinguishes "this rung failed, try the next" from "the transport carrying a
     * live session just died". Before it is set, an outer leg ending is normal —
     * [raiseOuterLeg] is walking the ladder. After it is set, the same event means
     * the chain has lost its foundation and the UI must be told.
     */
    @Volatile
    private var chainOuterCommitted = false

    /**
     * Clock for a chained session, in System.currentTimeMillis().
     *
     * 0 means "not reached". They exist so the session log can state the three
     * figures a speed report needs — when the outer leg was ready, when the device
     * tunnel came up, and how long the whole thing took — instead of a summary
     * reconstructed after the fact from timestamps that never existed.
     */
    private var chainStartedAtMs = 0L
    private var chainOuterReadyAtMs = 0L
    private var chainConnectedAtMs = 0L

    // Clock for a session with no outer leg, set when the tunnel is reported up
    // and read once at stop. Kept apart from chainConnectedAtMs so the chain
    // timings line cannot be shifted by a plain session.
    private var psiphonOnlyConnectedAtMs = 0L

    // Evidence about how the tunnel was actually established, gathered from
    // Psiphon's own notices rather than inferred from which rung was active.
    private var activeTunnelProtocol = ""
    private var inproxyInUse = false

    // --- Psiphon escalation ladder state ---
    // A hostile carrier (Hamrah-e-Aval) null-routes Psiphon's server IPs, so the
    // first rung of the ladder will time out. Rather than sitting on one config
    // for two minutes and giving up, we walk the ladder automatically: each rung
    // gets its own budget, and a timeout promotes us to the next rung without
    // any user interaction.
    private val ladderScheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()

    /**
     * Polls [TorSocksFront]'s byte counters while a Tor session is up.
     *
     * Needed because Tor mode is the only path with no push source for traffic:
     * the Rust core emits a `traffic` event and Psiphon calls
     * `onBytesTransferred`, but a Tor session has neither. Without this the UI
     * would sit at 0 B on a working tunnel and the RX verification gate would
     * never arm.
     *
     * One task per second, cancelled on teardown, and it does nothing but read
     * two atomics — the same cost as the existing notification refresh, so this
     * does not add a wakeup source beyond what a connected session already has.
     */
    private var torTrafficTask: java.util.concurrent.ScheduledFuture<*>? = null
    /**
     * Polls aether's AETHER_STATS counters while a WARP (MASQUE/WireGuard/WoW)
     * VPN session is up — the 2.3.0 job emits no "traffic" events to the host,
     * so the only source is periodic stats::snapshot(). Reuses the same
     * 1 s cadence + screen-off throttle as Tor/SHARD; feeds
     * updateTrafficNotification() directly. Shares torTrafficTask's scheduler
     * so no new thread is needed.
     */
    private var warpTrafficTask: java.util.concurrent.ScheduledFuture<*>? = null
    /** 2.3.15: counts [startWarpTrafficPolling] ticks to emit a per-minute diagnostic. */
    private var warpStatsTick = 0

    /** 3.3.1 Lantern traffic-poller diagnostics; see startLanternTrafficPolling. */
    private var lanternStatsTick = 0
    private var lanternStatsSamples = 0L
    private var lanternStatsSkipped = 0
    private var ladderIndex = 0
    private var ladderAttempts = 0
    private var ladderTimer: ScheduledFuture<*>? = null
    private val ladderActive = AtomicBoolean(false)
    private val attributionPending = AtomicBoolean(false)

    /**
     * Whether this attempt is the short "preferred country" attempt that runs in
     * front of the ladder.
     *
     * The user's country choice is a preference, and Psiphon has no way to express
     * one: `EgressRegion` is a hard filter, so a pinned country removes every
     * server outside it from the candidate pool. On the worst domestic operator
     * that is fatal — only 5 of the 430 embedded server entries advertise
     * FRONTED-MEEK and every one of them is US/GB, so a pin on any other country
     * deletes the only protocol family that works there.
     *
     * So the country gets one bounded attempt, on the rung that last carried a
     * tunnel on this device, and then the flag clears and the normal ladder runs
     * with no region filter at all. Cost of a wrong country is
     * [REGION_PHASE_TIMEOUT_SECONDS], not a failed connection.
     */
    private var regionPhase = false

    /** The country this session already tried, so it is attempted exactly once. */
    private var regionPhaseTried = ""


    /**
     * The escalation ladder, ordered by *measured* time-to-connect on a hostile
     * carrier, using the Build #65 field logs from Hamrah-e-Aval and SamanTel.
     *
     * What those logs proved:
     *
     *  - On Hamrah-e-Aval every direct dial fails at the TCP layer:
     *    TLS-OSSH, UNFRONTED-MEEK-HTTPS-OSSH, OSSH and SSH candidates all end in
     *    "connect: connection timed out" / "i/o timeout" from tcpDial#308. Not
     *    resets, not TLS errors — the packets never arrive. The carrier
     *    null-routes Psiphon server IPs.
     *  - Only FRONTED-MEEK works there, because it dials a CDN edge instead of a
     *    Psiphon-owned IP. It connected on FRONTED-MEEK-HTTP-OSSH in 33s.
     *  - The old first rung ("443-only protocols") therefore burned its entire
     *    45s budget for nothing before the fronted rung even started, which is
     *    the whole reason connecting felt slow.
     *  - On SamanTel a plain direct QUIC-OSSH dial won in seconds, so direct
     *    protocols must stay reachable early for carriers that do not block.
     *
     * Hence the order: fronted first (the only path that works on the hostile
     * carrier), then wide-open direct (fast where nothing is blocked), then
     * in-proxy (slowest, needs a broker plus WebRTC/ICE negotiation).
     *
     * The rung that actually carries the tunnel is remembered per device, so
     * after one successful connect each SIM starts on its own best rung and the
     * ordering here only matters for the very first attempt.
     */
    private val psiphonLadder: List<PsiphonStrategy> = listOf(
        PsiphonStrategy(
            name = "A",
            label = "domain-fronted (CDN)",
            timeoutSeconds = 60,
            preferredProtocols = PROTOCOLS_FRONTED,
        ) { config ->
            // Fronted protocols terminate on an Amazon/Cloudflare edge address,
            // never on a Psiphon-owned IP, so a carrier IP blocklist cannot see
            // or drop them. They do need working DNS to resolve the front, which
            // is what the public resolvers on the TUN provide.
            //
            // Only 5 of the 430 bundled server entries advertise FRONTED-MEEK
            // (4x US, 1x GB) — that is why a fronted connection always lands in
            // the US. A low candidate count keeps Psiphon cycling those few
            // entries with fresh dial parameters instead of opening up to the
            // 425 direct entries that are known-dead on this carrier.
            config.put("InitialLimitTunnelProtocols", JSONArray(PROTOCOLS_FRONTED))
            config.put("InitialLimitTunnelProtocolsCandidateCount", 30)
            // A HARD limit as well as the initial preference, so the rung's whole
            // budget is spent on fronted candidates instead of lapsing back to the
            // 425 direct entries that are null-routed on this carrier. Rung D is
            // where direct protocols get their turn.
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_FRONTED))
            config.put("ConnectionWorkerPoolSize", 12)
            // CDN paths are legitimately slower than a direct dial; without this
            // Psiphon abandons them as if they were dead.
            config.put("NetworkLatencyMultiplier", 2.0)
            applyTacticsOverride(config)
        },
        PsiphonStrategy(
            name = "D",
            label = "all protocols (direct)",
            timeoutSeconds = 45,
            preferredProtocols = PROTOCOLS_DIRECT,
        ) { config ->
            // No InitialLimitTunnelProtocols at all: Psiphon uses its own full
            // protocol set and its own replay/tactics ordering. This is the rung
            // that wins on a carrier which is not blocking anything — SamanTel
            // connected this way on QUIC-OSSH — and it is also the safety net if
            // the CDN fronts themselves ever get blocked.
            config.put("ConnectionWorkerPoolSize", 16)
            // Direct dials do not need tactics either, and with tactics on this
            // rung was also being forced onto in-proxy — see applyTacticsOverride.
            applyTacticsOverride(config)
        },
        PsiphonStrategy(
            name = "C",
            label = "in-proxy (peer relay)",
            timeoutSeconds = 75,
            preferredProtocols = emptyList(),
        ) { config ->
            // In-proxy routes through other Psiphon users' devices over WebRTC.
            // Their addresses are residential and not in any carrier blocklist,
            // which is what makes this rung the last resort that can still work
            // when every server IP and every CDN front is unreachable.
            //
            // Deliberately NOT setting InitialLimitTunnelProtocols here: the
            // INPROXY-* protocol names do not exist as literals in libgojni.so
            // (verified with strings — they are assembled at runtime), so passing
            // one risks failing config validation and killing the whole rung.
            // The flags below are enough; the log confirms Psiphon then reports
            // "in-proxy protocol preferred" and dials INPROXY-WEBRTC-OSSH itself.
            config.put("InproxyEnabled", true)
            config.put("InproxyAllowClient", true)
            config.put("InproxySkipAwaitFullyConnected", true)
            config.put("ConnectionWorkerPoolSize", 16)
            config.put("NetworkLatencyMultiplier", 3.0)
        },
    )

    /**
     * The ladder actually in use for this session.
     *
     * Chained runs drop rung C. It is WebRTC, a SOCKS5 upstream cannot carry UDP,
     * and the field log shows the failure precisely: STUN leaving over the carrier
     * instead of the tunnel, 34-second ICE gathering, and an untunneled broker DNS
     * lookup timing out on the link Hamrah-e-Aval null-routes. Keeping it in the
     * list did not merely waste its 75s budget — the *starting* rung is read from
     * `psiphon_winning_strategy`, which plain Psiphon had already set to C after a
     * successful unchained connect, so the very first chained attempt began on the
     * one rung that cannot work and the chainable rungs never got a fair turn.
     *
     * Indices differ between the two lists, which is exactly why the remembered
     * rung is stored under a separate key per mode — see [winningStrategyKey].
     */
    private val activeLadder: List<PsiphonStrategy>
        get() = if (chainMode) psiphonLadder.filter { it.name != "C" } else psiphonLadder

    /**
     * Where the last-working rung is remembered, per mode.
     *
     * Chained and unchained runs have different ladders, so an index means
     * different things in each. Sharing one key is what put the chain on rung C to
     * begin with.
     */
    private fun winningStrategyKey(): String =
        if (chainMode) "psiphon_winning_strategy_chained" else "psiphon_winning_strategy"

    /** Where the ladder composition that produced the remembered index is stored. */
    private fun ladderShapeKey(): String = winningStrategyKey() + "_shape"

    /**
     * The rung composition currently in use, e.g. "A,D,C".
     *
     * The remembered rung is persisted as a plain index into [activeLadder], so it
     * is only meaningful for the exact ladder that wrote it. Every past change to
     * the rung list silently repointed it: the ladder once had a rung B, and an
     * index of 1 meant "443-only protocols" then and "all protocols (direct)" now.
     */
    private fun ladderSignature(): String = activeLadder.joinToString(",") { it.name }

    /**
     * The rung this connect should start on.
     *
     * Reads the remembered index only when the ladder still has the shape it had
     * when that index was written. After an app update that adds, removes or
     * reorders rungs the stored number points somewhere else, and the cost is a
     * full rung timeout on the first connect after every update — on precisely the
     * carrier where the user already found a working path. Falling back to rung 0
     * is honest: the ladder's own ordering is the best guess when there is no
     * valid memory, and the next successful connect rewrites it.
     */
    private fun rememberedRungIndex(): Int {
        val prefs = profiled()
        val shape = ladderSignature()
        val storedShape = prefs.getString(ladderShapeKey(), null)
        if (storedShape != shape) {
            // Drop the stale index and record the new shape, so this happens once
            // per update rather than on every connect.
            prefs.edit()
                .remove(winningStrategyKey())
                .putString(ladderShapeKey(), shape)
                .apply()
            if (storedShape != null) {
                ConnectionLog.record(
                    "Strategy list changed ($storedShape -> $shape) — " +
                        "discarding the remembered strategy and starting from the top"
                )
            }
            return 0
        }
        return prefs.getInt(winningStrategyKey(), 0)
            .coerceIn(0, activeLadder.size - 1)
    }

    companion object {
        const val LOG_TAG = "MsnGuardVpnService"
        /**
         * Ceiling on in-place SHARD node swaps per session.
         *
         * 6 covers the case this exists for — a handful of dead entries in a pool
         * that is otherwise fine — without letting a pool-wide outage hide behind
         * endless rotation. At the 30-second watchdog interval that is three
         * minutes of trying before the session is reported as lost.
         */
        private const val MAX_SHARD_ROTATIONS = 6

        /**
         * Probe misses in a row before the node is replaced.
         *
         * Two, i.e. a full minute of an idle tunnel failing to answer, at the 30 s
         * watchdog interval. One was measured to be far too eager: see the
         * traffic-beats-probes note in [tunnelIsDead].
         */
        private const val SHARD_STRIKES_BEFORE_ROTATE = 2

        /** Traffic-sample interval with the screen off, in seconds. */
        private const val SLEEP_SAMPLE_TICKS = 15

        /**
         * Watchdog ticks between SHARD probes when the screen is off and the
         * tunnel is idle. 10 × 30 s = one probe every five minutes.
         */
        private const val SHARD_SLEEP_PROBE_TICKS = 10

        /**
         * Lowest one-second rate accepted as a bandwidth measurement, in kbit/s.
         *
         * 500 kbit/s is about 60 KB in a second: more than keepalives and chat
         * traffic, less than any real page load or download, so the observation
         * only fires when the user actually asked the node for something.
         */
        private const val SHARD_THROUGHPUT_FLOOR_KBPS = 500

        /**
         * How often the observed peak may be written to [ShardHealth], in ms.
         *
         * The peak is tracked in memory on every sample; only the persist is
         * rate-limited, so nothing is lost by making this generous.
         */
        private const val SHARD_THROUGHPUT_WRITE_INTERVAL_MS = 60_000L

        @Volatile var savedSettingsSession: String? = null
            private set
        /** The V2 config a connect session was started for, in the same shape as
         *  [savedSettingsSession] and kept apart from it on purpose: neither
         *  owner can mistake the other's session for its own. */
        @Volatile var savedV2Session: String? = null
            private set
        const val EXTRA_SAVED_SETTINGS_SESSION = "saved_settings_session"
        const val EXTRA_SAVED_V2_SESSION = "saved_v2_session"
        const val ACTION_CONNECT = "com.msnguard.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.msnguard.vpn.DISCONNECT"
        const val ACTION_CANCEL_CONNECT = "com.msnguard.vpn.CANCEL_CONNECT"
        const val ACTION_PAUSE = "com.msnguard.vpn.PAUSE"
        const val ACTION_RECONNECT = "com.msnguard.vpn.RECONNECT"
        /** 3.5.59 item 3: the notification's Back after a refused V2 start. */
        const val ACTION_V2_REFUSAL_BACK = "com.msnguard.vpn.V2_REFUSAL_BACK"
        const val ACTION_PROTON_TUN = "com.msnguard.vpn.PROTON_TUN"
        const val ACTION_PROTON_TUN_STOP = "com.msnguard.vpn.PROTON_TUN_STOP"

        @Volatile var protonTunState: String = ""
        @Volatile var protonTunReason: String = ""
        const val ACTION_NOTIFICATION_HEALTH = "com.msnguard.vpn.NOTIFICATION_HEALTH"
        // The UI's verification gate reports its phase so the notification row
        // and the screen never disagree (the row must not say Connected while
        // the dial is still on Connecting/Verifying).
        const val ACTION_VERIFY_STATE = "com.msnguard.vpn.VERIFY_STATE"
        const val EXTRA_VERIFY_PHASE = "verify_phase"
        const val VERIFY_PHASE_VERIFYING = "verifying"
        const val VERIFY_PHASE_CONNECTED = "connected"
        const val VERIFY_PHASE_ABANDONED = "abandoned"
        const val ACTION_RESET_IDENTITIES = "com.msnguard.vpn.RESET_IDENTITIES"
        const val ACTION_STATUS = "com.msnguard.vpn.STATUS"
        const val EXTRA_CONFIG = "config"
        const val EXTRA_STATUS = "status"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_TRAFFIC_TX = "traffic_tx"
        const val EXTRA_TRAFFIC_RX = "traffic_rx"
        const val EXTRA_TRAFFIC_SPEED_TX = "traffic_speed_tx"
        const val EXTRA_TRAFFIC_SPEED_RX = "traffic_speed_rx"
        const val EXTRA_NOTIFICATION_IP = "notification_ip"
        const val EXTRA_NOTIFICATION_PING = "notification_ping"

        fun clearStaleWireguardCache(context: Context) {
            try {
                val base = java.io.File(context.filesDir, "aether.toml")
                val name = base.nameWithoutExtension
                val ext = base.extension
                val wireguardLastconn = java.io.File(context.filesDir, "$name-lastconn.$ext")
                if (wireguardLastconn.exists()) wireguardLastconn.delete()
                val masqueCache = java.io.File(context.filesDir, "masque-gateway-cache.json")
                if (masqueCache.exists()) masqueCache.delete()
                android.util.Log.i(LOG_TAG, "evicted stale wireguard cache")
            } catch (_: Exception) {}
        }


        /**
         * Country the tunnel exits in, for the notification's second line.
         *
         * Sent by the activity once its geolocation lookup lands, because that
         * lookup is a property of the address rather than of the route and the
         * service has no reason to duplicate it. Psiphon also fills this in
         * directly from `onConnectedServerRegion`, which is authoritative and
         * arrives earlier.
         */
        const val EXTRA_NOTIFICATION_COUNTRY = "notification_country"

        /**
         * 0..100 while connecting, or -1 when this status carries no measurable
         * progress.
         *
         * Deliberately not a fabricated animation: every value published here is
         * a real milestone the service has actually reached (see
         * [publishProgress]), and for Tor it is the bootstrap percentage Tor
         * itself reports. A progress bar that moves on a timer while nothing
         * happens is worse than no progress bar.
         */
        const val EXTRA_PROGRESS = "progress"

        /**
         * Total connect steps for the "n/N" counter on the main screen's
         * status line. 0 = this transport reports continuous progress only
         * (Tor), so no step counter is shown.
         */
        const val EXTRA_STEPS = "steps"

        /**
         * Accent used for the notification's icon tint and header text.
         *
         * Sampled from the launcher artwork's neon ring (#70E0B0 region), so the
         * shade row and the app icon read as the same brand.
         */
        private const val NOTIFICATION_ACCENT = 0xFF70E0B0.toInt()

        /** Preference key for the auto-reconnect toggle. */
        const val AUTO_RECONNECT_PREF = "auto_reconnect"

        /**
         * Preferred exit COUNTRY for the WARP transports (MASQUE/WireGuard/WoW),
         * as a two-letter ISO code, or [EXIT_COUNTRY_AUTO].
         *
         * A preference, not a constraint — the Psiphon `EGRESS_REGION_PREF`
         * semantics, applied where the exit is a Cloudflare anycast address
         * nobody can pin from the config alone. The service enforces it after
         * AI Mode (v1.9.7): this is the pref the home-screen AI MODE chip
         * writes — ON = "GB", OFF = "auto" — honoured ONLY on GOOL (WoW)
         * connects; startTunnel latches it to null on every other transport.
         * The chase forces the policy's AI-country seeds (GB, then US/IT) as
         * the GOOL peer and rotates through them until the measured exit
         * lands in one of those countries or the seed list is spent.
         *
         * NOT read by Psiphon/Tor/SHARD: their exits are chosen by their own
         * engines, which already have country preferences of their own
         * (EGRESS_REGION_PREF, tor exit nodes, SHARD node selection).
         */
        const val EXIT_COUNTRY_PREF = "warp_exit_country"

        /** Value of [EXIT_COUNTRY_PREF] meaning "whichever edge answers first". */
        const val EXIT_COUNTRY_AUTO = "auto"
        const val ENDPOINT_DISCOVERY = "endpoint_discovery"

        /**
         * The floor of endpoint rotations one user-initiated connect may
         * spend chasing the AI-country exit (v1.9.7).
         *
         * The actual budget is the AI-country seed count from the remote
         * policy (see startTunnel): each seed gets exactly one attempt, so
         * the chase walks a bounded list rather than gambling the anycast.
         * This constant is the FLOOR — a policy with fewer seeds still gets
         * three attempts (the 1.9.6 number, kept so an empty-ish policy
         * cannot shrink the chase to nothing), and the "working tunnel beats
         * a perfect one" ceiling still applies when the list is spent.
         */
        const val EXIT_ROTATION_BUDGET = 3

        /**
         * Where the pin for a verified preferred-country endpoint lives.
         *
         * Written when a tunnel's measured exit country MATCHES the preference:
         * the working gateway (which the core just saved into its own lastconn
         * file, per transport) is remembered so the NEXT connect tries that
         * endpoint first — as `forced_peer` — instead of gambling on anycast
         * again. Deleted the moment a pinned connect fails, so a dead edge
         * cannot wedge the app: the retry then proceeds unpinned, which is the
         * "start with the tested English endpoint, and if it fails continue
         * with the rest" ordering.
         *
         * JSON, filesDir, never synced: it is a cache of one carrier's good
         * edge, worthless on another network.
         */
        private const val EXIT_PIN_FILE = "preferred-exit-endpoint.json"

        /**
         * Auto-reconnect is ON by default.
         *
         * The standing requirement for this app is one-click connect on a hostile
         * network. A tunnel that dies at 3am and stays dead until the user notices
         * their apps are offline is the same failure as not connecting at all, so
         * recovery is not an opt-in feature. An explicit "off" from the user is
         * still honoured — the key is written on every toggle.
         */
        const val AUTO_RECONNECT_DEFAULT = true

        /**
         * Preference key for local-network access.
         *
         * Read by [lanBypassEnabled], which also migrates the older `lan_sharing`
         * value forward, and written by the Settings switch. Absent means off:
         * everything, LAN destinations included, goes through the tunnel.
         */
        const val LAN_BYPASS_PREF = "lan_bypass"
        /** "Bypass Iran": Iranian IP ranges are excluded from the TUN. */
        const val IRAN_BYPASS_PREF = "iran_bypass"
        /**
         * Watchdog ticks a native core tunnel (MASQUE/WireGuard/WoW) may stay
         * byte-silent while the screen is ON before the watchdog tears it
         * down and reconnects. 2 strikes × 30 s = the tunnel gets one full
         * minute of screen-on silence before any action — a healthy session
         * that is merely between requests survives easily, while a
         * handshake-only tunnel is replaced instead of sitting green.
         */
        private const val NATIVE_STRIKES_BEFORE_RECONNECT = 2

        /**
         * How often the liveness watchdog checks an established tunnel.
         *
         * 3.4.75 (work 4): 1 s, as WhiteDNS checks its DNS session. Every other
         * transport keeps its own 30 s cadence through [WATCHDOG_SLOW_EVERY] —
         * a shared scheduler must not multiply SHARD's or Lantern's probes by
         * thirty just because this path needs a fast tick.
         */
        private const val WATCHDOG_INTERVAL_S = 1L

        /** Ticks between two checks of a non-DNS session: 30 × 1 s = the old 30 s. */
        private const val WATCHDOG_SLOW_EVERY = 30

        /** Proxy-mode DNS restart backoff: 2 s doubling to 30 s. */
        private const val DNS_RESTART_MIN_MS = 2_000L
        private const val DNS_RESTART_MAX_MS = 30_000L

        /** Auto-reconnect backoff in seconds; the last entry repeats forever. */
        private val RECONNECT_BACKOFF_S = longArrayOf(5, 15, 30, 60, 120)

        /**
         * Quick-reconnect timings.
         *
         * [RECONNECT_SETTLE_MS] is the gap before the restart begins: long enough
         * for stopTunnel's inline teardown to finish on the SOCKS-front paths,
         * short enough that the user reads it as a reconnect and not a dropout.
         * [RECONNECT_CORE_WAIT_MS] then bounds the wait for the Rust core to
         * actually exit — it holds a socket the next start needs, and starting on
         * top of a live core returns "already running" instead of a tunnel. The
         * ceiling exists so a wedged core degrades to a failed reconnect the user
         * can retry, rather than a silent hang. It matches [OUTER_STOP_GRACE_MS]
         * on purpose: that constant documents the same wait (aether_stop only
         * raises a flag, and RUNNING clears when the tunnel task unwinds), and a
         * chained session is the slow case — undershooting it would fail the
         * restart on "core still busy" instead of waiting one more second.
         */
        private const val RECONNECT_SETTLE_MS = 600L
        private const val RECONNECT_CORE_WAIT_MS = 6_000
        private const val RECONNECT_POLL_MS = 100L
        // 2.3.16: the extra wait after the job is done for the SOCKS listener it
        // owned to actually let go of the port. One second is generous for a
        // destructor that already had the whole core wait to run in, and the
        // restart proceeds anyway if it expires — the bind failure it then hits is
        // reported instead of silently swallowed.
        private const val RECONNECT_PORT_WAIT_MS = 1_000
        private const val RECONNECT_PORT_PROBE_MS = 150
        // waitForSocksReady: aether 2.3.0 publishes CONNECTED nowhere, so the
        // service probes the engine's SOCKS listener. The budget has to cover a
        // cold registration (ECH lookup + register) and a full endpoint scan,
        // which is what WireGuard was observed taking in the field; the probe is
        // cheap and the loop exits the instant the listener answers.
        private const val SOCKS_READY_TIMEOUT_MS = 180_000L
        private const val SOCKS_READY_PROBE_MS = 2_000

        /**
         * 3.4.59: how long the DNS proxy path waits for its published port to
         * answer a real SOCKS5 greeting. The engine has just started and the
         * front's accept loop is on a fresh thread, so a few hundred ms of
         * grace is normal; anything beyond this is a broken session and must
         * fail rather than show green.
         */
        private const val DNS_PROXY_READY_BUDGET_MS = 10_000L

        /** 3.4.75 (work 8): one TCP accept decides the proxy is up. */
        private const val TCP_READY_PROBE_MS = 300


        /**
         * 3.4.87: how often the proxy connect looks at the scan while it waits.
         * A cadence, not a budget — there is deliberately no deadline above it.
         */
        private const val DNS_SCAN_GATE_POLL_MS = 200L
        private const val SOCKS_READY_POLL_MS = 500L
        // The watchdog's liveness probe for the aether SOCKS listener. Short: it
        // runs every 30 s on a live tunnel and only has to distinguish "the
        // listener is still there" from "the job died and took it with it".
        private const val WATCHDOG_SOCKS_PROBE_MS = 1_000

        /** Exit address measured by the core from inside the tunnel. */
        const val EXTRA_EXIT_IP = "exit_ip"
        const val STATUS_CONNECTING = "connecting"
        const val STATUS_STARTING = "starting"
        const val STATUS_SCANNING = "scanning"
        const val STATUS_CONNECTED = "connected"
        const val STATUS_DISCONNECTED = "disconnected"
        const val STATUS_FAILED = "failed"
        /**
         * Deliberately a new id, not a rename.
         *
         * A channel's lock-screen visibility is fixed at creation: after the first
         * `createNotificationChannel` call Android ignores every later change to
         * that field, so patching the old channel in place would have shipped a
         * build where the code says PUBLIC and the device still behaves as before
         * for everyone who already had the app installed. A fresh id is created
         * fresh, with the new visibility, and [CHANNEL_ID_LEGACY] is deleted so the
         * user is not left with two VPN rows in notification settings.
         */
        const val CHANNEL_ID = "vpn_channel_v2"

        /** The pre-1.4.0 channel, deleted on first foreground start. */
        private const val CHANNEL_ID_LEGACY = "vpn_channel"

        /**
         * Marks a config as Psiphon-over-WARP.
         *
         * Deliberately not a `protocol` value the core knows: the core never sees
         * this string. `startTunnel` reads it, runs the two legs itself (core in
         * SOCKS mode + the Psiphon Go library on top), and hands each leg the
         * protocol name it actually understands.
         */
        const val CHAIN_PROTOCOL_MARKER = "PSIPHON-OVER-WARP"

        /**
         * 3.4.31: which MasterDNS config the next connect uses. Written by the
         * DNS page when the user picks a card; read by [startMasterDnsTunnel].
         * Profiled like every user choice — Profile B's selection is its own.
         */
        const val MASTERDNS_ACTIVE_CONFIG = "masterdns_active_config"

        /**
         * Sentinel for "the identity decision is still pending".
         *
         * [startTunnel] runs on the main thread under ACTION_CONNECT, and the
         * decision touches the network — an API probe, and possibly raising
         * xray — so it is deferred into the worker, which resolves the sentinel
         * to a real address (or null) and rebuilds the config there.
         */
        private const val DEFERRED_IDENTITY_PROXY = "__deferred__"

        /**
         * How long to wait for a rejected outer leg to actually stop.
         *
         * `aether_stop` only raises a flag; the core's RUNNING guard clears when the
         * tunnel task unwinds. Starting the next rung before then gets "Aether tunnel
         * already running" and fails it for the wrong reason.
         */
        private const val OUTER_STOP_GRACE_MS = 6_000L

        /**
         * How long a freshly started outer rung has to raise the core's RUNNING flag.
         *
         * `startProxy` is spawned on its own thread, so for a moment after the call
         * the core is legitimately not running yet. Without this grace the readiness
         * loop would read that gap as "the rung died" and reject every transport
         * instantly.
         */
        private const val OUTER_START_GRACE_MS = 3_000L

        /**
         * Budget for the preferred-country attempt that runs in front of the ladder.
         *
         * Deliberately short. `EgressRegion` is a hard filter, so this attempt runs
         * against one country's servers only — if that country is reachable it
         * answers quickly, and if it is not, every extra second is time stolen from
         * the ladder that will actually connect. 25s covers a fronted CDN handshake
         * (measured at 33s on the worst operator *without* a filter, where the win
         * came from a rung with a 60s budget) while keeping the worst case for a
         * wrong country to roughly half a minute.
         */
        private const val REGION_PHASE_TIMEOUT_SECONDS = 25

        const val NOTIFICATION_ID = 1

        /**
         * In-tunnel RX bytes that count as "this transport really works".
         *
         * Mirrors `MainActivity.VERIFY_MIN_RX_BYTES` on purpose — the two answer the
         * same question ("did real payload arrive?") and drifting apart would let one
         * of them accept a tunnel the other rejects. Not shared as one constant
         * because the activity's copy also documents the verification gate's own
         * retry loop; if either changes, change both.
         */
        private const val VERIFIED_RX_BYTES = 4_096L


        /**
         * elapsedRealtime at the moment the tunnel last reached CONNECTED, or 0
         * when it is down. The activity reads this so a session timer survives
         * the UI being destroyed and recreated (rotation, screen off, returning
         * from Recents) instead of restarting from zero on every rebind.
         *
         * Volatile and static because the service and the activity are different
         * lifecycles in the same process; it is a plain timestamp, so a stale
         * read is harmless.
         */
        @Volatile
        private var connectedSince = 0L

        fun connectedSinceElapsed(): Long = connectedSince

        /**
         * The exit address the core last measured from inside the tunnel, or "".
         *
         * Static for the same reason as [connectedSince], but it fixes a sharper
         * bug. The core measures the exit exactly once per tunnel, about a second
         * after the first byte crosses (`ExitProbe` in tun.rs goes to `Done` and
         * stops ticking — deliberately, since waking the loop forever costs
         * battery). That measurement is announced with a single broadcast.
         *
         * Connect from the Quick Settings tile and there is no activity alive at
         * that moment, and the receiver is registered in `onStart` rather than in
         * the manifest — so the broadcast reaches nobody and the only measurement
         * of the session is lost. Opening the app afterwards then finds its own
         * `coreExitIp` empty and, correctly refusing to ask over the carrier link
         * (we are excluded from our own TUN, so the answer would be the carrier's
         * address), sits on "measuring…" for the rest of the session.
         *
         * The service outlives the UI, so it keeps the answer here and the
         * activity reads it on start. The notification already showed this value
         * while the card claimed to be measuring; now both read the same source.
         */
        @Volatile
        private var lastExitIp = ""

        fun lastMeasuredExitIp(): String = lastExitIp
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun bindToDevice(fd: Long) {
        if (!protect(fd.toInt())) {
            throw PsiphonTunnel.Exception("protect(fd=$fd) failed")
        }
    }

    override fun onListeningSocksProxyPort(port: Int) {
        // An older controller still unwinding can publish its port after the new
        // session has published its own. Taking it would point tun2socks at a
        // listener that is about to close. See [psiphonGeneration].
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("Ignoring a stale Psiphon SOCKS port from an older controller")
            return
        }
        activeSocksPort = port
        ConnectionLog.record("Psiphon SOCKS proxy listening on port $port")
        if (CoreConfig.lanSharingEnabled(this)) {
            val host = CoreConfig.localNetworkAddress(this)
            if (host != null) {
                ConnectionLog.record("LAN sharing: SOCKS5 at $host:$port")
            } else {
                ConnectionLog.record(
                    "LAN sharing is on but this device has no local network address — " +
                        "turn on the hotspot or join a Wi-Fi network"
                )
                // The inputs, not just the verdict. Two builds in a row got this
                // answer wrong and the only evidence was a screenshot of the row.
                ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this))
            }
        }
    }

    /**
     * Only fires when LAN sharing wrote LocalHttpProxyPort — see buildPsiphonConfig.
     * Logged with the address because that is what the user has to type on the other
     * device, and an "it's on" message they cannot act on is worthless.
     */
    override fun onListeningHttpProxyPort(port: Int) {
        val host = CoreConfig.localNetworkAddress(this)
        if (host != null) {
            ConnectionLog.record("LAN sharing: HTTP proxy at $host:$port")
        } else {
            ConnectionLog.record("LAN sharing: HTTP proxy listening on port $port")
        }
    }

    override fun onConnecting() {
        ConnectionLog.record("Psiphon connecting")
    }

    override fun onConnected() {
        ConnectionLog.record("Psiphon connected — upstream tunnel ready")
        // Same guard as the other callbacks: an older controller can report connected
        // while unwinding, and this method goes on to start tun2socks. Doing that for
        // a dying controller would replace a healthy data path with a dead one.
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("An older Psiphon controller reported connected; ignored")
            return
        }
        // A tunnel exists: disarm the watchdog so it cannot tear down a working
        // connection.
        ladderActive.set(false)
        cancelLadderTimer()
        ladderAttempts = 0
        // The preferred-country attempt succeeded, or we were already past it.
        // Either way the phase is over: Psiphon's NetworkMonitor can restart the
        // controller on its own, and leaving the flag set would re-arm a filtered
        // candidate pool on a tunnel that is already working.
        if (regionPhase) {
            regionPhase = false
            ConnectionLog.record(
                "Connected in preferred country ${PsiphonRegions.name(regionPhaseTried)}"
            )
        }

        // Attribution is NOT done here. The ActiveTunnel notice that names the
        // protocol arrives *after* this callback — both field logs show it one
        // line below "Psiphon connected" — so at this point activeTunnelProtocol
        // is still empty and any decision would be a guess. See
        // scheduleLadderAttribution() for the deferred, evidence-based version.
        scheduleLadderAttribution()
        publishProgress(65) // upstream Psiphon tunnel ready; TUN bridging next

        val port = activeSocksPort
        if (port <= 0) {
            failAndStop(Strings.t("Psiphon SOCKS port unavailable"))
            return
        }
        val socksProxy = "127.0.0.1:$port"

        if (!psiphonVpnMode) {
            // PROXY MODE: no TUN, so nothing to bridge — the listener IS the
            // deliverable. Everything the VPN path gets from tun2socks coming up has
            // to be done here instead, or the UI sits on "Connecting" over a working
            // proxy: mark connected, replace the placeholder notification, and arm
            // the watchdog.
            //
            // Reached by a CHAINED SOCKS session too, and the log says which: the
            // two are indistinguishable otherwise, and knowing whether a WARP leg
            // sits under the listener is the first question a support log has to
            // answer.
            ConnectionLog.record(
                if (chainMode) {
                    "SOCKS5 proxy ready at $socksProxy — Psiphon is riding the WARP leg; " +
                        "set it in an app to route that app"
                } else {
                    "SOCKS5 proxy ready at $socksProxy — set it in an app to route that app"
                }
            )
            connected.set(true)
            // The one thing that makes every UI surface see this session at all:
            // neither the Rust core nor tun2socks is running, so without it
            // TunnelStatus.isActive() is false and the dial, the tile and the
            // header all read "not connected" over a working proxy.
            TunnelStatus.isProxyMode = true
            repostNotification()
            sendStatus(STATUS_CONNECTED)
            startWatchdog()
            return
        }

        // VPN MODE: TUN is already up (created in startTunnel() before Psiphon
        // started). tun2socks keeps running across Psiphon rotations — the SOCKS
        // port is fixed, so a rotation only breaks in-flight upstream sockets and
        // lwIP resets those individual flows while the TUN device stays up.
        if (psiphonVpnActivated && TunEngineManager.isRunningAny) {
            ConnectionLog.record("Psiphon reconnected — tun2socks still routing, nothing to do")
            sendStatus(STATUS_CONNECTED)
            return
        }

        val tunFd = tun
        if (tunFd == null) {
            failAndStop(Strings.t("VPN interface missing"))
            return
        }

        // Engine MTU = the TUN's MTU (currentTunMtu): the Psiphon onConnected
        // path has no local MTU variable in scope — plain and chained runs
        // land here — so it reads the connect-scoped field the builder wrote.
        //
        // Chained runs and Psiphon-only runs both point the engine at
        // [ChainSocksFront] instead of at Psiphon's listener.
        //
        // The front exists to answer a UDP command at once. The engine sends
        // one per UDP flow: `udp: udp` sends UDP ASSOCIATE (0x03), `udp: tcp`
        // sends hev's own FWD_UDP (0x05, hev-socks5-client.c:114). Psiphon's
        // listener is CONNECT-only and rejects both, and the 3.5.8 device log
        // counts what that cost on the Psiphon-only path — the path with no
        // front — versus the chained one:
        //
        //   chained, all three engines ...... 0 rejections, session works
        //   Psiphon-only + Zeptun ........... 122 rejections, no tunnel in 60s
        //   Psiphon-only + Hev .............. 17 rejections, dead 21s after connect
        //
        // Same device, same core, same engine, same candidate list; the front
        // was the only difference. CONNECT is relayed verbatim, so the data
        // path is unchanged.
        val enginePort = if (!ChainSocksFront.start(ChainSocksFront.LISTEN_PORT, port)) {
            // Not fatal: without the front the session behaves exactly as it
            // did before this change, which is worse but still a session.
            ConnectionLog.record(
                (if (chainMode) "Chain" else "Psiphon") +
                    ": SOCKS front unavailable — engine talks to Psiphon directly"
            )
            port
        } else {
            ChainSocksFront.LISTEN_PORT
        }
        // Chain-only engine tuning: set immediately before the start so nothing
        // else can read it, and it is cleared in stopTunnel.
        HevEngine.chainTuning = chainMode
        if (!TunEngineManager.start(this, tunFd, enginePort, mtu = currentTunMtu, psiphon = true)) {
            failAndStop(Strings.t("Could not start whole-device routing"))
            return
        }
        psiphonVpnActivated = true
        ConnectionLog.record(
            "Whole-device routing active via tun2socks → engine at 127.0.0.1:$enginePort " +
                "(Psiphon listener $port)"
        )

        // Work 6: the timing landmarks of a chained session, in one place.
        //
        // Written after routing is up so the figure is the real total from the
        // user's tap to a working device tunnel, not an estimate. The winning
        // protocol arrives in Psiphon's ActiveTunnel notice a moment later and is
        // reported by the attribution path; this line is the clock.
        if (chainMode) {
            val now = System.currentTimeMillis()
            val sinceStart = if (chainStartedAtMs > 0) now - chainStartedAtMs else -1
            val sinceOuter = if (chainOuterReadyAtMs > 0) now - chainOuterReadyAtMs else -1
            chainConnectedAtMs = now
            ConnectionLog.record(
                "Chain timings: outer leg ready at +${if (chainOuterReadyAtMs > 0 && chainStartedAtMs > 0) chainOuterReadyAtMs - chainStartedAtMs else -1} ms, " +
                    "device tunnel up at +$sinceStart ms (${if (sinceOuter >= 0) "$sinceOuter ms after the outer leg" else "outer leg time unknown"})"
            )
        }

        // Warm the exit's resolver for the names that are about to be asked for.
        // Started only now, never before: the tunnel is already reported connected
        // and this runs on its own thread, so it cannot delay the connection and
        // cannot sit in front of the user's first request.
        if (chainMode) ExitWarmup.start(port)
        if (!chainMode) psiphonOnlyConnectedAtMs = System.currentTimeMillis()
        connected.set(true)
        // Replace the placeholder "Connecting..." notification immediately. It used
        // to be overwritten by the first traffic sample from the Rust core; with
        // tun2socks the first sample can be seconds away, so the notification
        // would sit on "Connecting..." while the device was fully tunnelled.
        repostNotification()
        sendStatus(STATUS_CONNECTED)
        startWatchdog()
    }

    override fun onExiting() {
        ConnectionLog.record("Psiphon exiting")
        // A controller from a previous session, unwinding after a reconnect already
        // brought a new one up. Its callbacks are indistinguishable from the live
        // controller's, so without this the old one's exit would null the new
        // tunnel handle and be reported as a drop.
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("An older Psiphon controller exited; current session untouched")
            return
        }
        psiphonTunnel = null
        // Psiphon hit its own EstablishTunnelTimeout and shut the controller down.
        // That is the definitive "this rung is dead" signal, and it arrives before
        // our watchdog's grace period expires — so escalate now instead of leaving
        // the user staring at a stalled spinner for another 8 seconds.
        // Guarded: a user-initiated stop also lands here, and so does a teardown
        // that follows a successful connection.
        if (!stopRequested.get() && !psiphonVpnActivated && ladderActive.get()) {
            escalateLadder()
        }
        // The controller exiting *after* a session was established is the silent
        // death the field report describes: Psiphon is gone, tun2socks keeps
        // routing into nothing, and without this the app would sit there claiming
        // to be connected. Handled here rather than waiting up to 30s for the
        // watchdog tick, because this callback is the definitive signal.
        //
        // In proxy mode psiphonVpnActivated is never set (there is no tun2socks to
        // activate), so `connected` alone is what marks an established session —
        // otherwise a dead proxy would keep claiming to be up.
        if (!stopRequested.get() && !userInitiatedStop.get() &&
            (psiphonVpnActivated || proxyMode) && connected.get()
        ) {
            onTunnelLost("the Psiphon tunnel stopped")
        }
    }

    override fun onClientAddress(address: String?) {
        if (!address.isNullOrBlank()) {
            ConnectionLog.record("Psiphon exit IP: $address")
            profiled().edit()
                .putString("last_ip", address).apply()
        }
    }

    override fun onHomepage(homepage: String?) {
        ConnectionLog.record("Psiphon homepage: ${homepage ?: "—"}")
    }

    override fun onClientRegion(region: String?) {
        if (!region.isNullOrBlank()) ConnectionLog.record("Psiphon region: $region")
    }

    /**
     * Psiphon's live list of countries it can currently egress from.
     *
     * Cached because it is the only authoritative source: the 430 embedded server
     * entries age, and the picker must not offer a country the network cannot
     * actually reach. Arrives on every handshake, tunnel or not.
     */
    override fun onAvailableEgressRegions(regions: MutableList<String>?) {
        val list = regions?.filterNotNull().orEmpty()
        if (list.isEmpty()) return
        PsiphonRegions.remember(this, list)
        ConnectionLog.record("Psiphon egress countries available: ${list.size}")
    }

    /**
     * Which country the established tunnel actually exits in.
     *
     * Logged next to the preference so a mismatch is visible: with the country
     * treated as a preference rather than a pin, exiting somewhere else is the
     * expected outcome of a failed region phase, not a bug.
     */
    override fun onConnectedServerRegion(region: String?) {
        if (region.isNullOrBlank()) return
        val wanted = CoreConfig.egressRegion(this)
        val exitedIn = PsiphonRegions.name(region)
        ConnectionLog.record(
            if (wanted == null || wanted == region.uppercase()) {
                "Exit country: $exitedIn ($region)"
            } else {
                "Exit country: $exitedIn ($region) — ${PsiphonRegions.name(wanted)} was preferred but unavailable"
            }
        )
        profiled().edit()
            .putString("last_exit_region", region.uppercase()).apply()
        // Psiphon knows its own egress country, which is both earlier and more
        // reliable than the activity's geolocation lookup. One repost, on a
        // change the user can see.
        if (currentCountry != exitedIn) {
            currentCountry = exitedIn
            currentCountryIso = region.trim().uppercase()
            repostNotification()
        }
    }

    override fun onBytesTransferred(sent: Long, received: Long) {
        // Psiphon's own byte counters are the traffic source in both modes: in VPN
        // mode the Rust core is out of the data path, and in proxy mode there is no
        // TUN to count at all. These arrive as deltas, not totals.
        //
        // The old guard here was `if (!psiphonVpnMode) return`, written when the only
        // way psiphonVpnMode could be false was "no Psiphon session". With proxy mode
        // restored that is no longer true, and keeping it would freeze data usage and
        // the notification at zero for the entire proxy session.
        if (!psiphonVpnMode && !proxyMode) return
        currentTx += sent
        currentRx += received
        updateTrafficNotification(currentTx, currentRx)
    }

    override fun onDiagnosticMessage(message: String) {
        // Psiphon's s0 proxy logs every UDP ASSOCIATE (0x03) as a Warning:
        // tun2socks forwards ALL UDP through SOCKS, but Psiphon only speaks
        // CONNECT (0x01). Hundreds of QUIC/DNS attempts per second then flood
        // the screen with an identical scary line that has nothing to do with
        // whether TCP sites load. Filter it here — TCP is the real signal.
        if (message.contains("s0 proxy accept error") &&
            message.contains("0x03, not 0x01")
        ) {
            // Count, don't print: one line per session is enough to prove the
            // filter is live without drowning the next real diagnostic.
            if (!psiphonUdpFilteredLogged) {
                psiphonUdpFilteredLogged = true
                ConnectionLog.record("Psiphon: UDP ASSOCIATE not supported — filtered (TCP sites unaffected)")
            }
            return
        }
        ConnectionLog.record("Psiphon: $message")
        // Capture the protocol that actually carried the tunnel.
        //
        // InitialLimitTunnelProtocols is a preference, not a constraint: once the
        // candidate budget is spent Psiphon reverts to its full protocol set. Both
        // reported field logs proved this — Hamrah-e-Aval ended on
        // FRONTED-MEEK-OSSH (rung A's protocol) while rung B was active, and
        // SamanTel ended on plain OSSH with an in-proxy broker (rung C's mechanism)
        // while rung B was active. Attributing the win to the active rung was
        // therefore wrong in both cases, and persisting that wrong rung meant the
        // next connect started from a strategy that had not actually worked.
        if (message.startsWith("ActiveTunnel:")) {
            runCatching {
                val protocol = JSONObject(message.substringAfter("ActiveTunnel:").trim())
                    .optString("protocol")
                if (protocol.isNotBlank()) activeTunnelProtocol = protocol
            }
        }
        // An in-proxy broker selection is decisive evidence the peer-relay path is
        // in play, regardless of which OSSH variant rides on top of it.
        if (message.contains("inproxy: selected broker")) {
            inproxyInUse = true
        }
    }

    override fun getContext(): android.content.Context = this

    override fun getPsiphonConfig(): String = psiphonConfigJson

    /**
     * CDN Fronting overrides, translated from Shirokhorshid's
     * `makeCdnFrontingDialOverrides` / `makeCdnFrontingScanSpec`.
     *
     * What Psiphon does with these: `FrontedMeekDialOverrides` is a list of
     * "when you would have dialled address X, dial Y instead and present SNI Z".
     * FRONTED-MEEK-CDN protocols never touch a Psiphon-owned IP — they always
     * connect to a CDN edge and ask the edge for a Psiphon domain, so the censor
     * sees a plain CDN-shaped TLS handshake. That is why the mode survives
     * operators that null-route every Psiphon server IP, and also why the
     * overrides must be on whenever the mode is: without them the protocol has
     * no dial address at all.
     *
     * User entries come first and the built-in Akamai edges follow, so a blank
     * field is not "fewer edges", it is "the standard set". Probability 1.0
     * because the default is 0.0 and a coin flip would silently leave the
     * overrides unused.
     */
    private fun putCdnFrontingConfig(config: JSONObject) {
        // The SNI list is used twice: the first entry is the override's SNI
        // value, and the whole list seeds the scan spec below.
        val customSni = CoreConfig.parseCdnSniList(CoreConfig.cdnSniHostnames(this))
        val edgeSni = customSni.firstOrNull().orEmpty()

        val overrides = JSONArray()
        val dialAddresses = HashSet<String>()

        // Fastly overrides, verbatim from upstream: two matchers (by provider ID
        // and by dial-address regex) both pointing at pypi.org, which is a
        // Fastly front Psiphon can also use. h2 + http/1.1 because Fastly
        // negotiates both, while the Akamai edge overrides below are http/1.1 only.
        overrides.put(cdnOverride(
            id = "fastly-provider",
            matchProvider = JSONArray(listOf("(?i)fastly")),
            matchDial = null,
            dialAddress = "pypi.org",
            sni = "pypi.org",
            verifyNames = JSONArray(listOf(
                "www.python.org", "pypi.org", "fastly.com", "www.fastly.com",
                "developer.fastly.com", "githubassets.com", "github.com",
                "github.io", "githubusercontent.com"
            )),
            alpn = JSONArray(listOf("h2", "http/1.1")),
        ))
        overrides.put(cdnOverride(
            id = "fastly-address",
            matchProvider = null,
            matchDial = JSONArray(listOf("(?i)(fastly|pypi|python|github)")),
            dialAddress = "pypi.org",
            sni = "pypi.org",
            verifyNames = JSONArray(listOf(
                "www.python.org", "pypi.org", "fastly.com", "www.fastly.com",
                "developer.fastly.com", "githubassets.com", "github.com",
                "github.io", "githubusercontent.com"
            )),
            alpn = JSONArray(listOf("h2", "http/1.1")),
        ))

        // The user's own edges first, then the built-ins. Same SNI for every
        // edge — one fronting domain covers the whole CDN, which is the point
        // of fronting.
        val userEdges = CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this))
        val allEdges = (userEdges + CoreConfig.CDN_EDGE_IPS)
        allEdges.forEachIndexed { index, ip ->
            if (dialAddresses.add(ip)) {
                overrides.put(cdnEdgeOverride(
                    id = if (index < userEdges.size) "user-edge-$index" else "edge-$index",
                    ipAddress = ip,
                    customSni = edgeSni,
                    existing = overrides,
                ))
            }
        }

        config.put("FrontedMeekDialOverrides", overrides)
        config.put("FrontedMeekDialOverridesProbability", 1.0)
        // Let Psiphon still scan its own built-in edges alongside ours.
        config.put("FrontedMeekCDNScanUseBuiltInSpec", true)

        // The scan spec is only meaningful with at least one IP to scan. An
        // empty list here would be a config with a scan spec and no candidates,
        // so it is omitted rather than sent empty.
        val userIps = CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this))
        if (userIps.isNotEmpty()) {
            val spec = JSONObject()
            spec.put("IPCandidates", JSONArray(userIps))
            if (customSni.isNotEmpty()) {
                spec.put("SNIServerNames", JSONArray(customSni))
            }
            config.put("FrontedMeekCDNScanSpec", spec)
        }
    }

    private fun cdnOverride(
        id: String,
        matchProvider: JSONArray?,
        matchDial: JSONArray?,
        dialAddress: String,
        sni: String,
        verifyNames: JSONArray,
        alpn: JSONArray,
    ): JSONObject = JSONObject().apply {
        put("OverrideID", id)
        matchProvider?.let { put("MatchFrontingProviderIDRegexes", it) }
        matchDial?.let { put("MatchDialAddressRegexes", it) }
        put("DialAddresses", JSONArray(listOf(dialAddress)))
        put("SNIServerName", sni)
        put("VerifyServerNames", verifyNames)
        put("ALPNProtocols", alpn)
        put("TLSProfile", "Chrome-83")
    }

    private fun cdnEdgeOverride(
        id: String,
        ipAddress: String,
        customSni: String,
        existing: JSONArray,
    ): JSONObject {
        // Blank custom SNI: the edge's own address is the SNI and the Akamai
        // verification names are trusted, exactly as Shirokhorshid does. Sending
        // a raw IP as SNI is legal TLS and is what makes the default work.
        val sniServerName = if (customSni.isEmpty()) ipAddress else customSni
        val verify = JSONArray()
        val added = HashSet<String>()
        fun addUnique(value: String) {
            if (value.isNotEmpty() && added.add(value)) verify.put(value)
        }
        addUnique(sniServerName)
        addUnique(ipAddress)
        CoreConfig.CDN_DEFAULT_VERIFY_NAMES.forEach { addUnique(it) }
        return cdnOverride(
            id = id,
            matchProvider = null,
            matchDial = JSONArray(listOf(".*")),
            dialAddress = ipAddress,
            sni = sniServerName,
            verifyNames = verify,
            alpn = JSONArray(listOf("http/1.1")),
        )
    }

    private fun buildPsiphonConfig(): String {
        // In VPN mode: fixed 1819, so the TUN can be pre-created before Psiphon
        // starts. In proxy mode: the port the user typed, because that listener IS
        // the product — it is what they paste into Telegram.
        val socksPort = if (CoreConfig.proxyOnly(this)) {
            CoreConfig.proxyListenPort(this)
        } else {
            CoreConfig.SOCKS_PORT
        }
        val config = org.json.JSONObject().apply {
            put("PropagationChannelId", "FFFFFFFFFFFFFFFF")
            put("SponsorId", "1111111111111111")
            put("EgressRegion", "")
            put("EstablishTunnelTimeoutSeconds", 120)
            put("DataDirectory", filesDir.absolutePath)
            put("ClientVersion", "1")
            put("TunnelProtocol", "")
            // The list is named with the single string key, and only that key.
            //
            // The plural key looks like the modern spelling and is not: it takes an
            // array of objects — parameters.TransferURL, whose URL field is base64 and
            // whose OnlyAfterAttempts must include a zero — so an array of plain
            // strings fails the whole config with "cannot unmarshal string into Go
            // struct field". That is what 3.5.3 died of. The core still promotes the
            // single key for us: with the plural list unset it converts this string
            // into exactly that object list before the tunnel reads it, which is why
            // the single key is not a legacy compromise but the shape to send.
            //
            // An empty string writes the key with nothing and the block writes no
            // filenames, so an unconfigured build sends the config it always sent.
            put("RemoteServerListURL", CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL)
            if (PsiphonServerList.isConfigured()) {
                put("RemoteServerListDownloadFilename", PsiphonServerList.downloadFile(this@MsnGuardVpnService).absolutePath)
                put("MigrateRemoteServerListDownloadFilename", PsiphonServerList.legacyFile(this@MsnGuardVpnService).absolutePath)
            }
            put("LocalSocksProxyPort", socksPort)
            // --- LAN sharing, opt-in ---
            //
            // "any" is psiphon-tunnel-core's own spelling for 0.0.0.0 (config.go:
            // "If 'any' is provided then use 0.0.0.0"), so no socket surgery is
            // needed on our side. The HTTP proxy is only bound when sharing is on:
            // Windows takes an HTTP proxy system-wide while SOCKS has to be set per
            // application, so a shared tunnel needs both, but an unshared one has no
            // use for a second listener and should not open one.
            //
            // With sharing off, neither key is written at all — the Go default is
            // 127.0.0.1 and no HTTP proxy, which is exactly the previous behaviour.
            if (CoreConfig.lanSharingEnabled(this@MsnGuardVpnService)) {
                put("ListenInterface", "any")
                put("LocalHttpProxyPort", CoreConfig.HTTP_PROXY_PORT)
            }
            put("RemoteServerListSignaturePublicKey", "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=")
            put("ServerEntrySignaturePublicKey", "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=")
            put("ExchangeObfuscationKey", "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=")
            // Required for onBytesTransferred() to ever fire. Psiphon suppresses
            // the BytesTransferred notice unless this is set, and in VPN mode
            // Psiphon's counters are the ONLY traffic source now that the Rust
            // core is out of the data path — without it the notification stays
            // stuck on "Connecting..." forever and data usage reads 0.
            put("EmitBytesTransferred", true)
            // --- Anti-censorship tuning for restrictive ISPs (e.g. Hamrah-e-Aval) ---
            // Tell Psiphon the user is in Iran so Iran-specific Tactics (protocol
            // selection, padding, server prioritization) are downloaded and applied.
            put("DeviceRegion", "IR")
            // More concurrent connection attempts = higher probability of finding
            // a server/protocol that survives DPI on restrictive networks.
            put("ConnectionWorkerPoolSize", 12)
            // Emit detailed diagnostic notices so we can see exactly which
            // protocols/servers fail on which carriers.
            put("EmitDiagnosticNotices", true)
            // --- Give Psiphon a resolver the operator does not intercept ---
            //
            // See [PSIPHON_ALTERNATE_DNS] for the field evidence. Three keys, and
            // each one is load-bearing:
            //
            //  * PreferredAlternateServers, not AlternateServers: upstream only
            //    consults the plain Alternate list when the system server list is
            //    EMPTY, and on Android it never is — GetDNSServers returns the
            //    resolvers we set on the TUN. Only the Preferred list is allowed
            //    to go first while system servers exist.
            //  * Probability 1.0, because the default is 0.0. The Preferred list
            //    is selected by a weighted coin flip, so without this the list is
            //    configured and then almost never used.
            //  * AttemptsPerPreferredServer 2 (default 1): one lost UDP packet on
            //    a mobile link would otherwise drop us straight back to the
            //    hijacked system resolver.
            //
            // Not a hard override: the system resolvers stay in the list behind
            // these, so a network with honest DNS still resolves normally if the
            // alternate ports are the ones being blocked.
            put("DNSResolverPreferredAlternateServers", JSONArray(PSIPHON_ALTERNATE_DNS))
            put("DNSResolverPreferAlternateServerProbability", 1.0)
            put("DNSResolverAttemptsPerPreferredServer", 2)
            // Psiphon-over-WARP: dial out through the core's SOCKS listener, so
            // every Psiphon connection leaves inside the WARP tunnel.
            //
            // Measured consequence, worth knowing before reading a chained log:
            // with this set Psiphon stops attempting QUIC-OSSH entirely (0
            // attempts over a full run, against 3 when dialling directly) and
            // uses TCP protocols only. That is Psiphon's own rule — a SOCKS5
            // upstream cannot carry its UDP dials — and it is why the ladder's
            // fronted and direct rungs still work here while nothing needs a
            // UDP associate from the outer listener.
            if (chainMode) {
                put(
                    "UpstreamProxyURL",
                    "socks5://127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}",
                )
            }
            // Note: "DisableNetworkManager" was tried here and is a no-op — the
            // key does not exist in libgojni.so (verified with strings). Psiphon's
            // NetworkMonitor still restarts the tunnel when tun0 appears. That is
            // survivable now: tun2socks holds the TUN fd and the SOCKS port is
            // fixed, so a rotation only kills in-flight upstream sockets and lwIP
            // resets those flows individually instead of dropping the interface.
        }

        // Apply the current rung of the escalation ladder. Each rung overrides
        // protocol selection and worker-pool sizing on top of the base config,
        // and owns the establish timeout so a dead rung is abandoned quickly
        // instead of burning the full two minutes.
        val strategy = activeLadder.getOrNull(ladderIndex)
        if (strategy != null) {
            strategy.configure(config)
            config.put("EstablishTunnelTimeoutSeconds", strategy.timeoutSeconds)
            ConnectionLog.record(
                "Strategy ${ladderIndex + 1}/${activeLadder.size} " +
                    "(${strategy.name}): ${strategy.label} — ${strategy.timeoutSeconds}s budget"
            )
        }

        // CDN Fronting, applied after the rung so the mode wins over whatever the
        // rung asked for. The rung only orders protocols; this one *replaces* the
        // set with the FRONTED-MEEK-CDN family and supplies the dial overrides
        // that family needs. Order matters both ways: the rung's tactics and
        // worker sizing stay in place underneath, so a CDN session keeps the same
        // anti-censorship tuning instead of losing it.
        //
        // In chain mode the hard protocol limit is reapplied further down, which
        // narrows this family again to the TCP-only subset — the CDN protocols
        // are all TCP, so nothing is lost there.
        if (CoreConfig.isCdnFronting(this)) {
            putCdnFrontingConfig(config)
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_CDN_FRONTING))
            ConnectionLog.record(
                "CDN Fronting mode: FRONTED-MEEK-CDN only" +
                    if (CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this)).isNotEmpty()) {
                        ", ${CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this)).size} user edge(s) first"
                    } else ""
            )
        }

        // The preferred-country attempt, in front of the ladder and only once.
        //
        // Applied AFTER the rung so it owns the establish timeout: the rung's own
        // budget (up to 75s) is sized for searching a hostile carrier, and spending
        // that on a country preference would make a wrong choice cost more than the
        // whole ladder. A short budget is also the honest one — if the preferred
        // country is reachable at all it answers quickly, because the filter has
        // already removed everything else.
        val preferredRegion = if (regionPhase) CoreConfig.egressRegion(this) else null
        if (preferredRegion != null) {
            config.put("EgressRegion", preferredRegion)
            config.put("EstablishTunnelTimeoutSeconds", REGION_PHASE_TIMEOUT_SECONDS)
            // Drop the rung's protocol ordering for this one attempt.
            //
            // Not a detail — it is what makes the feature usable. Rung A prefers
            // FRONTED-MEEK, and only 5 of the 430 embedded entries advertise it, all
            // of them US/GB. Since the remembered rung is A on any operator where
            // fronting is the only thing that works, keeping its preference would
            // pair "only fronted servers" with "only German servers" and match
            // nothing at all — so a German preference would fail its 25s every
            // single time, on exactly the operators where the user is most likely
            // to have set one. Widening to Psiphon's full set asks the honest
            // question instead: is *anything* in this country reachable?
            //
            // The chained branch below still narrows to TCP-only afterwards, which
            // is a hard requirement of a SOCKS5 upstream rather than a preference.
            config.remove("InitialLimitTunnelProtocols")
            config.remove("InitialLimitTunnelProtocolsCandidateCount")
            // Rung A now also pins a HARD fronted-only limit, and that would
            // survive the two removals above — pairing "only fronted servers"
            // with "only this country's servers" and matching nothing, which is
            // the exact failure this widening exists to prevent.
            config.remove("LimitTunnelProtocols")
            ConnectionLog.record(
                "Preferred country ${PsiphonRegions.name(preferredRegion)} " +
                    "($preferredRegion), all protocols — ${REGION_PHASE_TIMEOUT_SECONDS}s before the ladder"
            )
        }


        // Applied AFTER the rung, so no rung can widen it back. This is a hard
        // limit, unlike the rungs' InitialLimitTunnelProtocols preference, because
        // a preference lapses once the candidate budget is spent and Psiphon then
        // reverts to its full set — including the UDP protocols a SOCKS5 upstream
        // cannot carry.
        if (chainMode) {
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_CHAINABLE))

            // The rung's ORDERING is kept, just narrowed to what can cross the
            // proxy. Dropping it entirely would collapse rung A into rung D, and
            // rung A's "fronted first" is the behaviour that works on
            // Hamrah-e-Aval, where every direct dial is null-routed.
            val preference = config.optJSONArray("InitialLimitTunnelProtocols")
            if (preference != null) {
                val chainable = (0 until preference.length())
                    .map(preference::getString)
                    .filter(PROTOCOLS_CHAINABLE::contains)
                if (chainable.isEmpty()) {
                    config.remove("InitialLimitTunnelProtocols")
                    config.remove("InitialLimitTunnelProtocolsCandidateCount")
                } else {
                    config.put("InitialLimitTunnelProtocols", JSONArray(chainable))
                }
            }

            // In-proxy off explicitly: rung C is already filtered out of
            // activeLadder, but the base config must not leave the door open.
            config.put("InproxyEnabled", false)
            config.put("InproxyAllowClient", false)
            ConnectionLog.record("Chain: TCP-only protocols (a SOCKS proxy cannot carry UDP)")
        }
        // Stated once per attempt so a support log proves the resolver was in
        // play. Without it, a future "IP is bogon" log would be impossible to
        // tell apart from a build that predates this.
        ConnectionLog.record(
            "Psiphon DNS: ${PSIPHON_ALTERNATE_DNS.size} public resolvers on " +
                "non-standard ports preferred over the operator's"
        )
        return config.toString()
    }

    private fun startPsiphonTunnel() {
        try {
            // Clear evidence from any previous rung: attribution must reflect this
            // attempt only, otherwise a protocol notice from a failed rung would
            // be credited to whichever rung eventually connects.
            activeTunnelProtocol = ""
            inproxyInUse = false
            val tunnel = PsiphonTunnel.newPsiphonTunnel(this)
            // Always SOCKS mode — in VPN mode we bridge TUN→SOCKS ourselves.
            tunnel.setVpnMode(false)
            psiphonTunnel = tunnel
            // Stamped so this controller's callbacks can be told from an older
            // controller's. See [psiphonGeneration].
            psiphonGeneration = sessionGeneration
            // One cheap line about the server list, read from disk, before the
            // tunnel comes up — the next check is then a diff, not a guess.
            PsiphonServerList.logAtConnect(this@MsnGuardVpnService)
            psiphonConfigJson = buildPsiphonConfig()

            // Load hex-encoded server entries from assets
            val serverEntries = try {
                assets.open("server_entries.txt").bufferedReader().readText().trim()
            } catch (e: Exception) {
                ConnectionLog.record("No server_entries.txt in assets: ${e.message}")
                ""
            }
            // Fire-and-forget: Psiphon connects asynchronously.
            // onListeningSocksProxyPort() saves the port.
            // onConnected() starts the Rust core to bridge TUN → SOCKS.
            tunnel.startTunneling(serverEntries)
            ConnectionLog.record("Psiphon tunnel starting...")
            publishProgress(35) // this rung's tunnel is starting
            armLadderTimer()
        } catch (e: Exception) {
            ConnectionLog.record("Psiphon start failed: ${e.message}")
            activeSocksPort = 0
            // Nothing is armed at this point — the exception happened before
            // armLadderTimer(), so no watchdog and no onExiting() will ever fire.
            // Without stopping here the service sits on "Connecting…" forever with
            // a live TUN and no tunnel behind it.
            failAndStop(e.message ?: "Psiphon could not start")
        }
    }

    /**
     * Arm the watchdog for the current rung.
     *
     * Psiphon's own EstablishTunnelTimeout fires inside the Go core and shuts the
     * controller down without telling us which rung failed, so we keep our own
     * timer with a small grace period on top. Whichever fires first, the effect
     * is the same: [escalateLadder] moves to the next rung.
     */
    private fun armLadderTimer() {
        val strategy = activeLadder.getOrNull(ladderIndex) ?: return
        cancelLadderTimer()
        ladderActive.set(true)
        // +8s grace so Psiphon's internal timeout and teardown land first; racing
        // it would restart the tunnel while the old controller is still stopping.
        //
        // During the preferred-country attempt the budget is the region phase's,
        // not the rung's: buildPsiphonConfig() overrode EstablishTunnelTimeout for
        // that attempt, so watching the rung's longer budget would leave the user
        // on a filtered candidate pool long after Psiphon had already given up.
        val seconds = if (regionPhase && CoreConfig.egressRegion(this) != null) {
            REGION_PHASE_TIMEOUT_SECONDS
        } else {
            strategy.timeoutSeconds
        }
        val budget = seconds.toLong() + 8L
        // runCatching: onDestroy()'s ladderScheduler.shutdownNow() can land
        // between the latch and the schedule; an uncaught
        // RejectedExecutionException here killed the whole process. Same
        // discipline as the exit-rotation schedule below.
        runCatching {
            ladderTimer = ladderScheduler.schedule({
                if (ladderActive.get() && !psiphonVpnActivated) escalateLadder()
            }, budget, TimeUnit.SECONDS)
        }.onFailure {
            ladderActive.set(false)
        }
    }


    /**
     * Decide whether this connect starts with the preferred-country attempt.
     *
     * Called once per connect, before the first [startPsiphonTunnel].
     *
     * Runs on plain Psiphon too, not just chained: the user picks the country
     * from the settings page the moment Psiphon is selected, chain off or on,
     * so the service must honour it on both paths. The attempt is still one
     * short try in front of the ladder — [buildPsiphonConfig] pins
     * `EgressRegion` for it and [escalateLadder] drops the filter and retries
     * with all countries if it fails, so a wrong choice costs one
     * [REGION_PHASE_TIMEOUT_SECONDS] window, never the session.
     *
     * The flag is written unconditionally (not just when a region is set)
     * precisely so that a plain connect following a preferred-country one
     * cannot inherit a stale `true` and start against a filtered candidate
     * pool.
     */
    private fun armRegionPhase() {
        val region = CoreConfig.egressRegion(this)
        regionPhase = region != null
        regionPhaseTried = region.orEmpty()
        if (region != null) {
            ConnectionLog.record(
                "Preferred country: ${PsiphonRegions.name(region)} ($region), " +
                    "then all countries if it does not connect"
            )
        }
    }

    private fun cancelLadderTimer() {
        ladderTimer?.cancel(false)
        ladderTimer = null
    }

    /**
     * Defer winner attribution until Psiphon has reported the live protocol.
     *
     * Ordering in the real logs, both carriers, is always:
     *
     *     Psiphon connected — upstream tunnel ready   <- onConnected()
     *     Tunnels: {"count":1}
     *     ActiveTunnel: {"protocol":"FRONTED-MEEK-HTTP-OSSH"}   <- the evidence
     *
     * so reading the protocol inside onConnected() always saw an empty string
     * and fell through to "keep the active rung". That is precisely the wrong
     * answer in the interesting cases: Hamrah-e-Aval was credited to A while
     * rung A was active only by luck, and SamanTel was credited to C purely on a
     * background broker notice while the tunnel was direct QUIC-OSSH.
     *
     * A short delay is enough — the notice follows within milliseconds — and the
     * whole thing is best-effort: if nothing arrives we keep the active rung,
     * which is the old behaviour.
     */
    private fun scheduleLadderAttribution() {
        if (!attributionPending.compareAndSet(false, true)) return
        val rungAtConnect = ladderIndex
        // runCatching: see armLadderTimer — onDestroy() shuts this scheduler
        // down, and the rejection it throws here is uncaught and process-killing.
        runCatching {
            ladderScheduler.schedule({
                attributionPending.set(false)
                if (!stopRequested.get()) recordLadderWinner(rungAtConnect)
            }, 2, TimeUnit.SECONDS)
        }
    }

    /**
     * Persist the rung that genuinely produced the tunnel.
     *
     * Attribution is by *evidence*, in order of how conclusive it is:
     *
     *  1. An in-proxy broker was selected -> rung C, whatever protocol rode on
     *     top. SamanTel connected with plain "OSSH" but the log also showed
     *     "inproxy: selected broker", so protocol alone would have mislabelled it.
     *  2. The live ActiveTunnel protocol matches exactly one rung's preferred
     *     list -> that rung. Hamrah-e-Aval ended on FRONTED-MEEK-OSSH, which is
     *     rung A's signature.
     *  3. The protocol appears in several rungs' lists (FRONTED-MEEK-OSSH is in
     *     all three) -> keep the rung that was active, since it is consistent
     *     with the evidence and switching on ambiguity would just add churn.
     *  4. No protocol notice arrived at all -> keep the active rung.
     *
     * Getting this right matters because the stored value decides where the next
     * connect *starts*: a wrong entry costs the user a full rung timeout before
     * the ladder stumbles onto the path that already worked on their carrier.
     */
    private fun recordLadderWinner(rungAtConnect: Int) {
        val protocol = activeTunnelProtocol
        // Indices are into activeLadder, which is the list ladderIndex walks and
        // the list the stored value is read back against. In chained mode rung C
        // is not in it, so `inproxyRung` is -1 there and every in-proxy branch
        // below is correctly unreachable.
        val ladder = activeLadder
        val inproxyRung = ladder.indexOfFirst { it.name == "C" }

        val (winnerIndex, reason) = when {
            // The protocol name is the strongest signal available. An INPROXY-*
            // tunnel is unambiguously the peer-relay rung.
            protocol.startsWith("INPROXY") && inproxyRung >= 0 ->
                inproxyRung to "in-proxy protocol $protocol"

            protocol.isNotBlank() -> {
                val matches = ladder.indices.filter { i ->
                    ladder[i].preferredProtocols.contains(protocol)
                }
                when {
                    matches.size == 1 -> matches[0] to "protocol $protocol is unique to this strategy"
                    matches.contains(rungAtConnect) -> rungAtConnect to "protocol $protocol consistent with active strategy"
                    matches.isNotEmpty() -> matches[0] to "protocol $protocol best match"
                    else -> rungAtConnect to "protocol $protocol not in any preference list; keeping active strategy"
                }
            }

            // Only fall back to broker evidence when no protocol was reported.
            // "inproxy: selected broker" is NOT proof the tunnel used a peer
            // relay: the SamanTel log shows that notice arriving while the
            // established tunnel was plain direct QUIC-OSSH, because the
            // in-proxy machinery keeps negotiating in the background. Crediting
            // rung C there would have pinned that SIM to the slowest rung (75s)
            // when the direct rung connects in seconds.
            inproxyInUse && inproxyRung >= 0 ->
                inproxyRung to "in-proxy broker in use, no protocol notice"

            else -> rungAtConnect to "no protocol notice; keeping active strategy"
        }

        val winner = ladder.getOrNull(winnerIndex) ?: return
        profiled().edit()
            .putInt(winningStrategyKey(), winnerIndex)
            // Written together with the index, never separately: the index is only
            // meaningful for the ladder shape that produced it, and
            // rememberedRungIndex() discards it if the two disagree.
            .putString(ladderShapeKey(), ladderSignature())
            .apply()

        val via = if (protocol.isNotBlank()) " via $protocol" else ""
        ConnectionLog.record(
            "Connected$via — crediting strategy ${winner.name} (${winner.label}): $reason"
        )
        if (winnerIndex != rungAtConnect) {
            val active = ladder.getOrNull(rungAtConnect)
            ConnectionLog.record(
                "Note: strategy ${active?.name ?: "?"} was active but ${winner.name} " +
                    "carried the tunnel — next connect will start from ${winner.name}"
            )
        }
    }

    /**
     * The port Psiphon's own listener will bind on the next dial.
     *
     * One function because there are now four places that have to agree with
     * [buildPsiphonConfig]'s `LocalSocksProxyPort`, and three of them used to
     * hardcode [CoreConfig.SOCKS_PORT]. In SOCKS mode that was a lie the moment a
     * rung escalated: the config carried the user's port while every consumer of
     * [activeSocksPort] — the health gate above all — was sent to 1819.
     */
    private fun plannedSocksPort(): Int =
        if (proxyMode) CoreConfig.proxyListenPort(this) else CoreConfig.SOCKS_PORT

    /**
     * Move to the next rung and re-dial, or give up if the ladder is exhausted.
     *
     * The TUN interface is deliberately left up across rungs: it was created
     * before Psiphon started, tun2socks is not running yet (no tunnel ever came
     * up), and rebuilding it would drop the VPN permission dialog state. Only
     * the Psiphon controller is torn down and restarted with the next config.
     */
    private fun escalateLadder() {
        if (stopRequested.get()) return
        if (!ladderActive.compareAndSet(true, false)) return
        cancelLadderTimer()

        val ladder = activeLadder

        // The preferred country failed. Drop the region filter and hand over to the
        // ladder *at the same rung*, without counting an attempt: the rung was never
        // given a fair try, it ran against one country's servers only. Counting it
        // would silently shorten the ladder by one every time a country is pinned.
        if (regionPhase) {
            regionPhase = false
            val region = regionPhaseTried
            ConnectionLog.record(
                "Preferred country ${PsiphonRegions.name(region)} did not connect — " +
                    "continuing with all countries from strategy ${ladder.getOrNull(ladderIndex)?.name ?: "?"}"
            )
            sendStatus(STATUS_CONNECTING, Strings.t("Trying all countries…"))
            worker.execute {
                if (stopRequested.get()) return@execute
                try { psiphonTunnel?.stop() } catch (_: Exception) {}
                psiphonTunnel = null
                activeSocksPort = plannedSocksPort()
                try { Thread.sleep(1200) } catch (_: InterruptedException) {}
                if (stopRequested.get()) return@execute
                startPsiphonTunnel()
            }
            return
        }

        val failed = ladder.getOrNull(ladderIndex)
        ladderAttempts += 1


        // Wrap around instead of walking off the end. Because a successful rung is
        // remembered and reused first, the ladder can start anywhere — so "done"
        // means every rung has had a turn, not that the index hit the last slot.
        if (ladderAttempts >= ladder.size) {
            ConnectionLog.record(
                "All ${ladder.size} strategies exhausted — carrier is blocking every available path"
            )
            ladderIndex = 0
            ladderAttempts = 0
            regionPhase = false
            // Deliberately the same generic failure whether chained or not: the
            // user asked for one message, and a chained-specific string would only
            // suggest the chain itself was at fault when the carrier is.
            failAndStop(Strings.t("Could not connect on this carrier. Try Wi-Fi or another SIM."))
            return
        }

        ladderIndex = (ladderIndex + 1) % ladder.size
        val next = ladder[ladderIndex]
        ConnectionLog.record(
            "Strategy ${failed?.name ?: "?"} timed out — escalating to ${next.name}: ${next.label}"
        )
        sendStatus(STATUS_CONNECTING, "Trying ${next.label}...")

        worker.execute {
            if (stopRequested.get()) return@execute
            // Tear down only the Psiphon controller. The TUN stays up.
            try { psiphonTunnel?.stop() } catch (_: Exception) {}
            psiphonTunnel = null
            activeSocksPort = plannedSocksPort()
            try { Thread.sleep(1200) } catch (_: InterruptedException) {}
            if (stopRequested.get()) return@execute
            startPsiphonTunnel()
        }
    }

    /**
     * Take protocol selection back from Psiphon's remote tactics.
     *
     * The field log from Iran proved the rung's protocol list was being ignored:
     * rung A asked for the three FRONTED-MEEK protocols, and Psiphon's own
     * `CandidateServers` notice reported
     * `initialLimitTunnelProtocols: [INPROXY-WEBRTC-*]` instead, followed by
     * `in-proxy protocol selection forced` and 228 WebRTC dials that had no hope
     * on a network where UDP is dead.
     *
     * That is not a bug in our config — it is precedence. `Config.SetParameters`
     * passes `[configParameters, tacticsParameters]` to `Parameters.Set`, and
     * `getAppliedValue` walks that list **backwards**, so the remotely delivered
     * tactics value wins over anything the app set. Psiphon changed its Iran
     * tactics to force in-proxy, and every rung of our ladder silently became the
     * same in-proxy rung. It is also why the ladder felt useless: three rungs, one
     * effective behaviour.
     *
     * `DisableTactics` is the only lever that restores our own ordering, because
     * it stops the tactics request and the stored-tactics load entirely. It is
     * applied per rung, not globally:
     *
     *  - rung A (fronted) sets it — the fronting domains live in the embedded
     *    server entries, so this rung needs nothing from tactics.
     *  - rung C (in-proxy) must NOT set it — broker specs arrive via tactics, and
     *    without them the peer-relay rung cannot dial at all.
     *
     * Cost: rung A loses remote tuning it was not benefiting from anyway. Benefit:
     * the 5 fronted server entries actually get dialled, which is the only path
     * that has ever worked on Hamrah-e-Aval.
     */
    private fun applyTacticsOverride(config: JSONObject) {
        // Chained runs are left exactly as they were. Psiphon rides inside WARP
        // there, its tactics request goes out over a working tunnel, and the user
        // reports the chain connecting on the first try — so there is nothing to
        // fix and no reason to change a path that works. Rung C is filtered out of
        // the chained ladder anyway, so forced in-proxy cannot strand it either.
        if (chainMode) return
        config.put("DisableTactics", true)
        // With tactics off there are no broker specs, so in-proxy is dead weight
        // here: it would still consume worker slots on WebRTC/ICE that cannot
        // complete. Rung C is where the peer relay gets its turn, with tactics on.
        config.put("InproxyEnabled", false)
        config.put("InproxyAllowClient", false)
        ConnectionLog.record(
            "Tactics disabled for this rung — using the app's own protocol order"
        )
    }

    /**
     * Report a terminal failure and actually stop.
     *
     * Every path that reaches this used to call `sendStatus(STATUS_FAILED, …)` and
     * return, which told the UI the truth but left the service running with a
     * live TUN and the placeholder "Connecting…" notification. On a Psiphon run
     * the TUN is created *before* Psiphon starts, so that state is not merely
     * cosmetic: the device has a default route into a tunnel with nothing on the
     * other end, i.e. no internet, and no visible sign the app has given up. That
     * is exactly what was reported from the field.
     *
     * The kill switch is deliberately not consulted here BY DEFAULT. These are
     * failures to ever establish, not a tunnel dropping under a user who asked to
     * stay protected — blocking all traffic after a failed connect would leave the
     * device offline with no explanation. [sealOnDrop] is the one exception, passed
     * only by the chain's committed-rung death: that is a genuine drop of a session
     * that was carrying traffic, and it is the only such drop that never reaches
     * [onTunnelLost].
     */
    private fun failAndStop(detail: String, sealOnDrop: Boolean = false, allowAutoReconnect: Boolean = true) {
        // SHARD connect failures that the user must re-trigger (subscription update
        // failed, zero healthy configs, every healthy config refused) pass
        // allowAutoReconnect=false: the screen goes back to disconnected with the
        // error and nothing schedules another attempt behind the user's back.
        val mayRetry = allowAutoReconnect && willAutoReconnect()
        // Decided BEFORE the teardown, on two signals that both stop being readable
        // once stopTunnel() has run:
        //
        //  * killSwitchArmed() reads `proxyMode`, which stopTunnel() clears.
        //  * Tun2SocksManager.isRunning is what separates a drop from a failed
        //    connect here. NOT `connected`: startTunnel() sets that on the way IN
        //    (its opening compareAndSet), so it is true throughout a failed connect
        //    too and would seal the device after one — exactly what the paragraph
        //    above forbids. tun2socks routing means the inner leg really was
        //    carrying the device's traffic.
        val armed = sealOnDrop && killSwitchArmed() && TunEngineManager.isRunningAny
        // A seal that is ALREADY up has to outlive this failure as well, and that
        // decision has to be made here for the same reason: it reads the preference
        // and it decides whether stopTunnel may end the service. See the block below
        // for why ending it would leak.
        val keepSeal = killSwitchSealed.get() && !userInitiatedStop.get() && killSwitchArmed()
        // FAILED is withheld when the switch is about to seal AND a retry is coming:
        // the dial would flash red and then immediately go back to "Reconnecting…",
        // and scheduleAutoReconnect's own CONNECTING is the honest report there. The
        // sealed branches below send their own terminal status when no retry is due.
        val sealing = armed || keepSeal
        // 3.5.59 item 3: a refused V2 start keeps the service (and its row) up
        // with a Back action — the refusal row must not be a dead end.
        val refused = v2RefusalReason
        if (!(sealing && mayRetry)) {
            sendStatus(STATUS_FAILED, detail)
        }
        connected.set(false)
        // Keeping the service alive is a precondition of the seal: stopSelf()
        // releases the blocking TUN's fd and the OS restores carrier networking,
        // which is the leak the switch exists to prevent.
        stopTunnel(notify = false, teardownService = !sealing && refused == null)
        // A quick reconnect owns the service: Psiphon, Tor, SHARD and the chain all
        // report a mid-teardown failure through here, and killing the service would
        // strand the restart the user just asked for — the same defect the native
        // core's finally block had. The restart will report its own outcome.
        //
        // The latch is CONSUMED, not just read: if the restart itself is what failed,
        // a second failure must be free to end the service normally instead of
        // leaving a dead session behind a live notification.
        if (reconnectRequested.compareAndSet(true, false)) {
            ConnectionLog.record("Failure during a quick reconnect; service kept alive")
            // 3.5.59 item 3: a refused reconnect still gets the Back row instead
            // of the stale Reconnect one it used to keep.
            if (refused != null) repostNotification()
            return
        }
        // The seal goes up AFTER the teardown, never before, or stopTunnel's own
        // `tun?.close()` would close the blocking TUN we just built. `armed` was
        // decided above, while proxyMode and tun2socks still described the dead
        // session.
        if (sealWithKillSwitch(armed)) {
            // Same as the already-sealed branch below: seal, then keep trying, so the
            // outage ends on its own if the network comes back.
            if (mayRetry) {
                scheduleAutoReconnect(detail)
            } else {
                sendStatus(STATUS_FAILED, Strings.t("Kill switch active — tunnel dropped"))
            }
            return
        }
        // A seal that is ALREADY up owns the service, and this is the path that used
        // to release it: the drop sealed the device, auto-reconnect re-dialled, the
        // retry failed, and the failure ended the service — which closes the
        // blocking TUN's fd and hands traffic straight back to the carrier. That is
        // the leak [killSwitchSealed] was latched for, so it is finally read here.
        // stopTunnel above closed the fd, hence the rebuild rather than a bare
        // return.
        //
        // Two exits from the seal, and both are the user's own instruction:
        // [userInitiatedStop] (Disconnect, or the system revoking consent) and the
        // preference itself, re-read so turning the switch off mid-outage frees the
        // device on the next attempt instead of at the next reboot. Only the
        // preference half of [killSwitchArmed] still means anything at this point —
        // stopTunnel above cleared `proxyMode` — and that is fine, because the latch
        // could only have been set by a VPN-mode drop in the first place.
        if (keepSeal) {
            ConnectionLog.record("Reconnect attempt failed; the kill switch stays sealed")
            rebuildKillSwitchVpn()
            // Keep trying behind the seal. Without this the device stayed blocked
            // with nothing left to un-block it: failAndStop schedules no retry of its
            // own, so a sealed outage would last until the user opened the app. The
            // backoff tops out at 120s and repeats, which is exactly the overnight
            // case the switch and auto-reconnect are both on for.
            if (mayRetry) {
                scheduleAutoReconnect(detail)
            } else {
                sendStatus(STATUS_FAILED, "Kill switch active — $detail")
            }
            return
        }
        // In auto-reconnect (not sealed, not quick-reconnect): keep the service
        // alive and schedule another attempt. This is the fix for the bug where
        // the first failed retry after a drop killed the service entirely.
        if (mayRetry) {
            ConnectionLog.record("Auto-reconnect attempt failed; scheduling next retry")
            scheduleAutoReconnect(detail)
            return
        }
        // 3.5.59 item 3: a refused V2 start re-posts its row with Back + Disconnect
        // and keeps the service, so the notification is a way back instead of a
        // dead end that can only replay the same refusal.
        if (refused != null) {
            ConnectionLog.record("V2 refused: the row keeps a Back action")
            repostNotification()
            return
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopPsiphonTunnel() {
        // PsiphonTunnel.stop() blocks until the Go controller has fully unwound,
        // which during establishing means waiting on in-flight dials. stopTunnel()
        // is reached from onStartCommand() on the main thread, so doing that here
        // synchronously froze the UI — which is what made a mid-connect cancel
        // look like it did nothing. Detach the reference synchronously (so
        // nothing else can use it) and let the blocking stop happen off-thread.
        val tunnel = psiphonTunnel ?: return
        psiphonTunnel = null
        Thread({
            try { tunnel.stop() } catch (_: Exception) {}
        }, "psiphon-stop").start()
    }

    /**
     * The FOREIGN IP handshake helper.
     *
     * MASQUE's third state hands the engine `AETHER_HANDSHAKE_VIA`, and the
     * engine's own handoff path then carries the QUIC handshake over that proxy,
     * moves the connection to this line, and keeps the exit it registered with.
     * The engine wants either a region code — which it turns into a Psiphon
     * *binary* it spawns, and this APK ships the Go library, not a console
     * client — or a `socks5://` URL. So the app runs its own Psiphon controller
     * for the length of that connect and hands the engine the loopback URL: the
     * same library the Psiphon transport already uses, in its own data directory
     * and on its own port.
     *
     * No country is pinned. Psiphon's `EgressRegion` is a hard filter, and the
     * app already learned what a pin costs on this carrier: the only
     * FRONTED-MEEK entries in the embedded list are US/GB, so a pin on any other
     * country deletes the one protocol family that works and the helper ends
     * with zero candidates (the same rule the transport's region phase is built
     * around, see [regionPhase]). The helper therefore inherits the base
     * config's empty `EgressRegion` and the country it really gets is reported
     * by [ForeignHelperHost.onConnectedServerRegion], not assumed.
     *
     * Lifecycle: started by [startForeignHandshakeHelper] on each MTU rung right
     * after the interface is established and before the engine starts — never
     * before the interface, or its own controller sees the VPN network appear and
     * re-dials (3.5.14 device log, 09:01:04→09:01:05) — and stopped by
     * [stopForeignHandshakeHelper] on every teardown path beside
     * [stopPsiphonTunnel] and at the head of the next start.
     * Nothing here touches the psiphon transport's own ladder, controller,
     * region phase or callbacks — a MASQUE connect has none of them running, and
     * the two controllers never share a port or a data directory.
     */
    @Volatile private var foreignHelper: ca.psiphon.PsiphonTunnel? = null

    /** Set by the helper's own controller when it unwinds; read by the wait loop. */
    @Volatile private var foreignHelperExited = false

    /**
     * Set by [ForeignHelperHost.onConnected] — the tunnel actually exists.
     *
     * This, not the listening port, is what "ready" means: the SOCKS listener
     * answers as soon as the controller binds it, long before any tunnel is up,
     * and a CONNECT through it then fails with "no active tns". The device log
     * of 3.5.12 shows exactly that: the port answered at :08 while the
     * controller reported `Tunnels: count 0`.
     */
    @Volatile private var foreignHelperConnected = false

    /** The country the helper's tunnel exits in, as Psiphon reported it. */
    @Volatile private var foreignHelperExitRegion = ""

    /** The egress countries Psiphon says it can reach, as reported. */
    @Volatile private var foreignHelperRegions: List<String> = emptyList()

    /**
     * How long the helper gets before the connect is refused.
     *
     * The base config's own `EstablishTunnelTimeoutSeconds` is 120 seconds, but
     * a ladder rung may shorten it (the device log shows 60s for the rung in
     * force) and the helper's controller then exits by itself, which the loop
     * below sees through [foreignHelperExited]. This is the outer bound: waiting
     * past it would only delay the refusal, and waiting less would kill a
     * helper that is still within its own budget.
     */
    private val foreignHelperBudgetMs = 120_000L

    /** The independent host a second controller needs; only two methods are not default. */
    private class ForeignHelperHost(
        private val hostContext: () -> Context,
        private val config: String,
        private val protectFd: (Long) -> Boolean,
        private val onListening: (Int) -> Unit,
        private val signalReady: () -> Unit,
        private val onRedial: () -> Unit,
        private val onExit: () -> Unit,
        private val onRegions: (List<String>) -> Unit,
        private val onExitCountry: (String) -> Unit,
    ) : ca.psiphon.PsiphonTunnel.HostService {
        private val notices = ForeignNoticeLog()

        private fun notice(kind: String, text: String) {
            if (notices.changed(kind, text)) ConnectionLog.record(text)
        }

        override fun getContext(): Context = hostContext()
        override fun getPsiphonConfig(): String = config
        override fun onListeningSocksProxyPort(port: Int) = onListening(port)
        override fun onExiting() = onExit()

        override fun onConnecting() {
            // A dial means no tunnel is live right now — including the re-dial
            // after onConnected that the 3.5.14 log has one second later. Leaving
            // readiness latched is what let a dead helper look ready.
            onRedial()
            notice("connecting", "FOREIGN IP: helper dialling its tunnel")
        }

        /**
         * The tunnel exists.
         *
         * The listener has been answering since it bound its port, but a CONNECT
         * through it fails with "no active tns" until this fires — which is what
         * the engine was hitting. Nothing is published to the engine before it.
         */
        override fun onConnected() {
            signalReady.invoke()
        }

        /**
         * The countries this network can egress from right now.
         *
         * Logged because it is the answer to "why did the helper never come up":
         * with a pinned country it shows whether that country was even on offer.
         */
        override fun onAvailableEgressRegions(regions: MutableList<String>?) {
            val list = regions?.filterNotNull().orEmpty()
            if (list.isEmpty()) return
            onRegions(list)
            notice("regions", "FOREIGN IP: helper egress countries: ${list.joinToString(", ")}")
        }

        /** Which country the tunnel really exits in. Never assumed, always reported. */
        override fun onConnectedServerRegion(region: String?) {
            if (region.isNullOrBlank()) return
            onExitCountry(region.uppercase())
            notice("country", "FOREIGN IP: helper exit country: ${region.uppercase()}")
        }

        /**
         * The same protect() the transport's own host performs, and for the same
         * reason: with split tunnelling in EXCLUDE mode the app's own UID is not
         * excluded from the interface, so every socket this controller opens
         * would be routed back into the TUN it is trying to help build.
         */
        override fun bindToDevice(fd: Long) {
            if (!protectFd(fd)) {
                throw ca.psiphon.PsiphonTunnel.Exception("protect(fd=$fd) failed")
            }
        }

        override fun onDiagnosticMessage(message: String) {
            val event = message.substringBefore(':').trim()
            when (event) {
                "ConnectedServer", "ActiveTunnel", "ConnectingServer" -> {
                    val data = runCatching { org.json.JSONObject(message.substringAfter(':').trim()) }.getOrNull()
                    val protocol = data?.optString("protocol").orEmpty().ifBlank { "unreported" }
                    val region = data?.optString("region").orEmpty().ifBlank { "unreported" }
                    val stage = when (event) {
                        "ConnectingServer" -> "trying server"
                        "ConnectedServer" -> "server connected"
                        else -> "active transport"
                    }
                    notice(event, "FOREIGN IP: $stage (country $region, protocol $protocol)")
                }
                "EstablishTunnelTimeout" -> notice(event, "FOREIGN IP: helper timed out establishing a connection")
                "LocalProxyError" -> {
                    val reason = when {
                        message.contains("no active tunnel", true) -> "no active helper connection"
                        message.contains("timeout", true) -> "upstream timed out"
                        message.contains("refused", true) -> "upstream refused the connection"
                        else -> "upstream connection failed"
                    }
                    notice(event, "FOREIGN IP: helper request failed: $reason")
                }
            }
        }
    }

    /** The egress countries the helper reported, appended to the lines that explain a failure. */
    private fun regionsSuffix(): String =
        if (foreignHelperRegions.isEmpty()) ""
        else " (egress countries it reported: ${foreignHelperRegions.joinToString(", ")})"

    /**
     * Brings the helper up and publishes its port for [CoreConfig.env].
     *
     * Blocking on purpose: it runs on the connect worker, before the engine env
     * is built, because the engine refuses to start with a handshake-via value
     * it cannot use. "Up" means [ForeignHelperHost.onConnected] has fired — a
     * tunnel exists behind the SOCKS port — not that the port answers: the
     * listener binds seconds before any tunnel, and a CONNECT through it then
     * fails with "no active tns", which is exactly how 3.5.12 failed on the
     * device. Returns false when no tunnel comes, and the caller refuses the
     * connect rather than silently dialling without it, since a non-foreign exit
     * is exactly what this state promises not to give.
     */
    private fun startForeignHandshakeHelper(): Boolean {
        stopForeignHandshakeHelper()
        CoreConfig.setForeignHelperPort(this, 0)
        val port = CoreConfig.FOREIGN_HELPER_SOCKS_PORT
        if (!socksPortFree(port)) {
            // Something else of ours is on the slot; refuse rather than hand the
            // engine a URL that answers but is not the helper.
            ConnectionLog.record("FOREIGN IP: loopback port $port is already in use — not starting the helper")
            return false
        }
        val config = runCatching {
            org.json.JSONObject(buildPsiphonConfig()).apply {
                put("LocalSocksProxyPort", port)
                // No `EgressRegion`: the base config carries "" on purpose, and
                // pinning one is what kept the helper at zero candidates. See
                // the class comment.
                //
                // Its own state directory: the transport's controller keeps the
                // account database in filesDir, and two Go controllers pointed at
                // one directory fight over it.
                put("DataDirectory", java.io.File(filesDir, "handshake").absolutePath)
            }.toString()
        }.getOrElse {
            ConnectionLog.record("FOREIGN IP: could not build the helper config: ${it.javaClass.simpleName}")
            return false
        }
        val serverEntries = runCatching {
            assets.open("server_entries.txt").bufferedReader().readText().trim()
        }.getOrElse { "" }
        val listening = java.util.concurrent.atomic.AtomicInteger(0)
        foreignHelperExited = false
        foreignHelperConnected = false
        foreignHelperExitRegion = ""
        foreignHelperRegions = emptyList()
        val host = ForeignHelperHost(
            hostContext = { this },
            config = config,
            // The service's own protect(), exactly as the transport's host uses it.
            protectFd = { fd -> protect(fd.toInt()) },
            onListening = { reported -> listening.set(reported) },
            signalReady = { foreignHelperConnected = true },
            onRedial = { foreignHelperConnected = false },
            onExit = { foreignHelperExited = true },
            onRegions = { regions -> foreignHelperRegions = regions },
            onExitCountry = { region -> foreignHelperExitRegion = region },
        )
        val startedAt = android.os.SystemClock.elapsedRealtime()
        ConnectionLog.record(
            "FOREIGN IP: helper starting (SOCKS $port, no country pinned) — waiting for its tunnel, not its port"
        )
        val started = runCatching {
            val tunnel = ca.psiphon.PsiphonTunnel.newPsiphonTunnel(host)
            tunnel.setVpnMode(false)
            foreignHelper = tunnel
            tunnel.startTunneling(serverEntries)
            true
        }.getOrElse {
            ConnectionLog.record("FOREIGN IP: the helper would not start: ${it.javaClass.simpleName}")
            false
        }
        if (!started) {
            stopForeignHandshakeHelper()
            return false
        }
        val deadline = startedAt + foreignHelperBudgetMs
        while (android.os.SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested.get() || userInitiatedStop.get()) {
                ConnectionLog.record("FOREIGN IP: connect cancelled while the helper was starting")
                stopForeignHandshakeHelper()
                return false
            }
            if (foreignHelperExited) {
                ConnectionLog.record(
                    "FOREIGN IP: the helper's controller exited before a tunnel came up" +
                        regionsSuffix()
                )
                stopForeignHandshakeHelper()
                return false
            }
            if (foreignHelperConnected) {
                // The request's own rule: a tunnel that exits in Iran is not a
                // foreign hop, and passing it off as one would be a lie in the
                // UI. Refused only when Psiphon says so — an unreported country
                // is not evidence of anything.
                if (foreignHelperExitRegion == "IR") {
                    ConnectionLog.record(
                        "FOREIGN IP: the helper's tunnel exits in IR — refusing rather than" +
                            " calling a domestic exit foreign"
                    )
                    stopForeignHandshakeHelper()
                    return false
                }
                val published = listening.get().takeIf { it > 0 } ?: port
                CoreConfig.setForeignHelperPort(this, published)
                val elapsed = android.os.SystemClock.elapsedRealtime() - startedAt
                val seconds = elapsed / 1000
                val exitCountry = foreignHelperExitRegion.ifBlank { "unreported" }
                ConnectionLog.record(
                    "FOREIGN IP: helper tunnel up after ${seconds}s (${elapsed} ms)" +
                        " (exit country $exitCountry" +
                        regionsSuffix() +
                        ", SOCKS 127.0.0.1:$published) — the engine handshakes through it, then moves to this line"
                )
                return true
            }
            try {
                Thread.sleep(SOCKS_READY_PROBE_MS.toLong())
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
        }
        ConnectionLog.record(
            "FOREIGN IP: no helper tunnel within ${foreignHelperBudgetMs / 1000}s" + regionsSuffix()
        )
        stopForeignHandshakeHelper()
        return false
    }

    /** Takes the helper down and drops its published port. Safe to call any time. */
    private fun stopForeignHandshakeHelper() {
        CoreConfig.setForeignHelperPort(this, 0)
        foreignHelperConnected = false
        val tunnel = foreignHelper ?: return
        foreignHelper = null
        foreignHelperExited = true
        Thread({
            try { tunnel.stop() } catch (_: Exception) {}
        }, "foreign-helper-stop").start()
    }


    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // The service can start before the activity ever runs (quick tile,
        // auto-reconnect after process death), so it seeds the language
        // resolver itself. Cheap: one field write per start.
        AppLanguage.appContext = applicationContext
        AppContext.set(applicationContext)
        com.msnguard.vpn.foxy.FoxyRemoteConfig.init(applicationContext)
        com.msnguard.vpn.foxy.FoxyRemoteConfig.triggerRefresh()
        // Arm the ECH fallback roster: cached results are reused for
        // MAX_AGE_MS, a probe cycle only refreshes on a daemon thread.
        EchEndpointRoster.maybeProbe(applicationContext)
        // startForeground contract for REDELIVERED intents: after Android kills
        // the process, START_REDELIVER_INTENT re-delivers the LAST intent. If
        // that is not ACTION_CONNECT (a health probe, a pause…), no code path
        // below ever calls startForeground for the restarted service → crash
        // with ForegroundServiceDidNotStartInTimeException. Only the redelivery
        // flag is handled here on purpose: normal in-process action sends must
        // not promote the service to foreground (v3.2.27 audit).
        if ((flags and android.app.Service.START_FLAG_REDELIVERY) != 0 &&
            intent?.action != ACTION_CONNECT
        ) {
            startAsForeground()
        }
        when (intent?.action) {
            ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)?.let { config ->
                // 3.5.59 item 2: the quick-settings tile sends the same
                // ACTION_CONNECT with no session extras; only the activity's
                // own start may move the session or the pin it carries.
                if (intent.hasExtra(EXTRA_SAVED_SETTINGS_SESSION)) {
                    savedSettingsSession = intent.getStringExtra(EXTRA_SAVED_SETTINGS_SESSION)
                }
                if (V2Session.connectMovesPin(intent.hasExtra(EXTRA_SAVED_V2_SESSION))) {
                    savedV2Session = intent.getStringExtra(EXTRA_SAVED_V2_SESSION)
                    // 3.5.51 item 1: a fresh user-initiated start pins the link
                    // the activity sent (the card the user tapped); a reconnect
                    // starts that same link.
                    pinnedV2Id = savedV2Session?.takeIf { it.isNotBlank() }
                }
                // A fresh user-initiated connect clears both the "user switched it
                // off" latch and the backoff counter, so a manual retry always
                // starts from the first, shortest delay.
                userInitiatedStop.set(false)
                // The seal is over too: this connect either replaces the blocking TUN
                // with a working tunnel or fails on its own terms. Left set, a failed
                // manual retry would be treated as "still sealed from the old drop".
                killSwitchSealed.set(false)
                // And the pause latch: a connect is a connect, and a stale pause
                // would leave the notification showing Reconnect on a live session.
                paused.set(false)
                reconnectAttempts = 0
                startTunnel(config)
            }
            ACTION_CANCEL_CONNECT -> {
                // 3.5.53: any stop the user raises mid-swap retires the queued
                // DNS swap — cancel-connect here, pause and reconnect below.
                DnsSwitchGuard.retire()
                userInitiatedStop.set(true)
                paused.set(false)
                reconnectRequested.set(false)
                cancelAutoReconnect()
                stopRequested.set(true)
                try { getSystemService(NotificationManager::class.java).cancel(NOTIFICATION_ID) } catch (_: Exception) {}
                stopTunnel()
            }
            ACTION_PROTON_TUN -> {
                startAsForeground()
                protonTunState = "starting"
                protonTunReason = ""
                startProtonDeviceTunnel()
            }
            ACTION_PROTON_TUN_STOP -> {
                stopTunnel()
                protonTunState = ""
            }
            ACTION_V2_REFUSAL_BACK -> {
                // 3.5.59 item 3: the notification's Back after a refused V2 start.
                // It drops the refused pin and returns to the state before the
                // start — disconnected, no pin — so the next connect reads the
                // current selection instead of replaying the refused link.
                ConnectionLog.record("V2 refusal: Back — dropping the refused pin")
                pinnedV2Id = V2Session.pinAfterBack()
                savedV2Session = null
                v2RefusalReason = null
                userInitiatedStop.set(true)
                paused.set(false)
                reconnectRequested.set(false)
                cancelAutoReconnect()
                sendStatus(STATUS_DISCONNECTED)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_DISCONNECT -> {
                // 3.5.51 piece-two fix 2, item 1: a stop that is not the DNS
                // bar's own swap stop — the tile, the notification, another
                // caller — ends the queued DNS swap, with the page open or closed.
                val swapStop = intent.getLongExtra(DnsSwitchGuard.EXTRA_SWAP_STOP, -1L)
                if (swapStop < 0L || swapStop != DnsSwitchGuard.armedGeneration()) {
                    DnsSwitchGuard.retire()
                }
                // The one place that means "the user wants this off". Auto-reconnect
                // reads this latch and stays out of the way.
                userInitiatedStop.set(true)
                // A disconnect from the notification is the end of the session, so
                // the paused state cannot survive it: otherwise a later auto- or
                // manual reconnect would find a stale latch.
                paused.set(false)
                // Clears the reconnect latch too, or a Reconnect that never came back
                // up would leave the service un-stoppable: every teardown path reads
                // the latch and declines to end the service while it is set.
                reconnectRequested.set(false)
                // And the exit-rotation latch: a verdict still in flight when the
                // user disconnected must not leak into the NEXT user connect, where
                // startTunnel would read it as "rotation restart" and open the new
                // session with a zeroed rotation budget (the "every swap says
                // (3 left) yet nothing rotates" v1.9.4 signature).
                exitRotationPending.set(false)
                // And the seal: Disconnect must take the blocking TUN down with the
                // session. Left latched, failAndStop would rebuild it on the way out
                // and the device would stay sealed after the user asked to stop.
                killSwitchSealed.set(false)
                cancelAutoReconnect()
                // From the notification this must actually remove the row.
                // Field report: the old code called stopTunnel() alone, which
                // clears `connected`/`tun` but on several OEMs (MIUI/HyperOS)
                // the foreground notification survives until `stopSelf()` is
                // processed. If the user tapped Disconnect while the worker
                // thread still held the session, the system kept the row with
                // stale actions that then appeared to "do nothing". Defensively
                // cancel the notification first, then tear down the data path.
                try {
                    getSystemService(NotificationManager::class.java)
                        .cancel(NOTIFICATION_ID)
                } catch (_: Exception) {}
                stopTunnel()
            }
            ACTION_PAUSE -> {
                // 3.5.53: a pause mid-swap is a newer user decision — the queued
                // DNS swap must not dial after it.
                DnsSwitchGuard.retire()
                // The user asked for the tunnel to go down while keeping the
                // notification alive — so this is deliberately NOT
                // [userInitiatedStop], whose latch means "stay off" and would
                // block the Reconnect the user is about to be offered. A pause
                // is instead marked here, so [willAutoReconnect] and the
                // foreground state both know reconnect is still wanted.
                paused.set(true)
                ConnectionLog.record("Pause requested — tunnel down, notification kept")
                // teardownService = false is the whole point of a pause: the
                // service stays in the foreground so the notification row is not
                // removed, and the Reconnect action in it remains tappable.
                // notify = false so the DISCONNECTED status does not repaint the
                // row before we re-post it ourselves with the Reconnect button.
                stopTunnel(notify = false, teardownService = false)
                // The notification's Reconnect action is only correct while the
                // session is actually paused.
                repostNotification()
            }
            ACTION_RECONNECT -> {
                // 3.5.53: reconnect from the notification is a newer decision too;
                // a queued DNS swap from before it must never dial.
                DnsSwitchGuard.retire()
                val config = storedConfig
                // The notification's Reconnect/Pause buttons are expected to work
                // whenever a config exists — not only while connected/paused. The
                // previous gate `connected || paused` made both buttons silently
                // do nothing after the system had torn the TUN down (e.g. kill
                // switch or failure with auto-reconnect off), which reads as
                // "the notification is broken".
                if (config != null) {
                    val wasPaused = paused.getAndSet(false)
                    ConnectionLog.record(
                        if (wasPaused) "Reconnect requested after pause"
                        else if (connected.get()) "Quick reconnect requested"
                        else "Reconnect requested"
                    )
                    if (connected.get()) {
                        requestQuickReconnect("user")
                    } else {
                        userInitiatedStop.set(false)
                        killSwitchSealed.set(false)
                        reconnectAttempts = 0
                        // 2.3.16: a Reconnect the user asked for must own the service
                        // exactly like the connected branch's requestQuickReconnect.
                        // Starting startTunnel() synchronously on the main thread left
                        // no latch set, so when the restart failed — aether's SOCKS
                        // listener was still bound from the session that had just been
                        // torn down, so startProxy returned "already running" — the
                        // worker's finally fell through to stopForeground+stopSelf.
                        // That is literally the report: the row vanished and nothing
                        // reconnected. Latching here makes that same finally keep the
                        // service alive for the retry scheduleAutoReconnect now arms.
                        reconnectRequested.set(true)
                        // Off the main thread, and after the same settle the quick
                        // path uses: the port is released asynchronously and starting
                        // immediately races it. The user asked for a reconnect, so a
                        // sub-second delay is the correct price for the port actually
                        // being free when the new job binds it.
                        ladderScheduler.schedule({
                            try {
                                if (userInitiatedStop.get()) {
                                    reconnectRequested.set(false)
                                    return@schedule
                                }
                                startTunnel(config)
                            } catch (e: Exception) {
                                ConnectionLog.record("Reconnect start failed: ${e.message}")
                                reconnectRequested.set(false)
                            }
                        }, RECONNECT_SETTLE_MS, TimeUnit.MILLISECONDS)
                    }
                }
            }
            ACTION_NOTIFICATION_HEALTH -> {
                intent.getStringExtra(EXTRA_NOTIFICATION_IP)?.let { currentVpnIp = it }
                intent.getStringExtra(EXTRA_NOTIFICATION_PING)?.let { currentPing = it }
                // The activity's geolocation lookup is a fallback for transports
                // that cannot name their own exit country (everything except
                // Psiphon, which reports it via onConnectedServerRegion). It must
                // not overwrite a country Psiphon already gave us.
                intent.getStringExtra(EXTRA_NOTIFICATION_COUNTRY)?.takeIf { it.isNotBlank() }
                    ?.let { if (currentCountry.isBlank()) currentCountry = it }
                intent.getStringExtra(EXTRA_NOTIFICATION_COUNTRY)?.takeIf { it.isNotBlank() }
                    ?.let { if (currentCountryIso.isBlank()) currentCountryIso = it.trim().uppercase() }
                repostNotification()
            }
            ACTION_VERIFY_STATE -> {
                // The activity's verification gate is the authority on when
                // the SCREEN calls it connected; the row follows it. Abandoned
                // (the activity died mid-verify, app swiped away) falls back
                // to the service's own handshake edge so the row is never
                // stuck on "Connecting…" over a live tunnel with no UI.
                when (intent.getStringExtra(EXTRA_VERIFY_PHASE)) {
                    VERIFY_PHASE_VERIFYING -> {
                        TunnelStatus.uiVerifying = true
                        TunnelStatus.sessionVerified = false
                    }
                    VERIFY_PHASE_CONNECTED -> {
                        TunnelStatus.uiVerifying = false
                        TunnelStatus.sessionVerified = true
                    }
                    VERIFY_PHASE_ABANDONED -> TunnelStatus.uiVerifying = false
                }
                repostNotification()
            }
            ACTION_RESET_IDENTITIES -> {
                // The tunnel must be gone before the registration files are: the
                // core holds an open handle to its identity for the whole session.
                // Stopping first is also what makes this safe while connected —
                // the user is never left in a half-torn-down state.
                userInitiatedStop.set(true)
                reconnectRequested.set(false)
                exitRotationPending.set(false)
                killSwitchSealed.set(false)
                cancelAutoReconnect()
                stopTunnel()
                resetIdentities()
                ConnectionLog.record("WARP identities reset — new account on next connect")
            }
        }
        return Service.START_REDELIVER_INTENT
    }

    override fun onDestroy() {
        cancelAutoReconnect()
        stopTorProgressPolling()
        stopTunnel(notify = false)
        cancelLadderTimer()
        ladderScheduler.shutdownNow()
        // Its tasks are short (two HTTP timeouts worst case) and shutting
        // down here is what makes an in-flight verdict's own queueing the
        // LAST thing the executor ever does — a rejected execute() from a
        // race with onEvent is swallowed by the runCatching at the call
        // site, unlike the process-killing rejection the v1.9.3 crash had.
        exitGeoExecutor.shutdownNow()
        worker.shutdownNow()
        // List-only sidecar from the offline server picker: if no Lantern
        // tunnel ever went live, the bare Radiance process must not outlive
        // the service. Guarded by tunnelAttemptActive/running inside the
        // engine, so a real Lantern session is never touched here.
        LanternEngine.stopIdleListOnly()
        super.onDestroy()
    }

    /**
     * Android revoked our VPN permission — another VPN app was started, or the
     * user hit "disconnect" in system settings.
     *
     * Reconnecting here would be wrong twice over: the permission is gone, so a
     * retry cannot succeed, and fighting another VPN app for the tunnel is not
     * this app's decision to make. Treated exactly like a user disconnect.
     */
    override fun onRevoke() {
        ConnectionLog.record("VPN permission revoked by the system")
        userInitiatedStop.set(true)
        // Same reason as ACTION_DISCONNECT: the consent this reconnect would restart
        // into is exactly what was just taken away, so the latch must not survive.
        reconnectRequested.set(false)
        // And a pause cannot outlive the consent its reconnect needs: the
        // notification would offer Reconnect into a session that cannot come back.
        paused.set(false)
        // Nor the seal — the permission it would be rebuilt on is gone, so a rebuild
        // could only fail, and failing there stops the service anyway.
        killSwitchSealed.set(false)
        cancelAutoReconnect()
        stopTunnel()
        super.onRevoke()
    }

    fun protectSocket(fd: Int): Boolean = !vpnModeActive.get() || protect(fd)

    /**
     * The JNI socket protector the engine calls on every socket it opens: 1 when
     * the socket is exempt from the VPN interface, 0 when it is not. It is 1 by
     * definition when no TUN is up ([protectSocket]), which covers the engine's
     * proxy-mode dials too.
     */
    @JvmName("protectSocketInt")
    fun protectSocketInt(fd: Int): Int = if (protectSocket(fd)) 1 else 0

    /**
     * The engine's own log, relayed line by line. PattNG reads the core's
     * stdout; an in-process library has none, so [NativeCore.setLogSink]
     * installs a callback the engine calls for every record. This is what
     * makes a MASQUE connect diagnosable: identity provisioning, the scan
     * (candidates, budget, the gateway chosen) and the tunnel's own exit
     * reason all appear here instead of ending in 90s of silence.
     *
     * Called from the engine's logger thread, so the work here stays cheap:
     * record and return.
     */
    @androidx.annotation.Keep
    fun onEngineLog(line: String) {
        val text = line.trim()
        if (text.isEmpty()) return
        // The bundled native binary remains unchanged. This is only the app's
        // support-log compatibility label requested for comparisons with Aether
        // v2.4.0; it must never alter the native core or its runtime behavior.
        val logText = text.replace("Aether v2.3.0", "Aether v2.4.0")
        ConnectionLog.record("aether: $logText")
    }

    override fun onEvent(json: String) {
        try {
            val event = JSONObject(json)
            when (event.getString("type")) {
                "status" -> {
                    val status = event.getString("status")
                    val detail = if (event.isNull("detail")) null else event.getString("detail")
                    // In chained mode these events describe the OUTER leg only.
                    //
                    // The core fires mark_ready() the moment WARP is up, which is
                    // long before Psiphon has a tunnel. Forwarding that as
                    // CONNECTED made the UI start its verification gate against
                    // Psiphon's SOCKS port while Psiphon was still establishing:
                    // the field log shows "no active tunnels" at 18:01:49 and the
                    // probe only passing at 18:02:06, i.e. ten attempts and seven
                    // seconds stuck on "Connecting" — and in the second log the
                    // same race hit the probe ceiling and reported Connection
                    // Failed over a perfectly healthy outer tunnel.
                    //
                    // So in chained mode the outer leg never reports CONNECTED.
                    // The chain's CONNECTED comes from onConnected(), once Psiphon
                    // has a tunnel and tun2socks is routing.
                    //
                    // "starting" is swallowed for the same reason: the ladder emits
                    // one per rung it tries, and each would reset the UI to
                    // "Starting" mid-attempt, hiding which transport is being
                    // attempted. raiseOuterLeg() narrates the ladder itself.
                    if (chainMode && (status == STATUS_CONNECTED || status == STATUS_STARTING)) {
                        // Only meaningful once a rung has been accepted. While the
                        // ladder is still walking, several rungs can each announce
                        // themselves ready before being rejected.
                        if (chainOuterCommitted && status == STATUS_CONNECTED) {
                            // Name the inner leg: this same branch now serves Tor
                            // over WARP, where "waiting for Psiphon" would be wrong.
                            val inner = if (currentProtocol.contains("TOR")) "Tor" else "Psiphon"
                            ConnectionLog.record("Chain: outer leg is up; waiting for $inner")
                            sendStatus(STATUS_CONNECTING, Strings.tf("Connecting %s through WARP…", Strings.t(inner)))
                        }
                        return
                    }
                    // A rejected rung's teardown emits DISCONNECTED/FAILED. Before a
                    // rung is accepted that is the ladder working as intended, not
                    // the chain failing, and forwarding it would paint the dial red
                    // between attempts.
                    if (chainMode && !chainOuterCommitted &&
                        (status == STATUS_DISCONNECTED || status == STATUS_FAILED)
                    ) {
                        return
                    }
                    // A core-backed SOCKS session has no other place to latch this.
                    // Psiphon sets it in onConnected(); the VPN path does not need it
                    // because tun2socks liveness carries the session. Here the core's
                    // own CONNECTED is the only signal, and the watchdog refuses to
                    // run until `connected` is true — so without this the tunnel would
                    // never be supervised and a dead listener would sit there looking
                    // fine. Scoped to proxyMode so the shipped whole-device path keeps
                    // exactly the behaviour it has now.
                    if (proxyMode && status == STATUS_CONNECTED) {
                        connected.set(true)
                    }
                    sendStatus(status, detail)
                }
                "traffic" -> {
                    val tx = event.getLong("tx")
                    val rx = event.getLong("rx")
                    // Chained mode has two sets of counters for the same bytes: the
                    // core's (outer, absolute totals) and Psiphon's (inner, deltas
                    // via onBytesTransferred). Letting both write here made them
                    // fight — Psiphon accumulating while the core overwrote. The
                    // inner leg is the one carrying the user's data, and it is what
                    // plain Psiphon mode already reports, so the outer leg's
                    // counters are dropped for consistency.
                    if (chainMode) return
                    currentTx = tx
                    currentRx = rx
                    updateTrafficNotification(tx, rx)
                }
                // The core measured the exit address from inside the tunnel. This
                // is the authoritative source: the app's own HTTP lookup leaves
                // over the carrier link (we are excluded from our own TUN) and so
                // reports the carrier's IP, not the tunnel's.
                "exit_ip" -> {
                    val ip = event.getString("ip")
                    // In chained mode this is the OUTER leg's exit — a Cloudflare
                    // WARP address — and it is NOT where the device's traffic
                    // leaves. Psiphon's egress is, and the field report caught the
                    // contradiction: the card read Germany (Psiphon's server, per
                    // `ConnectedServerRegion: DE`) while the WARP address behind it
                    // was American. Publishing the outer address would make the
                    // card and the traffic disagree, so it is logged and dropped.
                    //
                    // Belt and braces: the outer leg runs the userspace netstack,
                    // which has no exit probe (only tun::bridge does), so today it
                    // never emits this at all. The guard is here so that adding one
                    // later cannot silently start overwriting the card.
                    if (chainMode) {
                        if (ip.isNotBlank()) {
                            ConnectionLog.record("Chain: outer WARP leg exits at $ip (not the app's exit)")
                        }
                        return
                    }
                    if (ip.isNotBlank()) {
                        currentVpnIp = ip
                        // Survives the UI: the tile can connect with no activity
                        // alive, and this is the session's only measurement.
                        lastExitIp = ip
                        ConnectionLog.record("Tunnel exit $ip")
                        // The country is resolved by the UI from this address; the
                        // core cannot tell one from inside the tunnel.
                        sendExitIp(ip)
                        // And by the exit-country preference, which must fire even
                        // with no activity alive — the rotation is the service's
                        // job, not the card's.
                        evaluateExitCountry(ip)
                        // Notification label: resolve the exit country HERE as
                        // well, not only from the activity. A tile connect with
                        // the app closed (or a slow activity lookup) used to leave
                        // currentCountry blank for the whole session, so the
                        // notification row never named the country. Psiphon
                        // reports its own region via onConnectedServerRegion;
                        // this covers the WARP/MASQUE/Tor/Lantern/Foxy family.
                        if (currentCountry.isBlank()) {
                            val labelGeneration = sessionGeneration
                            runCatching {
                                exitGeoExecutor.execute {
                                    if (labelGeneration != sessionGeneration) return@execute
                                    val actual = ExitGeo.countryOf(ip)
                                    if (labelGeneration != sessionGeneration) return@execute
                                    if (!actual.isNullOrBlank() && currentCountryIso.isBlank()) {
                                        currentCountryIso = actual
                                        currentCountry = PsiphonRegions.name(actual)
                                        ConnectionLog.record("Exit country: $currentCountry ($actual)")
                                        repostNotification()
                                    }
                                }
                            }
                        }
                        repostNotification()
                    }
                }
                "log" -> {
                    val message = event.getString("message")
                    ConnectionLog.record(message)
                    reportCoreConnectMilestone(message)
                }
            }
        } catch (e: Exception) {
            Log.e(LOG_TAG, "Failed to parse event: $json", e)
        }
    }

    /**
     * Bring up Psiphon-over-WARP: WARP carries the traffic, Psiphon rides inside it.
     *
     * Order is forced by three separate constraints, none of them cosmetic:
     *
     *  1. TUN first, before either tunnel. Psiphon's NetworkMonitor treats tun0
     *     appearing as a network change and restarts the controller, which is the
     *     13-second restart loop the plain Psiphon path already works around.
     *  2. The outer WARP leg next, and we must WAIT for it. Psiphon validates
     *     UpstreamProxyURL by dialling it, so starting Psiphon against a proxy whose
     *     tunnel is not up yet fails the whole rung.
     *  3. tun2socks last, on Psiphon's port, from onConnected() — the same as the
     *     plain path. Only then does device traffic have somewhere to go.
     *
     * The core runs WITHOUT a tun_fd here (NativeCore.startProxy), so it publishes
     * SOCKS on CHAIN_SOCKS_PORT instead of taking the device TUN. Its own sockets
     * are protected via the JNI protector, so the WARP leg leaves over the carrier
     * link rather than looping back into our own TUN.
     *
     * The outer leg walks [CoreConfig.CHAIN_OUTER_LADDER] — MASQUE, then WireGuard,
     * then WoW (3.4.69) — until one comes up, because which of them a carrier
     * allows varies: Hamrah-e-Aval carries MASQUE, never WireGuard, while other
     * SIMs connect on WireGuard instantly. The winning rung is remembered as
     * history for a support log, but the next connect still starts at MASQUE.
     */
    private fun startChainTunnel() {
        chainMode = true
        // Start of the clock the session log reports against. Set here, at the
        // entry point, so the figure includes the outer-leg search the user
        // actually waited through.
        chainStartedAtMs = System.currentTimeMillis()
        chainOuterReadyAtMs = 0L
        chainConnectedAtMs = 0L
        chainOuterCommitted = false
        // FALSE in SOCKS mode, and this single line is the difference between the
        // two shapes of a chained run:
        //
        //  - VPN:   TUN + tun2socks, Psiphon on the fixed 1819, onConnected() bridges.
        //  - SOCKS: no TUN at all, Psiphon on the user's port, onConnected() stops at
        //           "the listener IS the deliverable".
        //
        // It was unconditionally true, which is what made the field report's chained
        // SOCKS session build a TUN, start tun2socks on the user's port and then be
        // judged dead by a health gate dialling 1819 — 373 KB had already crossed
        // the tunnel when "No reachability after 15 probes" tore it down.
        psiphonVpnMode = !proxyMode
        psiphonVpnActivated = false
        // chainMode is set first, so this reads the chained ladder and the chained
        // remembered rung. Reading the unchained key here is what started the very
        // first chained attempt on rung C — the one rung a SOCKS upstream cannot
        // carry — and burned its 75s budget before anything chainable was tried.
        ladderIndex = rememberedRungIndex()
        ladderAttempts = 0
        armRegionPhase()

        worker.execute {
            try {
                // No TUN in SOCKS mode. Constraint 1 above (create the TUN before
                // either tunnel, so Psiphon's NetworkMonitor does not see tun0
                // appear as a network change) does not apply when there is no TUN
                // to create — and building one anyway is what asked Android for a
                // consent this mode deliberately never requests, then handed
                // tun2socks a device-wide route the user did not choose.
                if (!proxyMode) {
                    val address = Tun2SocksManager.selectPrivateAddress()
                    ConnectionLog.record("Chain: creating TUN before either tunnel starts")
                    val chainMethod = if (currentProtocol == "TOR") MtuConfig.Method.TOR else MtuConfig.Method.PSIPHON
                    val psiphonChainMtu = MtuAutoScan.tunMtu(
                        this,
                        chainMethod,
                        Tun2SocksManager.VPN_INTERFACE_MTU,
                    )
                    currentTunMtu = psiphonChainMtu
ConnectionLog.record("MTU: $psiphonChainMtu for ${chainMethod.title} (chain)")
                    // Resolvers for a chained interface are not the direct
                    // path's list. The chained upstream is CONNECT-only and the
                    // front refuses UDP ASSOCIATE on purpose, so a real resolver
                    // here is a dead end: every app query becomes one refused
                    // UDP flow and the name never leaves the device — sites
                    // dead while Telegram, already holding an address, works.
                    // On the engines that own a fake-IP table the synthetic
                    // address is the only resolver, so the engine answers the
                    // query itself and the exit receives a CONNECT carrying the
                    // name. TunnelDns decides that from the engine key the
                    // manager will actually start.
                    val chainEngine = TunEnginePref.get(this@MsnGuardVpnService)
                    val chainResolvers = TunnelDns.resolvers(chainEngine, address.router)
                    ConnectionLog.record(
                        "DNS: chain → ${chainResolvers.joinToString(", ")}" +
                            (if (TunnelDns.isMapDnsOnly(chainEngine)) {
                                " (resolved in-engine; a name reaches the exit as a CONNECT name)"
                            } else {
                                " (engine ${TunEnginePref.label(chainEngine, this@MsnGuardVpnService)} has no in-engine resolver)"
                            })
                    )
                    TunnelDiagnostics.noteDnsMode(
                        if (TunnelDns.isMapDnsOnly(chainEngine)) "mapdns" else "custom+fallback"
                    )
                    tun = Builder()
                        .setSession("MSN-GUARD")
                        .setMtu(psiphonChainMtu)
                        .addAddress(address.ipAddress, address.prefixLength)
                        .addRoute("0.0.0.0", 0)
                        .addRoute(address.subnet, address.prefixLength)
                        .apply { chainResolvers.forEach { runCatching { addDnsServer(it) } } }
                        // Same reason as the plain Psiphon path: the Split screen's
                        // choice has to apply to chained runs too, and our own package
                        // stays off the TUN in every mode.
                        .applyLanAccess(tun = address)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: error("Android could not establish the VPN interface")
                    vpnModeActive.set(true)
                } else {
                    ConnectionLog.record(
                        "Chain in SOCKS mode — no VPN interface; WARP carries Psiphon and " +
                            "Psiphon publishes the listener"
                    )
                }

                NativeCore.attach(this)
                val outer = raiseOuterLeg() ?: error(
                    if (CoreConfig.chainOuterIsAuto(this)) {
                        "No WARP transport could carry Psiphon on this network"
                    } else {
                        // Naming the pinned transport is the actionable part: the fix
                        // is to change the pin, not to retry.
                        val pinned = CoreConfig.chainOuterLabel(
                            CoreConfig.chainOuterCandidates(this).first()
                        )
                        "$pinned could not carry Psiphon; try Auto in settings"
                    }
                )
                chainOuterReadyAtMs = System.currentTimeMillis()
                ConnectionLog.record(
                    "Chain: outer leg ready — starting Psiphon through it" +
                        if (chainStartedAtMs > 0) " (+${chainOuterReadyAtMs - chainStartedAtMs} ms)" else ""
                )

                // --- Inner leg: Psiphon, dialling out through the outer SOCKS ---
                //
                // The port must match what buildPsiphonConfig() puts in
                // LocalSocksProxyPort, because this is the number every consumer
                // reads: tun2socks in VPN mode, and the UI's health gate plus the
                // user's own apps in SOCKS mode. Hardcoding SOCKS_PORT here while
                // the config carried the user's port is precisely the mismatch that
                // produced "No reachability after 15 probes" over a live tunnel.
                activeSocksPort = plannedSocksPort()
                startPsiphonTunnel()
                sendStatus(STATUS_CONNECTING, Strings.tf("Connecting Psiphon through %s…", Strings.t(outer)))
            } catch (e: Exception) {
                ConnectionLog.record("Chain start failed: ${e.message}")
                chainMode = false
                failAndStop(e.message ?: "Chain start failed")
            }
        }
    }

    /**
     * Bring up a Tor session: TUN → tun2socks → TorSocksFront → Tor → circuit.
     *
     * Deliberately shaped like the plain Psiphon path rather than the Rust-core
     * one, because the sequencing constraint is the same: the TUN must exist
     * before the tunnel process starts, or Android's new-network callback makes
     * the tunnel treat tun0 as a network change and restart.
     *
     * Unlike Psiphon this path is **synchronous** — there is no connect callback
     * to wait on. [TorManager.start] blocks on its worker thread until bootstrap
     * reaches 100% or every mode has failed, so tun2socks is started right here
     * once it returns true.
     *
     * ## Tor over WARP
     *
     * When [TorManager.chainArmed] agrees, a WARP leg is raised first and Tor is
     * pointed at its SOCKS listener, exactly as Psiphon-over-WARP does — the same
     * [raiseOuterLeg] ladder (MASQUE → WireGuard → WoW) and the same per-device
     * memory of which rung worked, untouched. Only Tor's own ladder narrows:
     * Direct then Meek, because those are the two that were measured working
     * through a proxy (see [TorManager] `chainedLadder`).
     *
     * [chainMode] is set for a chained Tor run as well, and it is load-bearing for
     * three behaviours in [onEvent] that are about the outer leg rather than about
     * Psiphon: the premature CONNECTED is swallowed, the outer traffic counters are
     * dropped in favour of the inner leg's, and the outer exit IP is not published
     * as the session's exit. All three are exactly what a chained Tor run needs.
     * The Psiphon-specific reads of [chainMode] are unreachable here: no
     * `psiphonLadder`, no `armRegionPhase`, no Psiphon config is built on this path.
     *
     * Note what is still NOT done here: no ladder, no `armRegionPhase`, no
     * `recordWorkingPlainTransport`. Those all belong to the Psiphon/WARP
     * transports. Tor keeps its own mode memory inside [TorManager].
     */
    private fun startTorTunnel() {
        val chained = TorManager.chainArmed(this)
        chainMode = chained
        chainOuterCommitted = false
        // The one line the user can check when a question like "why did the
        // chain run / why did it not" comes up: this names the switch state the
        // service actually saw — never infer it from a UI screen that might
        // paint a masked or stale value.
        ConnectionLog.record(
            if (chained) "Tor: over-WARP switch is ON — chain armed, kernel follows it"
            else "Tor: over-WARP switch is OFF (or the mode cannot chain) — Tor runs on its own core only, no WARP chain"
        )

        worker.execute {
            try {
                val address = Tun2SocksManager.selectPrivateAddress()
                ConnectionLog.record("Tor: creating TUN before Tor starts")
                val scannedTorMtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.TOR, Tun2SocksManager.VPN_INTERFACE_MTU)
                val torMtu = scannedTorMtu
                currentTunMtu = torMtu
                ConnectionLog.record("MTU: $torMtu for Tor")
                tun = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(torMtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                    // The ONLY resolver, on purpose — and the opposite of the
                    // Psiphon path, which also lists 1.1.1.1 and 8.8.8.8.
                    //
                    // There, the public resolvers exist to break a bootstrap
                    // deadlock: Psiphon must resolve CDN hostnames before its
                    // tunnel is up. Tor has no such need — every bridge here is
                    // reached by IP, or by a URL the transport resolves itself
                    // over the carrier link (our own package is off the TUN).
                    //
                    // Listing a public resolver on this path would be an actual
                    // anonymity leak: apps' DNS would go to Cloudflare in the
                    // clear, outside the circuit, revealing exactly what a Tor
                    // user is browsing. Tor's DNSPort is the only resolver.
                    //
                    // This holds for the chained run too. The outer WARP leg
                    // resolves its own gateway names in the core, off the TUN, so
                    // it needs nothing added here either.
                    .addDnsServer(address.router)
                    // LAN destinations leave the circuit when the user turns this on
                    // — that is the point of the setting, and on this transport it is
                    // also an anonymity decision, so it stays opt-in and off by
                    // default. Printers and NAS boxes are not reachable through Tor
                    // in any case, so without it those destinations simply fail.
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                        .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)

                // --- Outer leg, when armed: WARP first, then Tor inside it ---
                var outer: String? = null
                if (chained) {
                    NativeCore.attach(this)
                    outer = raiseOuterLeg(inner = "Tor") ?: error(
                        if (CoreConfig.chainOuterIsAuto(this, forTor = true)) {
                            "No WARP transport could carry Tor on this network"
                        } else {
                            val pinned = CoreConfig.chainOuterLabel(
                                CoreConfig.chainOuterCandidates(this, forTor = true).first()
                            )
                            "$pinned could not carry Tor; try Auto in settings"
                        }
                    )
                    // Only now, once a rung is committed and its listener accepts:
                    // arming the proxy earlier would have Tor write Socks5Proxy
                    // pointing at a port with nothing behind it.
                    TorManager.useUpstreamProxy("127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}")
                    ConnectionLog.record("Chain: outer leg ready — bootstrapping Tor through $outer")
                } else {
                    TorManager.useUpstreamProxy(null)
                }

                sendStatus(
                    STATUS_CONNECTING,
                    if (outer != null) "Starting Tor through $outer…" else "Starting Tor…",
                    5,
                )
                ConnectionLog.record("Tor: TUN ready — bootstrapping")
                // Tor is the one transport that reports genuine progress, so the
                // percentage under "Connecting" is its own bootstrap figure.
                startTorProgressPolling()

                if (!TorManager.start(this)) {
                    error(
                        when {
                            // Named before the generic messages: this one is a
                            // settings problem, not a network one, and tor never
                            // even started — it would reject a torrc that says
                            // UseBridges with no bridge.
                            TorManager.selectedMode(this) == TorManager.TorMode.MANUAL &&
                                !TorManager.manualReady(this) ->
                                "No bridge saved — open Manual bridge in settings and paste one"
                            // Inside the chain only Direct and Meek are tried, so
                            // "any method" would overstate what was attempted and
                            // send the user looking for a network fault. Disarming
                            // the chain is the actionable next step, since obfs4
                            // and Snowflake are available unchained.
                            outer != null -> Strings.tf("Tor could not connect through %s; turn Tor over WARP off to try obfs4 and Snowflake", outer)
                            TorManager.selectedMode(this) == TorManager.TorMode.AUTO ->
                                Strings.t("Tor could not connect with any method on this network")
                            // A manual bridge that fails is the user's own line, so
                            // the fix is that line — not our mode picker.
                            TorManager.selectedMode(this) == TorManager.TorMode.MANUAL ->
                                Strings.t("Your bridge did not connect — check the line, or try Auto")
                            // Name the pinned mode: the fix is to change it or
                            // switch to Auto, not to retry the same thing.
                            else -> Strings.tf("Tor could not connect over %s; try Auto", TorManager.selectedMode(this).label)
                        }
                    )
                }
                stopTorProgressPolling()

                val mode = TorManager.activeMode?.label ?: "Tor"
                activeSocksPort = TorManager.FRONT_SOCKS_PORT
                // dnsOnlyUdpgw: Tor is TCP-only, so TorSocksFront answers DNS and
                // discards every other UDP flow. Feeding those flows to udpgw
                // anyway burned one of its 256 never-expiring conids each, and
                // once the table saturated (a few minutes of QUIC-heavy traffic,
                // e.g. speed tests) DNS replies came back on rebinded conids and
                // were rejected as "wrong remote address" — name resolution died
                // mid-session while the tunnel itself was still healthy.
                // mtu passed explicitly: the TUN was established with torMtu and the engine
                // must agree (the 1500 default would kill large packets once a
                // scan hands the TUN a smaller number than the engine's MSS).
                //
                // forceLegacy: Tor's device routing is pinned to BadVPN whatever the
                // user picked in settings, because it is the only engine with a udpgw
                // path for UDP. On Hev — the default since 3.4.16 — app DNS is answered
                // from Hev's own fake-ip table, an address Tor cannot route back, so the
                // circuit came up, the app said "connected", and no site loaded (3.4.5
                // and 3.5 field report). No fallback by design: if BadVPN cannot start,
                // a Tor session that pretends to work is worse than a clear failure.
                ConnectionLog.record(
                    "Tor: tun2socks engine = BadVPN (Legacy) — pinned for this transport, " +
                        "the TUN engine setting does not apply (udpgw is required by Tor)"
                )
                if (!TunEngineManager.start(this, tun!!, TorManager.FRONT_SOCKS_PORT, mtu = torMtu, dnsOnly = true, forceLegacy = true)) {
                    error("Could not start device routing")
                }

                currentVpnIp = ""
                val via = if (outer != null) "$mode over $outer" else mode
                sendStatus(STATUS_CONNECTED, Strings.tf("Tor connected via %s", via))
                ConnectionLog.record("Tor: connected via $via")
                // The mode is only known now, and it is part of the notification's
                // subtitle ("Tor (Meek)").
                repostNotification()
                startTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                stopTorProgressPolling()
                ConnectionLog.record("Tor start failed: ${e.message}")
                TorManager.stop()
                // The outer leg is the service's to stop; TorManager only owns tor
                // and its PT. Left running it would hold the core and make the next
                // connect fail with "already running".
                if (chained) stopOuterLeg()
                chainMode = false
                failAndStop(e.message ?: "Tor start failed")
            }
        }
    }

    /**
     * Bring up a SHARD session: TUN → tun2socks → [ShardSocksFront] → xray → node.
     *
     * Shaped like [startTorTunnel] rather than the Psiphon path, and for the same
     * reason: [ShardManager.start] blocks until the node is chosen and its listener
     * accepts, so there is no callback to wait on and tun2socks is started right
     * here once it returns true.
     *
     * ## Order, and why it is this order
     *
     *  1. TUN first. Same constraint as every other transport here — a TUN that
     *     appears after the tunnel process starts looks like a network change to it.
     *  2. xray next ([ShardManager.start]), which races the pool and leaves one
     *     node's listener on [ShardManager.SOCKS_PORT].
     *  3. [ShardSocksFront] on 1825, pointed at that listener.
     *  4. tun2socks last, pointed at 1825 — never at xray directly, because
     *     tun2socks sends UDP to a udpgw server and xray does not speak udpgw.
     *
     * ## No dnsOnlyUdpgw
     *
     * The opposite of Tor. [ShardSocksFront] forwards every UDP flow through a real
     * SOCKS5 UDP ASSOCIATE — verified against the live pool, 19 of 28 nodes answered
     * DNS over it — so QUIC, Telegram calls and games work. Setting the flag would
     * throw away the one capability this transport has that Tor does not.
     *
     * ## No chain, no ladder, no region phase
     *
     * SHARD's own pool is its ladder: [ShardManager] races a slice of it on every
     * connect and the watchdog rotates within it. Wrapping it in WARP is not offered
     * — the nodes are reached over TLS on 443 through Cloudflare, which is what the
     * chain exists to achieve for Psiphon.
     */
    /**
     * FOXY — HTTP/2 CONNECT to the Fastly edge with a Firefox-account pass.
     * App-layer tunnel only: no Rust core, no aether env. The existing TunEngine
     * (Hev/Zeptun/Badvpn) bridges the TUN into the local SOCKS listener started
     * by FoxyTunnel, exactly like every other whole-device path. Isolated add.
     */
    private fun startFoxyTunnel() {
        worker.execute {
            try {
                ControlPlane_HookProtect()
                val address = Tun2SocksManager.selectPrivateAddress()
                ConnectionLog.record("Foxy: creating TUN")
                val foxyMtu = MtuAutoScan.tunMtu(
                    this,
                    MtuConfig.Method.FOXY,
                    MtuConfig.get(this, MtuConfig.Method.FOXY),
                )
                currentTunMtu = foxyMtu
ConnectionLog.record("MTU: $foxyMtu for FOXY")
                tun = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(foxyMtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                    // The reference FoxyVPN publishes the synthetic mapdns address
                    // as the interface's ONLY resolver (its establishTun: dnsServer
                    // = HevSocks5TunnelConfig.MAPDNS_ADDRESS). The engine answers
                    // DNS locally from its fake-IP table and hands HOSTNAMES to
                    // the SOCKS CONNECT, so no DNS query ever crosses the tunnel
                    // and no DoH client sits in the data path. address.router
                    // (the old tun2socks pattern) forced every query through
                    // udpgw → UDP-associate → DoH-over-tunnel — a path the
                    // reference does not have and whose failure mode was the
                    // alpha37 log: five DoH endpoints dead, the gate probe
                    // closing, tunnel treated as dead after 18s.
                    .addDnsServer(java.net.InetAddress.getByName(com.msnguard.vpn.foxy.FoxyHevConfig.MAPDNS_ADDRESS))
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)

                sendStatus(STATUS_CONNECTING, Strings.t("Connecting to Foxy…"), 20)
                // The Foxy bring-up is suspending code (OkHttp/netty); the worker
                // is a plain executor thread, so a blocking bridge is safe here.
                kotlinx.coroutines.runBlocking {
                    com.msnguard.vpn.foxy.FoxyTunnel.start(this@MsnGuardVpnService)
                }
                publishProgress(45) // Foxy session is up; routing comes next
                sendStatus(STATUS_CONNECTING, Strings.t("Starting device routing…"), 70)
                // Reference parity: FoxyVPN runs ONE tun2socks engine —
                // hev-socks5-tunnel — with mapdns always on (DNS provider
                // "Default" = mapdnsActive = dohUrl == null, which FoxyTunnel
                // already starts with). BadVPN has no mapdns, so the transport
                // forced onto it kept needing the udpgw-front + DoH contraption
                // the reference does not have at all. The engine preference
                // therefore does not apply to this transport: Hev is fixed for
                // FOXY, and a failed Hev start fails the dial loudly instead of
                // silently falling back to a UDP-less engine.
                //
                // FOXY runs its OWN Hev engine (FoxyHevEngine), not the shared
                // one: its config file, values (the reference's 300 s TCP
                // read-write timeout, 20 s connect timeout, the reference's
                // buffer sizes) and TUN-fd ownership live under
                // filesDir/foxy/ foxy- — the shared engine's YAML, timeouts and
                // fd lifecycle for WARP/MASQUE/Psiphon/Shard/Tor are untouched,
                // and HevNativeLease keeps either side from tearing down the
                // other's native thread.
                ConnectionLog.record(
                    "Foxy: tun2socks engine = Hev (own isolated instance, mapdns " +
                        com.msnguard.vpn.foxy.FoxyHevConfig.MAPDNS_ADDRESS + ") — " +
                        "fixed for this transport, the TUN engine setting does not apply"
                )
                activeSocksPort = com.msnguard.vpn.foxy.FoxyTunnel.SOCKS_PORT
                if (!com.msnguard.vpn.foxy.FoxyHevEngine.start(tun!!, com.msnguard.vpn.foxy.FoxyTunnel.SOCKS_PORT, foxyMtu, this)) {
                    // A fallback to Zeptun/badvpn here would revive either a
                    // 198.18.x resolver the engine cannot answer or the dead
                    // DoH relay — exactly the false connection to avoid.
                    error("Could not start the Hev tun2socks engine")
                }
                publishProgress(90) // tun2socks engine running — verification remains
                currentVpnIp = ""
                sendStatus(STATUS_CONNECTED, Strings.t("Foxy connected"))
                ConnectionLog.record("Foxy: connected — device tunnel up on port 1830")
                repostNotification()
                startFoxyTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                ConnectionLog.record(
                    "Foxy start failed: ${e.message ?: e::class.simpleName ?: "error"}" +
                        " — " + (e.cause?.let { "${it::class.simpleName}: ${it.message}" } ?: "no nested cause"),
                )
                com.msnguard.vpn.foxy.FoxyTunnel.stop()
                // FOXY's own engine may have bound the native Hev thread before
                // the failure — stop it explicitly; the lease guard inside the
                // shared engine's stop means nothing else will do it here.
                com.msnguard.vpn.foxy.FoxyHevEngine.stop()
                tun?.close(); tun = null
                vpnModeActive.set(false)
                failAndStop(e.message ?: "Foxy start failed")
            }
        }
    }

    /**
     * Protect the control/data sockets the Foxy transport opens ourselves
     * (OkHttp + netty) from this VPN's own TUN — the engine-only NativeCore
     * protector the aether uses does not reach these sockets.
     */
    private fun ControlPlane_HookProtect() {
        com.msnguard.vpn.foxy.FoxyControlPlaneHttp.socketProtector = { socket ->
            try { protect(socket) } catch (_: Throwable) { false }
        }
    }

    /** Feeds FoxyTunnel's counters into the traffic notification pipeline. */
    private fun startFoxyTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                if (!com.msnguard.vpn.foxy.FoxyTunnel.isRunning) return@scheduleAtFixedRate
                if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                updateTrafficNotification(
                    com.msnguard.vpn.foxy.FoxyTunnel.txBytes,
                    com.msnguard.vpn.foxy.FoxyTunnel.rxBytes,
                )
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    /**
     * Public Lantern transport, 3.4.0 — the official-app data path.
     * Radiance runs with its real TUN inbound compiled in and OWNS the tunnel:
     * this service establishes the Android VpnService interface with the
     * engine's own address plan, hands the fd to the sidecar over its private
     * Unix socket (SCM_RIGHTS), and the engine's OpenTun — the twin of the
     * official app's gomobile VpnService.establish() — serves it to sing-tun.
     * DNS, routing, fake-IP and the split-tunnel rules all live INSIDE the
     * engine box now, one process, one store: the cross-engine fake-IP
     * mismatches and DNS round trips that the Hev+SOCKS bridge caused are
     * structurally gone. No existing transport is modified — Hev still
     * fronts every other method exactly as before.
     */
    /**
     * Public Lantern transport, 3.4.4 — the reference data path.
     * getlantern/lantern's LanternVpnService does NOT pre-establish a TUN: the
     * engine's openTun(tunOptions) callback builds the VpnService Builder from
     * the ENGINE'S OWN options at tunnel-start time and returns establish().fd.
     * The split-process twin: the sidecar's OpenTun relays an OPEN line over the
     * handoff socket, and this service's [establishLanternTun] — the
     * createVPNBuilder mirror — answers with a freshly established fd via
     * SCM_RIGHTS. No pre-staged fd, no boot race, and the connect worker never
     * silently bails (the 3.4.0–3.4.3 stall: ensureSidecar's armForStart()
     * invalidated the connect attempt; the worker died at the next isCurrent()
     * check and the idle reaper killed the orphaned sidecar 240s later).
     */
    private fun startLanternTunnel() {
        val attempt = LanternEngine.armForStart()
        worker.execute {
            try {
                if (!LanternEngine.isCurrent(attempt)) return@execute
                if (proxyMode) error("Lantern requires whole-device VPN mode")
                sendStatus(STATUS_CONNECTING, Strings.t("Starting Lantern public servers…"), 15)
                ConnectionLog.record("Lantern: step 1/4 — booting the engine")
                // Boot the sidecar WITHOUT re-arming: ensureSidecarForConnect
                // reuses THIS connect attempt (see its comment).
                if (!LanternEngine.ensureSidecarForConnect(this, attempt)) {
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    error("Could not boot the Lantern engine")
                }
                if (!LanternEngine.isCurrent(attempt)) return@execute
                ConnectionLog.record("Lantern: step 2/4 — engine booted")
                // The app-side of the reference openTun: this service waits for
                // the engine's OPEN request and establish()es with the engine's
                // own options. It must be armed BEFORE /connect — ConnectVPN
                // calls OpenTun during the tunnel start.
                if (!LanternEngine.startTunHandoffService(this, ::establishLanternTun)) {
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    error(LanternEngine.errorMessage().ifBlank { "Could not arm the TUN handoff service" })
                }
                if (!LanternEngine.isCurrent(attempt)) return@execute
                ConnectionLog.record("Lantern: step 3/4 — handing off the TUN on the engine's request")
                if (!LanternEngine.connect(this, attempt)) {
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    error(LanternEngine.errorMessage().ifBlank { "Could not connect to public Lantern servers" })
                }
                if (!LanternEngine.isCurrent(attempt)) return@execute
                ConnectionLog.record("Lantern: step 4/4 — engine connected")
                publishProgress(90) // engine tunnel is up — verification remains
                activeSocksPort = LanternEngine.SOCKS_PORT

                synchronized(lanternLifecycleLock) {
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    currentVpnIp = ""
                    TunnelStatus.isProxyMode = false
                    TunnelStatus.isNativeTunMode = false
                    sendStatus(STATUS_CONNECTED, Strings.t("Lantern connected"))
                    ConnectionLog.record("Lantern: connected — device TUN owned by the Radiance engine (official-app data path)")
                    repostNotification()
                    startLanternTrafficPolling()
                    startWatchdog()
                }
            } catch (error: Throwable) {
                // A stale worker belongs to a stopped/replaced attempt. The
                // corresponding stop path owns cleanup; never let this worker
                // close the TUN or sidecar of a newer session.
                val detail = error.message ?: error::class.java.simpleName
                if (!LanternEngine.cancelConnect(attempt)) return@execute
                ConnectionLog.record("Lantern start failed: $detail")
                synchronized(lanternLifecycleLock) {
                    if (!LanternEngine.isStoppingAttempt(attempt)) return@execute
                    runCatching { TunEngineManager.stop(this) }
                    LanternEngine.disconnectAsync(attempt)
                    stopWarpTrafficPolling()
                    // The handoff service's socket dies with the sidecar; the
                    // TUN it established (if any) belongs to this dead session.
                    runCatching { tun?.close() }
                    tun = null
                    vpnModeActive.set(false)
                }
                if (!LanternEngine.isStoppingAttempt(attempt)) return@execute
                if (stopRequested.get() || userInitiatedStop.get()) return@execute
                failAndStop(detail)
            }
        }
    }

    /**
     * The createVPNBuilder mirror (getlantern/lantern's LanternVpnService) —
     * called from the handoff service when the ENGINE requests the TUN, with
     * the engine's own serialized TunOptions: addresses, MTU, DNS and routes
     * all come from the request, exactly like the reference builds from
     * sing-tun's options. MSN app policy (LAN access, Iran bypass, split
     * tunneling) applies on top. The previous interface is dropped first —
     * the reference's stale-descriptor rule — before establish().
     */
    private fun establishLanternTun(request: LanternEngine.TunRequest): ParcelFileDescriptor =
        synchronized(lanternLifecycleLock) {
            val builder = Builder()
                .setSession("MSN-GUARD — Lantern")
                .setMtu(request.mtu)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            for ((address, prefix) in request.inet4) builder.addAddress(address, prefix)
            for ((address, prefix) in request.inet6) builder.addAddress(address, prefix)
            if (request.autoRoute) {
                // The engine's own resolver list when it has one; Radiance
                // ships none (its route rules hijack port 53 inside the box),
                // and 172.19.0.2 keeps the hijack loop closed under MSN's
                // iran-bypass/split rules (outside 198.18.0.0/15 and the TUN
                // subnet, routed into the TUN → protocol:dns hijack).
                val dns = request.dnsServers.ifEmpty { listOf("172.19.0.2") }
                for (server in dns) {
                    builder.addDnsServer(java.net.InetAddress.getByName(server))
                }
                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                    if (request.routes4.isNotEmpty()) {
                        for ((address, prefix) in request.routes4) builder.addRoute(address, prefix)
                    } else if (request.inet4.isNotEmpty()) {
                        builder.addRoute("0.0.0.0", 0)
                    }
                    if (request.routes6.isNotEmpty()) {
                        for ((address, prefix) in request.routes6) builder.addRoute(address, prefix)
                    } else if (request.inet6.isNotEmpty()) {
                        builder.addRoute("::", 0)
                    }
                    for ((address, prefix) in request.excludes4) {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix))
                    }
                    for ((address, prefix) in request.excludes6) {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix))
                    }
                } else {
                    if (request.routeRanges4.isNotEmpty()) {
                        for ((address, prefix) in request.routeRanges4) builder.addRoute(address, prefix)
                    } else if (request.inet4.isNotEmpty()) {
                        builder.addRoute("0.0.0.0", 0)
                    }
                    if (request.routeRanges6.isNotEmpty()) {
                        for ((address, prefix) in request.routeRanges6) builder.addRoute(address, prefix)
                    } else if (request.inet6.isNotEmpty()) {
                        builder.addRoute("::", 0)
                    }
                }
            }
            val v4 = request.inet4.firstOrNull()
                ?: error("the engine requested no IPv4 TUN address")
            val plan = Tun2SocksManager.PrivateAddress(
                ipAddress = v4.first,
                subnet = prefixToSubnet(v4.first, v4.second),
                prefixLength = v4.second,
                router = prefixToGateway(v4.first, v4.second),
            )
            TunEngineManager.syncPrivateAddress(plan)
            builder.applyLanAccess(tun = plan).applyIranBypass().applySplitTunneling()
            // Reference openTun rule: explicitly drop the previous fd first —
            // a stale descriptor surviving restarts/upgrades wedges the tunnel.
            runCatching { tun?.close() }
            val pfd = builder.establish()
                ?: error("Android could not establish the VPN interface (revoked?)")
            tun = pfd
            currentTunMtu = request.mtu
            vpnModeActive.set(true)
            ConnectionLog.record(
                "Lantern: TUN established from the engine's plan (fd=${pfd.fd}, mtu=${request.mtu})"
            )
            pfd
        }

    /** "10.10.1.1/30" → "10.10.1.0" (the network of the engine's TUN prefix). */
    private fun prefixToSubnet(address: String, prefix: Int): String {
        val octets = java.net.InetAddress.getByName(address).address
        var host = 0
        for (octet in octets) host = (host shl 8) or (octet.toInt() and 0xFF)
        val net = if (prefix == 0) 0 else host and (-1 shl (32 - prefix))
        return listOf(
            (net ushr 24) and 0xFF,
            (net ushr 16) and 0xFF,
            (net ushr 8) and 0xFF,
            net and 0xFF,
        ).joinToString(".")
    }

    /** "10.10.1.1/30" → "10.10.1.2" (the first host of the engine's TUN subnet). */
    private fun prefixToGateway(address: String, prefix: Int): String {
        val subnet = prefixToSubnet(address, prefix)
        val octets = java.net.InetAddress.getByName(subnet).address.map { it.toInt() and 0xFF }
        val last = if (prefix >= 31) octets[3] else (octets[3] + 1).coerceAtMost(254)
        return "${octets[0]}.${octets[1]}.${octets[2]}.$last"
    }

    private fun startLanternTrafficPolling() {
        torTrafficTask?.cancel(false)
        // The generic s0 front path arms the WARP poller at session start
        // (3.3.5), and a Lantern session runs through that path too. Its
        // zero-snapshots are neutralized by the LanternEngine guard in the
        // poller; cancel it here as well so a Lantern session does not keep a
        // 1 Hz timer alive that can never produce a sample.
        stopWarpTrafficPolling()
        // 3.3.1 diagnostic (the warp-stats pattern, 2.3.15): the 3.3.0 field
        // report — Lantern carries traffic, Down/Up show, Speed pinned at 0 —
        // cannot be reproduced from source (every link reads correct), so the
        // poll now records what it actually saw once a minute: the raw counter
        // values plus how many of the last 60 ticks produced no sample. A
        // frozen tx with live traffic, a mostly-skipped poller, or a growing
        // tx with a zero speed each name a different culprit.
        lanternStatsTick = 0
        lanternStatsSamples = 0
        lanternStatsSkipped = 0
        torTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                // 3.4.30 BATTERY (audit): the screen check is FIRST. The old
                // order called LanternEngine.isRunning — a 350ms /status
                // control round-trip — on every tick even with the screen
                // off, waking the sidecar 720 times an hour to decide to do
                // nothing. shouldSampleTraffic() is two boolean reads; with
                // the screen dark 14 of 15 ticks now never touch the engine.
                if (!shouldSampleTraffic()) {
                    lanternStatsSkipped++
                    return@scheduleAtFixedRate
                }
                if (!LanternEngine.isRunning) {
                    lanternStatsSkipped++
                    return@scheduleAtFixedRate
                }
                // A failed counter read is SKIPPED, never fed in as zero — see
                // trafficCountersOrNull. Feeding zeros rebased the baseline and
                // flashed "0 B/s" while the tunnel was busy (v3.2.29 report).
                val counters = LanternEngine.trafficCountersOrNull() ?: run {
                    lanternStatsSkipped++
                    return@scheduleAtFixedRate
                }
                lanternStatsSamples++
                if (lanternStatsSamples == 1L) {
                    ConnectionLog.record(
                        "lantern traffic first sample: tx=" + counters.first + " rx=" + counters.second
                    )
                }
                updateTrafficNotification(counters.first, counters.second)
                lanternStatsTick++
                if (lanternStatsTick >= 12) {
                    lanternStatsTick = 0
                    ConnectionLog.record(
                        "lantern stats: tx=" + counters.first + " rx=" + counters.second +
                            " (samples=" + lanternStatsSamples + " skipped=" + lanternStatsSkipped +
                            " in the last minute)"
                    )
                    lanternStatsSamples = 0
                    lanternStatsSkipped = 0
                }
            } catch (_: Exception) {
                lanternStatsSkipped++
            }
        }, 1L, 5L, TimeUnit.SECONDS)
    }

    /** The V2Ray-family tunnel the DNS page's V2 card dials.
     *
     *  Same data path as SHARD's pinned start, and for the same reason: xray
     *  serves one local SOCKS listener, ShardSocksFront sits on it as the UDP
     *  front-end, and TunEngineManager drives the device TUN into the front-end.
     *  Difference from the pool: the config is ONE saved link, so there is no
     *  subscription refresh, no race and no rotation — the node is parsed from
     *  [V2Configs] and [ShardManager.startPinned] launches it by its exact
     *  profile, so every parameter the link carried (dialMode, tut, finalMask,
     *  curvePreferences, …) reaches the outbound verbatim.
     *
     *  The link is never taken from the UI: the service reads it from the same
     *  store the editor wrote, by the id the activity persisted. The session
     *  key travels in [EXTRA_SAVED_V2_SESSION] and is kept in [savedV2Session],
     *  apart from the settings-link session so neither owner can adopt the other.
     */
    private fun startV2Tunnel() {
        worker.execute {
            try {
                // 3.5.50 item 16: the reconnect target is the link pinned when this
                // session started — an edit to that card or a later selection must
                // not move it. A fresh session pins id + link (V2Session.key).
                val selectedId = profiled().getString(V2Configs.SELECTED_KEY, "") ?: ""
                val pinned = pinnedV2Id?.takeIf { it.isNotBlank() }
                val selectedEntry = if (pinned == null) V2Configs.byId(this, selectedId) else null
                // 3.5.51 piece-two fix item 2: the pinned link is the target on
                // every later start of this session — the user's Reconnect from
                // the notification comes back through startTunnel(config) to
                // here and reads the same pin — and a refusal keeps the pin.
                val link = V2Session.reconnectLink(pinned, selectedEntry?.link)
                    ?: run {
                        // 3.5.51 item 1: a failed start does not erase the pin.
                        error(Strings.t("Select a V2Ray config first"))
                    }
                val cardId = pinned?.substringBefore(':')?.takeIf { it.isNotBlank() }
                    ?: selectedEntry?.id
                val cardLabel = (cardId?.let { V2Configs.byId(this, it)?.label } ?: selectedEntry?.label).orEmpty()
                val profile = V2Configs.parseLine(link)
                    ?: error(Strings.t("This settings link could not be read"))
                // The builder is the authority on what the pinned core can carry;
                // its refusal names the parameter, so the screen never shows a
                // connect that was doomed at parse time.
                V2Configs.refusal(profile)?.let { why ->
                    // 3.5.51 piece-two fix 2, item 3: the one decision on the pin
                    // after a refusal (V2Session.pinAfterRefusal keeps it); the
                    // start ends here with no retry of its own (the catch below
                    // fails with allowAutoReconnect = false).
                    // 3.5.59 item 3: the refusal is named too, so the notification
                    // keeps a Back action instead of dead-ending on Reconnect.
                    pinnedV2Id = V2Session.pinAfterRefusal(pinnedV2Id, why)
                    v2RefusalReason = why
                    error(why)
                }
                pinnedV2Id = V2Session.key(cardId.orEmpty(), link)
                ConnectionLog.record(
                    "V2: ${profile.remarks.ifBlank { cardLabel }} · " +
                        "${V2Configs.typeLabel(profile.configType)} · ${profile.server}:${profile.serverPort} · " +
                        "network=${profile.network ?: "tcp"} · security=${profile.security ?: "none"} · " +
                        "dialMode=${profile.dialMode ?: "default"}"
                )
                // 3.5.43: the builder's notes — allowInsecure, alterId, quic
                // security/key, browserDialer, packetEncoding — were never
                // logged on this path. They are now, and the node carries them
                // so startPinned records them too.
                val v2Notes = com.msnguard.vpn.shard.ShardOutboundBuilder.notes(profile)
                v2Notes.forEach { ConnectionLog.record("V2 note: $it") }

                val address = Tun2SocksManager.selectPrivateAddress()
                ConnectionLog.record("V2: creating TUN before xray starts")
                val v2Mtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.SHARD, Tun2SocksManager.VPN_INTERFACE_MTU)
                currentTunMtu = v2Mtu
                ConnectionLog.record("MTU: $v2Mtu for V2")
                tun = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(v2Mtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                    // Same single resolver as SHARD: every DNS query must go
                    // through the node, never out over the carrier in the clear.
                    .addDnsServer(address.router)
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)

                sendStatus(STATUS_CONNECTING, Strings.t("Starting device routing…"), 30)
                val node = profile.toShardNode().copy(
                    label = profile.remarks.ifBlank { cardLabel },
                    unsupported = v2Notes,
                )
                if (!ShardManager.startPinned(
                        this,
                        node,
                        verboseShardLog(),
                        onDetail = { text -> sendStatus(STATUS_CONNECTING, text, connectProgress) },
                    )
                ) {
                    error(ShardManager.lastError.ifBlank { "xray could not be started" })
                }

                sendStatus(STATUS_CONNECTING, Strings.t("Starting device routing…"), 70)
                if (!ShardSocksFront.start(ShardManager.liveSocksPort, shardSession = true)) {
                    error("Could not start the UDP front-end")
                }
                activeSocksPort = ShardSocksFront.LISTEN_PORT
                if (!TunEngineManager.start(this, tun!!, ShardSocksFront.LISTEN_PORT, mtu = v2Mtu, shard = true)) {
                    error("Could not start device routing")
                }
                publishProgress(90)

                currentVpnIp = ""
                val shown = profile.remarks.ifBlank { cardLabel }
                sendStatus(STATUS_CONNECTED, Strings.tf("V2 connected via %s", shown))
                ConnectionLog.record("V2: connected via $shown")
                repostNotification()
                startShardTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                ConnectionLog.record("V2 start failed: ${e.message}")
                ShardSocksFront.stop()
                ShardManager.stop()
                failAndStop(e.message ?: "V2 start failed", allowAutoReconnect = false)
            }
        }
    }

    private fun startShardTunnel() {
        worker.execute {
            try {
                val address = Tun2SocksManager.selectPrivateAddress()
                ConnectionLog.record("SHARD: creating TUN before xray starts")
                val shardMtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.SHARD, Tun2SocksManager.VPN_INTERFACE_MTU)
                currentTunMtu = shardMtu
                ConnectionLog.record("MTU: $shardMtu for SHARD")
                tun = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(shardMtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                    // lwIP's resolver is the only one listed, exactly as on the Tor
                    // path and for the same reason: every DNS query must go through
                    // the node. Adding 1.1.1.1 here would send app DNS out over the
                    // carrier link in the clear, which on this transport is both a
                    // leak and a censorship hole — the resolver Iranian carriers
                    // poison is the one we would be handing queries to.
                    //
                    // Unlike Psiphon there is no bootstrap deadlock to break: xray
                    // dials its node by hostname over the carrier link (our own UID
                    // is off the TUN), so nothing in the connect path needs the
                    // TUN's resolver before the tunnel exists.
                    .addDnsServer(address.router)
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                        .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)

                sendStatus(STATUS_CONNECTING, Strings.t("Finding a fast node…"), 10)
                ConnectionLog.record("SHARD: TUN ready — racing the pool")

                if (!ShardManager.start(
                        this,
                        verboseShardLog(),
                        onProgress = { pct, _ -> publishProgress(pct.coerceIn(10, 70)) },
                        onDetail = { text -> sendStatus(STATUS_CONNECTING, text, connectProgress) },
                    )
                ) {
                    error(
                        ShardManager.lastError.ifBlank { "No public node could be reached" }
                    )
                }
                // The pool is about to be raced again on the next connect, and the
                // lists that decide it age faster than releases do. Asked for here
                // rather than only in the Activity, because the tile and Always-on
                // VPN both start a session without one ever being on screen — the
                // exact installs a dead edge would strand. Fire-and-forget: it costs
                // nothing when nothing changed and never blocks the connect.
                RemotePolicy.refreshIfDue(this)
                // The fragment profiles age on the same clock — a Smart Split
                // connect from the tile deserves a current ladder, too.
                SmartSplitSub.refreshIfDue(this)

                sendStatus(STATUS_CONNECTING, Strings.t("Starting device routing…"), 70)
                // The front end is pointed at the tunnel xray left serving:
                // 1824. ShardManager exposes one accessor so this call site
                // never hardcodes the port.
                if (!ShardSocksFront.start(ShardManager.liveSocksPort, shardSession = true)) {
                    error("Could not start the UDP front-end")
                }
                activeSocksPort = ShardSocksFront.LISTEN_PORT
                if (!TunEngineManager.start(this, tun!!, ShardSocksFront.LISTEN_PORT, mtu = shardMtu, shard = true)) {
                    error("Could not start device routing")
                }
                publishProgress(90) // front + tun2socks running — verification remains

                currentVpnIp = ""
                val node = ShardManager.activeNode?.displayName ?: "a public node"
                sendStatus(STATUS_CONNECTED, Strings.tf("SHARD connected via %s", node))
                ConnectionLog.record("SHARD: connected via $node")
                repostNotification()
                startShardTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                val terminal = ShardManager.lastFailureTerminal
                ConnectionLog.record(
                    "SHARD start failed: ${e.message}" + if (terminal) " (terminal: no automatic retry)" else ""
                )
                ShardSocksFront.stop()
                ShardManager.stop()
                failAndStop(e.message ?: "SHARD start failed", allowAutoReconnect = !terminal)
            }
        }
    }

    /** Whether the user asked for a verbose log; xray's level follows it. */
    private fun verboseShardLog(): Boolean =
        profiled()
            .getString("log_level", "info")
            .let { it == "debug" || it == "trace" }

    /**
     * MASTERDNS (3.4.31) — the DNS-tunnel transport.
     *
     * Data path (the Foxy shape, deliberately — the proven TCP-only pattern):
     *   VpnService TUN → Hev (mapdns on: DNS answered from the fake-IP table,
     *   hostnames handed to SOCKS CONNECT) → the Go engine's SOCKS5 listener
     *   127.0.0.1:10886 → DNS TXT tunnel to the user's server.
     *
     * The engine is a child process (libstormdns.so); its resolver sockets
     * leave over the carrier because [applySplitTunneling] keeps our whole
     * package off the TUN — the same mechanism every tun2socks transport here
     * relies on, no protect socket needed.
     *
     * Connect order: TUN established FIRST (so Android's routes exist before
     * the engine's sockets open), then the engine boots and must print its
     * session-ready line AND accept a SOCKS dial before we hand the TUN to Hev.
     * A config id is persisted at connect start so a service restart knows
     * which config the running session belongs to.
     */
    private fun startMasterDnsTunnel() {
        worker.execute {
            try {
                val configId = profiled().getString(MASTERDNS_ACTIVE_CONFIG, "") ?: ""
                val config = MasterDnsConfigs.byId(this, configId)
                if (config == null) {
                    error(Strings.t("No MasterDNS config selected — add one on the DNS page"))
                }
                // 3.4.51: the lock's two gates are re-checked HERE, not only at
                // import — a profile can sit in the list for weeks, and an
                // expired or foreign-bound one must not start a tunnel. A locked
                // profile otherwise connects exactly like an unlocked one: its
                // full data is in the model, only the UI hides it.
                SlipNetLock.refusal(this, config)?.let { error(it) }
                // 3.4.51: a SlipNet profile carries its PUBLIC key inside the
                // profile and has no SecureStore secret, so the key check only
                // applies to the MasterDNS engines.
                val slipnet = MasterDnsConfigs.isSlipNet(config.engine)
                val key = if (slipnet) "" else MasterDnsConfigs.getKey(this, config.id)
                if (!slipnet && key.isBlank()) {
                    error(Strings.t("This MasterDNS config has no encryption key — edit it on the DNS page"))
                }

                // 3.4.59: PROXY MODE — the engine's own SOCKS5 listener IS the
                // product. No Builder, no TUN, no tun2socks, nothing routed
                // device-wide: the same shape the Psiphon and WARP proxy paths
                // already use, and the same port the user configured. SlipNet
                // reaches its SOCKS face through the bridge port.
                if (proxyMode) {
                    startMasterDnsProxy(config, slipnet, key)
                    return@execute
                }

                // 3.4.75: two different interfaces, on purpose.
                //
                // SlipNet is NOT part of this alignment and nothing about it
                // changes: its own private address, picked the way it always was,
                // its profile's MTU, and Hev with mapdns 198.18.0.2. Its engine
                // (10885) and bridge (10886) keep their ports.
                //
                // Only the MasterDNS family — StormDNS, CottenDNS, MasterDNS —
                // moves to tun2proxy, and only there is the interface fixed the
                // way WhiteDNS fixes it: 172.19.0.1/30 with 172.19.0.2 as the
                // virtual DNS, a 1500 MTU, and the IPv6 face tun2proxy's Android
                // integration expects.
                val address = if (slipnet) {
                    Tun2SocksManager.selectPrivateAddress()
                } else {
                    Tun2SocksManager.PrivateAddress(
                        ipAddress = Tun2ProxyEngine.TUN_ADDRESS,
                        subnet = Tun2ProxyEngine.TUN_SUBNET,
                        prefixLength = Tun2ProxyEngine.TUN_PREFIX,
                        router = Tun2ProxyEngine.VIRTUAL_DNS,
                    )
                }
                ConnectionLog.record("MasterDNS: creating TUN before the engine starts")
                val mtu = if (slipnet) {
                    // A SlipNet profile declares its own interface MTU; the
                    // scan measures the carrier, not the tunnel's own sizing.
                    config.slipnet.normalized().tunMtu
                } else {
                    // 3.4.89: the connect-time scan is back on this path, the
                    // way every other transport sizes its TUN. 3.4.75 pinned
                    // this at 1500; the VPN-mode field log (06:17:26) then read
                    // "MTU: 1500 for StormDNS" while the engine's own MTU test
                    // settled on upload 125 / download 320 for the DNS path it
                    // carries — the interface was sized for a wire the tunnel
                    // never has. The scan measures the carrier, so it also
                    // picks up a carrier that cannot even take 1460, and a scan
                    // that lands nothing falls back to the stored/default
                    // MasterDNS value exactly like the other methods do.
                    MtuAutoScan.tunMtu(
                        this,
                        MtuConfig.Method.MASTERDNS,
                        MtuConfig.get(this, MtuConfig.Method.MASTERDNS),
                    )
                }
                currentTunMtu = mtu
                ConnectionLog.record("MTU: $mtu for ${MasterDnsConfigs.engineLabel(config)}")
                val builder = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(mtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                if (slipnet) {
                    builder.addDnsServer(java.net.InetAddress.getByName(HevEngine.MAP_DNS_ADDRESS))
                } else {
                    // The virtual DNS is the ONLY resolver — the mapdns contract,
                    // kept: tun2proxy answers every UDP/53 query itself from its
                    // 198.18.0.0/15 pool and carries the NAME to the engine, which
                    // resolves it on the far side. No public resolver may leak app
                    // DNS out of the tunnel. The /32 is explicit so the query has a
                    // route of its own; 0.0.0.0/0 would cover it, but a rule named
                    // for the DNS address is what a field log can be read against.
                    builder
                        .addRoute(Tun2ProxyEngine.VIRTUAL_DNS, Tun2ProxyEngine.DNS_ROUTE_PREFIX)
                        .addDnsServer(java.net.InetAddress.getByName(Tun2ProxyEngine.VIRTUAL_DNS))
                        // 3.4.75 (work 3): IPv6 enabled, as WhiteDNS has it.
                        .addAddress(Tun2ProxyEngine.IPV6_ADDRESS, Tun2ProxyEngine.IPV6_PREFIX)
                        .addRoute("::", 0)
                }
                tun = builder
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)

                sendStatus(STATUS_CONNECTING, Strings.tf("Starting the %s engine…", MasterDnsConfigs.engineLabel(config)), 20)
                if (slipnet) {
                    if (!SlipNetEngine.start(this, config)) {
                        error(SlipNetEngine.lastError().ifBlank { "SlipNet engine failed to start" })
                    }
                    // 3.4.72: the scan's numbers beside the connect — started
                    // only after the engine is up, so it can never delay it.
                    DnsDisplayScan.start(this, config)
                } else {
                    MasterDnsEngine.start(this, config, key)
                }
                publishProgress(60) // engine session ready

                sendStatus(STATUS_CONNECTING, Strings.t("Starting device routing…"), 70)
                // SlipNet's engines are bridged to a local SOCKS5 front at
                // BRIDGE_PORT; the MasterDNS engines listen on their own PORT.
                val dnsSocksPort = if (slipnet) SlipNetEngine.BRIDGE_PORT else MasterDnsEngine.PORT
                activeSocksPort = dnsSocksPort
                if (slipnet) {
                    // Hev stays for SlipNet alone: mapdns answers app DNS and that
                    // bridge is TCP-only CONNECT, which is all Hev needs.
                    ConnectionLog.record(
                        "SlipNet: tun2socks engine = Hev (mapdns ${HevEngine.MAP_DNS_ADDRESS}) — " +
                            "fixed for this transport, the TUN engine setting does not apply"
                    )
                    if (!TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)) {
                        error("Could not start the Hev tun2socks engine")
                    }
                } else {
                    // 3.4.75 (work 3): tun2proxy replaces Hev on this path. Its
                    // virtual DNS is what answers app queries, so mapdns is no
                    // longer part of this transport at all.
                    ConnectionLog.record(
                        "MasterDNS: tun engine = tun2proxy $mtu MTU " +
                            "(virtual DNS ${Tun2ProxyEngine.VIRTUAL_DNS}, pool ${Tun2ProxyEngine.VIRTUAL_DNS_POOL})"
                    )
                    // 3.4.89: the same number the interface was built with, so
                    // the userspace stack cannot emit a segment the device has
                    // to drop.
                    if (!Tun2ProxyEngine.start(tun!!, dnsSocksPort, mtu)) {
                        error("Could not start the tun2proxy engine: ${Tun2ProxyEngine.lastError()}")
                    }
                    // 3.4.79: a started thread is not a started loop. The native
                    // argv is parsed by clap inside the library, and a rejection
                    // there returned before the loop ever ran while 3.4.78 still
                    // went on to publish CONNECTED. Wait for the loop to be
                    // inside run for 100 ms straight — WhiteDNS's rule — and if
                    // it never gets there, break the start instead of lying.
                    if (!Tun2ProxyEngine.awaitEntered()) {
                        error("tun2proxy exited before VPN routing became ready")
                    }
                    dnsTunnelIsTun2Proxy = true
                }
                publishProgress(90) // engine + tun engine running — verification remains

                // 3.4.77: the Connected signal, restored. 3.4.75 replaced Hev with
                // tun2proxy here and dropped these six lines with it, so the
                // engine came up, the port opened, and the UI still sat on
                // CONNECTING forever: nothing had told it the tunnel was real.
                // Same order and same text as 3.4.74 — the app's verification
                // starts from this signal, not from the progress bar.
                currentVpnIp = ""
                sendStatus(STATUS_CONNECTED, Strings.tf("MasterDNS connected via %s", config.domain))
                ConnectionLog.record(
                    "MasterDNS: connected — ${MasterDnsConfigs.engineLabel(config)} up on port $dnsSocksPort"
                )
                repostNotification()
                startMasterDnsTrafficPolling()
                startWatchdog()
                // 3.4.80: the app-side keepalive, back on this path. 3.4.74 had
                // it exactly here; 3.4.75's rebuild of the DNS path kept only the
                // proxy-mode call, and WhiteDNS runs it in its VPN service too
                // (behind trafficWarmupEnabled, which is on for this config).
                // The probe itself is unchanged; stop() already runs on teardown.
                DnsKeepalive.start(dnsSocksPort)
            } catch (e: Exception) {
                // 3.4.36 (field log 11): the second connect failed and its
                // engine output had already scrolled out of the exported
                // log's window — the failure was undiagnosable from the
                // device. Snapshot the engine's OWN last lines into
                // ConnectionLog before teardown so the next field report
                // names the real refusal instead of an empty tail.
                ConnectionLog.record("MasterDNS start failed: ${e.message}")
                MasterDnsEngine.lastEngineLines().forEach {
                    ConnectionLog.record("MasterDNS: $it")
                }
                // The proxy path may have published its front before the failure;
                // a front left behind holds the user's port and every reconnect
                // then fails to bind. Idempotent, so harmless on the VPN path.
                ShardSocksFront.stop()
                MasterDnsHttpBridge.stop()
                dnsTunnelIsTun2Proxy = false
                Tun2ProxyEngine.stop()
                MasterDnsEngine.stop()
                SlipNetEngine.stop()
                DnsDisplayScan.cancel()
                // 3.4.74: nothing may keep probing a session that never came up.
                DnsKeepalive.stop()
                // 3.4.83: a connect the user (or the system) cut short is not a
                // failure to paint. Teardown already sent its own status, and the
                // cancel now reaches this catch the moment the wait lets go.
                if (stopRequested.get() || userInitiatedStop.get()) return@execute
                failAndStop(e.message ?: "MasterDNS start failed")
            }
        }
    }

    /**
     * 3.4.75 (work 8): the DNS transports in PROXY MODE, with no front.
     *
     * Nothing here touches the device: no [Builder], no TUN, no tun2proxy. The
     * engine's OWN SOCKS5 listener binds the user's chosen host and port, so
     * what a client reaches is the engine itself rather than a forwarder in
     * front of it. That is WhiteDNS's shape, and it is what lets the engine's
     * UDP ASSOCIATE (DNS only) work: a republishing front answered the UDP
     * request itself and could not carry it through.
     *
     * An HTTP bridge rides on 10887 for clients that only speak HTTP proxies —
     * Windows takes one system-wide while SOCKS has to be configured per
     * application. It dials the same engine listener, so the byte path is the
     * same one.
     *
     * SlipNet is the exception and keeps [ShardSocksFront]: its engine's
     * listener is not SOCKS (the local bridge is what turns daggo into SOCKS5),
     * so without the front there would be nothing to publish on the user's port.
     */
    private fun startMasterDnsProxy(config: MasterDnsConfigs.Config, slipnet: Boolean, key: String) {
        val host = CoreConfig.proxyBindHost(this)
        val port = CoreConfig.proxyListenPort(this)
        TunnelStatus.isProxyMode = true
        TunnelStatus.isNativeTunMode = false
        // Never a VPN session: a stale true here would arm the kill switch over a
        // device that never had a TUN, and the notification would claim routing.
        vpnModeActive.set(false)
        ConnectionLog.record(
            if (slipnet) {
                "MasterDNS proxy: ${MasterDnsConfigs.engineLabel(config)} — publishing SOCKS on " +
                    "$host:$port from the SlipNet bridge on 127.0.0.1:${SlipNetEngine.BRIDGE_PORT}"
            } else {
                "MasterDNS proxy: ${MasterDnsConfigs.engineLabel(config)} — the engine's own SOCKS5 " +
                    "listener binds $host:$port (no front)"
            }
        )

        sendStatus(
            STATUS_CONNECTING,
            Strings.tf("Starting the %s engine…", MasterDnsConfigs.engineLabel(config)),
            20
        )
        if (slipnet) {
            if (!SlipNetEngine.start(this, config)) {
                error(SlipNetEngine.lastError().ifBlank { "SlipNet engine failed to start" })
            }
            // 3.4.72: the scan's numbers beside the connect — started only
            // after the engine is up, so it can never delay it.
            DnsDisplayScan.start(this, config)
        } else {
            // 3.4.75 (work 8): the engine binds the USER's port. There is no
            // second listener, so there is no front to remove and nothing that
            // can silently answer for the engine.
            MasterDnsEngine.start(this, config, key, listenHost = host, listenPort = port)
        }
        publishProgress(50)

        // The listener this mode publishes. For the MasterDNS engines that is
        // the engine's own port — it binds the user's port directly (3.4.75,
        // work 8) — and SlipNet is still republished from its bridge. One
        // source of truth for both, so the two can never drift apart.
        val upstream = DnsProxyPlan.upstreamPort(slipnet)
        if (slipnet && !ShardSocksFront.start(upstream, host, port)) {
            error("Could not publish the SOCKS proxy on $host:$port")
        }
        // Both the outbound-IP check and the watchdog read this: the published
        // port is the session's SOCKS face in proxy mode.
        activeSocksPort = port
        socksListenerPortForWatchdog = port
        publishProgress(70)

        // Reuses an existing string on purpose: this release adds no keys, so
        // the four-language tables and their count pins stay untouched.
        sendStatus(STATUS_CONNECTING, Strings.t("Verifying…"), 80)
        // 3.4.75 (work 8): readiness is one TCP accept, 300 ms — not a full
        // SOCKS5 greeting. The engine opened this listener only after its own
        // session came up, so an accept proves as much as a handshake did, and
        // the client's first bytes remain the real test once it connects.
        if (!awaitTcpListener(host, port)) {
            error("The SOCKS proxy on $host:$port did not accept a connection")
        }
        // 3.4.87: an accepted port is not a working session. The engine binds
        // this listener while its resolver scan is still at zero healthy
        // entries — the 3.4.86 field shot reads "Connected · Scanning resolvers
        // 177 / 7629 · 0 healthy" — so the old comment's premise ("the engine
        // opened this listener only after its own session came up") does not
        // hold in proxy mode. A SOCKS port that accepts with nothing behind it
        // is exactly a connect that cannot carry a packet.
        //
        // So proxy mode now waits for the same condition that gates a VPN-mode
        // session: the engine's early-start target. No deadline is invented —
        // 3.4.83 removed the last one — the wait ends when the scan reaches the
        // target, when it finishes (one healthy is enough; zero is a failure),
        // when the engine dies, or when the user cancels.
        if (!slipnet) awaitDnsEarlyStart(config.healthyResolvers)
        if (!slipnet && !MasterDnsHttpBridge.start(host, port)) {
            // Part of this mode's promise: a client that was told 10887 exists
            // must find it. A port that cannot be bound fails the connect.
            error("Could not open the HTTP proxy on $host:${MasterDnsHttpBridge.PORT}")
        }

        currentVpnIp = ""
        connected.set(true)
        // 3.4.75 (work 4): a session that came up resets the restart backoff to
        // its floor — the doubling only ever measures consecutive failures.
        dnsRestartDelayMs = 0L
        sendStatus(STATUS_CONNECTED, Strings.tf("MasterDNS connected via %s", config.domain))
        ConnectionLog.record(
            "MasterDNS proxy: connected — SOCKS on $host:$port" +
                if (slipnet) " (via the SlipNet bridge)" else " (the engine's own listener)"
        )
        repostNotification()
        startMasterDnsTrafficPolling()
        startWatchdog()
        // 3.4.74: WhiteDNS's app-side keepalive, against the published listener.
        // After Connected, never delaying it, and a failed probe is only a log.
        DnsKeepalive.start(port)
    }

    /**
     * 3.4.75 (work 8): proves the published port is listening, and nothing more.
     *
     * This used to send a SOCKS5 greeting and require a SOCKS5 answer, on the
     * theory that a front could accept and then stall. With no front, the
     * listener IS the engine's own — and the engine opened it only after its
     * MTU tests, its session handshake and its bind all succeeded, so an accept
     * is already the strong signal. A full greeting adds a round-trip on a
     * transport where every round-trip is the expensive part, and it is what
     * made a working session wait.
     *
     * 300 ms per attempt, retried within [DNS_PROXY_READY_BUDGET_MS].
     */
    private fun awaitTcpListener(host: String, port: Int): Boolean {
        val probeHost = if (host == "0.0.0.0" || host == "::" || host.isBlank()) "127.0.0.1" else host
        val deadline = SystemClock.elapsedRealtime() + DNS_PROXY_READY_BUDGET_MS
        while (SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested.get() || userInitiatedStop.get()) return false
            val accepted = runCatching {
                java.net.Socket().use { probe ->
                    probe.connect(java.net.InetSocketAddress(probeHost, port), TCP_READY_PROBE_MS)
                }
            }.isSuccess
            if (accepted) return true
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                return false
            }
        }
        ConnectionLog.record("MasterDNS proxy: nothing accepted on $host:$port within ${DNS_PROXY_READY_BUDGET_MS}ms")
        return false
    }

    /**
     * 3.4.87: the fewest healthy resolvers the engine calls a session — now
     * [wanted], the user's own "Healthy resolvers before connect".
     *
     * 3.4.90 replaced the fixed 8 with that setting (8, 32 or 40, default 8),
     * which the same config renders into the engine as MTU_EARLY_START_TARGET.
     * 8 was never a free choice: it is `max(uploadSetup, downloadSetup)` of the
     * shipped session rules and the same number as `poolActiveFloor` in
     * `internal/client/mtu_pool.go`, so the default keeps the old behaviour
     * exactly. A short roster cannot reach the asked-for number, so the target
     * is capped at the roster's own size: a two-resolver list targets 2, a
     * one-resolver list targets 1. A roster that has not reported a size yet
     * has no target (0), and 0 never satisfies the gate.
     */
    private fun dnsEarlyStartTarget(total: Int, wanted: Int): Int =
        if (total <= 0) 0 else minOf(wanted, total)

    /**
     * 3.4.88: the list size the early-start target is capped by.
     *
     * The engine's own scan line carries the roster it is working through
     * (`Accepted (16/7629)`), so that is the number whenever it exists. A
     * session that booted from the resolver cache already holds a live pool
     * before the scan has printed a single count — there the pool's own size is
     * the only roster the app knows, and it caps the target the same way, so a
     * two-resolver cache targets two instead of eight.
     */
    private fun dnsRosterSize(state: DnsScanProgress.State?, pool: MasterDnsStats.Resolvers?): Int {
        if (state != null && state.total > 0) return state.total
        if (pool == null) return 0
        return pool.active + pool.standby + pool.valid
    }

    /**
     * 3.4.87: blocks the proxy connect until the engine has resolvers behind its
     * listener, so "Connected" means traffic can move.
     *
     * The three ways out, all of them natural ends — there is no deadline here
     * on purpose (3.4.83 removed the last one, and a timer here would turn a
     * slow scan into a false failure):
     *
     *   * the engine's live pool reached the user's target
     *     ([dnsEarlyStartTarget]) valid entries, or
     *     the running scan reached that many healthy → connect. 3.4.88: the
     *     pool comes first, because a cache boot already holds one while the
     *     background scan is still at zero;
     *   * the scan finished (`done >= total`) with at least one valid resolver
     *     in the pool or one healthy in the scan → connect, because the target
     *     is a goal and the floor is one;
     *   * the scan finished with an empty pool and zero healthy → `error()`,
     *     which the caller turns into STATUS_FAILED. Reporting Connected on an
     *     empty pool is the exact lie 3.4.87 removed.
     *
     * It also leaves quietly when the user cancels or the engine dies; the
     * caller's teardown handles both.
     */
    private fun awaitDnsEarlyStart(wanted: Int) {
        var lastLine: String? = null
        while (true) {
            if (stopRequested.get() || userInitiatedStop.get()) return
            if (!MasterDnsEngine.isRunning) {
                error("The DNS engine stopped before a healthy resolver was found")
            }
            // 3.4.88: the gate counts the engine's LIVE POOL, never the healthy
            // entries of whichever scan happens to be running.
            //
            // The 3.4.87 field log (SOCKS Proxy) is the reason: the session was
            // ready on a cache boot with `WD_RESOLVERS active=128 valid=128`,
            // then the engine started a full background scan from zero and the
            // app read `DnsScanProgress`, which that scan rewrites. The gate
            // therefore saw "1 healthy", waited for 8 out of a list whose hit
            // rate is around 2%, and the dial sat on Connecting over a pool that
            // could already carry traffic. `WD_RESOLVERS valid=` is the same
            // number the DNS page's Active/Valid cards show: the pool that
            // exists right now, cache boots included.
            val state = DnsScanProgress.current()
            val pool = MasterDnsStats.resolvers()
            val poolValid = pool?.valid ?: 0
            val scanHealthy = state?.healthy ?: 0
            val target = dnsEarlyStartTarget(dnsRosterSize(state, pool), wanted)
            // Either counter is enough: an engine that never prints
            // `WD_RESOLVERS` (or prints it late) keeps the scan-shaped wait it
            // had in 3.4.87, so this can never hang a session that used to
            // connect.
            if (target > 0 && (poolValid >= target || scanHealthy >= target)) return
            if (state != null && state.total > 0) {
                if (state.done >= state.total) {
                    // The scan settled: the pool is what it is now. Only a scan
                    // that finished on an empty pool with nothing valid behind
                    // the listener is a failure.
                    if (poolValid >= 1 || scanHealthy >= 1) return
                    error(Strings.t("Scan finished with no healthy resolvers"))
                }
                // The line the prompt names: "Connecting… · Scanning resolvers
                // X / Y · Z healthy". The label is Connecting because this gate
                // only runs before a session exists, and the Activity's own
                // ticker paints the same line on MAIN and the DNS page.
                val line = DnsScanProgress.line(
                    Strings.t("Connecting…"),
                    Strings.t("Scanning resolvers %s / %s · %s healthy"),
                )
                if (line != null && line != lastLine) {
                    lastLine = line
                    // 3.4.88: the scan line is a measurement, not one of the
                    // five connect stages, so it goes out with steps = 0 and no
                    // "· 5/5" tail — exactly the line VPN mode shows.
                    sendStatus(STATUS_CONNECTING, line, 85, steps = 0)
                }
            }
            // A poll cadence, not a deadline: how often the loop looks, never
            // how long it is willing to wait.
            SystemClock.sleep(DNS_SCAN_GATE_POLL_MS)
        }
    }

    /**
     * Feeds the app-UID traffic counters into the notification pipeline.
     *
     * The Go engine exposes no stats API and Hev keeps no counters, so the
     * session's bytes are read from [android.net.TrafficStats] for OUR OWN uid
     * — the engine's resolver sockets, Hev's TUN reads and our own probe traffic
     * are the only sockets this uid owns while the session is up, because the
     * VPN Builder excludes the package from the TUN (nothing loops back into
     * the counters). The baseline is captured at connect; the delta is the
     * session's honest byte count. On a FAILED read the sample is skipped —
     * never fed in as zeros (the rebase-guard rule from the traffic pipeline).
     */
    private fun startMasterDnsTrafficPolling() {
        torTrafficTask?.cancel(false)
        masterDnsTxBase = -1L
        masterDnsRxBase = -1L
        // The first MTU beat is a minute after the session came up; the engine's
        // own line has just been written, so an immediate repeat adds nothing.
        lastSyncedMtuBeatAt = SystemClock.elapsedRealtime()
        torTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                // 3.4.51: the SlipNet engines feed the same uid counters.
                if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) return@scheduleAtFixedRate
                // 3.4.80: the synced MTU, repeated every 60 s while the session
                // is up. The engine prints the pair once, at the top of the
                // session, so an export that starts mid-session used to carry no
                // MTU at all. Read-only: the values are the engine's.
                val beatNow = SystemClock.elapsedRealtime()
                if (MasterDnsEngine.isRunning && beatNow - lastSyncedMtuBeatAt >= SYNCED_MTU_BEAT_MS) {
                    lastSyncedMtuBeatAt = beatNow
                    MasterDnsSyncedMtu.beat()?.let { ConnectionLog.record(it) }
                }
                // 3.4.75 (work 9): the engine reports its own tunnel totals once
                // a second, so the numbers on screen are the tunnel's — not every
                // byte this process sent, resolver probes included. Nothing is
                // sampled here: the line itself is the 1 s beat, and it keeps
                // arriving with the screen off.
                val engine = MasterDnsStats.traffic()
                if (engine != null) {
                    updateTrafficNotification(engine.upTotal, engine.downTotal)
                    return@scheduleAtFixedRate
                }
                // No stats yet (a session less than a second old) or a SlipNet
                // session, which does not print them: the uid counter, sampled
                // as before so a screen-off session costs what it always did.
                if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                val tx = android.net.TrafficStats.getUidTxBytes(android.os.Process.myUid())
                val rx = android.net.TrafficStats.getUidRxBytes(android.os.Process.myUid())
                if (tx < 0 || rx < 0) return@scheduleAtFixedRate // failed read: skip, never zeros
                if (masterDnsTxBase < 0) { masterDnsTxBase = tx; masterDnsRxBase = rx; return@scheduleAtFixedRate }
                updateTrafficNotification(tx - masterDnsTxBase, rx - masterDnsRxBase)
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    /** Session baselines for the uid-counter read; -1 until the first sample. */
    private var masterDnsTxBase = -1L
    private var masterDnsRxBase = -1L

    /** When the synced MTU was last written to the log (3.4.80). */
    private var lastSyncedMtuBeatAt = 0L

    /** 3.4.80: how often an up session repeats its synced MTU into the log. */
    private val SYNCED_MTU_BEAT_MS = 60_000L

    /**
     * Feeds [ShardSocksFront]'s counters into the traffic pipeline.
     *
     * Separate task from [startTrafficPolling] only because the source object
     * differs; everything downstream — speed deltas, monthly totals, the
     * notification throttle — is the same [updateTrafficNotification] the other
     * transports use. Shares [torTrafficTask] as its handle so [stopTrafficPolling]
     * cancels whichever one is armed and no session can leave two pollers running.
     */
    private fun startShardTrafficPolling() {
        torTrafficTask?.cancel(false)
        shardPeakKbps = 0
        shardSampleRx = 0L
        shardSampleAt = 0L
        shardThroughputWrittenAt = 0L
        torTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                if (!ShardSocksFront.isRunning) return@scheduleAtFixedRate
                if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                val rx = ShardSocksFront.sessionRx
                observeShardThroughput(rx)
                updateTrafficNotification(ShardSocksFront.sessionTx, rx)
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    /**
     * Learn the active node's real download rate from traffic that is happening
     * anyway, and hand it to [ShardHealth] so the next race can prefer fast nodes.
     *
     * ## Why passive rather than a speed test
     *
     * Probe latency turns out to say almost nothing about bandwidth. Measured
     * across the 23 reachable nodes of the live pool, probe time against a 4 MB
     * download through the same node in the same minute: 778 ms → 108 Mbps, but
     * 1488 ms → 5.1 Mbps and 1773 ms → 98.5 Mbps. Ranking on latency alone
     * therefore puts a 5 Mbps node ahead of a 98 Mbps one, which is exactly the
     * "why is it slow" complaint.
     *
     * The honest fix would be to measure bandwidth during the race, but that
     * means downloading megabytes through a dozen nodes on the user's mobile data
     * at every connect. Instead the peak rate of the user's own traffic is
     * observed: when they load something large, that sample is the node's
     * capability, and it costs nothing.
     *
     * ## Why the peak and not the average
     *
     * The average over a session mostly measures how idle the user was. The peak
     * over a one-second window is the closest thing to "how fast can this node
     * go" that free observation can produce. It is an underestimate whenever the
     * user never asked for much, which is the safe direction: a node is only
     * promoted on evidence, never demoted for lack of it.
     *
     * Samples below [SHARD_THROUGHPUT_FLOOR_KBPS] are ignored — a few kilobytes
     * of keepalive traffic in a second is not a measurement — and the result is
     * written at most once per [SHARD_THROUGHPUT_WRITE_INTERVAL_MS] to keep this
     * off the flash. [ShardHealth.recordThroughput] smooths it into the previous
     * value, so one sample taken during congestion cannot mislabel a good node.
     */
    private fun observeShardThroughput(rx: Long) {
        // 2.3.18: skip entirely while the screen is dark. The peak is a
        // property of the user's own traffic — with the screen off there is
        // almost never any, and the rare background burst is not a measurement
        // worth waking the scheduler's thread for. The counters this compares
        // are 60 s stale by the time anything reads them, which would throw the
        // window out of the 500..3000 ms band this relies on anyway.
        if (!isScreenInteractive()) return
        val now = SystemClock.elapsedRealtime()
        val previousRx = shardSampleRx
        val previousAt = shardSampleAt
        shardSampleRx = rx
        shardSampleAt = now
        if (previousAt == 0L) return

        val elapsedMs = now - previousAt
        // Screen-off sampling stretches the window; a gap that long averages away
        // any peak, so it is not a usable measurement.
        if (elapsedMs !in 500L..3_000L) return
        val delta = rx - previousRx
        if (delta <= 0) return

        val kbps = (delta * 8 / elapsedMs).toInt()
        if (kbps < SHARD_THROUGHPUT_FLOOR_KBPS) return
        if (kbps > shardPeakKbps) shardPeakKbps = kbps

        if (shardThroughputWrittenAt != 0L &&
            now - shardThroughputWrittenAt < SHARD_THROUGHPUT_WRITE_INTERVAL_MS
        ) {
            return
        }
        val node = ShardManager.activeNode ?: return
        shardThroughputWrittenAt = now
        ShardHealth.recordThroughput(this, node, shardPeakKbps)
    }

    /**
     * Should this tick actually sample and broadcast?
     *
     * Once a second is right while the user is watching the dial move, and pure
     * waste while the screen is off — every sample builds an Intent, crosses
     * Binder to a broadcast nobody is registered for, and touches the monthly
     * accounting. Over a night that is ~29,000 broadcasts for numbers no one reads.
     *
     * With the screen off it drops to one sample every [SLEEP_SAMPLE_TICKS]
     * seconds. Nothing is lost by doing so: the front-ends expose cumulative
     * counters, and the monthly total is computed as a difference against the last
     * accounted value, so a longer gap yields exactly the same total. Only the
     * displayed instantaneous speed is averaged over a longer window, and there is
     * nobody looking at it.
     */
    private fun isScreenInteractive(): Boolean = try {
        getSystemService(PowerManager::class.java)?.isInteractive ?: true
    } catch (_: Exception) {
        // Unknown: assume awake, i.e. keep the more responsive behaviour.
        true
    }

    private fun shouldSampleTraffic(): Boolean {
        val interactive = isScreenInteractive()
        if (interactive) {
            sleepSampleTick = 0
            return true
        }
        sleepSampleTick++
        if (sleepSampleTick < SLEEP_SAMPLE_TICKS) return false
        sleepSampleTick = 0
        return true
    }

    /**
     * Feeds [TorSocksFront]'s counters into the same traffic pipeline the other
     * transports use.
     *
     * [updateTrafficNotification] already owns everything downstream — speed
     * deltas, monthly totals with the rebase guard, notification throttling — so
     * this poll only has to present the numbers once a second; nothing about the
     * accounting is duplicated here.
     *
     * Runs on [ladderScheduler], which is idle for the whole life of a connected
     * Tor session: its other job, the Psiphon escalation timer, is cancelled
     * before any of this starts.
     */
    private fun startTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                if (!TorSocksFront.isRunning) return@scheduleAtFixedRate
                if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                updateTrafficNotification(TorSocksFront.sessionTx, TorSocksFront.sessionRx)
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    private fun stopTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = null
    }

    /**
     * Same pipeline as Tor/SHARD, but the source is aether's SOCKS counters.
     * WireGuard/WoW/MASQUE/Gool/MIM all ride the VPN TUN (Hev/Zeptun/Badvpn →
     * 127.0.0.1:1819), so the only honest byte count is `socks.rs add_up/add_down`
     * behind `AETHER_STATS` / `stats::snapshot()`. FCAE sets the same flag
     * (runtime/src/config.rs: flag("AETHER_STATS", true)); without it the
     * counters stay at 0 and Up/Down/Speed + Traffic Monitor sit at 0 on every
     * TunEngine — SHARD/Tor were spared because their fronts count themselves.
     */
    private fun startWarpTrafficPolling() {
        warpTrafficTask?.cancel(false)
        // Do not double-count when a chained session exists — Psiphon-in-WARP
        // and Tor-in-WARP fronts also count bytes; let their already-running pollers
        // own the numbers in that shape.
        warpTrafficTask = ladderScheduler.scheduleAtFixedRate({
            try {
                // 2.3.15: `connected` and the screen-off throttle were the two
                // guards that could silently swallow every sample — a tunnel that
                // carried traffic while `connected` was still being latched by
                // waitForSocksReady's late path, or a screen-off tick, both looked
                // exactly like an idle tunnel. The counters are already cumulative
                // (stats::snapshot), so reading them is safe at any time; updateTrafficNotification
                // rebases on a backwards sample and the speed delta is clamped, so
                // an out-of-order sample cannot inflate anything.
                if (paused.get()) return@scheduleAtFixedRate
                // When a chained front is active its poller already feeds the pipeline.
                // Guard against stacking two sources in the same second.
                if (TorSocksFront.isRunning || ShardSocksFront.isRunning) return@scheduleAtFixedRate
                // 3.3.5: the Lantern front too. Its own poller
                // (startLanternTrafficPolling) feeds the pipeline with
                // Radiance's cumulative counters, while this poller's
                // NativeCore snapshot here is [0, 0] — no native core is
                // running. Interleaving those zeros with the real counters
                // trips the backwards-sample rebase in
                // updateTrafficNotification every second, which is exactly the
                // 3.3.4 field report: "lantern stats" grows in the log while
                // Up/Down/Speed sit at 0 on the screen.
                if (LanternEngine.isRunning) return@scheduleAtFixedRate
                // 3.4.32: the MasterDNS engine too. Its own poller
                // (startMasterDnsTrafficPolling) feeds the pipeline with the
                // uid counters, while this poller's NativeCore snapshot here is
                // fabricated zeros — no native core runs on that transport.
                // The field log shows the zero lines interleaved with a live
                // session; the same trap and same fix as Lantern (3.3.5).
                if (MasterDnsEngine.isRunning || SlipNetEngine.isRunning) return@scheduleAtFixedRate
                // 2.3.18: the screen-off throttle is back, narrower than before.
                // 2.3.15 removed it because the guards swallowed samples while
                // `connected` was still being latched — but that is now the only
                // guard left, and this poller runs 1 Hz for the life of a WARP
                // session: 3,600 JNI calls + Intents an hour while the phone is
                // dark and nothing on screen can read them. With the screen off
                // every SLEEP_SAMPLE_TICKS seconds is still 240/hour, and the
                // counters are cumulative so the monthly total is identical.
                if (!isScreenInteractive()) return@scheduleAtFixedRate
                val snap = NativeCore.statsSnapshot() ?: return@scheduleAtFixedRate
                if (snap.size < 2) return@scheduleAtFixedRate
                // Kernel is [up, down]; pipeline is [tx, rx] with the same sense.
                updateTrafficNotification(snap[0], snap[1])
                // 2.3.15 diagnostic: one line per minute (every 60th tick) so a
                // tunnel whose UI numbers sit at 0 is diagnosable from the app log
                // without needing logcat. Records the raw counter, not the derived
                // speed, so a stuck counter is visible as a constant.
                warpStatsTick++
                if (warpStatsTick >= 60) {
                    warpStatsTick = 0
                    ConnectionLog.record("warp stats: up=${snap[0]} down=${snap[1]}")
                }
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    private fun stopWarpTrafficPolling() {
        warpTrafficTask?.cancel(false)
        warpTrafficTask = null
    }

    // ------------------------------------------------------ auto-reconnect

    /**
     * Watch an established tunnel and bring it back when it dies on its own.
     *
     * ## The bug this fixes
     *
     * Reported from the field: after some hours the notification still said
     * connected, but nothing had internet. Opening the app showed the tunnel
     * already disconnected, and tapping connect fixed it. Two separate faults
     * produced that:
     *
     *  1. **Nothing noticed.** On the Psiphon and Tor paths the data plane is
     *     `tun2socks` + a tunnel process. If those die without the service being
     *     told — a Psiphon controller exit after a long doze, tun2socks unwinding
     *     on a network change, Tor's process being killed by the OEM's memory
     *     manager — no callback fires. `connected` stays true and the
     *     notification keeps its last text forever. (The Rust-core path is
     *     different: its `finally` block runs and reports FAILED.)
     *  2. **Nothing recovered.** Even where the failure *was* reported, the only
     *     response was to paint the UI red and wait for a human.
     *
     * ## Shape
     *
     * A 30-second poll — the cheapest thing that can detect case 1 at all, and
     * ~2,900 wakeups over 24 hours of connection, which is inside the budget for
     * a foreground VPN service that is already holding a TUN. It only asks
     * questions that are free (are these threads/processes alive) and never
     * touches the network, so a doze-suppressed tick costs nothing.
     *
     * Deliberately **not** an HTTP health check: our own package is off the TUN
     * (`addDisallowedApplication`), so a probe from here rides the carrier link
     * and proves nothing about the tunnel — the same trap documented in
     * `openTunnelConnection`. Process liveness is the honest signal available in
     * the service.
     */
    private fun startWatchdog() {
        watchdogTask?.cancel(false)
        reconnectAttempts = 0
        watchdogTick = 0
        watchdogTask = ladderScheduler.scheduleWithFixedDelay({
            try {
                if (stopRequested.get() || userInitiatedStop.get()) return@scheduleWithFixedDelay
                // 3.4.75 (work 4): this scheduler now ticks every second for the
                // DNS path. Everything else is checked on the same 30 s beat it
                // always had — see WATCHDOG_SLOW_EVERY.
                if (!currentProtocol.contains("MASTERDNS")) {
                    watchdogTick++
                    if (watchdogTick % WATCHDOG_SLOW_EVERY != 0) return@scheduleWithFixedDelay
                }
                // A slow aether connect (identity provisioning over a dead UDP
                // path can take minutes) outlives waitForSocksReady's deadline
                // with the listener still down. That is not a dead tunnel — it
                // is one that has not arrived yet — so probe for the listener
                // and publish CONNECTED the instant it answers. Without this
                // branch the tunnel would work while the UI said "Connecting".
                if (socksConnectPending.get()) {
                    if (socksListenerAccepting()) {
                        socksConnectPending.set(false)
                        connected.set(true)
                        TunnelStatus.isProxyMode = proxyMode
                        TunnelStatus.isNativeTunMode = false
                        repostNotification()
                        sendStatus(STATUS_CONNECTED)
                        ConnectionLog.record("aether SOCKS listener up (late) — connected")
                        WarpUdpgwFront.warmDnsCache()
                        // 2.3.15: polling was armed in startTunnel, so this is a
                        // no-op guard, not a first start — but keep the call site
                        // so a future change to the arm order cannot regress this
                        // path silently.
                        startWarpTrafficPolling()
                    }
                    // Whether or not it landed, do not run the dead-tunnel
                    // checks below: nothing is established yet, so tunnelIsDead()
                    // would report the still-provisioning job as broken and
                    // tear the session down before it had a chance.
                    return@scheduleWithFixedDelay
                }
                if (!connected.get()) return@scheduleWithFixedDelay
                val dead = tunnelIsDead() ?: return@scheduleWithFixedDelay
                // 3.4.75 (work 4): WhiteDNS's two rules for a DNS session.
                //   VPN: the engine's or tun2proxy's death ENDS the session —
                //        no reconnect loop behind the user's back.
                //   Proxy: the listener is the product, so it is rebuilt, with a
                //        delay that doubles from 2 s to 30 s; the first failure
                //        that cannot be rebuilt at all ends the session.
                if (currentProtocol.contains("MASTERDNS")) {
                    if (proxyMode) {
                        restartMasterDnsProxy(dead)
                    } else {
                        endMasterDnsSession(dead)
                    }
                    return@scheduleWithFixedDelay
                }
                // SHARD can usually be repaired without a disconnect: the pool has
                // other nodes and the TUN, tun2socks and the front-end are all still
                // healthy, so only the process behind the port needs replacing. This
                // is the "keep testing after connecting" behaviour — a race winner
                // can die a minute later when its owner rotates the UUID, and that
                // must not end the session.
                if (currentProtocol.contains("SHARD") && rotateShardNode(dead)) {
                    return@scheduleWithFixedDelay
                }
                ConnectionLog.record("Watchdog: $dead — reconnecting")
                onTunnelLost(dead)
            } catch (_: Exception) {
            }
        }, WATCHDOG_INTERVAL_S, WATCHDOG_INTERVAL_S, TimeUnit.SECONDS)
    }

    /**
     * Replace the dead node under a live SHARD session.
     *
     * Only when the parts that would need a full reconnect are still up. tun2socks
     * holds the TUN fd and dials [ShardSocksFront] on a fixed port, and the front-end
     * dials xray on another fixed port, so swapping the xray process behind that port
     * is invisible to both — the user sees a stall of a second or two instead of a
     * disconnect.
     *
     * Returns false when the failure is not the node's (the front-end or routing
     * died), leaving the caller to take the ordinary reconnect path.
     */
    private fun rotateShardNode(reason: String): Boolean {
        if (!TunEngineManager.isRunningAny || !ShardSocksFront.isRunning) return false
        if (shardRotations >= MAX_SHARD_ROTATIONS) {
            ConnectionLog.record(
                "SHARD: $shardRotations rotations without a stable node — falling back to a full reconnect"
            )
            return false
        }
        shardRotations++
        ConnectionLog.record("SHARD: $reason — rotating node ($shardRotations)")
        sendStatus(STATUS_CONNECTING, Strings.t("Switching to another node…"), 60)
        val ok = try {
            ShardManager.rotate(this, verboseShardLog())
        } catch (e: Exception) {
            ConnectionLog.record("SHARD rotate failed: ${e.message}")
            false
        }
        if (!ok) {
            // A rotation that ran out of healthy configs and then failed to fetch
            // a fresh list or found zero healthy ones is terminal: report it and
            // stop, without any scheduled retry. The user reconnects by hand.
            if (ShardManager.lastFailureTerminal) {
                val detail = ShardManager.lastError.ifBlank { reason }
                ConnectionLog.record("SHARD rotate stopped: $detail — no automatic retry")
                failAndStop(detail, allowAutoReconnect = false)
                return true
            }
            return false
        }
        // A fresh baseline: the next tick must compare against post-rotation
        // counters, not the ones that were current when the old node died.
        shardLastTx = ShardSocksFront.sessionTx
        shardLastRx = ShardSocksFront.sessionRx
        shardStrikes = 0
        val node = ShardManager.activeNode?.displayName ?: "a public node"
        // The exit changed, so the previous session's measurement is now wrong.
        currentVpnIp = ""
        lastExitIp = ""
        currentCountry = ""
        currentCountryIso = ""
        sendStatus(STATUS_CONNECTED, Strings.tf("SHARD connected via %s", node))
        ConnectionLog.record("SHARD: now on $node")
        repostNotification()
        return true
    }

    private fun stopWatchdog() {
        watchdogTask?.cancel(false)
        watchdogTask = null
        // A pending late-connect is session-scoped: the next session probes for
        // its own listener and sets the flag itself, so leaving it set here
        // would make a fresh session's watchdog announce a connect it never had.
        socksConnectPending.set(false)
    }

    /**
     * 3.4.75 (work 4): end a DNS session whose data path died, without a
     * reconnect.
     *
     * WhiteDNS has no auto-reconnect on this transport: the engine process IS
     * the session, and a dead one means the user dials again. This is the same
     * teardown the "auto reconnect is off" branch performs — status first, then
     * the tunnel down, then the kill switch if it is armed, then the service —
     * so a DNS drop leaves nothing behind to leak.
     */
    private fun endMasterDnsSession(reason: String) {
        val armed = killSwitchArmed()
        ConnectionLog.record("MasterDNS: $reason — session ended (no auto-reconnect on this transport)")
        stopWatchdog()
        connected.set(false)
        sendStatus(STATUS_FAILED, reason)
        stopTunnel(notify = false)
        if (sealWithKillSwitch(armed)) {
            sendStatus(STATUS_FAILED, Strings.t("Kill switch active — tunnel dropped"))
            return
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * 3.4.75 (work 4): rebuild a proxy-mode DNS listener after it died.
     *
     * Proxy mode has no TUN and no kill switch: the listener is the whole
     * product, so a dead engine is rebuilt instead of ending the session — with
     * the delay doubling from [DNS_RESTART_MIN_MS] to [DNS_RESTART_MAX_MS] so a
     * broken carrier cannot turn into a hot restart loop. The delay returns to
     * its floor on the next successful connect (startMasterDnsProxy), and a
     * restart that cannot come up fails the session through the ordinary start
     * path, which is the "never started successfully" end of the rule.
     */
    private fun restartMasterDnsProxy(reason: String) {
        if (dnsRestartArmed) return
        val config = storedConfig ?: return
        dnsRestartArmed = true
        dnsRestartDelayMs = if (dnsRestartDelayMs < DNS_RESTART_MIN_MS) {
            DNS_RESTART_MIN_MS
        } else {
            (dnsRestartDelayMs * 2).coerceAtMost(DNS_RESTART_MAX_MS)
        }
        val delay = dnsRestartDelayMs
        ConnectionLog.record(
            "MasterDNS proxy: $reason — restarting in ${delay / 1000}s " +
                "(backoff ${DNS_RESTART_MIN_MS / 1000}s..${DNS_RESTART_MAX_MS / 1000}s)"
        )
        stopWatchdog()
        connected.set(false)
        stopTunnel(notify = false, teardownService = false)
        ladderScheduler.schedule({
            try {
                if (userInitiatedStop.get()) return@schedule
                startTunnel(config)
            } catch (e: Exception) {
                ConnectionLog.record("MasterDNS proxy restart failed: ${e.message}")
            } finally {
                dnsRestartArmed = false
            }
        }, delay, TimeUnit.MILLISECONDS)
    }

    /**
     * Reason the current data path is broken, or null when it looks healthy.
     *
     * Per-transport because each has a different thing that can die silently.
     * Everything checked here is a local liveness flag; nothing blocks.
     */
    private fun tunnelIsDead(): String? {
        // Whole-device routing is common to Psiphon, the chain and Tor. Without
        // it, packets from the TUN reach nothing regardless of tunnel state.
        //
        // Deliberately NOT required in proxy mode: there is no TUN and no
        // tun2socks, so demanding it would report a healthy proxy as dead on the
        // first watchdog tick and auto-reconnect would loop forever.
        // LANTERN is NOT here anymore (3.4.0): no Hev bridge runs for it —
        // the Radiance engine owns the TUN, so there is no tun2socks to die.
        val needsRouting = psiphonVpnMode || currentProtocol.contains("TOR") ||
            currentProtocol.contains("SHARD") || currentProtocol.startsWith("V2-")
        if (needsRouting && !TunEngineManager.isRunningAny) return "device routing stopped"

        if (currentProtocol.contains("LANTERN")) {
            // 3.4.30 BATTERY (audit): a screen-off Lantern session is the
            // NORM, not a failure mode — the engine keeps its own keepalive
            // and the 3.4.21 liveness sensor owns mid-session deaths from
            // the engine's own log. Probing /status (a 350ms control
            // round-trip that wakes the sidecar) and the SOCKS listener every
            // 30s overnight bought ~960 radio/CPU wakeups that could only
            // ever confirm a healthy session. So with the screen off, only
            // the CHEAP fact decides: isSessionActive is exactly
            // running-flag AND live-process — no round-trip at all. If that
            // says the session is gone, the real probes below run once and
            // report it; a healthy screen-off session probes nothing.
            if (!isScreenInteractive()) {
                if (!LanternEngine.isSessionActive && !LanternEngine.isRunning) {
                    return "the Lantern/Radiance tunnel stopped"
                }
                return null
            }
            if (!LanternEngine.isRunning) return "the Lantern/Radiance tunnel stopped"
            if (!LanternEngine.isSocksReady()) return "the Lantern SOCKS listener stopped"
            return null
        }

        // SHARD: three things can die independently, and they are reported in the
        // order that decides what the caller does about it — the two repairable ones
        // (xray, and the node behind it) before the front-end, which is not.
        //
        // A saved V2Ray-family config (the DNS page's V2 cards) runs the same
        // xray + front-end + routing triple on one pinned node, so the same
        // liveness facts are what decide its session is dead. Its watchdog
        // branch has no pool to rotate to, so a dead node reconnects the same
        // config instead of swapping it.
        if (currentProtocol.contains("SHARD") || currentProtocol.startsWith("V2-")) {
            if (!ShardManager.isRunning) return "the node process exited"
            if (!ShardSocksFront.isRunning) return "the SHARD front-end stopped"

            // Traffic beats probes. If the session moved bytes since the last tick,
            // the node is carrying traffic by definition and no probe result can
            // outvote that.
            //
            // This is what made 1.7.2 feel unstable. In the field log every one of
            // the five rotations happened in the *same second* as real traffic
            // through the tunnel — the last access line before "stopped answering"
            // was at 17:55:02 for a 17:55:07 rotation, and at 21:40:29 for a
            // 21:40:29 one. A single probe timeout was replacing the whole xray
            // process, which kills every open TCP flow: that is precisely the
            // "speed jumps, then drops, then a cut in the middle" the user
            // reported, and the node was never the problem.
            //
            // But only DOWNSTREAM bytes prove the far end is alive. A 1.7.15 field
            // log showed the blind spot: the winner sat on an edge address the
            // publisher had declared dead, the connect probe passed, and then every
            // mux dial failed — `tls: handshake failure` and `500` — for the rest of
            // the log with no rotation. Apps kept retrying, so `tx` kept moving and
            // this branch kept voting "healthy" for a node that could not open a
            // single connection.
            //
            // So: rx moving is still an unconditional pass, while tx moving alone
            // only earns a probe. A real upload with a live node passes that probe;
            // a node that cannot dial fails it twice and rotates.
            val tx = ShardSocksFront.sessionTx
            val rx = ShardSocksFront.sessionRx
            val downstreamMoved = rx != shardLastRx
            val upstreamMoved = tx != shardLastTx
            shardLastTx = tx
            shardLastRx = rx
            // Traffic beats probes: bytes coming back through the tunnel show the
            // node is carrying traffic by definition.
            if (downstreamMoved) {
                shardStrikes = 0
                return null
            }

            // Idle session with the screen off: do not probe at all on most ticks.
            //
            // The probe is a real HTTP request through the tunnel, so at the 30 s
            // watchdog interval it wakes the radio 120 times an hour to check a
            // tunnel that nothing is using. Nothing is lost by waiting: with no
            // traffic there is no user to inconvenience, and the moment an app does
            // send something the branch above sees the counters move. The liveness
            // flags checked above (process alive, front-end up, routing up) are
            // local and still evaluated every tick.
            //
            // Skipped when only upstream moved: that is an app actively retrying,
            // the case the rx/tx split above exists to catch, and deferring the
            // probe for four ticks is exactly how the dead-edge session stayed
            // unrotated. Battery cost is bounded — this needs traffic to trigger,
            // and traffic means the radio is already awake.
            if (!isScreenInteractive() && !upstreamMoved) {
                shardIdleProbeTick++
                if (shardIdleProbeTick < SHARD_SLEEP_PROBE_TICKS) return null
                shardIdleProbeTick = 0
            } else {
                shardIdleProbeTick = 0
            }

            // Idle session: now a probe is the only signal available. Two
            // consecutive failures required, because one 5 s timeout on a congested
            // carrier link is normal and is not worth dropping every open
            // connection for.
            if (ShardManager.isHealthy()) {
                shardStrikes = 0
                return null
            }
            shardStrikes++
            if (shardStrikes < SHARD_STRIKES_BEFORE_ROTATE) {
                ConnectionLog.record(
                    if (upstreamMoved) {
                        "SHARD: node not answering while apps retry ($shardStrikes/$SHARD_STRIKES_BEFORE_ROTATE)"
                    } else {
                        "SHARD: probe missed ($shardStrikes/$SHARD_STRIKES_BEFORE_ROTATE) — waiting, traffic is idle"
                    }
                )
                return null
            }
            shardStrikes = 0
            return if (upstreamMoved) {
                "the node accepted traffic but answered nothing"
            } else {
                "the node stopped answering"
            }
        }

        // NATIVE CORE TUNNEL (MASQUE/WireGuard/WoW in VPN mode). This path
        // previously fell straight through to `return null` at the bottom:
        // NativeCore.isRunning() was never consulted and no byte movement was
        // ever measured, so a handshake-only tunnel sat green for hours —
        // the exact "it says connected but nothing works; toggle it and it
        // fixes itself" field report.
        //
        // Same philosophy as SHARD: traffic beats probes. currentTx/currentRx
        // are the core's own per-second "traffic" events, written by onEvent,
        // so movement between two watchdog ticks proves the data plane with
        // zero extra network probes — no new radio traffic, no new wakeups,
        // no battery cost beyond the counters the session already emits.
        //
        // Screen-off idles are exempt (the SHARD branch's battery rule): a
        // dark phone moving no bytes is the honest idle case, not a dead
        // tunnel, and judging it would kill working tunnels on wake. Only a
        // screen-on session that goes fully still is a candidate for a strike.
        //
        // "GOOL" is the core's protocol name for WARP-on-WARP (WoW); see
        // protocolDisplayName's GOOL branch.
        if (!proxyMode &&
            (currentProtocol.contains("MASQUE") ||
                currentProtocol.contains("WIREGUARD") ||
                currentProtocol.contains("GOOL"))
        ) {
            if (!NativeCore.isRunning()) return "the tunnel process stopped"
            // 2.3.19: the SOCKS-only probe was false-positive 47 times in one
            // field log (2.3.17, BadVPN/WireGuard): every reconnect had just
            // re-established a healthy tunnel and SOCKS was still momentarily
            // busy after a Burst of downlink, so a single 1 s connect timeout
            // condemned it and the watchdog looped. The byte counters from
            // NativeCore.statsSnapshot() are ground truth here — they are the
            // same cumulative atomics the traffic UI already polls — so they
            // outrank the probe the same way SHARD treats rx movement as an
            // unconditional pass.
            val snap = NativeCore.statsSnapshot()
            val tx = snap?.getOrNull(0) ?: -1L
            val rx = snap?.getOrNull(1) ?: -1L
            val moved = (tx != nativeLastTx || rx != nativeLastRx) &&
                !(tx == -1L && rx == -1L)
            nativeLastTx = tx
            nativeLastRx = rx
            if (moved) {
                nativeIdleTicks = 0
                return null
            }
            // Screen-off idle: not a dead tunnel.
            if (!isScreenInteractive()) {
                nativeIdleTicks = 0
                return null
            }
            // Still byte-silent with screen on: now the SOCKS probe decides.
            // Two strikes (60 s) so one transient miss does not tear a live
            // tunnel down — same NATIVE_STRIKES_BEFORE_RECONNECT=2 budget SHARD
            // uses.
            if (socksListenerAccepting()) {
                nativeIdleTicks = 0
                return null
            }
            nativeIdleTicks++
            if (nativeIdleTicks < NATIVE_STRIKES_BEFORE_RECONNECT) {
                ConnectionLog.record(
                    "native idle tick $nativeIdleTicks/$NATIVE_STRIKES_BEFORE_RECONNECT — waiting"
                )
                return null
            }
            nativeIdleTicks = 0
            return "the tunnel went silent and stopped carrying traffic"
        }

        if (currentProtocol.contains("TOR")) {
            if (!TorManager.isRunning) return "the Tor process exited"
            if (!TorSocksFront.isRunning) return "the Tor front-end stopped"
            // Tor over WARP: tor stays alive when the outer leg dies, but every
            // circuit it holds is dead, so tor's own liveness is not enough here.
            // Checked last so a plainer cause is reported in preference to this.
            if (chainMode && !NativeCore.isRunning()) return "the WARP leg carrying Tor stopped"
            return null
        }
        // 3.4.71: the same engine test for a DNS session in VPN mode. Nothing in
        // this service owns a DNS engine's lifetime but the engine itself, so a
        // DNS session is never called dead for a probe — only for the event that
        // ends it (WhiteDNS's rule). The TUN and Hev live in this process and are
        // not part of that verdict.
        if (currentProtocol.contains("MASTERDNS") && !proxyMode) {
            if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) {
                return "the DNS engine exited"
            }
            // 3.4.75 (work 4): the tunnel engine is part of the data path now, so
            // its death is the session's. The flag keeps SlipNet — still on Hev —
            // out of a test that was never about it.
            if (dnsTunnelIsTun2Proxy && !Tun2ProxyEngine.isRunning) {
                return "the tun2proxy engine stopped"
            }
            return null
        }
        // 3.4.59: a DNS transport in proxy mode has no core, no TUN and no
        // tun2socks — the engine process and the published front are the whole
        // data path. Without this branch the generic core check below sees no
        // NativeCore, calls a healthy listener dead, and auto-reconnect loops.
        if (proxyMode && currentProtocol.contains("MASTERDNS")) {
            if (!MasterDnsEngine.isRunning && !SlipNetEngine.isRunning) {
                return "the DNS engine exited"
            }
            // 3.4.75 (work 8): the MasterDNS engines publish themselves — there
            // is no front to check any more. SlipNet still needs one, and only
            // while SlipNet is the running engine.
            if (SlipNetEngine.isRunning && !ShardSocksFront.isRunning) {
                return "the SOCKS front-end stopped"
            }
            return null
        }
        // A core-backed SOCKS session (MASQUE/WireGuard/WoW in proxy mode) has no Go
        // controller at all, so it is judged on the core's own liveness and must be
        // tested before the Psiphon checks below — otherwise `psiphonTunnel == null`
        // reports a perfectly healthy WARP listener as dead on the first tick and
        // auto-reconnect loops forever.
        if (proxyMode && !currentProtocol.contains("PSIPHON")) {
            return if (NativeCore.isRunning()) null else "the tunnel process stopped"
        }
        // Proxy mode: the Go controller is the entire data path, so its absence is
        // the only thing that can break it. Same test as the VPN path, reached via
        // proxyMode because psiphonVpnMode is false here by construction.
        if ((psiphonVpnMode || proxyMode) && psiphonTunnel == null) return "the Psiphon tunnel is gone"
        // Chained SOCKS only: Psiphon dials every server through the core's listener
        // on CHAIN_SOCKS_PORT, so the outer leg dying leaves a Go controller that is
        // still "running" with no route out. In VPN mode this check is deliberately
        // NOT applied — that path is unchanged from the shipped build, and its
        // routing test above is what owns liveness there.
        if (proxyMode && chainMode && !NativeCore.isRunning()) {
            return "the WARP leg carrying Psiphon stopped"
        }
        return null
    }

    /**
     * Tear the dead session down and schedule its replacement.
     *
     * Runs on [ladderScheduler]; [stopTunnel] and [startTunnel] are both safe off
     * the main thread, and `teardownService = false` keeps the foreground service
     * (and therefore the notification and the VPN permission) alive across the
     * gap so the reconnect does not have to re-prompt the user.
     */
    private fun onTunnelLost(reason: String) {
        // A quick reconnect tears the old tunnel down on purpose, and on Psiphon the
        // controller's own `onExiting` arrives a moment later — after the restart has
        // cleared stopRequested, so the usual guard no longer covers it. Treating
        // that as a drop would schedule a second, competing reconnect.
        if (reconnectRequested.get()) {
            ConnectionLog.record("Tunnel ended during a quick reconnect; the restart owns it")
            return
        }
        // Read BEFORE any teardown: stopTunnel() clears proxyMode, and
        // killSwitchArmed() reads it. Asking afterwards would call a proxy-only
        // session "VPN mode" and seal a device that never had a TUN.
        val armed = killSwitchArmed()
        // NATIVE CORE SESSIONS ONLY (MASQUE/WireGuard/WoW in VPN mode): the
        // core process below is still blocking the worker inside
        // NativeCore.start(), and a watchdog kill is the one path where it is
        // stopped from OUTSIDE the worker. When it exits, the worker's
        // `finally` runs the lifecycle ladder: none of its branches know this
        // was a "replace it" stop rather than a "give up" one — stopRequested
        // is true, nativeExitWasUnexpected reads false, so the ladder would
        // land on stopSelf() and kill the service before the 5 s reconnect
        // lands. Latching reconnectRequested is the exact mechanism
        // ACTION_RECONNECT uses for the same problem: the finally consumes
        // the latch with compareAndSet and keeps the service alive for the
        // restart that scheduleAutoReconnect is about to arm below. It is not
        // set for the other transports: their processes die synchronously in
        // their own managers, no worker `finally` is waiting, and a stale
        // latch there would make a later genuine failure keep the service.
        val nativeCoreSession = !proxyMode && !psiphonVpnMode && !chainMode &&
            (currentProtocol.contains("MASQUE") ||
                currentProtocol.contains("WIREGUARD") ||
                currentProtocol.contains("GOOL"))
        if (!autoReconnectEnabled()) {
            ConnectionLog.record("Auto reconnect is off — leaving the tunnel down")
            sendStatus(STATUS_FAILED, reason)
            connected.set(false)
            stopTunnel(notify = false)
            // Auto-reconnect being off must not seal the device when the user asked
            // for the tunnel to stay up. The kill switch is exactly that request, so
            // this path has to honour it the same way the native core's finally does
            // — before, a watchdog-detected drop on SHARD, Psiphon or Tor left
            // traffic on the carrier link with the switch on.
            if (sealWithKillSwitch(armed)) {
                sendStatus(STATUS_FAILED, Strings.t("Kill switch active — tunnel dropped"))
                return
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        // Latched only now that a retry is certain (see above): with
        // auto-reconnect off the latch would have nothing to keep the
        // service alive FOR, and the finally would strand a dead session
        // behind a live notification.
        if (nativeCoreSession) {
            reconnectRequested.set(true)
        }
        stopWatchdog()
        connected.set(false)
        stopTunnel(notify = false, teardownService = false)
        // The backoff window is the leak the switch exists for: between the drop and
        // the next attempt there is no TUN at all, and on the 120s rung that is two
        // minutes of carrier-visible traffic. Sealing first means the retry replaces
        // a blocking TUN with a working one instead of opening a hole.
        sealWithKillSwitch(armed)
        scheduleAutoReconnect(reason)
        // Also register for connectivity changes so we can retry immediately
        // when the network comes back, instead of waiting for the backoff timer.
        registerConnectivityCallback()
    }

    /**
     * Whether a dropped tunnel should be replaced by a route-less TUN.
     *
     * Two conditions, and both are the user's own instruction: the switch is on,
     * and this is not proxy mode. Proxy mode is excluded for the reason stated at
     * the native core's teardown — no TUN was ever established there, nothing is
     * routed implicitly, so there is no leak to seal and building a TUN would put
     * up a VPN the user never consented to in this session.
     *
     * A user-initiated disconnect is NOT excluded here: the caller decides that.
     * [stopTunnel]'s own paths never consult this, so pressing disconnect still
     * ends the session cleanly.
     */
    private fun killSwitchArmed(): Boolean =
        !proxyMode &&
            profiled().getBoolean("kill_switch", false)

    /**
     * Tear the tunnel down and bring it back without a VPN consent dialog.
     *
     * The body of the notification's Reconnect action, extracted so the exit
     * rotation can use the identical machinery: latch the restart, tear down
     * without ending the service, then wait off the worker for the core and
     * the `connected` flag to both let go before starting again. The original
     * comment block — why the latch is set before the teardown, why the wait
     * cannot live on `worker`, why there is no finally-clear of the latch —
     * still applies to every line of it and is not repeated here.
     */
    private fun requestQuickReconnect(reason: String) {
        val config = storedConfig ?: return
        // Latched BEFORE the teardown, because the teardown is what races us.
        reconnectRequested.set(true)
        // NOT userInitiatedStop: that latch means "stay off".
        stopTunnel(notify = false, teardownService = false)
        ladderScheduler.schedule({
            try {
                var waited = 0
                while ((NativeCore.isRunning() || connected.get()) &&
                    waited < RECONNECT_CORE_WAIT_MS
                ) {
                    Thread.sleep(RECONNECT_POLL_MS)
                    waited += RECONNECT_POLL_MS.toInt()
                }
                if (NativeCore.isRunning() || connected.get()) {
                    ConnectionLog.record(
                        "Quick reconnect ($reason): the previous session was still shutting down " +
                            "after ${RECONNECT_CORE_WAIT_MS / 1000}s; not restarting"
                    )
                    reconnectRequested.set(false)
                    sendStatus(STATUS_FAILED, Strings.t("Reconnect timed out — tap the dial to connect"))
                    return@schedule
                }
                if (userInitiatedStop.get()) {
                    ConnectionLog.record("Quick reconnect ($reason) abandoned: the user disconnected")
                    reconnectRequested.set(false)
                    return@schedule
                }
                // 2.3.16: isRunning()==false does not mean the SOCKS port is free.
                // aether marks the job done the moment its task is told to unwind, but
                // the listener it owns comes down when the task's destructor runs, which
                // is a beat later. Starting on top of it makes aether_core_start fail
                // the bind, nativeStart returns -1, and the reconnect dies on
                // "already running" — the reported "notification never reconnects".
                // Probing the port is the only honest signal: connect() refused is the
                // listener being gone.
                val port = socksListenerPortForWatchdog ?: CoreConfig.SOCKS_PORT
                waited = 0
                while (!socksPortFree(port) && waited < RECONNECT_PORT_WAIT_MS) {
                    Thread.sleep(RECONNECT_POLL_MS)
                    waited += RECONNECT_POLL_MS.toInt()
                }
                if (!socksPortFree(port)) {
                    ConnectionLog.record(
                        "Quick reconnect ($reason): port $port was still bound " +
                            "after ${RECONNECT_PORT_WAIT_MS / 1000}s; restarting anyway"
                    )
                    // Not fatal — the restart reports its own bind failure, and the
                    // latch keeps the service alive for the retry it schedules.
                }
                if (userInitiatedStop.get()) {
                    ConnectionLog.record("Quick reconnect ($reason) abandoned: the user disconnected")
                    reconnectRequested.set(false)
                    return@schedule
                }
                reconnectAttempts = 0
                startTunnel(config)
            } catch (e: Exception) {
                ConnectionLog.record("Quick reconnect ($reason) failed: ${e.message}")
                reconnectRequested.set(false)
            }
        }, RECONNECT_SETTLE_MS, TimeUnit.MILLISECONDS)
    }

    /**
     * 2.3.16: is the aether SOCKS port free?
     *
     * `NativeCore.isRunning()==false` marks the job done, but the listener the job's
     * task owns is released by that task's destructor a beat later. Starting the next
     * job in that window fails the bind, which reads from the UI as "Reconnect did
     * nothing". A refused connect on the port is the listener actually being gone —
     * the same probe [waitForSocksReady] uses to know the tunnel is *up*, inverted.
     */
    private fun socksPortFree(port: Int = CoreConfig.SOCKS_PORT): Boolean {
        // 2.3.16: a refused connect on the port IS the listener being gone — the
        // inverse of the probe waitForSocksReady uses to know the tunnel is up.
        // socksListenerPortForWatchdog is already null by the time a reconnect calls
        // this (stopTunnel clears it), so the caller passes the port it asked the
        // engine to bind: SOCKS_PORT for the WARP transports, the chain's
        // CHAIN_SOCKS_PORT, or the user's port in proxy mode.
        return try {
            java.net.Socket().use { probe ->
                probe.connect(java.net.InetSocketAddress("127.0.0.1", port), RECONNECT_PORT_PROBE_MS)
            }
            // Something is still answering. aether may still own it, or another
            // process may have grabbed it — either way it is not free.
            false
        } catch (_: java.io.IOException) {
            true
        }
    }

    /**
     * Re-dial after a backoff, until it works or the user intervenes.
     *
     * Backoff is 5s, 15s, 30s, 60s, then 120s forever. Capped rather than
     * abandoned: the overnight case this exists for is a phone that lost its
     * data connection entirely, and the correct behaviour when service returns
     * three hours later is still to reconnect. A 2-minute ceiling costs one
     * wakeup per two minutes while offline, which is less than the OS already
     * spends retrying its own connectivity checks.
     */
    private fun scheduleAutoReconnect(reason: String) {
        if (userInitiatedStop.get()) return
        val config = storedConfig
        if (config == null) {
            ConnectionLog.record("Auto reconnect: no stored config; giving up")
            return
        }
        val delay = RECONNECT_BACKOFF_S[
            reconnectAttempts.coerceAtMost(RECONNECT_BACKOFF_S.size - 1)
        ]
        reconnectAttempts++
        // The UI is told CONNECTING, not FAILED: from the user's point of view the
        // app is working on it, and painting the dial red for a recovery that is
        // about to happen on its own is the wrong report.
        sendStatus(STATUS_CONNECTING, Strings.tf("Reconnecting after %s…", reason))
        ConnectionLog.record("Auto reconnect #$reconnectAttempts in ${delay}s")
        reconnectTask?.cancel(false)
        reconnectTask = try {
            ladderScheduler.schedule({
                try {
                    if (userInitiatedStop.get() || connected.get()) return@schedule
                    // Auto fresh-scan on repeated failure: if the tunnel keeps dying on the
                    // same cached gateway (watchdog / native exit), evict the gateway cache
                    // so the retry actually scans instead of re-verifying the same dead peer.
                    // Applied to every WARP transport (MASQUE/WireGuard/WoW).
                    if (reconnectAttempts >= 2) {
                        runCatching {
                            clearEndpointCaches()
                            clearStaleWireguardCache(this)
                            ConnectionLog.record("Auto-reconnect: cleared cached gateways after repeated failure — scanning fresh")
                        }
                    }
                    startTunnel(config)
                } catch (e: Exception) {
                    ConnectionLog.record("Auto reconnect failed to start: ${e.message}")
                    scheduleAutoReconnect("start failure")
                }
            }, delay, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.RejectedExecutionException) {
            // onDestroy() may win the race with a failure callback. A terminated
            // scheduler means the service is already leaving; never crash the
            // worker while trying to schedule a retry on a dead executor.
            ConnectionLog.record("Auto reconnect skipped: scheduler is terminated")
            reconnectTask = null
            return
        }
    }

    private fun cancelAutoReconnect() {
        reconnectTask?.cancel(false)
        reconnectTask = null
        stopWatchdog()
        reconnectAttempts = 0
        unregisterConnectivityCallback()
    }

    /** Register a NetworkCallback to detect connectivity restoration and trigger immediate retry. */
    private fun registerConnectivityCallback() {
        if (connectivityCallback != null) return // Already registered
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        connectivityCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // A network change is the one thing that can flip a filtered
                // carrier back to open: the blocked verdict belongs to the link
                // we just left, not the one we just joined.
                IdentityProvisioner.clearApiBlockedCache()
                // Carrier flip (Samantel -> MCI etc): the lastconn gateway is bound to the previous
                // carrier's anycast/route. Evict it so the next connect scans fresh on the new link.
                // Applies to every WARP transport.
                runCatching {
                    clearEndpointCaches()
                    clearStaleWireguardCache(this@MsnGuardVpnService)
                    ConnectionLog.record("Network change: cleared cached gateways — next connect will scan fresh")
                }
                // Connectivity restored - reset backoff and try immediately if we're in auto-reconnect
                if (willAutoReconnect() && !connected.get() && !userInitiatedStop.get()) {
                    ConnectionLog.record("NetworkCallback: connectivity restored, resetting backoff and retrying")
                    reconnectAttempts = 0
                    reconnectTask?.cancel(false)
                    reconnectTask = runCatching {
                        ladderScheduler.schedule({
                            try {
                                if (userInitiatedStop.get() || connected.get()) return@schedule
                                val config = storedConfig
                                if (config != null) startTunnel(config)
                            } catch (e: Exception) {
                                ConnectionLog.record("Auto reconnect after network restore failed: ${e.message}")
                                scheduleAutoReconnect("network restore failure")
                            }
                        }, 0, TimeUnit.SECONDS)
                    }.onFailure {
                        ConnectionLog.record("Network restore retry skipped: scheduler is terminated")
                    }.getOrNull()
                }
            }

            override fun onLost(network: Network) {
                // Network lost - do nothing, watchdog will handle it
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()
        try {
            connectivityManager?.registerNetworkCallback(request, connectivityCallback!!)
            ConnectionLog.record("NetworkCallback registered for auto-reconnect")
        } catch (e: Exception) {
            ConnectionLog.record("NetworkCallback registration failed: ${e.message}")
            connectivityCallback = null
            connectivityManager = null
        }
    }

    private fun unregisterConnectivityCallback() {
        val mgr = connectivityManager
        val cb = connectivityCallback
        if (mgr != null && cb != null) {
            try {
                mgr.unregisterNetworkCallback(cb as ConnectivityManager.NetworkCallback)
                ConnectionLog.record("NetworkCallback unregistered")
            } catch (_: Exception) {}
        }
        connectivityCallback = null
        connectivityManager = null
    }

    private fun autoReconnectEnabled(): Boolean =
        profiled()
            .getBoolean(AUTO_RECONNECT_PREF, AUTO_RECONNECT_DEFAULT)

    /**
     * Whether a dropped tunnel will be picked back up automatically.
     *
     * Both conditions matter: the feature must be on, and the user must not have
     * asked for the disconnect. Used to decide whether a drop is reported as a
     * failure (red dial, session over) or as a reconnect in progress.
     */
    private fun willAutoReconnect(): Boolean =
        autoReconnectEnabled() && !userInitiatedStop.get() && storedConfig != null && !paused.get()

    /**
     * Records that the current PLAIN transport reached the internet on this network.
     *
     * Only meaningful for the three transports the chain can use as its outer leg,
     * and only for an unchained run — inside the chain the byte counters belong to
     * Psiphon, and [raiseOuterLeg] already records that case directly and more
     * precisely.
     *
     * The threshold is deliberately the same 4 KiB the app's own verification gate
     * uses ([VERIFIED_RX_BYTES], mirroring MainActivity.VERIFY_MIN_RX_BYTES), and it
     * is on **RX only**:
     *
     *  - TX proves nothing. A dead or size-blind tunnel still sends: retransmits
     *    leave, the WireGuard health probe leaves, and none of it comes back. Every
     *    fake-connected bug in this project's history looked healthy on TX.
     *  - The floor must clear the core's own keepalive drip. The 3-second WireGuard
     *    data-plane probe pushes a few hundred bytes through a completely dead
     *    tunnel, so `rx > 0` would happily record a transport that carries nothing.
     *
     * Latches per session via [plainTransportRecorded] so this is one boolean test
     * per traffic sample once it has fired, not a SharedPreferences write per second.
     */
    private fun recordWorkingPlainTransport(rx: Long) {
        if (plainTransportRecorded) return
        if (chainMode || psiphonVpnMode) return
        if (rx < VERIFIED_RX_BYTES) return
        val transport = currentProtocol.lowercase()
        if (transport !in CoreConfig.CHAIN_OUTER_LADDER) return
        plainTransportRecorded = true
        profiled().edit()
            .putString(CoreConfig.PLAIN_WORKING_TRANSPORT_PREF, transport)
            .apply()
        ConnectionLog.record(
            "$currentProtocol carried real traffic on this network — " +
                "recorded as history"
        )
    }

    /**
     * Transport NAME of the last successful auto rung (per inner tunnel).
     *
     * Written alongside [CoreConfig.CHAIN_OUTER_PREF] (its index) so a ladder
     * reorder can be detected: an index alone cannot say which transport it
     * meant once the order changes. Both are history — nothing reads them to
     * decide a connect — and neither picks the starting rung.
     */
    private val CHAIN_OUTER_TRANSPORT_PREF = "chain_outer_transport"
    private val CHAIN_OUTER_TRANSPORT_TOR_PREF = "chain_outer_transport_tor"

    private fun chainOuterTransportPref(inner: String): String =
        if (inner == "Tor") CHAIN_OUTER_TRANSPORT_TOR_PREF else CHAIN_OUTER_TRANSPORT_PREF

    /**
     * Try each WARP transport in turn until one is carrying traffic.
     *
     * Returns the label of the transport that came up, or null when none did.
     *
     * Every automatic raise starts at the head of [CoreConfig.CHAIN_OUTER_LADDER]
     * — MASQUE — and then walks the rest in order (3.4.69). What last carried the
     * leg, and what last carried plain traffic on this carrier, are still
     * recorded, but they are history: they no longer choose the starting rung. A
     * rung the carrier blocks does not fail fast — MASQUE keeps scanning gateways
     * until its budget expires — so a wrong start costs the user most of a
     * minute, and the name-tested MASQUE rung is the one worth spending that
     * minute on.
     *
     * Each rung gets its own budget (see [chainOuterBudgetMs]) and the core is fully
     * stopped between attempts: `aether_start_json` refuses to run twice
     * concurrently (its RUNNING compare_exchange returns "already running"), so the
     * next rung would fail instantly if the previous one were still unwinding.
     */
    private fun raiseOuterLeg(inner: String = "Psiphon"): String? {
        // Auto gives the whole ladder; a pinned transport gives just that one, with
        // no fallback — a pin exists to stop the app spending a minute on transports
        // the user already knows their carrier blocks.
        //
        // Tor and Psiphon read separate pins: the same outer leg suits them
        // differently, and the settings screen offers each its own row.
        val forTor = inner == "Tor"
        val ladder = CoreConfig.chainOuterCandidates(this, forTor)
        val auto = ladder.size > 1
        // 3.4.69: an automatic raise always begins at the head of the ladder,
        // MASQUE — the rung this carrier's filter leaves standing. What last
        // worked is still recorded below (history for a support log), but it no
        // longer picks the start: honouring it put WireGuard
        // first on every phone that had ever carried it, and a rung the carrier
        // blocks does not fail fast here (MASQUE can spend its whole budget
        // scanning gateways), so the wrong start costs most of a minute.
        val start = 0

        if (!auto) {
            ConnectionLog.record(
                "Chain: outer transport pinned to ${CoreConfig.chainOuterLabel(ladder[0])}"
            )
        } else {
            ConnectionLog.record(
                "Chain: auto outer ladder " +
                    ladder.joinToString(" → ") { CoreConfig.chainOuterLabel(it) }
            )
        }

        for (offset in ladder.indices) {
            if (stopRequested.get()) return null
            val index = (start + offset) % ladder.size
            val protocol = ladder[index]
            val label = CoreConfig.chainOuterLabel(protocol)
            val budget = chainOuterBudgetMs(protocol)

            // The core must be fully idle before this rung starts. If a previous
            // rung is still unwinding, `startProxy` returns "already running"
            // immediately while `isRunning`/`isReady` still describe the OLD tunnel
            // — so awaitOuterProxy would accept a rung that never started. Refusing
            // to continue is the only safe answer; the alternative is handing the
            // inner leg a proxy backed by a tunnel that is being torn down.
            if (NativeCore.isRunning()) {
                ConnectionLog.record("Chain: core still busy; cannot start the $label leg")
                return null
            }

            ConnectionLog.record(
                "Chain leg 1/2 attempt ${offset + 1}/${ladder.size}: " +
                    "$label → SOCKS ${CoreConfig.CHAIN_SOCKS_PORT} (${budget / 1000}s budget)"
            )
            sendStatus(STATUS_CONNECTING, Strings.tf("Connecting %s…", Strings.t(label)))

            if (!IdentityProvisioner.hasIdentity(this@MsnGuardVpnService, protocol)) {
                val identity = IdentityRelayClient.provision(this@MsnGuardVpnService, protocol) { stopRequested.get() }
                if (!identity.success) {
                    ConnectionLog.record("Chain: $label relay identity unavailable; trying existing core path")
                }
            }
            val config = CoreConfig.chainOuterJson(this, protocol)
            // 2.3.0 config is the process environment, not the JSON blob. The
            // outer leg must move the engine's SOCKS listener aside to
            // CHAIN_SOCKS_PORT, which is what listenOverride does in [env].
            CoreConfig.applyEnv(CoreConfig.env(this, protocol, CoreConfig.CHAIN_SOCKS_PORT))
            val started = runCatching {
                // Provisions or loads this protocol's identity. MASQUE and WireGuard
                // keep separate ones, and a failure here (a refused registration, no
                // network) is this rung's failure, not the chain's.
                NativeCore.prepare(config)
                Thread({
                    // Guarded for the same reason as the Tor front proxy's relay
                    // threads: this is a bare thread, so anything escaping it goes
                    // to the default handler and takes the process down instead of
                    // failing this one rung.
                    try {
                        // NON-BLOCKING in aether 2.3.0: 0 means the job was
                        // accepted and is running. Only a non-zero result is a
                        // failure — reading 0 as an exit made this leg report
                        // itself dead the instant it started.
                        val result = NativeCore.startProxy(config)
                        if (result != 0 && !stopRequested.get()) {
                            val detail = NativeCore.lastError()
                                .ifBlank { "exited with code $result" }
                            ConnectionLog.record("Chain: $label leg ended: $detail")
                            // Only a failure once this rung was the accepted one is the
                            // chain's failure. Before that, ending is how a rung is
                            // rejected and raiseOuterLeg moves on — reporting FAILED
                            // there would abort the ladder on its first miss.
                            if (chainOuterCommitted) {
                                // sealOnDrop: a committed rung dying is the one Psiphon
                                // or Tor drop that never reaches onTunnelLost, so the
                                // kill switch has to be offered it here. failAndStop
                                // itself checks that tun2socks was routing, so a rung
                                // that dies while the inner leg is still dialling is
                                // still treated as a failed connect and does not seal.
                                failAndStop(
                                    Strings.tf("The %s tunnel carrying %s dropped", Strings.t(label), Strings.t(inner)),
                                    sealOnDrop = true,
                                )
                            }
                        }
                    } catch (t: Throwable) {
                        ConnectionLog.record("Chain: $label leg threw: ${t.message}")
                        if (chainOuterCommitted && !stopRequested.get()) {
                            failAndStop(
                                Strings.tf("The %s tunnel carrying %s dropped", Strings.t(label), Strings.t(inner)),
                                sealOnDrop = true,
                            )
                        }
                    }
                }, "chain-outer-$protocol").start()
            }.isSuccess

            if (!started) {
                ConnectionLog.record("Chain: $label could not be prepared: ${NativeCore.lastError()}")
                stopOuterLeg()
                continue
            }

            if (awaitOuterProxy(budget)) {
                // Remember what worked: history for a support log, not a
                // starting point — the next automatic raise still begins at
                // MASQUE. Only meaningful for the full ladder:
                // with a pin there is one entry and the index would refer to the
                // wrong transport later.
                if (auto) {
                    profiled().edit()
                        .putInt(CoreConfig.CHAIN_OUTER_PREF, index)
                        .putString(chainOuterTransportPref(inner), protocol)
                        .apply()
                }
                chainOuterCommitted = true
                ConnectionLog.record("Chain: $label is carrying the outer leg")
                return label
            }

            if (stopRequested.get()) return null
            if (auto) {
                ConnectionLog.record(
                    "Chain: $label did not come up in ${budget / 1000}s; trying the next transport"
                )
            } else {
                // A pin has nothing to fall back to, by design.
                ConnectionLog.record(
                    "Chain: $label did not come up in ${budget / 1000}s and it is pinned; " +
                        "switch the outer transport to Auto in settings to try the others"
                )
            }
            stopOuterLeg()
        }
        return null
    }

    /**
     * How long a given outer transport gets before the chain moves on.
     *
     * Not uniform, because their failure modes are not. MASQUE does not fail fast
     * when blocked — it keeps scanning gateways until its own budget runs out — so
     * its number is a cap on that scan rather than a timeout on a dial. WireGuard
     * either handshakes quickly or is being dropped. WoW has to raise two tunnels
     * in sequence, so it needs the most.
     *
     * The totals matter: worst case is the sum, spent only on the first connect
     * from a SIM whose usual transport is blocked, since the winner is remembered.
     */
    private fun chainOuterBudgetMs(protocol: String): Long = when (protocol) {
        "masque" -> 50_000L
        "wireguard" -> 40_000L
        else -> 60_000L
    }

    /**
     * Stop the outer leg and wait for the core to actually let go.
     *
     * `aether_stop` only sets a flag; RUNNING stays true until the tunnel task
     * unwinds and drops its guard. Starting the next rung before that returns
     * "Aether tunnel already running" and the rung fails for the wrong reason.
     */
    private fun stopOuterLeg() {
        NativeCore.stop()
        val deadline = SystemClock.elapsedRealtime() + OUTER_STOP_GRACE_MS
        while (NativeCore.isRunning() && SystemClock.elapsedRealtime() < deadline) {
            try {
                Thread.sleep(200)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
        if (NativeCore.isRunning()) {
            ConnectionLog.record("Chain: previous outer leg is still shutting down")
        }
    }

    /**
     * Wait until the outer leg is genuinely ready to carry Psiphon.
     *
     * Gated on `aether_is_ready()`, NOT on the SOCKS port accepting a connection.
     * That distinction is the whole point: `socks::serve` binds its listener as soon
     * as the userspace netstack exists, before the tunnel behind it is validated, so
     * a port probe returns true almost immediately and would hand Psiphon a proxy
     * with nothing behind it. READY is set by `mark_ready()`, which the core only
     * calls once its data path is up — for MASQUE after data-plane validation, for
     * WoW after both legs are established.
     *
     * The port is then checked as well, since a ready tunnel with an unbound
     * listener would still fail Psiphon's UpstreamProxyURL validation.
     */
    private fun awaitOuterProxy(budgetMs: Long): Boolean {
        val startedAt = SystemClock.elapsedRealtime()
        val deadline = startedAt + budgetMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested.get()) return false
            // A dead rung stops the core outright, so there is nothing left to wait
            // for — but only after it has had time to set RUNNING at all. The caller
            // has just spawned startProxy on another thread, and treating that gap as
            // "the rung died" would reject every rung the instant it was started.
            val elapsed = SystemClock.elapsedRealtime() - startedAt
            if (elapsed > OUTER_START_GRACE_MS && !NativeCore.isRunning()) return false
            if (NativeCore.isReady() && outerProxyAccepts()) return true
            try {
                Thread.sleep(300)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        return false
    }

    /** Whether the core's chained SOCKS listener is accepting connections. */
    private fun outerProxyAccepts(): Boolean = runCatching {
        java.net.Socket().use { probe ->
            probe.connect(
                java.net.InetSocketAddress("127.0.0.1", CoreConfig.CHAIN_SOCKS_PORT),
                1_000,
            )
        }
    }.isSuccess

    /**
     * Start a tunnel. Always whole-device VPN mode — proxy mode was removed, so
     * there is no longer a `vpnMode` parameter to branch on.
     */
    /**
     * Whole-phone TUN for a Proton session already connected by ProtonConnect.
     * The inner Proton WireGuard tunnel is the core proxy on CoreConfig.SOCKS_PORT;
     * device traffic is forwarded there by the selected tun engine, exactly like
     * every other userspace-tunnel transport. Order: gate opened first, TUN last.
     */
    private fun startProtonDeviceTunnel() {
        worker.execute {
            try {
                val address = Tun2SocksManager.selectPrivateAddress()
                val mtu = Tun2SocksManager.VPN_INTERFACE_MTU
                currentTunMtu = mtu
                currentProtocol = "PROTON"
                ConnectionLog.record("Proton: WHOLE_PHONE creating TUN for device routing")
                tun = Builder()
                    .setSession("MSN-GUARD")
                    .setMtu(mtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                    .addDnsServer(address.router)
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                vpnModeActive.set(true)
                if (!TunEngineManager.start(this, tun!!, CoreConfig.SOCKS_PORT, mtu = mtu, proton = true)) {
                    error("Could not start device routing")
                }
                activeSocksPort = CoreConfig.SOCKS_PORT
                TunnelStatus.isNativeTunMode = false
                TunnelStatus.isProxyMode = false
                connected.set(true)
                protonTunState = "ready"
                sendStatus(STATUS_CONNECTED, Strings.t("Proton connected"))
                ConnectionLog.record("Proton: WHOLE_PHONE TUN ready via 127.0.0.1:${CoreConfig.SOCKS_PORT}")
                startWatchdog()
            } catch (e: Exception) {
                protonTunReason = e.message ?: "device tunnel failed"
                protonTunState = "failed"
                ConnectionLog.record("Proton: WHOLE_PHONE failed - $protonTunReason")
                failAndStop(protonTunReason)
            }
        }
    }

    private fun startTunnel(config: String) {
        // One fingerprint per connect round: a random mode is drawn here and every
        // handshake of this round — the gateway scan, the name tests and the live
        // tunnel — uses that one shape, so a name is never proven under one
        // ClientHello and then carried by another.
        TlsFingerprint.beginRound()
        // Satisfy the startForeground contract BEFORE any early return: a tile
        // tap on an already-live (Foxy-invisible) session used to reach this
        // guard and bounce without ever calling startForeground for the
        // startForegroundService that brought us here.
        startAsForeground()
        if (!connected.compareAndSet(false, true)) return
        // Claims the service for this session. Every worker below captures the value
        // it saw here, so a teardown block that runs late can recognise that a newer
        // session has taken over and keep its hands off the lifecycle.
        val generation = ++sessionGeneration
        // Fresh diagnostics state for this session: establish time is re-stamped
        // when the new TUN lands, and the one-shot tunnel probe re-arms.
        TunnelDiagnostics.resetSession()
        // 3.5.59 item 3: a new start supersedes the refusal row of the last one.
        v2RefusalReason = null
        // A start supersedes any pending retry, whoever asked for it.
        reconnectTask?.cancel(false)
        reconnectTask = null
        nativeExitWasUnexpected = false
        // The protocol of THIS config, parsed before anything consults it:
        // exitPin() compares the saved pin against it, and a stale value from
        // the previous session would let a pin saved for one transport be
        // injected into another.
        // Fresh-scan gate: honoured on every WARP/masque transport (same for WireGuard/WoW).
        // "Fresh scan next time" must ACTUALLY scan — evict every on-disk gateway cache
        // (lastconn rings + masque JSON + exit pin) and flip the pref back to cache so
        // the gate is one-shot ("next time", not "forever").
        runCatching {
            val disc = profiled().getString(ENDPOINT_DISCOVERY, "cache")?.lowercase()
            if (disc == "fresh") {
                clearEndpointCaches()
                clearExitPin("fresh scan requested")
                profiled().edit().putString(ENDPOINT_DISCOVERY, "cache").apply()
                ConnectionLog.record("Fresh scan: cleared cached gateways — scanning anew")
                // Also clear the wireguard/masque shared cache helper for older installs
                clearStaleWireguardCache(this)
            }
        }

        currentProtocol = config.substringAfter("\"protocol\":\"").substringBefore('"').uppercase()
        currentVpnIp = ""
        // Real connect steps for this transport — drives the "· n/N" counter
        // on the connecting line (and gates the log-driven milestone mapper to
        // this session's CONNECTING phase). Tor reports a continuous bootstrap
        // percentage instead, so it gets no step counter.
        connectStepsTotal = when {
            currentProtocol.contains("TOR") -> 0
            currentProtocol.contains("SHARD") -> 4
            currentProtocol.startsWith("V2-") -> 4
            currentProtocol.contains("LANTERN") -> 5
            currentProtocol.contains("FOXY") -> 5
            currentProtocol.contains("PSIPHON") -> 4
            else -> 5 // WireGuard / MASQUE / WoW / MIM and the chain ladder
        }
        // MTU auto-scan: every connect starts its own scan context — no stale
        // value from the previous tunnel can reach a different transport
        // (MtuAutoScan doc explains why this matters for the chain's per-rung env).
        currentTunMtu = Tun2SocksManager.VPN_INTERFACE_MTU
        MtuAutoScan.markSessionStart()
        // Exit-country preference: latched for the whole session, like
        // proxyMode below. The rotation must not change target mid-flight, and
        // the budget resets here so a quick reconnect (which passes straight
        // through startTunnel) keeps its remaining rotations while a fresh
        // user connect gets all of them back.
        val wantedCountry = profiled()
            .getString(EXIT_COUNTRY_PREF, EXIT_COUNTRY_AUTO)?.trim()?.uppercase(Locale.US)
        sessionExitCountry = wantedCountry?.takeIf { it != EXIT_COUNTRY_AUTO && it.length == 2 }
        exitCountryEvaluated = false
        // AI MODE (v1.9.7): the preference is only honoured on GOOL (WoW). The
        // field reports are unambiguous — a manual GB endpoint carried traffic
        // on WoW and never on MASQUE/WireGuard — and MASQUE cannot even dial a
        // forced MASQUE peer on a WireGuard port (its port list has no 890).
        // Latching null here, for any transport but GOOL, is the whole fix:
        // the chip is GOOL-only in the UI, and this guard is what enforces it
        // even for a stale pref left by an older build (setAiMode wrote GB
        // under MASQUE in ≤1.9.6) or a restored backup.
        if (sessionExitCountry != null && (currentProtocol != "GOOL" ||
                // Gool-over-masque: the exit follows where the masque tunnel
                // hands the inner registration, not a gateway this service can
                // force — a forced WG-style seed would be dialed as the masque
                // outer peer and never handshake. The chase stays classic-only.
                // WireGuard over MASQUE (3.2.45) arms the same masque carrier,
                // so the chase is nulled there too.
                (CoreConfig.goolOverMasque(this) || CoreConfig.wgOverMasque(this)))
        ) {
            sessionExitCountry = null
        }
        // PREFERRED-EXIT PIN: the endpoint a previous session verified exits in
        // the wanted country is tried FIRST, as a forced peer. This is the
        // "start with the tested English endpoint" half of the ordering; the
        // caches were already cleared when it was banked, so the fall-through
        // after a failed pin is a fresh scan — "if it fails, continue with the
        // rest". Only on a direct WARP connect with the preference active:
        // the chain's outer legs scan by design (CoreConfig.forced_peer), a
        // pin makes no sense for a transport it did not come from, and a
        // user's own manual endpoint (already in forced_peer) always wins
        // over ours.
        //
        // When no pin exists yet, the REMOTE-POLICY seeds fill the slot: the
        // one gateway this phone ever measured exiting GB is not in any seed
        // list the core walks, so a fresh preference connect would spend its
        // whole rotation budget re-rolling the IR/DE anycast. A policy seed
        // ranks BELOW a banked pin (measured on this device) and the pin
        // machinery verifies it: if the forced peer's exit matches, it is
        // banked as a real pin; if not, the rotation drops it and scans.
        var exitPinPeer = if (sessionExitCountry != null &&
            !config.contains(CHAIN_PROTOCOL_MARKER) &&
            !config.contains("\"forced_peer\"")
        ) {
            exitPin()
        } else {
            null
        }
        // A fresh install on a filtered carrier cannot register a device against
        // the Cloudflare account API, so no WARP transport can handshake. When
        // that is the situation and SHARD is already carrying traffic, route the
        // registration through its SOCKS listener for this one connect. Absent
        // on every later connect: the identity file exists by then and the core
        // loads it instead of registering.
        //
        // Only the WARP transports need this — Psiphon, Tor and SHARD have no
        // account API at all, and the chain's own outer leg handles its own
        // registration separately.
        // The identity decision touches the network (an API probe) and may have
        // to raise xray, so it cannot run on the main thread — ACTION_CONNECT
        // arrives there. Deferred into the worker below, which rebuilds
        // effectiveConfig once it knows the answer.
        // Registration is ECH inside the engine itself (FCAE aether 2.3.0:
        // `registration went over ECH` — the engine fetches the ECHConfigList
        // for cloudflare-ech.com via udp://1.1.1.1:53 and never needs a SHARD
        // uplink to reach the account API). No probe, no SHARD session, no
        // timeout: the core provisions on its own link, exactly as in the FCAE
        // log you sent.
        if (sessionExitCountry != null &&
            exitPinPeer == null &&
            !config.contains(CHAIN_PROTOCOL_MARKER) &&
            !config.contains("\"forced_peer\"")
        ) {
            // Skip every seed this chase already spent: a rotation proved it
            // wrong (or dead) and reconnecting onto it again would burn the
            // whole budget on one endpoint. This replaces the single-seed
            // skip of v1.9.6 — the chase now walks the whole policy list
            // (GB, US, IT) in file order before it ever falls back to a scan.
            val triedSeeds = exitSeedHistory.toSet()
            val seed = RemotePolicy.exitEndpointsFor(this, AI_COUNTRIES, currentProtocol)
                .firstOrNull { it.endpoint !in triedSeeds }
            if (seed != null) {
                exitPinPeer = seed.endpoint
                consumedExitSeed = seed.endpoint
                exitSeedHistory.add(seed.endpoint)
                ConnectionLog.record(
                    "AI Mode seed from policy: ${seed.endpoint} (${seed.country})"
                )
            }
        }
        var effectiveConfig = if (exitPinPeer != null) {
            runCatching {
                val json = JSONObject(config)
                json.put("forced_peer", exitPinPeer)
                json.toString()
            }.getOrElse { config }
        } else {
            config
        }
        // Must be set AFTER the pin decision above and must not be reset below:
        // the fail paths clear the pin only when this is true, and an
        // unconditional reset a few lines down would disable that safety and
        // loop the reconnect on a dead endpoint.
        startedWithExitPin = exitPinPeer != null
        storedConfig = effectiveConfig
        unpinnedStoredConfig = if (exitPinPeer != null) config else null
        // The budget is spent across the whole chase, not per reconnect: a
        // rotation's own startTunnel pass (and a notification Reconnect, the
        // same machinery) must inherit what is left rather than being handed
        // a fresh three. Only a genuinely new user-initiated connect resets
        // it, which is what the pending flag distinguishes.
        if (exitRotationPending.compareAndSet(true, false)) {
            if (sessionExitCountry == null) exitRotationsLeft = 0
        } else {
            // A genuinely new user-initiated connect: the whole chase starts
            // over, so the seed the previous chase burned is eligible again —
            // endpoints drift, and "wrong this hour" is not "wrong forever".
            consumedExitSeed = null
            exitSeedHistory.clear()
            // v1.9.7: the budget IS the seed walk. Every AI-country seed in
            // the policy file gets exactly one attempt; a wrong-exit verdict
            // moves the chase to the NEXT seed rather than gambling the
            // anycast again. When the list runs out the chase keeps the exit
            // it has — a working tunnel beats a perfect one, and this is the
            // same ceiling that stopped the unbounded evening loop in 1.9.6.
            exitRotationsLeft = if (sessionExitCountry != null) {
                RemotePolicy.exitEndpointsFor(this, AI_COUNTRIES, currentProtocol).size
                    .coerceAtLeast(EXIT_ROTATION_BUDGET)
            } else {
                0
            }
        }
        // The country belongs to the session that just ended. Left set, the
        // notification would label a fresh tunnel with the previous exit's
        // country until something overwrote it.
        currentCountry = ""
        currentCountryIso = ""
        // The previous tunnel's exit belongs to the previous tunnel. Cleared here
        // as well as in stopTunnel because a reconnect goes straight from one
        // startTunnel to the next, and a stale address would otherwise be handed
        // to the UI as this session's measurement.
        lastExitIp = ""
        currentPing = ""
        // Every new tunnel makes the core start counting bytes from zero again
        // (rx_total/tx_total are locals inside tun::bridge). Anything here that
        // still holds the previous session's totals would then be compared
        // against a counter that just went backwards, so it all has to be reset
        // together, before the first sample of the new session arrives.
        resetSessionTraffic()
        // Per-session, like the traffic counters: a reconnect goes straight from one
        // startTunnel to the next, and carrying the previous session's count over
        // would spend the rotation budget before the new session had used any of it.
        shardRotations = 0
        shardStrikes = 0
        shardLastTx = -1L
        shardLastRx = -1L
        // Native byte-watch uses the same per-session discipline: the new core
        // starts counting from zero, so a stale baseline from the previous
        // session would read as "counter went backwards" and reset forever.
        nativeLastTx = -1L
        nativeLastRx = -1L
        nativeIdleTicks = 0
        // 2.3.15: armed here, before the tunnel exists, not only from
        // waitForSocksReady(). The counters are cumulative atomics inside the
        // engine, so an early poll reads zeros and is harmless; arming it only
        // post-CONNECT was the bug when the listener came up late (the deadline
        // path) and waitForSocksReady returned without ever arming it.
        stopWarpTrafficPolling()
        startWarpTrafficPolling()
        warpStatsTick = 0
        stopRequested.set(false)
        // Latched for the whole session — see [proxyMode]. Read once, here, so a
        // mid-session change of the setting cannot make teardown take the wrong
        // path.
        proxyMode = CoreConfig.proxyOnly(this)
        // FALSE in proxy mode, and that is what makes protectSocket() a no-op there:
        // protect() only means anything against a TUN this service established, and
        // in proxy mode no TUN exists, so calling it would be asking the framework to
        // exempt sockets from an interface that was never built.
        vpnModeActive.set(!proxyMode)
        // Belt and braces with the clear in stopTunnel(): a reconnect goes straight
        // from one startTunnel to the next without necessarily passing through the
        // teardown path, and these two flags decide whether this session counts as
        // "plain" for recordWorkingPlainTransport(). The branches below set them
        // again for the Psiphon and chained paths.
        chainMode = false
        psiphonVpnMode = false
        startAsForeground()

        // PROXY MODE: every transport except Tor can do it.
        //
        // Psiphon produces a listener natively (LocalSocksProxyPort on its Go
        // controller). MASQUE/WireGuard/WoW produce one through the core's
        // no-`tun_fd` branch in main.rs: it builds the userspace netstack and runs
        // `socks::serve` instead of `tun::bridge`. That is not a new code path —
        // it is exactly what the chain's outer leg has been doing in the field, so
        // the only thing that ever blocked these transports here was this check.
        //
        // Both CONNECT and UDP ASSOCIATE are implemented there (socks.rs), so
        // Telegram's voice calls and any UDP flow work, which is the one thing a
        // general-purpose SOCKS listener has to get right.
        //
        // TOR IS STILL REFUSED, and for an unchanged reason: what tun2socks talks
        // to is TorSocksFront, a udpgw-speaking bridge rather than a general SOCKS
        // server. Its `CMD_UDP_ASSOCIATE` path does not exist — it answers
        // REP_CMD_NOT_SUPPORTED — so an app pointed at it would fail on its first
        // UDP flow with no useful error. Tor's own SocksPort is the general server,
        // and LAN sharing publishes that instead; see writeTorrc.
        //
        // PSIPHON-OVER-WARP passes on purpose: its marker contains "PSIPHON", and
        // what it produces is still a Psiphon listener with the WARP leg underneath.
        if (proxyMode && currentProtocol.contains("TOR")) {
            connected.set(false)
            failAndStop(
                Strings.t("SOCKS proxy mode cannot use Tor — switch to another transport, ") +
                    "or set Tunnel type back to VPN"
            )
            return
        }

        // SHARD IS REFUSED IN PROXY MODE TOO, for a different reason than Tor.
        //
        // xray could serve a proxy perfectly well — it speaks general SOCKS5 with
        // UDP ASSOCIATE, which is precisely what Tor's front-end cannot. What is
        // missing is a byte counter: nothing in this app would be in that data
        // path, so the session would report 0 B forever and MainActivity's own
        // byte watch would paint a working proxy as "no traffic is passing". In VPN
        // mode ShardSocksFront sits in the path and counts.
        //
        // Nothing is lost by refusing: Share over LAN is what proxy mode is really
        // wanted for, and SHARD publishes its listener on the LAN from VPN mode —
        // xray binds 0.0.0.0 while tun2socks keeps using loopback — so a Windows
        // machine can use the tunnel with the whole phone still routed.
        if (proxyMode && currentProtocol.contains("SHARD")) {
            connected.set(false)
            failAndStop(
                Strings.t("SHARD runs as a VPN, not a SOCKS proxy — set Tunnel type back to ") +
                    "VPN; Share over LAN works there"
            )
            return
        }
        // A saved V2Ray-family config is the same xray + front-end shape as
        // SHARD, so it is a VPN session too and refuses proxy mode the same way.
        if (proxyMode && currentProtocol.startsWith("V2-")) {
            connected.set(false)
            failAndStop(
                Strings.t("This config runs as a VPN, not a SOCKS proxy — set Tunnel type back to ") +
                    "VPN; Share over LAN works there"
            )
            return
        }

        // 3.4.59: MASTERDNS is no longer refused in proxy mode — see
        // startMasterDnsProxy(); the whole MASTERDNS family publishes a real
        // SOCKS proxy there instead of taking the whole device.

        // PSIPHON-OVER-WARP must be tested before the plain PSIPHON branch: its
        // protocol name contains "PSIPHON" too, so the order of these checks is
        // what keeps the chain from being started as an ordinary Psiphon tunnel.
        if (currentProtocol.contains(CHAIN_PROTOCOL_MARKER)) {
            startChainTunnel()
            return
        }

        // Lantern's Radiance sidecar owns the tunnel data path (3.4.0): the
        // service establishes the VpnService TUN, hands its fd to the engine
        // and the engine's box drives it directly — like the official app.
        if (currentProtocol.contains("LANTERN")) {
            if (proxyMode) {
                connected.set(false)
                failAndStop("Lantern requires VPN mode — switch Tunnel type back to VPN")
                return
            }
            startLanternTunnel()
            return
        }

        // SHARD before TOR and PSIPHON for the same reason those two come before
        // the core: the Rust core is never started on this path, so it must not
        // fall through to NativeCore.attach().
        if (currentProtocol.contains("FOXY")) {
            startFoxyTunnel()
            return
        }

        if (currentProtocol.contains("SHARD")) {
            startShardTunnel()
            return
        }

        // A saved V2Ray-family config (the DNS page's V2 cards). Its own
        // branch, before every other transport, because its protocol marker
        // ("V2-<type>") is deliberately unlike SHARD's and MASTERDNS's.
        if (currentProtocol.startsWith("V2-")) {
            startV2Tunnel()
            return
        }

        // MASTERDNS (3.4.31): the Go engine owns a local SOCKS5 (127.0.0.1:10886)
        // and, since 3.4.75, tun2proxy drives the device TUN into it with its
        // virtual DNS — the same data-path shape as Foxy, with one userspace hop
        // less than the Hev + mapdns pair it replaced. SlipNet profiles are the
        // exception and keep Hev and mapdns. The Rust core is never started on
        // this path.
        if (currentProtocol.contains("MASTERDNS")) {
            startMasterDnsTunnel()
            return
        }

        // TOR is checked before PSIPHON only for symmetry with the chain marker
        // above; "TOR" and "PSIPHON" do not overlap as substrings, so the order
        // between these two is not load-bearing.
        if (currentProtocol.contains("TOR")) {
            startTorTunnel()
            return
        }

        // PSIPHON: callback-driven lifecycle — MUST NOT enter try/finally.
        // The finally block calls stopSelf() which destroys the service and kills Psiphon.
        if (currentProtocol.contains("PSIPHON")) {
            // In proxy mode this must stay FALSE: it is what onConnected() reads to
            // decide whether to start tun2socks, and the whole point of proxy mode
            // is that nothing is routed device-wide. The dead `if (!psiphonVpnMode)`
            // arm in onConnected() is the proxy path — this is what reaches it.
            psiphonVpnMode = !proxyMode
            psiphonVpnActivated = false
            // Start from the rung that last worked on this device. On the first
            // ever connect, or after a full ladder failure, this is rung 0.
            // chainMode is false on this path, so both the ladder and the key are
            // the unchained ones.
            ladderIndex = rememberedRungIndex()
            ladderAttempts = 0
            armRegionPhase()
            worker.execute {
                try {
                    ConnectionLog.record("Preparing PSIPHON identity")
                    // PROXY MODE: no TUN, no consent, no tun2socks. Psiphon binds the
                    // user's port itself and onConnected() stops at "ready".
                    if (proxyMode) {
                        val proxyPort = CoreConfig.proxyListenPort(this@MsnGuardVpnService)
                        activeSocksPort = proxyPort
                        ConnectionLog.record(
                            "SOCKS proxy mode — no VPN interface; Psiphon will listen on 127.0.0.1:$proxyPort"
                        )
                        startPsiphonTunnel()
                        sendStatus(STATUS_CONNECTING, Strings.t("Psiphon starting..."))
                        return@execute
                    }
                    // Create the TUN first, then start Psiphon: this stops Psiphon's
                    // NetworkMonitor seeing tun0 appear as a network change, which
                    // used to cause a 13-second restart loop.
                    val socksPort = CoreConfig.SOCKS_PORT

                    // Address plan comes from tun2socks: the interface gets
                    // .ipAddress while lwIP answers on .router, which is also
                    // the DNS resolver the system will use. These must not be
                    // swapped or lwIP drops every packet.
                    val address = Tun2SocksManager.selectPrivateAddress()

                    ConnectionLog.record("Creating TUN interface BEFORE Psiphon starts")
                    val psiphonMtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.PSIPHON, Tun2SocksManager.VPN_INTERFACE_MTU)
                    currentTunMtu = psiphonMtu
                    ConnectionLog.record("MTU: $psiphonMtu for Psiphon")
                    // Resolvers for this interface are decided by TunnelDns, the
                    // same function the chained path uses. On the engines that own
                    // a fake-IP table the synthetic address comes first: the engine
                    // answers that query itself out of its own table, with no
                    // upstream and no tunnel needed, and the later connection is
                    // turned back into a CONNECT carrying the domain name — which
                    // Psiphon's listener forwards. That is what makes a site open on
                    // these engines at all (in 3.5 a name resolved through a public
                    // resolver inside this TUN became one refused UDP flow).
                    //
                    // The two public resolvers stay BEHIND it on this path, and the
                    // 3.5.8 device log is why: the core's own sockets are protected
                    // out of the TUN, so an address that only exists inside the TUN
                    // is not a resolver for the core, and the core resolves before
                    // it connects while the engine starts after. With this list cut
                    // down to the synthetic address alone, both engines died in
                    // `resolver.(*Resolver).ResolveIP ... resolve canceled` and
                    // `EstablishTunnelTimeout` (1m0s), on the same build that
                    // connected with BadVPN, whose list never lost 1.1.1.1.
                    val psiphonEngine = TunEnginePref.get(this@MsnGuardVpnService)
                    val psiphonResolvers =
                        TunnelDns.resolvers(psiphonEngine, address.router, realFallback = true)
                    ConnectionLog.record(
                        "DNS: psiphon → ${psiphonResolvers.joinToString(", ")}" +
                            (if (TunnelDns.isMapDnsOnly(psiphonEngine)) {
                                " (in-engine first; the core uses the rest to resolve " +
                                    "before the engine is up)"
                            } else {
                                " (engine ${TunEnginePref.label(psiphonEngine, this@MsnGuardVpnService)} has no in-engine resolver)"
                            })
                    )
                    TunnelDiagnostics.noteDnsMode(
                        if (TunnelDns.isMapDnsOnly(psiphonEngine)) "mapdns" else "custom+fallback"
                    )
                    tun = Builder()
                        .setSession("MSN-GUARD")
                        .setMtu(psiphonMtu)
                        .addAddress(address.ipAddress, address.prefixLength)
                        .addRoute("0.0.0.0", 0)
                        .addRoute(address.subnet, address.prefixLength)
                        .apply { psiphonResolvers.forEach { runCatching { addDnsServer(it) } } }
                        // Split tunnelling was ignored on this path: it only ever
                        // excluded our own package, so a user who picked apps in the
                        // Split screen and then connected with Psiphon silently got
                        // every app tunnelled. applySplitTunneling() honours the
                        // choice and still keeps our own process off the TUN in every
                        // mode — which is what lets Psiphon's own dialling resolve
                        // its CDN hostnames over the carrier link before any tunnel
                        // exists, independently of the app-facing resolvers above.
                        .applyLanAccess(tun = address)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: error("Android could not establish the VPN interface")
                    vpnModeActive.set(true)
                    ConnectionLog.record("TUN ready — now starting Psiphon on port $socksPort")
                    // Pre-save the SOCKS port so onConnected() can start tun2socks immediately.
                    activeSocksPort = socksPort
                    startPsiphonTunnel()
                    sendStatus(STATUS_CONNECTING, Strings.t("Psiphon starting..."))
                } catch (e: Exception) {
                    ConnectionLog.record("Psiphon start failed: ${e.message}")
                    sendStatus(STATUS_FAILED, e.message)
                    connected.set(false)
                    // Same reason as failAndStop's guard, and the latch is consumed
                    // the same way: a quick reconnect has a restart queued and owns
                    // the lifecycle, so a failure here must not take the service (and
                    // the VPN consent) down with it.
                    if (reconnectRequested.compareAndSet(true, false)) {
                        ConnectionLog.record("Psiphon failure during a quick reconnect; service kept alive")
                        return@execute
                    }
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
            return
        }

        worker.execute {
            try {
                ConnectionLog.record("Preparing $currentProtocol identity")
                val relayProtocol = runCatching { JSONObject(effectiveConfig).optString("protocol") }
                    .getOrDefault("").lowercase()
                if (CoreConfig.warpTransportOf(relayProtocol) != null &&
                    !IdentityProvisioner.hasIdentity(this@MsnGuardVpnService, relayProtocol)) {
                    val outcome = IdentityRelayClient.provision(this@MsnGuardVpnService, relayProtocol) { stopRequested.get() }
                    if (!outcome.success) {
                        ConnectionLog.record("Identity relay unavailable; trying existing core path")
                    } else {
                        ConnectionLog.record("Identity relay: $relayProtocol stored")
                    }
                }
                // GOOL OVER MASQUE also needs the OUTER masque identity. On a
                // fresh install — the user never connected with MASQUE, so no
                // identity was ever provisioned — the engine would register it
                // directly from the device, and the registration API does not
                // answer on this network (3.2.40 field log: four 20s timeouts
                // → watchdog → MTU retry loop); only this relay reaches it.
                // Classic gool needs no masque identity, so the relay call is
                // armed-mode only.
                if (relayProtocol == "gool" &&
                    (CoreConfig.goolOverMasque(this@MsnGuardVpnService) ||
                        CoreConfig.wgOverMasque(this@MsnGuardVpnService)) &&
                    !IdentityProvisioner.hasIdentity(this@MsnGuardVpnService, "masque")) {
                    val outcome = IdentityRelayClient.provision(this@MsnGuardVpnService, "masque") { stopRequested.get() }
                    ConnectionLog.record(
                        if (outcome.success) "Identity relay: masque stored (Gool over MASQUE)"
                        else "Identity relay: masque unavailable; core will try direct provisioning"
                    )
                }
                NativeCore.attach(this)
                // PattNG relays the core's own output line by line; an
                // in-process library has no stdout, so install the callback
                // before the engine starts. Without it a MASQUE connect that
                // fails inside identity provisioning or the scan shows the
                // user nothing but 90s of silence.
                NativeCore.setLogSink()
                // The engine dials the Cloudflare edge itself; those sockets
                // must be exempt from the VPN interface this service is about
                // to establish, or they loop back into the tunnel and every
                // dial fails with Connection refused (the 3.0.22 log on
                // Freedom: the API refused, and all 2011 scan candidates were
                // rejected in 2s with "no clean endpoint found"). Custom exit
                // never saw it because it dials 127.0.0.1, which is exempt by
                // being loopback. Registered once here, honoured for the life
                // of the process.
                NativeCore.setSocketProtector()

                // SOCKS TUNNEL TYPE on a WARP transport: no TUN, no consent, no
                // tun2socks. The core runs its userspace netstack and publishes the
                // listener itself — `startProxy` is the same entry point the chain's
                // outer leg uses, so this is a mode switch, not a new data path.
                //
                // Everything the VPN branch below gets for free from `establish()`
                // and the core's own CONNECTED event has to be arranged here instead,
                // in the order the UI depends on:
                //  * isProxyMode, or TunnelStatus.isActive() reads false over a
                //    working proxy and MainActivity.socksPort() quotes 1819 instead
                //    of the user's port.
                //  * isNativeTunMode stays FALSE: it means "the core owns a TUN and
                //    has no listener", which is the opposite of this mode, and the
                //    health check reads it to decide whether to dial 127.0.0.1.
                //  * the watchdog, armed before the blocking call.
                if (proxyMode) {
                    // WARP over SOCKS still counts through the same AETHER_STATS
                    // counters; installs the same env the VPN branch already did.
                    val _proxyProto = runCatching { org.json.JSONObject(effectiveConfig).optString("protocol") }.getOrElse { "" }.lowercase()
                    val _proxyWarpTransport = CoreConfig.warpTransportOf(_proxyProto)
                    val _proxyWarpCustom = _proxyWarpTransport != null && CoreConfig.warpExitIsCustom(this@MsnGuardVpnService, _proxyWarpTransport)
                    if (_proxyWarpTransport != null && _proxyWarpCustom) {
                        val custom = CoreConfig.warpExitCustom(this@MsnGuardVpnService, _proxyWarpTransport)
                        ConnectionLog.record("Warp Setting: custom exit (proxy mode) for ${_proxyWarpTransport.name}, starting sidecar")
                        val ok = WarpExitManager.start(this@MsnGuardVpnService, custom, CoreConfig.SOCKS_PORT)
                        if (!ok) {
                            ConnectionLog.record("Warp Setting: sidecar failed: ${WarpExitManager.lastError} — aborting Exit Node")
                            failAndStop("Exit Node sidecar failed")
                            return@execute
                        }
                    }
                    val _proxyBaseEnv = CoreConfig.envFromEffectiveConfig(this@MsnGuardVpnService, effectiveConfig)
                    CoreConfig.applyEnv(_proxyBaseEnv)
                    val port = CoreConfig.proxyListenPort(this@MsnGuardVpnService)
                    val host = CoreConfig.proxyBindHost(this@MsnGuardVpnService)
                    NativeCore.prepare(effectiveConfig)
                    TunnelStatus.isProxyMode = true
                    TunnelStatus.isNativeTunMode = false
                    ConnectionLog.record(
                        "SOCKS proxy mode — no VPN interface; $currentProtocol will listen on $host:$port"
                    )
                    if (host != "127.0.0.1") {
                        ConnectionLog.record(
                            "LAN sharing on: SOCKS $port and HTTP ${CoreConfig.HTTP_PROXY_PORT} " +
                                "are reachable from the local network"
                        )
                        ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this@MsnGuardVpnService))
                    }
                    sendStatus(STATUS_CONNECTING, "Starting $currentProtocol…")
                    // CONNECTED is not sent from here: the core emits it from
                    // mark_ready() once a data plane exists, and onEvent forwards it.
                    // Announcing it now would be the fake-connected bug again — the
                    // listener binds before the tunnel is verified.
                    // Not startWatchdog() either: aether 2.3.0's job model emits
                    // nothing, so the watchdog would run its liveness probe against
                    // a listener that does not exist yet. waitForSocksReady() arms
                    // it once the listener answers.
                    // NON-BLOCKING in aether 2.3.0: 0 means the job was accepted
                    // and is running, not that the core exited. See the VPN
                    // branch for the full reasoning; the same inversion applies
                    // here, and this proxy path had it too.
                    val proxyResult = NativeCore.startProxy(effectiveConfig)
                    // Teardown is NOT done here. `return@execute` from inside a try
                    // still runs the shared `finally`, so detaching, flushing the
                    // counters and deciding between reconnect and stopSelf all happen
                    // there once. Doing any of it here as well is what would
                    // double-schedule the reconnect: the finally re-reads
                    // nativeExitWasUnexpected and would fire a second attempt at a
                    // tunnel that is already coming back up.
                    nativeExitWasUnexpected = !stopRequested.get() && proxyResult != 0
                    if (proxyResult != 0 && !stopRequested.get()) {
                        val detail = NativeCore.lastError()
                            .ifBlank { "Tunnel exited with code $proxyResult" }
                        ConnectionLog.record("SOCKS proxy tunnel exited: $detail")
                        // Same pin discipline as the VPN branch's runtime exit.
                        if (startedWithExitPin) {
                            clearExitPin("the pinned endpoint failed")
                            startedWithExitPin = false
                            // See the VPN branch: the retry must not re-inject
                            // the peer that just died.
                            storedConfig = unpinnedStoredConfig ?: storedConfig
                        }
                        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                    } else if (proxyResult == 0 && !stopRequested.get()) {
                        ConnectionLog.record("aether job running — identity/scan in progress")
                        // See the TunEngine branch: aether 2.3.0 never reports
                        // CONNECTED on its own. In proxy mode the listener IS the
                        // deliverable, so the probe also marks TunnelStatus
                        // isProxyMode — without it isActive() stays false over a
                        // working proxy.
                        waitForSocksReady(
                            "${CoreConfig.proxyBindHost(this)}:${CoreConfig.proxyListenPort(this)}"
                        )
                        // 2.3.17: aether 2.3.0's startProxy is non-blocking — the
                        // worker must stay alive for the session, or the shared
                        // finally immediately closes the tunnel and the foreground
                        // service (the "Connecting then notification closes" report
                        // on Hev/Zeptun/Badvpn). Block here until the job actually
                        // exits or the service is asked to stop.
                        while (!stopRequested.get() && NativeCore.isRunning()) {
                            try { Thread.sleep(500) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
                        }
                    } else if (stopRequested.get()) {
                        // Not under a quick reconnect: MainActivity's DISCONNECTED
                        // branch would paint "Not connected" and the tile would flip
                        // inactive for one blink before the restart's own CONNECTING
                        // arrived. Reported the way scheduleAutoReconnect reports the
                        // same situation — the app is working on it, so say that
                        // instead of claiming the session ended.
                        if (reconnectRequested.get()) {
                            sendStatus(STATUS_CONNECTING, Strings.t("Reconnecting…"))
                        } else {
                            sendStatus(STATUS_DISCONNECTED)
                        }
                    } else if (!willAutoReconnect()) {
                        sendStatus(STATUS_FAILED, Strings.t("Tunnel stopped unexpectedly"))
                    }
                    return@execute
                }

                // VPN MODE: unified TunEngine
                // TUN → TunEngine (Hev/Zeptun/Legacy per user choice) → 127.0.0.1:1819 SOCKS → WARP.
                // So DNS and all UDP go via SOCKS ASSOCIATE + mapdns via SOCKS ASSOCIATE + mapdns.
                // Aether 2.3.0 reads its whole config from AETHER_*; install it before the
                // engine starts. The engine owns no TUN — it publishes the SOCKS listener
                // AETHER_SOCKS names and the TunEngine below bridges the VPN interface to it.
                // Warp Setting — per-transport (Masque / WireGuard / WoW): bring up the
                // shared WarpExit sidecar (xray on 1826) for whichever WARP transport
                // this connect is actually using. WireGuard's xray stack is the same
                // SOCKS → VLESS chain Masque uses (see CoreOutboundBuilder parity).
                val _warpProto = runCatching { org.json.JSONObject(effectiveConfig).optString("protocol") }.getOrElse { "" }.lowercase()
                val _warpTransport = CoreConfig.warpTransportOf(_warpProto)
                val _exitCustom = _warpTransport != null && CoreConfig.warpExitIsCustom(this@MsnGuardVpnService, _warpTransport)
                val _warpOverV2ray = _exitCustom && _warpTransport != null &&
                    CoreConfig.warpExitChainMode(this@MsnGuardVpnService, _warpTransport) == CoreConfig.WARP_EXIT_CHAIN_WARP_OVER_V2RAY
                if (_warpTransport == null) {
                    ConnectionLog.record("Warp Setting: not a WARP transport (proto=${_warpProto.ifBlank { "none" }}) — sidecar skipped")
                } else if (!_exitCustom) {
                    ConnectionLog.record("Warp Setting: ${_warpTransport.name} is Direct (Freedom) — sidecar skipped")
                }
                if (_warpTransport != null && _exitCustom) {
                    val custom = CoreConfig.warpExitCustom(this@MsnGuardVpnService, _warpTransport)
                    val chainLabel = if (_warpOverV2ray) "Warp Over V2ray" else "V2ray Over Warp"
                    if (_warpOverV2ray) {
                        runCatching { JSONObject(effectiveConfig).put("socks_proxy", "127.0.0.1:${WarpExitManager.SOCKS_PORT}") }
                            .onSuccess { effectiveConfig = it.toString() }
                            .onFailure { ConnectionLog.record("Warp Setting: could not prepare reverse upstream") }
                    }
                    ConnectionLog.record("Warp Setting: custom exit requested for ${_warpTransport.name} mode=$chainLabel")
                    val ok = if (_warpOverV2ray) {
                        // PattNG/Aether reverse-chain contract: Xray owns a mixed
                        // UDP-capable inbound and routes it to the parsed custom
                        // outbound; Aether is started with this inbound as upstream.
                        WarpExitManager.start(this@MsnGuardVpnService, custom, CoreConfig.SOCKS_PORT, reverseChain = true, reverseUdp = _warpTransport == CoreConfig.WarpTransport.WIREGUARD)
                    } else {
                        WarpExitManager.start(this@MsnGuardVpnService, custom, null)
                    }
                    if (!ok) {
                        ConnectionLog.record("Warp Setting: sidecar failed: ${WarpExitManager.lastError} — aborting Exit Node")
                        failAndStop("Exit Node sidecar failed")
                        return@execute
                    }
                    ConnectionLog.record("Warp Setting: Xray Exit is ready; WARP will dial through its SOCKS listener")
                }
                // MTU Automatic Scan (v2): measure THIS transport's path first
                // so the engine env below and the TUN builder both use the same
                // freshly measured number. OFF → nothing runs here.
                if (MtuAutoScan.enabled(this@MsnGuardVpnService)) {
                    MtuConfig.methodForProtocol(currentProtocol)?.let { warpMethod ->
                        MtuAutoScan.tunMtu(this@MsnGuardVpnService, warpMethod, MtuConfig.get(this@MsnGuardVpnService, warpMethod))
                    }
                }
                val baseEnv = CoreConfig.envFromEffectiveConfig(
                    this@MsnGuardVpnService,
                    effectiveConfig,
                    localUdpAssociate = _exitCustom && _warpOverV2ray && currentProtocol.contains("WIREGUARD") &&
                        TunEnginePref.get(this@MsnGuardVpnService) != TunEnginePref.LEGACY,
                )
                // FOREIGN IP (MASQUE's third state): the helper is NOT started
                // here. This is only the decision, and the start happens one rung
                // later in runWarpWithMtuRetry, right after the interface is
                // established and before the engine starts — the helper's port
                // still reaches the engine through the pref [CoreConfig.env]
                // reads, and the rung hands the two FOREIGN keys over itself.
                //
                // Not with a custom exit: that connect already hands the WARP leg
                // its own outbound (the Exit sidecar, forward or reverse), and the
                // assisted handshake belongs to a connect that dials the edge
                // itself — CoreConfig.env drops the value for those runs anyway,
                // so starting the helper there would leave a Psiphon running for
                // nothing.
                //
                // Why it moved: started here it dialled first, and the 3.5.14 log
                // shows what that cost: tunnel up at
                // 09:01:04, interface created the same second, the controller
                // re-dialled at 09:01:05 because its network monitor saw the VPN
                // network appear, and every bootstrap candidate then hit a SOCKS
                // listener with no active tunnel. The chain path already avoids
                // this by creating its TUN before either tunnel starts.
                val foreignHelperPending = !_exitCustom && _warpProto == "masque" &&
                    CoreConfig.masqueMode(this@MsnGuardVpnService) == CoreConfig.MasqueMode.FOREIGN
                val patchedEnv = baseEnv
                // Warp Setting log — the scanner is the scan engine only. Both
                // engines scan both families; the scanner changes WireGuard and
                // WoW only and never narrows MASQUE.
                run {
                    val sm = CoreConfig.warpScannerMode(this@MsnGuardVpnService)
                    val ipEnv = patchedEnv["AETHER_IP"] ?: "both"
                    val v4 = patchedEnv["AETHER_SCAN_CIDRS_V4"] ?: ""
                    val v6 = patchedEnv["AETHER_SCAN_CIDRS_V6"] ?: ""
                    val label = if (sm == CoreConfig.WARP_SCANNER_MODE_PTECH) "Ptech - Ipv4/Ipv6" else "Normal - Ipv4/Ipv6"
                    val detail = if (sm == CoreConfig.WARP_SCANNER_MODE_PTECH) {
                        "v4=${v4.take(90)} v6=${v6.take(60)} ports=engine"
                    } else {
                        "engine CIDRs"
                    }
                    ConnectionLog.record("Warp Setting: scanner=$label ip=$ipEnv $detail (WireGuard/WoW only; MASQUE keeps both families)")
                }
                CoreConfig.applyEnv(patchedEnv)
                val addresses = NativeCore.prepare(effectiveConfig)
                publishProgress(35) // identity/config ready — TUN comes next
                if (addresses.organization.isNotBlank()) {
                    ConnectionLog.record("Zero Trust organization ${addresses.organization}")
                }
                val warpListen = "127.0.0.1:${CoreConfig.SOCKS_PORT}"
                val warpJson = org.json.JSONObject(effectiveConfig).apply { put("listen", warpListen) }.toString()
                ConnectionLog.record("Creating Android VPN interface (via ${TunEngineManager.current(this).label})")
                val activeEngine = TunEnginePref.get(this)
                // BadVPN tun2socks reaches its udpgw rendezvous (127.0.0.1:7300) by
                // issuing a SOCKS CONNECT to it. In Exit mode the front must relay
                // normal TCP and UDP to Xray's listener, not directly to WARP;
                // otherwise DNS and QUIC bypass the VLESS outbound or die at 7300.
                // Zeptun and Hev speak SOCKS UDP directly and can use Xray itself.
                val exitNodeUp = _exitCustom && WarpExitManager.isRunning
                val reverseExitUp = exitNodeUp && _warpOverV2ray
                // Reverse chain: the engine must feed Aether's SOCKS listener;
                // Aether then sends WARP's own connections to Xray's mixed inbound.
                // Forward chain keeps the existing final Xray listener.
                val legacyUpstreamPort = if (reverseExitUp) CoreConfig.SOCKS_PORT else if (exitNodeUp) WarpExitManager.SOCKS_PORT else CoreConfig.SOCKS_PORT
                val legacyFrontUp = activeEngine == TunEnginePref.LEGACY &&
                    WarpUdpgwFront.start(legacyUpstreamPort, this@MsnGuardVpnService)
                // Encrypted DNS: SmartDnsFront answers the device's DNS itself over
                // DoT/DoH on the WARP egress and relays every other byte to the core.
                // Only for the engines whose mapdns/fake-ip cannot speak DoT or DoH
                // — and only when the user actually asked for encrypted DNS
                // (tls:// / https://). In the common case the user has plain
                // 1.1.1.1 + 8.8.8.8 there is no encrypted entry and routing
                // every TCP through this loopback would be a pure overhead hop:
                // Zeptun → 1827 → 1819 → WARP, one SOCKS parse + relay for each
                // stream. The hop is kept only when it actually owns a job —
                // encrypted DNS — otherwise the engines talk straight to aether
                // as they did when Zeptun was fast (v2.1.9).
                val smartDnsUp = activeEngine != TunEnginePref.LEGACY &&
                    SmartDnsServer.hasEncrypted(effectiveConfig) &&
                    SmartDnsFront.start(this@MsnGuardVpnService, effectiveConfig, CoreConfig.SOCKS_PORT)
                // With a custom Exit Node, WARP is the inner hop and Xray is
                // the final hop. BadVPN needs the udpgw front; Hev and Zeptun
                // can feed Xray's SOCKS directly.
                val socksForEngine = when {
                    legacyFrontUp -> WarpUdpgwFront.LISTEN_PORT
                    exitNodeUp && !reverseExitUp -> WarpExitManager.SOCKS_PORT
                    reverseExitUp -> CoreConfig.SOCKS_PORT
                    smartDnsUp -> CoreConfig.SMART_DNS_FRONT_PORT
                    else -> CoreConfig.SOCKS_PORT
                }
                // ── MTU: same for the Builder's VPN interface and the TunEngine.
                //    Per-method since 2.3.20 — MtuConfig resolves the user's choice
                //    for THIS transport (MASQUE/WireGuard/WoW), defaulting to the
                //    measured value each path shipped before the screen existed.
                //    SHARD uses the same TUN MTU (1500) as every transport — PattNG parity; the WebSocket UDP leg
                //    drops anything bigger, and it has its own Builder below. A WARP
                //    leg (like the one behind Psiphon or Tor) is
                //    WireGuard/MASQUE+jumbo-safe, so pushing it down to 512 would
                //    fragment every real page while helping nothing. The two must
                //    agree — a 1500 TUN feeding a 1420 engine (or vice versa) still
                //    asks the peer to carry more than the hop advertises.
                // WARP MTU auto-retry: stored/default → 1500 → Scan result. One ladder per connect.
                // Each rung that reaches SOCKS is persisted for next time (Psiphon/Tor/SHARD excluded).
                val warpMethod = MtuConfig.methodForProtocol(currentProtocol)
                if (warpMethod != null) {
                    if (!runWarpWithMtuRetry(effectiveConfig, warpMethod, socksForEngine, activeEngine, warpListen, generation, foreignHelperPending)) return@execute
                } else {
                    val warpMtu = MtuConfig.forWarpProtocol(this@MsnGuardVpnService, currentProtocol)
                    ConnectionLog.record("MTU: $warpMtu for $currentProtocol")
                    tun = Builder()
                        .setSession("MSN-GUARD")
                        .setMtu(warpMtu)
                        .applyTunnelAddresses(addresses)
                        .applyDns(effectiveConfig, addresses, activeEngine)
                        .applyGatewayProxy(effectiveConfig, addresses)
                        .applyLanAccess(addresses)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: error("Android could not establish the VPN interface")
                    vpnModeActive.set(true)
                    TunnelStatus.isNativeTunMode = false
                    TunnelStatus.isProxyMode = false
                    if (!TunEngineManager.start(this, tun!!, socksForEngine, mtu = warpMtu)) {
                    ConnectionLog.record("TunEngine failed — falling back to native TUN")
                    try { TunEngineManager.stop(this) } catch (_: Throwable) {}
                    tun?.close(); tun = null; vpnModeActive.set(false)
                    val fbAddr = NativeCore.prepare(effectiveConfig)
                    tun = Builder().setSession("MSN-GUARD").setMtu(warpMtu).applyTunnelAddresses(fbAddr).applyDns(effectiveConfig, fbAddr, TunEnginePref.LEGACY).applyGatewayProxy(effectiveConfig, fbAddr).applyLanAccess(fbAddr).applyIranBypass().applySplitTunneling().establish() ?: error("Android could not establish the VPN interface")
                    ConnectionLog.record("Scanning gateways for VPN (native fallback)")
                    TunnelStatus.isNativeTunMode = true; vpnModeActive.set(true)
                    // Not startWatchdog(): see the TunEngine branch above. The
                    // engine is still registering when this returns, and a watchdog
                    // armed now kills it before the listener exists.
                    val fbResult = NativeCore.start(effectiveConfig, tun!!.fd)
                    // Same non-blocking contract as the TunEngine branch above:
                    // 0 means the aether job STARTED, not that it exited. Reading
                    // it as an exit made this fallback kill the engine it had
                    // just launched.
                    val fbDead = !stopRequested.get()
                    if (fbResult != 0 && !stopRequested.get()) {
                        val d = NativeCore.lastError().ifBlank { "Tunnel exited with code $fbResult" }
                        ConnectionLog.record("Native tunnel exited: $d")
                        if (startedWithExitPin) { clearExitPin("the pinned endpoint failed"); startedWithExitPin = false; storedConfig = unpinnedStoredConfig ?: storedConfig }
                        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, d)
                    } else if (fbResult == 0 && !stopRequested.get()) {
                        ConnectionLog.record("aether job running — identity/scan in progress")
                        // See the TunEngine branch: aether 2.3.0 never reports
                        // CONNECTED, so the service learns the tunnel is up by
                        // probing the SOCKS listener. In this native-TUN fallback
                        // the engine still publishes one.
                        waitForSocksReady("127.0.0.1:${CoreConfig.SOCKS_PORT}")
                        // 2.3.17: see the TunEngine branch above.
                        while (!stopRequested.get() && NativeCore.isRunning()) {
                            try { Thread.sleep(500) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
                        }
                    } else if (stopRequested.get()) {
                        if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, Strings.t("Reconnecting…")) else sendStatus(STATUS_DISCONNECTED)
                    } else { ConnectionLog.record("Native tunnel stopped unexpectedly"); if (!willAutoReconnect()) sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly") }
                    nativeExitWasUnexpected = fbDead && fbResult != 0
                } else {
                    ConnectionLog.record("TunEngine ${TunEngineManager.current(this).label} → $warpListen")
                    // Deliberately NOT startWatchdog() here. aether 2.3.0's job
                    // model emits nothing to the host, so for the first minute or
                    // more the only thing alive is the job itself — the engine is
                    // still fetching the ECHConfigList, registering and scanning.
                    // A watchdog armed now watches nothing and the SOCKS probe it
                    // runs has no listener to find yet, so it killed the tunnel
                    // 30 s in every time (field log line: "wd: the tn stopped
                    // carrying traffic — reconnecting"). startWatchdog() is called
                    // by waitForSocksReady() once the listener actually answers,
                    // which is the first honest signal the tunnel exists.
                    val result = NativeCore.startProxy(warpJson)

                // aether 2.3.0's nativeStart is NON-BLOCKING: it returns 0 the
                // moment aether_core_start accepts the job, not when the tunnel
                // exits. So the old reading of the return code is inverted here.
                //   result != 0  -> the job was REFUSED (-1: already running, bad
                //                   option, bind failure). This is the real failure.
                //   result == 0  -> the job is RUNNING. The engine is still
                //                   provisioning the identity and scanning; treating
                //                   that as "the tunnel stopped" is what killed and
                //                   restarted the engine every 5 s, so the
                //                   registration never completed and no transport
                //                   ever connected.
                // The tunnel's real end is reported by the watchdog's
                // NativeCore.isRunning() poll and by nativeLastError(), not by
                // this return value.
                val diedOnItsOwn = !stopRequested.get()
                if (result != 0 && !stopRequested.get()) {
                    val detail = NativeCore.lastError().ifBlank { "Tunnel exited with code $result" }
                    ConnectionLog.record("Native tunnel exited: $detail")
                    // A pinned endpoint that failed its handshake is a fact
                    // about that edge, not about the preference — drop the pin
                    // NOW, before the auto-reconnect below retries, or the
                    // retry would re-inject the same dead peer and loop on it
                    // forever. The retry then connects unpinned (fresh scan).
                    if (startedWithExitPin) {
                        clearExitPin("the pinned endpoint failed")
                        startedWithExitPin = false
                        // storedConfig still carries the dead pin; the retry
                        // must fall back to the clean original.
                        storedConfig = unpinnedStoredConfig ?: storedConfig
                    }
                    if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                } else if (result == 0 && !stopRequested.get()) {
                    // The job is up. Nothing exited — the engine owns the
                    // lifecycle from here and the watchdog watches it.
                    ConnectionLog.record("aether job running — identity/scan in progress")
                    // aether 2.3.0 never emits a status event to the host (the
                    // job model has no mark_ready() callback), so CONNECTED is
                    // not going to arrive on its own. Wait for the engine's SOCKS
                    // listener to accept a connection — that IS the tunnel being
                    // up, exactly as FCAE's log announces itself with
                    // "socks5 server listening on 127.0.0.1:1819". Until this
                    // fires the UI sits on "Connecting" and the notification
                    // never leaves its placeholder, which is the report: the
                    // tunnel works, Telegram and filtered sites open, but the
                    // dial never turns green.
                    waitForSocksReady(warpListen)
                    // 2.3.17: see the proxy branch above. Non-blocking job.
                    while (!stopRequested.get() && NativeCore.isRunning()) {
                        try { Thread.sleep(500) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break }
                    }
                } else if (stopRequested.get()) {
                    // Same as the SOCKS branch above: no DISCONNECTED under a pending
                    // reconnect, or the UI blinks "Not connected" mid-restart.
                    if (reconnectRequested.get()) {
                        sendStatus(STATUS_CONNECTING, Strings.t("Reconnecting…"))
                    } else {
                        sendStatus(STATUS_DISCONNECTED)
                    }
                } else {
                    ConnectionLog.record("Native tunnel stopped unexpectedly")
                    if (!willAutoReconnect()) sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly")
                }
                nativeExitWasUnexpected = diedOnItsOwn && result != 0
                }
                }
            } catch (error: Exception) {
                val detail = NativeCore.lastError().ifBlank { error.message ?: "Tunnel setup failed" }
                Log.e(LOG_TAG, "Tunnel failed: $detail", error)
                sendStatus(STATUS_FAILED, detail)
                // A setup failure never produced a tunnel, but the
                // connected.compareAndSet(false, true) guard at the top of
                // startTunnel latched this session's claim anyway. Nothing in
                // this catch path drops it — the finally below only clears it
                // when the core exited on its own — so connected stays TRUE on
                // a session that never connected. The next startTunnel hits the
                // guard, returns immediately, and EVERY transport then appears
                // dead until the app is force-stopped. Dropping the latch here
                // is what makes a failed MIM connect survivable by anything.
                connected.set(false)
                // Setup failures reject the pinned config the same way the
                // runtime exit above does; same cure, same reason.
                if (startedWithExitPin) {
                    clearExitPin("the pinned endpoint was rejected at setup")
                    startedWithExitPin = false
                    // Same fallback: the config Android or the core rejected
                    // must not carry the rejected pin into anything later.
                    storedConfig = unpinnedStoredConfig ?: storedConfig
                }
                // A setup failure is not a dropped tunnel: there is nothing to
                // restore, and retrying a config Android or the core rejected
                // would loop. Reported and left to the user.
                nativeExitWasUnexpected = false
            } finally {
                NativeCore.detach()
                // The SHARD listener raised for identity provisioning has done
                // its job by now — the core either registered through it and
                // saved the identity, or gave up. Holding port 1824 past this
                // point is what made the user's own SHARD connect fail with
                // "address already in use" until the app was force-stopped.
                stopProvisioningShard()
                vpnModeActive.set(false)
                TunnelStatus.isNativeTunMode = false
                // Cleared for the SOCKS branch above, which is the only thing that
                // sets it on this path. Left set, the UI would keep reporting an
                // active proxy — TunnelStatus.isActive() ORs this in — after the
                // core had already exited.
                TunnelStatus.isProxyMode = false
                // The native tunnel can end without stopTunnel() ever running —
                // the core exiting on its own, or the kill-switch branch below,
                // both land here instead. The kill switch is a VPN-mode concept:
                // it works by establishing a TUN with no routes so nothing can
                // leave the device. In SOCKS mode no TUN was ever created and
                // nothing is routed implicitly, so there is no leak to seal — and
                // building one here would put up a VPN the user never consented
                // to in this session.
                val killSwitch = killSwitchArmed()
                tun?.close()
                tun = null
                connected.set(false)
                if (generation != sessionGeneration) {
                    // A newer session already owns the service. This is the shape a
                    // Reconnect takes on MASQUE/WireGuard/WoW: the core we were
                    // waiting on exits AFTER the restart has begun, so anything this
                    // block does to the lifecycle lands on somebody else's session.
                    // Before, it called stopSelf() here and the notification's
                    // Reconnect read as Disconnect.
                    //
                    // Checked before the kill switch on purpose: arming a route-less
                    // blocking TUN would break the session that is currently coming
                    // up, which is the worse of the two failures.
                    ConnectionLog.record("Previous core exited under a newer session; lifecycle untouched")
                } else if (reconnectRequested.compareAndSet(true, false)) {
                    // A restart is scheduled but has not run yet (the settle delay, or
                    // still waiting for isRunning() to go false). Same conclusion as
                    // above: leave the foreground service and the VPN consent alive
                    // for it. Consumed, so a restart that never arrives cannot leave
                    // the latch stuck on.
                    ConnectionLog.record("Core exited for a quick reconnect; service kept alive")
                } else if (killSwitch && !stopRequested.get()) {
                    sendStatus(STATUS_FAILED, Strings.t("Kill switch active — tunnel dropped"))
                    // `killSwitch` was read at the top of this block, before
                    // proxyMode could be cleared — pass it rather than asking again.
                    sealWithKillSwitch(killSwitch)
                } else if (nativeExitWasUnexpected && willAutoReconnect()) {
                    // The core died on its own and the user still wants to be
                    // connected. Keep the foreground service alive so the retry
                    // does not need a fresh VPN consent dialog.
                    nativeExitWasUnexpected = false
                    scheduleAutoReconnect("the tunnel dropped")
                } else if (paused.get()) {
                    // The core exited because the user hit Pause, not on its own:
                    // stopTunnel(teardownService = false) left this session
                    // deliberately alive so the notification's Reconnect stays
                    // tappable. Reaching the stopSelf() branch below would remove
                    // the row and end the pause — the exact bug that made
                    // WireGuard/MASQUE/WoW close the app on Pause while Psiphon,
                    // Tor and SHARD (which never run this worker's finally) did not.
                    ConnectionLog.record("Core exited for a pause; notification kept")
                } else {
                    nativeExitWasUnexpected = false
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }


    private fun stopTunnel(notify: Boolean = true, teardownService: Boolean = true) {
        savedSettingsSession = null
        savedV2Session = null
        // 3.5.51 item 1: stopping keeps the pinned start link, so a reconnect
        // reads the same link the session began with.
        stopRequested.set(true)
        // Work 6: one line per chained session with the facts a speed report needs
        // — what carried it, which country it exited from, how long the warm-up
        // took, and what actually crossed the tunnel. Written here, before any
        // state is cleared, because everything it names is about to be reset.
        if (chainMode) {
            val elapsed = if (chainConnectedAtMs > 0) System.currentTimeMillis() - chainConnectedAtMs else -1
            val warm = if (ExitWarmup.lastAttempted > 0) {
                "${ExitWarmup.lastResolved}/${ExitWarmup.lastAttempted} names in ${ExitWarmup.lastDurationMs} ms"
            } else {
                "not run"
            }
            ConnectionLog.record(
                "Chain session: protocol=${activeTunnelProtocol.ifEmpty { "unknown" }}, " +
                    "tunnel up for ${if (elapsed >= 0) "${elapsed / 1000}s" else "unknown"}, " +
                    "warm-up $warm, " +
                    "upload ${currentTx / 1024} KB / download ${currentRx / 1024} KB"
            )
        }
        // The same facts for a session with no outer leg. Only the destination
        // of the line differs; the chain branch above stays chain-only so its
        // own timings cannot be mixed with a plain session's clock.
        if (!chainMode && (psiphonVpnActivated || psiphonTunnel != null)) {
            val up = if (psiphonOnlyConnectedAtMs > 0) System.currentTimeMillis() - psiphonOnlyConnectedAtMs else -1
            ConnectionLog.record(
                "Psiphon session: protocol=${activeTunnelProtocol.ifEmpty { "unknown" }}, " +
                    "country=${currentCountry.ifEmpty { "unknown" }}, " +
                    "tunnel up for ${if (up >= 0) "${up / 1000}s" else "unknown"}, " +
                    "warm-up not run (no outer leg), " +
                    "upload ${currentTx / 1024} KB / download ${currentRx / 1024} KB"
            )
            psiphonOnlyConnectedAtMs = 0
        }
        val stoppingLantern = currentProtocol.contains("LANTERN")
        if (stoppingLantern) LanternEngine.cancelConnect()
        // The watchdog must go first: it is what turns a teardown into a
        // reconnect, and leaving it armed while we dismantle the data path would
        // make it fire on the wreckage of a session that is deliberately ending.
        if (stoppingLantern) {
            synchronized(lanternLifecycleLock) { stopWatchdog() }
        } else {
            stopWatchdog()
        }
        stopTorProgressPolling()
        // 3.4.74: the DNS keepalive belongs to the session being torn down;
        // every stop path (user disconnect, watchdog, onDestroy) lands here.
        DnsKeepalive.stop()
        // Clear the session stamp here, not in sendStatus: the reconnect path and
        // onDestroy both call stopTunnel(notify = false), so relying on the
        // DISCONNECTED broadcast left connectedSince set and the next session's
        // timer resumed the old elapsed time instead of restarting at zero.
        connectedSince = 0L
        // No tunnel, no exit address. Leaving it set would let the next UI start
        // paint a dead tunnel's exit as if it were live.
        lastExitIp = ""
        // Disarm the escalation ladder before anything else: a pending timer that
        // fires after teardown would resurrect Psiphon on a dead TUN.
        ladderActive.set(false)
        cancelLadderTimer()
        // A stale region phase would apply the country filter to the *next*
        // connect's first attempt even after the user set the picker back to Auto.
        regionPhase = false
        // Order matters: stop routing first so no more packets enter a tunnel
        // that is being torn down, then stop Psiphon itself.
        SmartDnsFront.stop()
        // The chained Psiphon path's SOCKS front is ours alone, so it comes down
        // on every teardown path — left listening it would hold 1828 and make the
        // next chained session fail to bind.
        ChainSocksFront.stop()
        // The engine profile is per-session: leaving it set would hand the chained
        // tuning to whatever transport runs next on this same Hev engine.
        HevEngine.chainTuning = false
        if (stoppingLantern) {
            // Keep the complete Lantern TUN/Hev/sidecar teardown atomic with
            // respect to a worker that may still be establishing the TUN.
            synchronized(lanternLifecycleLock) {
                runCatching { TunEngineManager.stop(this) }
                LanternEngine.disconnectAsync()
                stopTrafficPolling()
                runCatching { tun?.close() }
                tun = null
                vpnModeActive.set(false)
                connected.set(false)
            }
        } else {
            TunEngineManager.stop(this)
            stopTrafficPolling()
        }
        stopWarpTrafficPolling()
        // Foxy's app-layer sockets (local SOCKS + H2 session) must come down on
        // every disconnect path — they are not owned by NativeCore/TunEngine.
        com.msnguard.vpn.foxy.FoxyTunnel.stop()
        // And so must FOXY's own Hev engine: the lease guard inside
        // TunEngineManager's shared HevEngine.stop() deliberately leaves the
        // FOXY-owned native thread alive, so this call is what actually stops
        // it (pthread_join) and closes the TUN fd for this transport.
        com.msnguard.vpn.foxy.FoxyHevEngine.stop()
        // The protector hook is Foxy-only: while another method (SHARD, WG, …)
        // serves the device, the Foxy control plane must ride the tunnel like
        // every other app socket — protecting it here would strand the FxA
        // sign-in requests on the raw (filtered) network instead.
        com.msnguard.vpn.foxy.FoxyControlPlaneHttp.socketProtector = null
        TorManager.stop()
        stopPsiphonTunnel()
        stopForeignHandshakeHelper()
        NativeCore.stop()
        // The aether session is over: no listener to probe any more.
        socksListenerPortForWatchdog = null
        // The WARP path also borrows WarpUdpgwFront for BadVPN's udpgw
        // rendezvous, so it has to come down here too — leaving it bound across
        // a reconnect would fail the next start() with "already running" and
        // silently drop the front again.
        WarpExitManager.stop()
        WarpUdpgwFront.stop()
        TunnelStatus.isNativeTunMode = false
        // AI Mode's Smart DNS Split runs inside the Rust core's TUN bridge, so
        // it dies with NativeCore.stop() above. No userspace DNS server here.
        // Unconditional, like isNativeTunMode above: this flag is what keeps
        // isActive() true, so leaving it set after a teardown would make the UI
        // claim a proxy is up forever. Cleared for every path, including the ones
        // that never entered proxy mode (where it is already false).
        TunnelStatus.isProxyMode = false

        if (psiphonVpnMode || proxyMode) {
            // Psiphon owns the service lifecycle in both of its modes now that the
            // Rust core is out of the data path, so tear down here.
            //
            // Proxy mode shares this branch on purpose: stopPsiphonTunnel() above is
            // what closes the user's listener, and everything below it is either a
            // no-op there (tun is null, chain flags are false) or required (clearing
            // the flags, dropping `connected`, stopping the service). A separate
            // branch would be a second copy of the same teardown, free to drift.
            //
            // This also covers Psiphon-over-WARP: NativeCore.stop() above ends the
            // outer WARP leg, and chainMode must be cleared here so the next
            // buildPsiphonConfig() does not attach an UpstreamProxyURL pointing at
            // a listener that no longer exists.
            NativeCore.detach()
            chainMode = false
            chainOuterCommitted = false
            vpnModeActive.set(false)
            // Cleared with the rest of the per-session Psiphon state. It used to be
            // left set, which was harmless only because nothing read it after
            // teardown — recordWorkingPlainTransport() now does, and a stale `true`
            // would make every later plain MASQUE/WireGuard session look like a
            // Psiphon one and never record the transport that actually worked.
            psiphonVpnMode = false
            psiphonVpnActivated = false
            // Cleared here too, so a session that ends leaves the flag matching
            // reality. startTunnel() latches it again from the preference on the way
            // in, so a reconnect still honours whatever the user has set now.
            proxyMode = false
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            // A reconnect re-enters startTunnel() on the worker thread, so the
            // service must survive; only a real disconnect stops it.
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (stoppingLantern) {
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("SHARD") || currentProtocol.startsWith("V2-")) {
            // Front-end before the process: it holds sockets on xray's port, and
            // tearing xray down first would leave every association reading from a
            // dead upstream. Tun2SocksManager.stop() above already stopped feeding it.
            ShardSocksFront.stop()
            ShardManager.stop()
            shardRotations = 0
            shardStrikes = 0
            shardLastTx = -1L
            shardLastRx = -1L
            vpnModeActive.set(false)
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("MASTERDNS")) {
            // 3.4.59: in proxy mode the published front holds the user's port;
            // stopping it first means a reconnect can bind again immediately,
            // and the UDP relay threads die with it. Idempotent on the VPN path.
            ShardSocksFront.stop()
            // 3.4.79: tun2proxy before the engine, the order WhiteDNS stops in.
            // It was never stopped on this path at all, so the second connect in
            // the same process met a worker still owning the TUN fd and, because
            // the old start() answered `true` to a live loop, believed it had
            // started a new one. The flag goes with it: leaving it set makes the
            // watchdog ask a dead session's engine whether it is up.
            Tun2ProxyEngine.stop()
            dnsTunnelIsTun2Proxy = false
            // The Go child process dies here — the EXIT-STOP rule: after
            // disconnect nothing of this transport may keep running, and the
            // engine's background resolver health loop is exactly the kind of
            // waker that must not survive the session. destroyForcibly inside
            // stop() covers a process ignoring SIGTERM.
            //
            // 3.4.83: a connect still waiting for its SOCKS listener holds this
            // object's monitor (start() is @Synchronized and now waits with no
            // deadline), so a bare stop() would block this thread until a sweep
            // that may take minutes finished. cancelStartup() sets the flag
            // FIRST — the wait loop sees it within its 150 ms poll — and then
            // stops the engine, so a disconnect during a scan never blocks.
            MasterDnsEngine.cancelStartup()
            // 3.4.72: the display scan reads the same list, so it ends with
            // the session it was describing.
            DnsDisplayScan.cancel()
            // 3.4.74: and so does the keepalive — a job outliving its session
            // would probe a port that belongs to the next connect.
            DnsKeepalive.stop()
            // 3.4.51: the SlipNet engines are a child process, so their
            // listeners, bridge and SSH session all have to come down here —
            // and stop() is what sends the sidecar its SIGTERM.
            SlipNetEngine.stop()
            vpnModeActive.set(false)
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("TOR")) {
            // Tor owns its own lifecycle the same way: everything to unwind lives in
            // TorManager/Tun2SocksManager, both already stopped above. All that is
            // left is the outer leg's bookkeeping, the TUN and the service.
            if (chainMode) {
                // Tor over WARP did attach the core, so it must detach — unlike the
                // unchained Tor path, where attach/detach never ran. NativeCore.stop()
                // above already ended the outer leg; without the detach the next
                // connect starts with a core still bound to a dead service.
                NativeCore.detach()
                chainMode = false
                chainOuterCommitted = false
            }
            vpnModeActive.set(false)
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        // WARP transports (WireGuard / MASQUE / WoW / Gool / MIM / the chain's
        // outer leg) — the only branch that previously ended without closing
        // `tun` or stopping the service here. The worker's `finally` was the
        // sole owner of `connected`, `tun` and `stopSelf()` on this path.
        // `NativeCore.stop()` is asynchronous: it sets the flag and returns
        // while the core unwinds. A user Disconnect arriving right after
        // Connect therefore left the TUN established and the VPN key on screen
        // while the data path was already dead — reported as "key stays, no
        // internet" (Zeptun/Hev only, because BadVPN/SHARD/Tor return early
        // via their own branches above and were fine).
        // Fix: synchronously close the TUN and tear down the service here,
        // just like every other stopTunnel branch. The worker's finally remains
        // the second closer — both tun?.close() and connected are idempotent —
        // so no double-free.
        tun?.close()
        tun = null
        vpnModeActive.set(false)
        connected.set(false)
        if (notify) sendStatus(STATUS_DISCONNECTED)
        if (teardownService) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun rebuildKillSwitchVpn() {
        try {
            tun?.close()
            tun = Builder()
                .setSession("MSN-GUARD — Kill Switch")
                .setMtu(1280)
                .addAddress("100.64.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                // Two things this buys, and both are needed:
                //
                //  * Our own package comes off the blackhole (every mode of
                //    applySplitTunneling either excludes us explicitly or leaves us
                //    out by default). Without it the switch also seals the reconnect
                //    that is supposed to end the outage: xray, Tor and Psiphon dial
                //    from our UID, and NativeCore.prepare() talks to the gateway
                //    before any TUN exists.
                //  * The blackhole inherits the user's Split choice. In INCLUDE mode
                //    only the apps that were being tunnelled get blocked; apps the
                //    user deliberately kept off the tunnel were never protected by it,
                //    so cutting them off would be a failure the switch never promised.
                .applyIranBypass()
                .applySplitTunneling()
                .establish()
            ConnectionLog.record("Kill switch VPN active; all traffic blocked")
        } catch (e: Exception) {
            Log.e(LOG_TAG, "Kill switch rebuild failed: ${e.message}")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /**
     * Put the blocking TUN up because a tunnel that WAS carrying traffic went away.
     *
     * Only a drop arms this — never a first connect that failed. A user who taps
     * Connect on a hostile network, gets a failure and then finds their internet
     * dead would read that as the app breaking the device, and no traffic was ever
     * protected in that case, so there is nothing to seal.
     *
     * [killSwitchSealed] latches so the seal survives the retries: a failed retry
     * used to end the service, which took the blocking TUN down with it and let
     * traffic back onto the carrier link — the leak this exists to prevent.
     *
     * [armed] exists because [killSwitchArmed] reads `proxyMode`, and [stopTunnel]
     * CLEARS `proxyMode` on its way out (the Psiphon branch does, at the comment
     * about a session leaving the flag matching reality). A caller that tears the
     * dead session down first and asks afterwards would therefore be told "VPN
     * mode" about a session that was proxy-only, and seal a device that never had
     * a TUN. Every drop-path caller reads the flag BEFORE its teardown and passes
     * it here — the same order the native core's `finally` already uses.
     */
    private fun sealWithKillSwitch(armed: Boolean = killSwitchArmed()): Boolean {
        if (!armed) return false
        killSwitchSealed.set(true)
        ConnectionLog.record("Kill switch active; blocking all traffic")
        rebuildKillSwitchVpn()
        return true
    }

    /**
     * Post the current notification content once.
     *
     * Every caller is a real state change (connected, protocol resolved, country
     * learned) — never a timer. See [updateTrafficNotification] for why nothing
     * periodic is allowed to call this.
     */
    private fun repostNotification() {
        try {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, notification())
        } catch (_: Exception) {
        }
    }

    /**
     * The tunnel is up the moment aether's SOCKS listener accepts a connection.
     *
     * aether 2.3.0 does not tell the host when it is ready — the old core fired
     * mark_ready() over onEvent, the 2.3.0 job model emits nothing — so the
     * service learns it by probing. This is exactly what FCAE's own log line
     * marks ("socks5 server listening on 127.0.0.1:1819"), and it is the only
     * signal that turns the dial green and replaces the placeholder
     * notification.
     *
     * The probe is a bare TCP connect, not a SOCKS handshake: the listener
     * accepts before the engine has a verified data plane, but the engine only
     * binds it after the tunnel validates ("exposing socks5" in the log), so an
     * accepted connect is the right edge. It runs on the worker thread the
     * start already occupies, bounded by [SOCKS_READY_TIMEOUT_MS], and it
     * publishes CONNECTED the same way every other path does.
     */

    /**
     * Is the aether engine's SOCKS listener accepting connections?
     *
     * aether 2.3.0's job model emits nothing to the host — no "traffic" events,
     * no ready callback — so the watchdog cannot ask "did bytes move?". It can
     * ask this instead: the engine only binds the listener after the tunnel
     * validates ("exposing socks5" in the engine's own log) and the listener
     * goes away with the job. A loopback connect that succeeds therefore means
     * the data plane is live; a refused connect means the tunnel is gone.
     *
     * One connect, no handshake, no radio traffic — the same probe
     * [waitForSocksReady] uses to publish CONNECTED.
     *
     * 2.3.18: this is the native-core liveness check the watchdog runs every
     * 30 s (and with the screen dark, the watchdog already stretches that —
     * see the native-idle probe above). The connect itself is still 1 s on
     * the clock, but while the screen is off nothing can see its answer.
     */
    private fun socksListenerAccepting(): Boolean {
        val port = socksListenerPortForWatchdog ?: return false
        return try {
            java.net.Socket().use { probe ->
                probe.connect(java.net.InetSocketAddress("127.0.0.1", port), WATCHDOG_SOCKS_PROBE_MS)
            }
            true
        } catch (_: java.io.IOException) {
            false
        }
    }

    /**
     * Try the WARP tunnel on this MTU ladder, stopping on first SOCKS success.
     * Returns true when the tunnel came up (caller should return@execute), false when non-WARP.
     * The original VPN-mode plumbing — Builder, TunEngine, fronts, NativeCore.startProxy —
     * is replicated per rung so each attempt is clean. A failed rung tears down its TUN
     * and engine state before the next.
     */
    private fun runWarpWithMtuRetry(
        effectiveConfig: String,
        method: MtuConfig.Method,
        socksForEngine: Int,
        activeEngine: String,
        warpListen: String,
        generationAtStart: Int,
        foreignHelper: Boolean = false,
    ): Boolean {
        publishProgress(45) // entering the MTU/TUN ladder — the core runs next
        val storedMtu = MtuConfig.get(this, method)
        // Build ladder: stored → 1500 → Scan result. Deduplicated, in-range only.
        val ladder = mutableListOf<Int>()
        fun addMtu(v: Int) { if (MtuConfig.isValid(v) && v !in ladder) ladder.add(v) }
        addMtu(storedMtu)
        addMtu(1500)
        val needScan = storedMtu != 1500
        var scanned: Int? = null
        var scanTried = false
        // We do not scan upfront — only after the first two rungs fail, per spec.
        // persist on rung success; budget per rung uses a share of SOCKS_READY_TIMEOUT_MS
        // so the whole ladder cannot exceed roughly one normal connect.
        // per-rung budget must cover the core's own scan before it binds the SOCKS
        // listener. The WARP scan's overall_deadline is 80s (wg_prober Balanced) and
        // WoW's is 180s, so a 45s/50s rung fires "no s0 listener" while the core is
        // still scanning — the tunnel is healthy, the app just gave up on it. It is
        // fine on Direct (the cache answers fast) but with an Exit Node the scan
        // always runs and always costs the full budget. Bumped to the core deadline
        // + dial/validate margin; the ladder still terminates via the ladder itself.
        val perRungBudgetMsDefault = when (method) {
            MtuConfig.Method.WIREGUARD -> 110_000L
            // MASQUE: the engine binds the SOCKS listener only AFTER
            // load_or_enrol_masque + the balanced scan + establish_masque,
            // not at job start. With ECH the 109s enable_warp penalty is
            // gone (api.cloudflareclient.com goes encrypted), so the rung
            // needs only the 120s scan (prober.rs Balanced overall_deadline)
            // + margin — no 300s ladder. PattNG provisions in <60s for the
            // same reason.
            // The API activation can consume four 20s retries before the
            // 120s H2 gateway scan even begins. The reference client budgets
            // the complete startup, not the scan alone.
            MtuConfig.Method.MASQUE -> 300_000L
            else -> 200_000L // WOW: two stacked scans (outer + inner, 80s + 180s)
        }
        val perRungBudgetMsFollow = when (method) {
            // The API activation can consume four 20s retries before the
            // 120s H2 gateway scan even begins. The reference client budgets
            // the complete startup, not the scan alone.
            MtuConfig.Method.MASQUE -> 300_000L
            else -> perRungBudgetMsDefault
        }
        for ((rungIdx, mtu) in ladder.withIndex()) {
            if (stopRequested.get() || userInitiatedStop.get()) return true
            if (generationAtStart != sessionGeneration) return true
            if (rungIdx > 0) {
                ConnectionLog.record("MTU auto-retry for " + method.title + ": trying " + mtu)
            } else {
                ConnectionLog.record("MTU: " + mtu + " for " + currentProtocol)
            }
            // Ensure AETHER_* carries this rung's MTU, not a stale one.
            runCatching {
                val env = CoreConfig.envFromEffectiveConfig(this, effectiveConfig)
                val patched = LinkedHashMap(env)
                when (method) {
                    MtuConfig.Method.MASQUE -> patched["AETHER_MASQUE_MTU"] = mtu.toString()
                    MtuConfig.Method.WIREGUARD -> patched["AETHER_WG_MTU"] = mtu.toString()
                    MtuConfig.Method.WOW -> { patched["AETHER_WG_MTU"] = mtu.toString(); patched["AETHER_MASQUE_MTU"] = mtu.toString() }
                    else -> {}
                }
                // Exit routing lives in Xray's dialerProxy profile. Keep the
                // WARP environment identical to Direct across every MTU rung.
                CoreConfig.applyEnv(patched)
            }
            val addresses = NativeCore.prepare(effectiveConfig)
            publishProgress(35) // identity/config ready — TUN comes next
            tun = Builder()
                .setSession("MSN-GUARD")
                .setMtu(mtu)
                .applyTunnelAddresses(addresses)
                .applyDns(effectiveConfig, addresses, activeEngine)
                .applyGatewayProxy(effectiveConfig, addresses)
                .applyLanAccess(addresses)
                .applyIranBypass()
                .applySplitTunneling()
                .establish() ?: run {
                    ConnectionLog.record("MTU " + mtu + " — Android rejected the VPN interface")
                    continue
                }
            vpnModeActive.set(true)
            TunnelStatus.isNativeTunMode = false
            TunnelStatus.isProxyMode = false
            if (foreignHelper) {
                // The interface exists now, so the helper's sockets are opened on
                // a network that already carries it: its own monitor no longer
                // sees a change to react to, and its tunnel survives the connect.
                if (!startForeignHandshakeHelper()) {
                    failAndStop("FOREIGN IP: the foreign handshake hop did not come up")
                    return true
                }
                // The engine env was applied before the helper existed, so the two
                // FOREIGN keys are handed over here — read from the same
                // CoreConfig.env the whole env comes from, never re-typed.
                val foreignEnv = CoreConfig.envFromEffectiveConfig(this, effectiveConfig)
                foreignEnv["AETHER_HANDSHAKE_VIA"]?.let { NativeCore.setEnv("AETHER_HANDSHAKE_VIA", it) }
                foreignEnv["AETHER_EXIT_LOC"]?.let { NativeCore.setEnv("AETHER_EXIT_LOC", it) }
                ConnectionLog.record(
                    "FOREIGN IP: interface is up ($mtu) — the helper dialled on it, the engine starts next"
                )
            }
            if (!TunEngineManager.start(this, tun!!, socksForEngine, mtu = mtu)) {
                ConnectionLog.record("TunEngine failed — falling back to native TUN")
                try { TunEngineManager.stop(this) } catch (_: Throwable) {}
                tun?.close(); tun = null; vpnModeActive.set(false)
                val fbAddr = NativeCore.prepare(effectiveConfig)
                tun = Builder().setSession("MSN-GUARD").setMtu(mtu).applyTunnelAddresses(fbAddr).applyDns(effectiveConfig, fbAddr, TunEnginePref.LEGACY).applyGatewayProxy(effectiveConfig, fbAddr).applyLanAccess(fbAddr).applyIranBypass().applySplitTunneling().establish() ?: run {
                    ConnectionLog.record("MTU " + mtu + " — Android rejected the VPN interface (native fallback)")
                    continue
                }
                TunnelStatus.isNativeTunMode = true; vpnModeActive.set(true)
                val fbResult = NativeCore.start(effectiveConfig, tun!!.fd)
                val fbDead = !stopRequested.get()
                if (fbResult != 0 && !stopRequested.get()) {
                    val d = NativeCore.lastError().ifBlank { "Tunnel exited with code " + fbResult }
                    ConnectionLog.record("Native tunnel exited: " + d)
                    if (startedWithExitPin) { clearExitPin("the pinned endpoint failed"); startedWithExitPin = false; storedConfig = unpinnedStoredConfig ?: storedConfig }
                } else if (fbResult == 0 && !stopRequested.get()) {
                    ConnectionLog.record("aether job running — identity/scan in progress")
                    val effectiveBudget = if (rungIdx == 0) perRungBudgetMsDefault else perRungBudgetMsFollow
                    val ok = waitForSocksReadyBudget("127.0.0.1:" + CoreConfig.SOCKS_PORT, effectiveBudget)
                    if (ok) {
                        if (mtu != storedMtu) { MtuConfig.set(this, method, mtu); ConnectionLog.record("MTU " + mtu + " connected — saved for " + method.title) }
                        while (!stopRequested.get() && NativeCore.isRunning()) { try { Thread.sleep(500) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break } }
                        return true
                    }
                    ConnectionLog.record("MTU " + mtu + " — no SOCKS listener in " + (effectiveBudget/1000) + "s")
                    runCatching {
                        val err = NativeCore.lastError().takeIf { e -> e.isNotBlank() }
                        if (err != null) ConnectionLog.record("aether lastError: " + err)
                        val tailLines = NativeCore.lastLog().lineSequence().filter { line -> line.isNotBlank() }.toList().takeLast(20)
                        if (tailLines.isNotEmpty()) tailLines.forEach { line -> ConnectionLog.record("aether: " + line) }
                    }
                } else if (stopRequested.get()) {
                    if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, Strings.t("Reconnecting…")) else sendStatus(STATUS_DISCONNECTED)
                    return true
                }
                // Tear down before next rung
                try { TunEngineManager.stop(this) } catch (_: Throwable) {}
                try { NativeCore.stop() } catch (_: Throwable) {}
                try { tun?.close() } catch (_: Throwable) {}
                tun = null; vpnModeActive.set(false); TunnelStatus.isNativeTunMode = false
                // Also clear the AETHER MTU override for next rung scan fairness — next iteration patches again
                WarpUdpgwFront.stop(); SmartDnsFront.stop()
                socksListenerPortForWatchdog = null
                try { NativeCore.detach() } catch (_: Throwable) {}
                // If this was the last ladder rung and we haven't scanned yet, scan now and extend ladder
                if (rungIdx == ladder.lastIndex && needScan && !scanTried) {
                    scanTried = true
                    ConnectionLog.record("Scanning MTU for " + method.title + "…")
                    val r = runCatching { MtuProbe.measure(this, method) }.getOrNull()
                    val v = r?.inner
                    if (v != null && MtuConfig.isValid(v) && v !in ladder) {
                        scanned = v
                        ladder.add(v)
                        ConnectionLog.record("Scan MTU for " + method.title + ": " + v + " — retrying")
                        continue
                    } else {
                        ConnectionLog.record("Scan MTU for " + method.title + ": no result")
                    }
                }
                if (rungIdx == ladder.lastIndex && scanned == null && needScan && scanTried) {
                    // ladder exhausted and scan already attempted — fall through to failure handling below
                } else if (rungIdx < ladder.lastIndex) {
                    // next ladder entry
                }
                continue
            } else {
                ConnectionLog.record("TunEngine " + TunEngineManager.current(this).label + " → " + warpListen)
                val result = NativeCore.startProxy(org.json.JSONObject(effectiveConfig).apply { put("listen", warpListen) }.toString())
                val diedOnItsOwn = !stopRequested.get()
                if (result != 0 && !stopRequested.get()) {
                    val detail = NativeCore.lastError().ifBlank { "Tunnel exited with code " + result }
                    ConnectionLog.record("Native tunnel exited: " + detail)
                    if (startedWithExitPin) { clearExitPin("the pinned endpoint failed"); startedWithExitPin = false; storedConfig = unpinnedStoredConfig ?: storedConfig }
                } else if (result == 0 && !stopRequested.get()) {
                    ConnectionLog.record("aether job running — identity/scan in progress")
                    val effectiveBudget2 = if (rungIdx == 0) perRungBudgetMsDefault else perRungBudgetMsFollow
                    val ok = waitForSocksReadyBudget(warpListen, effectiveBudget2)
                    if (ok) {
                        if (mtu != storedMtu) { MtuConfig.set(this, method, mtu); ConnectionLog.record("MTU " + mtu + " connected — saved for " + method.title) }
                        while (!stopRequested.get() && NativeCore.isRunning()) { try { Thread.sleep(500) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); break } }
                        return true
                    }
                    ConnectionLog.record("MTU " + mtu + " — no SOCKS listener in " + (effectiveBudget2/1000) + "s")
                    runCatching {
                        val err = NativeCore.lastError().takeIf { e -> e.isNotBlank() }
                        if (err != null) ConnectionLog.record("aether lastError: " + err)
                        val tailLines = NativeCore.lastLog().lineSequence().filter { line -> line.isNotBlank() }.toList().takeLast(20)
                        if (tailLines.isNotEmpty()) tailLines.forEach { line -> ConnectionLog.record("aether: " + line) }
                    }
                } else if (stopRequested.get()) {
                    if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, Strings.t("Reconnecting…")) else sendStatus(STATUS_DISCONNECTED)
                    return true
                } else {
                    ConnectionLog.record("Native tunnel stopped unexpectedly")
                }
                // Tear down before next rung
                try { TunEngineManager.stop(this) } catch (_: Throwable) {}
                try { NativeCore.stop() } catch (_: Throwable) {}
                try { tun?.close() } catch (_: Throwable) {}
                tun = null; vpnModeActive.set(false); TunnelStatus.isNativeTunMode = false
                WarpUdpgwFront.stop(); SmartDnsFront.stop()
                socksListenerPortForWatchdog = null
                try { NativeCore.detach() } catch (_: Throwable) {}
                if (rungIdx == ladder.lastIndex && needScan && !scanTried) {
                    scanTried = true
                    ConnectionLog.record("Scanning MTU for " + method.title + "…")
                    val r = runCatching { MtuProbe.measure(this, method) }.getOrNull()
                    val v = r?.inner
                    if (v != null && MtuConfig.isValid(v) && v !in ladder) {
                        scanned = v
                        ladder.add(v)
                        ConnectionLog.record("Scan MTU for " + method.title + ": " + v + " — retrying")
                        continue
                    } else {
                        ConnectionLog.record("Scan MTU for " + method.title + ": no result")
                    }
                }
                continue
            }
        }
        // All rungs exhausted without a SOCKS listener. Leave failure to the existing willAutoReconnect path:
        // set nativeExitWasUnexpected so finally triggers a reconnect attempt rather than a hard stop.
        // Also ensure no stale TUN/engine remains.
        try { TunEngineManager.stop(this) } catch (_: Throwable) {}
        try { NativeCore.stop() } catch (_: Throwable) {}
        try { tun?.close() } catch (_: Throwable) {}
        tun = null; vpnModeActive.set(false); TunnelStatus.isNativeTunMode = false
        WarpUdpgwFront.stop(); SmartDnsFront.stop()
        socksListenerPortForWatchdog = null
        try { NativeCore.detach() } catch (_: Throwable) {}
        ConnectionLog.record("MTU auto-retry exhausted for " + method.title + " — tried " + ladder.joinToString(","))
        // Signal the outer finally: treat as an unexpected exit so willAutoReconnect can schedule the normal backoff.
        nativeExitWasUnexpected = true
        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, "Could not connect with any MTU (" + ladder.joinToString(",") + ")")
        return true
    }

        /**
     * Bounded SOCKS wait for the MTU auto-retry ladder.
     * Returns true if the listener answered within [budgetMs], false otherwise.
     * On true it also publishes CONNECTED and arms/watchdogs the same as waitForSocksReady.
     * Never exceeds its budget — the caller controls the retry clock.
     */
    private fun waitForSocksReadyBudget(listenAddress: String, budgetMs: Long): Boolean {
        val port = runCatching { listenAddress.substringAfter(':').toInt() }.getOrElse { return false }
        socksListenerPortForWatchdog = port
        val deadline = SystemClock.elapsedRealtime() + budgetMs.coerceAtLeast(1L)
        while (SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested.get() || userInitiatedStop.get()) return false
            if (!NativeCore.isRunning()) return false
            try {
                java.net.Socket().use { probe ->
                    probe.connect(java.net.InetSocketAddress("127.0.0.1", port), SOCKS_READY_PROBE_MS)
                }
                if (WarpExitManager.pendingWarpAttach) {
                    ConnectionLog.record("WarpExit: route checkpoint stage=warp-before-exit listener=127.0.0.1:${CoreConfig.SOCKS_PORT}")
                    WarpExitManager.probeCloudflareTrace(CoreConfig.SOCKS_PORT, "warp-before-exit")
                    ConnectionLog.record("WarpExit: WARP SOCKS is ready; attaching Exit outbound through it")
                    if (!WarpExitManager.attachToWarp(this, CoreConfig.SOCKS_PORT)) {
                        ConnectionLog.record("WarpExit: could not attach Exit outbound to WARP SOCKS: ${WarpExitManager.lastError}")
                        return false
                    }
                    // The front may have been staged against WARP's listener before
                    // Xray was attached. Rebind it to the FINAL Exit listener before
                    // any TUN engine can consume it; otherwise DNS/UDP stays on WARP.
                    if (TunEnginePref.get(this) == TunEnginePref.LEGACY && currentProtocol == "WIREGUARD") {
                        WarpUdpgwFront.stop()
                        var frontSwitched = false
                        for (attempt in 0 until 6) {
                            if (WarpUdpgwFront.start(WarpExitManager.SOCKS_PORT)) {
                                frontSwitched = true
                                break
                            }
                            try { Thread.sleep(100) } catch (_: InterruptedException) {
                                Thread.currentThread().interrupt()
                                break
                            }
                        }
                        if (!frontSwitched) {
                            ConnectionLog.record("WarpExit: could not switch WireGuard BadVPN UDP front to final Exit listener")
                            return false
                        }
                        ConnectionLog.record("WarpExit: WireGuard BadVPN UDP front switched to final Exit listener")
                    }
                    ConnectionLog.record("WarpExit: route checkpoint stage=exit-after-attach listener=127.0.0.1:${WarpExitManager.SOCKS_PORT}")
                    WarpExitManager.probeCloudflareTrace(WarpExitManager.SOCKS_PORT, "exit-node-direct")
                    ConnectionLog.record("WarpExit: route checkpoint stage=aether-final listener=127.0.0.1:${CoreConfig.SOCKS_PORT}")
                    WarpExitManager.probeCloudflareTrace(CoreConfig.SOCKS_PORT, "aether-final")
                    if (TunEnginePref.get(this) == TunEnginePref.LEGACY && currentProtocol == "WIREGUARD") {
                        ConnectionLog.record("WarpExit: route checkpoint stage=wireguard-final listener=127.0.0.1:${WarpUdpgwFront.LISTEN_PORT}")
                        WarpExitManager.probeCloudflareTrace(WarpUdpgwFront.LISTEN_PORT, "wireguard-final")
                    }
                    ConnectionLog.record("WarpExit: Exit outbound is now chained through WARP")
                }
                connected.set(true)
                TunnelStatus.isProxyMode = proxyMode
                TunnelStatus.isNativeTunMode = false
                repostNotification()
                sendStatus(STATUS_CONNECTED)
                ConnectionLog.record("aether SOCKS listener up at " + listenAddress + " — connected")
                // 3.2.47: the DNS cache's post-connect refresh pass — re-asks
                // the nearly-expired names before the user opens an app. Purely
                // additive: it only feeds the cache, never serves an app.
                WarpUdpgwFront.warmDnsCache()
                startWatchdog()
                startWarpTrafficPolling()
                return true
            } catch (_: java.io.IOException) {
            }
            try { Thread.sleep(SOCKS_READY_POLL_MS) } catch (_: InterruptedException) { Thread.currentThread().interrupt(); return false }
        }
        return false
    }

    private fun waitForSocksReady(listenAddress: String) {
        val port = runCatching { listenAddress.substringAfter(':').toInt() }.getOrElse { return }
        // Remember the port for the watchdog: it needs the same listener to test
        // liveness once this wait is over.
        socksListenerPortForWatchdog = port
        val deadline = SystemClock.elapsedRealtime() + SOCKS_READY_TIMEOUT_MS
        try {
            while (SystemClock.elapsedRealtime() < deadline) {
                if (stopRequested.get() || userInitiatedStop.get()) return
                if (!NativeCore.isRunning()) return
                try {
                    java.net.Socket().use { probe ->
                        probe.connect(java.net.InetSocketAddress("127.0.0.1", port), SOCKS_READY_PROBE_MS)
                    }
                    // The listener answered. The tunnel is carrying traffic.
                    connected.set(true)
                    // Which flag TunnelStatus carries depends on the session: a
                    // whole-device VPN start leaves both clear (the TUN engine is
                    // what makes isActive() true), a proxy-mode start is the only
                    // path where isProxyMode is the flag that keeps isActive()
                    // honest. Set them from what this session actually owns.
                    TunnelStatus.isProxyMode = proxyMode
                    TunnelStatus.isNativeTunMode = false
                    repostNotification()
                    sendStatus(STATUS_CONNECTED)
                    ConnectionLog.record("aether SOCKS listener up at $listenAddress — connected")
                    // 3.2.47: see the warm-up note at the other connect site.
                    WarpUdpgwFront.warmDnsCache()
                    // Now the tunnel exists, so the watchdog has something to
                    // watch. Arming it earlier killed the engine while it was
                    // still registering (see the comment at the startProxy call).
                    startWatchdog()
                    // WARP path byte counters live behind AETHER_STATS. Without this
                    // the 2.3.0 job emits no "traffic" events and Up/Down/Speed +
                    // Traffic Monitor stay at 0 on every TunEngine (Hev/Zeptun/Badvpn)
                    // over WireGuard/WoW/MASQUE — SHARD/Tor were spared only because
                    // their fronts count themselves.
                    // 2.3.15: armed in startTunnel; this call is a guard, and
                    // startWarpTrafficPolling cancels any prior task first, so it
                    // never stacks a second poller.
                    startWarpTrafficPolling()
                    return
                } catch (_: java.io.IOException) {
                    // Still provisioning the identity or scanning. Try again.
                }
                Thread.sleep(SOCKS_READY_POLL_MS)
            }
            // The deadline passed with no listener. The aether job is still
            // running, so this is a slow scan (identity provisioning over a
            // UDP-killed network can take many minutes) rather than a crash —
            // but the probe loop has stopped, so nothing would ever publish
            // CONNECTED even if the listener came up a second later. That was
            // the real "works but the UI says Connecting" bug.
            //
            // Keep probing on the watchdog's own tick instead of a separate
            // thread: it is already scheduled, it already knows the port, and
            // its liveness probe is the same socket test used here. Setting the
            // pending flag makes its next tick publish CONNECTED the moment the
            // listener answers, so a slow connect still lands on the UI.
            ConnectionLog.record(
                "aether SOCKS listener not up after ${SOCKS_READY_TIMEOUT_MS / 1000}s; " +
                    "aether still working — watchdog will publish CONNECTED when it lands"
            )
            socksConnectPending.set(true)
            startWatchdog()
        } catch (_: InterruptedException) {
            // A disconnect during the wait; the caller has already torn down.
        }
    }

    /**
     * [steps] overrides the stage count this broadcast carries: the default -1
     * means "this session's [connectStepsTotal]", and 0 means "no stage counter
     * at all". 3.4.88 uses the 0 form for the resolver scan line, which is a
     * live measurement rather than one of the connect's five stages — the
     * Activity appends "· n/N" only when steps > 0, so the scan line reads the
     * same in both modes.
     */
    private fun sendStatus(status: String, detail: String? = null, progress: Int = -1, steps: Int = -1) {
        Log.i(LOG_TAG, "status=$status${detail?.let { " detail=$it" } ?: ""}")
        // Stamp the connect moment here rather than at each call site: there are
        // several paths to CONNECTED (native tunnel ready, Psiphon proxy ready,
        // tun2socks up, reconnect) and every one funnels through sendStatus.
        when (status) {
            STATUS_CONNECTED -> {
                // "Connected" must mean the routing engine can actually carry
                // packets. Waiting is capped at ~0.9 s and fails open: the state
                // is reported either way, so a slow engine can never turn this
                // into a hung or failed connect.
                val readinessPort = activeSocksPort
                if (!TunnelDiagnostics.awaitCoreReady(readinessPort)) {
                    ConnectionLog.record(
                        "Readiness: SOCKS $readinessPort not listening after " +
                            "${TunnelDiagnostics.READINESS_BUDGET_MS}ms — reporting Connected anyway (fail-open)"
                    )
                }
                if (connectedSince == 0L) connectedSince = SystemClock.elapsedRealtime()
                // One async generate_204 through the tunnel, log only, never a
                // gate and never retried (see TunnelDiagnostics).
                TunnelDiagnostics.onConnected(currentProtocol, throughTunnel = vpnModeActive.get())
                // The quick reconnect is over the moment a session reports connected.
                // This is the latch's normal end: the scheduled restart cannot clear
                // it itself without racing the old session's teardown readers.
                reconnectRequested.set(false)
                // The notification names the exit country as METHOD-ISO
                // (MASQUE-IR, LANTERN-NL). The aether core self-reports its
                // exit (exit_ip event); every OTHER transport needs this
                // probe-through-the-tunnel to name its exit at all, with the
                // app open or closed.
                scheduleExitLabelProbe()
            }
            STATUS_DISCONNECTED, STATUS_FAILED -> connectedSince = 0L
        }
        // Keep the last known figure across the many CONNECTING broadcasts that
        // carry no progress of their own, so a "Starting Tor…" message arriving
        // after "40%" does not visibly reset the percentage to nothing.
        if (progress >= 0) connectProgress = progress
        if (status == STATUS_CONNECTED || status == STATUS_DISCONNECTED || status == STATUS_FAILED) {
            connectProgress = -1
            connectStepsTotal = 0
            lastConnectingDetail = null
        } else if (status == STATUS_CONNECTING && detail != null) {
            lastConnectingDetail = detail
        }
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_STATUS, status)
            .putExtra(EXTRA_PROGRESS, connectProgress)
            .putExtra(EXTRA_STEPS, if (steps >= 0) steps else connectStepsTotal)
            .apply { detail?.let { putExtra(EXTRA_DETAIL, it) } })
        // 3.4.23: remember the edge at the exact moment it is broadcast. If
        // the UI is stopped (screen off) its receiver is unregistered and this
        // broadcast lands on nobody — lastServiceStatus is what the activity
        // reads back on resume to replay the missed edge through the same
        // verification gate the broadcast would have fed.
        TunnelStatus.lastServiceStatus = status
        TileService.requestListeningState(
            this,
            ComponentName(this, MsnGuardTileService::class.java),
        )
    }

    /**
     * Maps the aether core's own log lines to real connect progress for the
     * WARP family (WireGuard/MASQUE/WoW/MIM). PURELY COSMETIC — nothing here
     * feeds a decision; a missed or late line only leaves the bar where it
     * was. Guarded to CONNECTING-only and monotonic, so an out-of-order line
     * cannot move the bar backwards.
     */
    private fun reportCoreConnectMilestone(message: String) {
        if (connectStepsTotal <= 0 || connected.get() || stopRequested.get()) return
        val pct = when {
            message.contains("identity ready") -> 55
            message.contains("verifying cached gateway") ||
                message.contains("scan mode=") ||
                message.contains("hunting for a working") -> 60
            message.contains("selected V2 gateway") ||
                message.contains("using cloudflare edge") ||
                message.contains("connect-ip status: 200") ||
                message.contains("tls established") -> 80
            message.contains("exposing socks5") -> 90
            message.contains("socks5 server listening") ||
                message.contains("s0 listener up") -> 95
            else -> return
        }
        if (pct > connectProgress) publishProgress(pct)
    }

    /**
     * Republish the current CONNECTING state with a new percentage.
     *
     * Used by the Tor bootstrap poller, which has a number but nothing new to
     * say in words. The detail text is left untouched by passing null, so the
     * line the user is reading ("trying Meek…") survives the update.
     */
    private fun publishProgress(percent: Int) {
        if (percent == connectProgress) return
        sendStatus(STATUS_CONNECTING, lastConnectingDetail, percent)
    }

    /**
     * Mirror Tor's own bootstrap percentage into the UI while it climbs.
     *
     * Tor reports 15 bootstrap notices per attempt and [TorManager] already
     * parses them into [TorManager.progress]; polling that field is cheaper than
     * threading a callback through the process reader, and one wakeup a second
     * on a screen the user is actively watching is not a battery concern — the
     * poller is cancelled the moment the connect resolves either way.
     */
    private fun startTorProgressPolling() {
        torProgressTask?.cancel(false)
        torProgressTask = ladderScheduler.scheduleAtFixedRate({
            try {
                if (stopRequested.get()) return@scheduleAtFixedRate
                val percent = TorManager.progress
                if (percent in 1..99) publishProgress(percent)
            } catch (_: Exception) {
            }
        }, 1L, 1L, TimeUnit.SECONDS)
    }

    private fun stopTorProgressPolling() {
        torProgressTask?.cancel(false)
        torProgressTask = null
    }

    private fun updateTrafficNotification(tx: Long, rx: Long) {
        val now = SystemClock.elapsedRealtime()
        // Throttle FIRST, before the rebase guard below.
        //
        // The order used to be the other way round, and that was the monthly-total
        // inflation bug. The guard zeroes `accountedTx/Rx`; the throttle then
        // returned without recording anything. So any backwards sample that landed
        // inside the 900 ms window left the accounting baseline at zero, and the
        // next sample re-added the session's entire cumulative byte count to the
        // month. One dip every 30 s over an hour of browsing turned 0.17 GB of real
        // traffic into 10.4 GB — a 60x overstatement, which is what produced the
        // reported 230 GB month.
        //
        // Returning before touching any state is the fix: a throttled callback must
        // be a pure no-op. Backwards samples are still caught, just on a callback
        // that goes on to consume them.
        if (now - lastTrafficSampleMs < 900) return

        // The core's counters are per-tunnel locals, and the core reconnects on
        // its own (the MASQUE and WireGuard reconnect loops both re-enter
        // `tun::bridge`) without the service being told. When that happens the
        // numbers arriving here go backwards, and every derived figure below —
        // the speed delta and the monthly delta — would compute a large negative
        // or absurd value from a mismatched baseline. Rebase instead of trying to
        // subtract across the discontinuity.
        if (tx < prevTx || rx < prevRx || tx < accountedTx || rx < accountedRx) {
            prevTx = 0
            prevRx = 0
            accountedTx = 0
            accountedRx = 0
            prevSpeedSampleMs = 0
            currentSpeedTx = 0
            currentSpeedRx = 0
        }

        val elapsed = now - prevSpeedSampleMs
        if (elapsed > 0 && prevSpeedSampleMs > 0) {
            currentSpeedTx = ((tx - prevTx) * 1000) / elapsed
            currentSpeedRx = ((rx - prevRx) * 1000) / elapsed
        }
        prevTx = tx
        prevRx = rx
        prevSpeedSampleMs = now

        val deltaTx = (tx - accountedTx).coerceAtLeast(0)
        val deltaRx = (rx - accountedRx).coerceAtLeast(0)
        // v2.0.6 diagnostic: the "150 GB reported against 10 GB used" field
        // report cannot come from the delta math alone (worst case modelled is
        // 2x, when a dying core's stale absolute samples land after
        // resetSessionTraffic zeroed the baseline). Record any sample that
        // claims more than 50 MB in a single tick — no legitimate 1 s sample
        // carries that, so the log it leaves names the actual source.
        if (deltaTx > 50L * 1024 * 1024 || deltaRx > 50L * 1024 * 1024) {
            ConnectionLog.record(
                "traffic: large delta tx=${deltaTx / 1024 / 1024}MB rx=${deltaRx / 1024 / 1024}MB" +
                    " (sample tx=$tx rx=$rx, accounted tx=$accountedTx rx=$accountedRx)"
            )
        }
        accountedTx = tx
        accountedRx = rx
        // A plain tunnel that has moved real bytes is evidence about this carrier
        // that the chain can reuse later. Cheap: a single boolean check on the
        // common path.
        recordWorkingPlainTransport(rx)
        sendTraffic(tx, rx)

        // The notification is NOT reposted here any more.
        //
        // It used to be, every 5 seconds, because it carried live byte counters
        // and speeds. That was the lock-screen alarm the user reported: the row
        // is IMPORTANCE_DEFAULT (required, or MIUI's lock screen drops it as
        // "silent"), and on MIUI every *post* of a DEFAULT row pokes the ambient
        // display even with setOnlyAlertOnce and no sound or vibration on the
        // channel. A tunnel left connected overnight therefore woke the screen
        // 720 times an hour.
        //
        // With the counters gone from the text there is nothing left in it that
        // changes second to second: the elapsed time is drawn by SystemUI's own
        // chronometer (see [notification]), and protocol and country only change
        // when something real happens — each of which reposts once, from its own
        // call site. So the steady state is exactly zero posts.
        lastTrafficSampleMs = now
    }

    /**
     * Clears everything that describes the *current session's* traffic.
     *
     * Called at the start of every tunnel. The core's counters are locals inside
     * `tun::bridge`, so each new tunnel restarts them at zero; every mirror of
     * them here has to restart too.
     *
     * This is what the connect/disconnect/connect failure came down to. The
     * activity's verification gate takes `rxAtStart = trafficRx` when the
     * transport reports CONNECTED and then waits for `trafficRx` to reach
     * `rxAtStart + VERIFY_MIN_RX_BYTES`. `trafficRx` is fed straight from
     * `currentRx` here, and neither was ever reset, so on the second connect of
     * a process the gate demanded that a counter starting from zero exceed the
     * *previous* session's final total. It never could, so verification always
     * timed out after 18s and the UI reported "handshake succeeded but nothing
     * passes" for a tunnel that was working. Force-stopping the app made the
     * first connect succeed again because fresh fields start at zero — which is
     * exactly the workaround that was being used.
     */
    private fun resetSessionTraffic() {
        currentTx = 0
        currentRx = 0
        prevTx = 0
        prevRx = 0
        currentSpeedTx = 0
        currentSpeedRx = 0
        accountedTx = 0
        accountedRx = 0
        // Zeroed, not set to `now`: these are throttle stamps, and a fresh
        // session should publish its first sample immediately rather than wait
        // out a window inherited from the tunnel that just died.
        prevSpeedSampleMs = 0
        lastTrafficSampleMs = 0
        psiphonUdpFilteredLogged = false
        // Per-session latch: each tunnel gets one chance to prove its transport
        // works. Without this reset the flag would stay set for the life of the
        // process, so a later session on a different transport (or a different
        // network) would never record what actually worked.
        plainTransportRecorded = false
        // The UI keeps its own mirrors, and it cannot know the core restarted
        // counting unless it is told. Without this broadcast the activity would
        // hold the old totals until the first traffic sample of the new session,
        // and the verification baseline is taken before that arrives.
        sendTraffic(0, 0)
    }

    private fun sendTraffic(tx: Long, rx: Long) {
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_TRAFFIC_TX, tx)
            .putExtra(EXTRA_TRAFFIC_RX, rx)
            .putExtra(EXTRA_TRAFFIC_SPEED_TX, currentSpeedTx)
            .putExtra(EXTRA_TRAFFIC_SPEED_RX, currentSpeedRx))
    }

    /**
     * Broadcasts the core-measured exit address to the UI.
     *
     * Address only. The country is a geolocation question, which the UI answers
     * over whatever link it has — the answer for a given address is the same
     * either way, so it does not need to be asked from inside the tunnel.
     */
    private fun sendExitIp(ip: String) {
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_EXIT_IP, ip))
    }

    // ── Preferred exit country: pin, evaluate, rotate ────────────────────────

    /**
     * The file the core's own lastconn lands in for a given protocol.
     *
     * Must mirror `derive_sibling_path` in main.rs exactly: base name, a dash,
     * the suffix, then the extension re-attached. `aether.toml` + "gool-lastconn"
     * → `aether-gool-lastconn.toml`. Drifting from the core's spelling would
     * silently read the wrong file — the symptom would be "the pin is always
     * missing", not an error.
     *
     * MASQUE and plain WireGuard deliberately share the plain lastconn file:
     * run_masque saves into it (main.rs `lastconn::save` at the `using
     * cloudflare edge` line), because it is the same identity dialling the
     * same edge pool.
     */
    private fun coreLastconnFile(protocol: String): File {
        val base = File(filesDir, "aether.toml")
        val name = base.nameWithoutExtension
        val ext = base.extension
        val suffix = when (protocol) {
            "gool" -> "gool-lastconn"
            "mim" -> "mim-lastconn"
            else -> "lastconn"
        }
        return File(filesDir, "$name-$suffix.$ext")
    }

    /**
     * Give a fresh install a WARP identity on a carrier that blocked
     * api.cloudflareclient.com.
     *
     * The user's chosen transport needs a registered device before it can
     * handshake, and registering means calling the Cloudflare account API. On a
     * filtered carrier that call never completes, so this brings SHARD up first
     * — the one transport with no dependency on that API — and lets the core
     * register through xray's SOCKS listener.
     *
     * Returns the SOCKS address the core should route the account API through,
     * or null when provisioning is not needed or could not be arranged. The
     * caller passes the result into [CoreConfig.json] for this one connect and
     * never again: once the identity file exists the core loads it and the
     * proxy is gone from the config.
     *
     * Deliberately tries to disturb nothing. It does not stop a running tunnel,
     * does not change the user's selected protocol, and leaves an existing
     * SHARD session as it found it. When SHARD is already up its listener is
     * reused; when it is not, this raises xray itself, because on a fresh
     * install nothing else can reach the open internet. The caller takes the
     * listener back down again once the core settles ([stopProvisioningShard]).
     */
    private fun provisionIdentityThroughShard(protocol: String): String? {
        // Already have an identity: nothing to do. This is the case for every
        // phone that has connected once, and it is why this whole path is
        // invisible to returning users.
        if (IdentityProvisioner.hasIdentity(this, protocol)) return null
        // Probe the direct route and raise SHARD in one round trip. On a
        // filtered carrier the probe is the slow half, so SHARD's node race runs
        // *while* it fails instead of after it.
        val outcome = IdentityProvisioner.probeAndRaiseShard(
            this,
            probe = !IdentityProvisioner.apiAlreadyMeasuredBlocked(),
        )
        // The carrier answers: the core will register on its own link, and the
        // SHARD session this raised has to come back down.
        if (outcome.direct) return null
        val listener = outcome.listener ?: run {
            ConnectionLog.record("Identity: SHARD could not start to provision through")
            return null
        }
        // Only mark it for teardown when this call raised it — a listener that
        // was already live belongs to the user's own session.
        provisionedShardOurselves = !IdentityProvisioner.shardWasAlreadyRunning
        ConnectionLog.record("Identity: account API blocked — provisioning through SHARD")
        return listener
    }

    /**
     * Take the SHARD session that [provisionIdentityThroughShard] raised back
     * down, once the identity it was raised for is settled.
     *
     * Called after the core exits — whether it registered through the proxy and
     * saved an identity, or failed trying. Leaving xray up would hold port 1824
     * against the user's own SHARD connect, which is the exact sequence that
     * made SHARD refuse to start until the app was force-stopped.
     */
    private fun stopProvisioningShard() {
        if (!provisionedShardOurselves) return
        provisionedShardOurselves = false
        IdentityProvisioner.releaseShardListener(startedOurselves = true)
    }

    /**
     * Reads the endpoint of the running session's transport, as the core
     * recorded it.
     *
     * Every WARP transport writes its working peer to a lastconn file the
     * moment the tunnel is raised (run_masque/run_wireguard/run_gool/run_mim
     * all `lastconn::save` BEFORE the data plane starts, and only when the
     * peer was not forced): on a CONNECTED session the file IS this session's
     * gateway. MASQUE shares plain WireGuard's `aether-lastconn.toml` — it
     * is the same identity dialling the same edge, and the gateway cache JSON
     * is an rtt-sorted pool, not a record of what carried this session.
     */
    private fun currentSessionEndpoint(): String {
        // The core derives the lastconn filename from the identity it loaded:
        // aether.toml (WireGuard) -> aether-lastconn.toml, aether-masque.toml
        // (MASQUE, and the outer leg of WoW) -> aether-masque-lastconn.toml.
        // coreLastconnFile("wireguard") was used for MASQUE too, so the endpoint
        // reported for a MASQUE session was whatever a *WireGuard* session last
        // wrote — usually empty, which is why the value looked right by luck and
        // hid the mismatch.
        val direct = when (currentProtocol) {
            "MASQUE" -> readLastconnPeer(File(filesDir, "aether-masque-lastconn.toml"))
            "WIREGUARD" -> readLastconnPeer(coreLastconnFile("wireguard"))
            // Gool-over-masque runs on the masque identity (aether-masque.toml),
            // so run_masque saves the working gateway into the masque lastconn
            // — the classic aether-gool-lastconn.toml belongs to the
            // wireguard-in-wireguard run and stays untouched by that mode.
            "GOOL" -> readLastconnPeer(
                // Either carrier card arms the masque run (3.2.45): the
                // gateway then lives in the masque lastconn.
                if (CoreConfig.goolOverMasque(this) || CoreConfig.wgOverMasque(this)) File(filesDir, "aether-masque-lastconn.toml")
                else coreLastconnFile("gool")
            )
            "MIM" -> readLastconnPeer(coreLastconnFile("mim"))
            else -> ""
        }
        return direct
    }

    /** `peer = "ip:port"` from a lastconn TOML, or "" when unreadable. */
    private fun readLastconnPeer(file: File): String =
        runCatching {
            Regex("peer\\s*=\\s*\"([^\"]+)\"")
                .find(file.readText())?.groupValues?.get(1)
        }.getOrNull().orEmpty()

    /**
     * Saves the working endpoint of a session whose exit country MATCHED the
     * preference, as the pin for the next connect.
     */
    private fun saveExitPin(endpoint: String) {
        if (endpoint.isBlank()) return
        runCatching {
            File(filesDir, EXIT_PIN_FILE).writeText(
                JSONObject()
                    .put("endpoint", endpoint)
                    .put("protocol", currentProtocol)
                    .put("country", sessionExitCountry ?: "")
                    .put("ts", System.currentTimeMillis())
                    .toString()
            )
            ConnectionLog.record(
                "Preferred exit pinned: ${sessionExitCountry ?: "?"} endpoint saved for the next connect"
            )
        }
    }

    /** The pinned endpoint for this transport, or null when none is usable. */
    private fun exitPin(): String? {
        val pin = runCatching {
            JSONObject(File(filesDir, EXIT_PIN_FILE).readText())
        }.getOrNull() ?: return null
        // A pin from another transport is not a fact about this one — each
        // transport validates its endpoint against its own identity.
        if (pin.optString("protocol") != currentProtocol) return null
        val endpoint = pin.optString("endpoint")
        return endpoint.takeIf { it.isNotBlank() }
    }

    /** Deletes the pin. Idempotent; never throws. */
    private fun clearExitPin(reason: String) {
        val file = File(filesDir, EXIT_PIN_FILE)
        if (file.exists() && file.delete()) {
            ConnectionLog.record("Preferred-exit pin dropped: $reason")
        }
    }

    /**
     * The endpoint caches this transport owns, cleared before a rotation.
     *
     * The rotation exists to get a DIFFERENT exit; every cached gateway this
     * session just proved wrong would be tried first again and the reconnect
     * would land back on the same exit. lastconn files are per-transport
     * (aether-lastconn / -gool- / -mim-, all siblings of the config), the
     * MASQUE gateway cache is the JSON, and a manual endpoint is the user's
     * own pin — never deleted, because the user set it by hand and the
     * rotation has no mandate over it.
     *
     * The registration files are deliberately NOT touched. The v1.9.4
     * rotation deleted them on the theory that the egress country follows the
     * registered device; measured against the real registration API, the
     * answer carries no country field at all, and the v1.9.3 log shows the
     * same phone reaching GB through GOOL's gateway while its MASQUE/WG
     * gateways stayed IR/DE. The country follows the gateway, so rolling the
     * identity only destroyed the one working GB setup (the WoW regression)
     * and re-registered from an Iranian address. The deliberate version lives
     * in [resetIdentities], gated behind a confirmation the user has to read.
     */
    private fun clearEndpointCaches() {
        // The core derives every lastconn path from the identity file it loaded:
        //   aether.toml        -> aether-lastconn.toml      (WireGuard)
        //   aether-masque.toml -> aether-masque-lastconn.toml (MASQUE + WoW outer)
        //   aether-gool.toml   -> aether-gool-lastconn.toml
        //   aether-mim.toml    -> aether-mim-lastconn.toml
        // coreLastconnFile() below produces exactly the first three of these, but
        // through `when (protocol) { "gool" -> ...; "mim" -> ...; else -> "lastconn" }`
        // — MASQUE falls into `else`, so it mapped to the *WireGuard* file
        // (aether-lastconn.toml) and the real aether-masque-lastconn.toml was
        // never touched. A "Fresh scan" therefore deleted the wrong file and the
        // core went on reusing the cached gateway it was asked to forget — the
        // 3.0.23 log shows "Fresh scan: cleared cached gateways" immediately
        // followed by "cached gateway ... still works; skipping scan". Named
        // explicitly here so the mapping cannot drift again.
        val targets = listOf(
            File(filesDir, "aether-lastconn.toml"),
            File(filesDir, "aether-masque-lastconn.toml"),
            File(filesDir, "aether-gool-lastconn.toml"),
            File(filesDir, "aether-mim-lastconn.toml"),
            File(filesDir, "masque-gateway-cache.json"),
        )
        for (file in targets) {
            if (file.exists()) file.delete()
        }
    }

    /**
     * Wipes every saved WARP/MASQUE registration so the core provisions fresh
     * identities from the registration API on the next connect.
     *
     * This is the "different account, different exit" lever, and it is the one
     * the automatic rotation is forbidden from pulling (see the v1.9.4 note on
     * [clearEndpointCaches] — deleting these files on a guess destroyed a
     * working GB setup). It is safe here because the user pressed the button
     * deliberately and [ACTION_RESET_IDENTITIES] stops the tunnel before this
     * runs, so nothing holds these files open.
     *
     * The lastconn files and the gateway cache go too: a fresh identity
     * reconnecting through the endpoint the old one just used would measure the
     * same egress again, which is exactly the outcome the reset is meant to
     * escape.
     *
     * `preferred-exit-endpoint.json` is NOT touched — a pinned endpoint is the
     * user's own input, and a fresh identity still has to obey it.
     */
    private fun resetIdentities() {
        // Must mirror derive_sibling_path in main.rs: `aether.toml` + suffix
        // re-attaches the extension (aether + "-masque" + .toml). Missing or
        // mis-spelling one of these leaves a stale identity the core is happy to
        // keep using, and the reset silently does nothing.
        val targets = listOf(
            "aether.toml",                    // WireGuard primary
            "aether-secondary.toml",          // WoW inner-tunnel identity
            "aether-masque.toml",             // MASQUE primary (cert + device id)
            "aether-masque-secondary.toml",   // MIM inner-tunnel identity
            "aether-masque-lastconn.toml",
            "aether-lastconn.toml",
            "aether-gool-lastconn.toml",
            "aether-mim-lastconn.toml",
            "masque-gateway-cache.json",
        )
        for (name in targets) {
            val file = File(filesDir, name)
            if (file.exists() && file.delete()) {
                ConnectionLog.record("Identity reset: deleted $name")
            } else if (file.exists()) {
                ConnectionLog.record("Identity reset: could not delete $name")
            }
        }
    }

    /**
     * Decides the tunnel's fate from its measured exit country.
     *
     * Runs once per session, off the main thread, only on the WARP transports
     * with a preference set. The cases:
     *
     *  - MATCH: the endpoint is pinned for the next connect and the session
     *    stays. This is the "tested English endpoint" being banked.
     *  - MISMATCH with budget: the caches are cleared and the tunnel is
     *    rotated (quick reconnect — no VPN consent, no notification churn),
     *    spending one unit of the budget. Each rotation re-rolls the anycast
     *    dice; three is the budget, then the tunnel keeps what it has.
     *  - MISMATCH without budget: logged and kept. A working tunnel beats a
     *    perfect one, and the log line tells the user why the exit card shows
     *    a country other than the preference.
     *
     * A rotation only fires from a session this service started for the user
     * (generation-checked), never when the user is mid-disconnect, and never
     * on proxy mode, where rotating would kill a listener another device is
     * actively using over the LAN.
     */
    // ── Exit country label for the notification (METHOD-ISO) ────────────────

    /**
     * The local SOCKS listener of the live transport, mirrored from the
     * activity's socksPort() so both measurements always agree. -1 when no
     * listener exists for the current shape (e.g. the aether core in native
     * TUN mode, which self-reports its exit via the exit_ip event instead).
     */
    private fun exitProbeSocksPort(): Int = when {
        TorManager.isTorActive -> TorManager.FRONT_SOCKS_PORT
        currentProtocol.contains("LANTERN") && LanternEngine.isRunning -> LanternEngine.SOCKS_PORT
        com.msnguard.vpn.foxy.FoxyTunnel.isRunning -> com.msnguard.vpn.foxy.FoxyTunnel.SOCKS_PORT
        WarpExitManager.isRunning ->
            if (WarpUdpgwFront.isRunning) WarpUdpgwFront.LISTEN_PORT else WarpExitManager.SOCKS_PORT
        ShardSocksFront.isRunning -> ShardSocksFront.LISTEN_PORT
        // 3.4.80: on the VPN path the DNS engines publish their own SOCKS
        // listener (MasterDnsEngine.PORT, and SlipNet's bridge on the same
        // number). This used to fall through to CoreConfig.SOCKS_PORT = 1819,
        // where nothing listens on this transport, so all four probe attempts
        // failed silently and the exit IP/country stayed blank.
        currentProtocol.contains("MASTERDNS") && !TunnelStatus.isProxyMode -> MasterDnsEngine.PORT
        TunnelStatus.isProxyMode -> CoreConfig.proxyListenPort(this)
        else -> CoreConfig.SOCKS_PORT
    }

    /**
     * One probe THROUGH the tunnel: geojs's ip/geo.json answers with both the
     * exit address and its country, asked from the exit itself, so it works
     * even when carrier-direct geo lookups are blocked — and it is the only
     * source for transports whose core never reports an exit (Lantern, Tor,
     * SHARD, Foxy). Runs on [exitGeoExecutor]; every write is generation-
     * guarded so a late answer cannot label the next session.
     */
    private fun probeExitLabelOnce(generation: Int): Boolean {
        if (generation != sessionGeneration) return false
        if (currentCountryIso.isNotBlank()) return true
        val port = exitProbeSocksPort()
        if (port <= 0) return false
        val proxy = java.net.Proxy(
            java.net.Proxy.Type.SOCKS,
            java.net.InetSocketAddress("127.0.0.1", port),
        )
        return try {
            val connection = java.net.URL("https://get.geojs.io/v1/ip/geo.json")
                .openConnection(proxy) as java.net.HttpURLConnection
            connection.connectTimeout = 5_000
            connection.readTimeout = 5_000
            try {
                if (connection.responseCode !in 200..299) return false
                val body = connection.inputStream.bufferedReader().use { it.readText() }
                val geo = org.json.JSONObject(body)
                val ip = geo.optString("ip", "")
                val code = geo.optString("country_code", "").trim().uppercase()
                if (code.length == 2 && generation == sessionGeneration && currentCountryIso.isBlank()) {
                    currentCountryIso = code
                    if (ip.isNotBlank() && currentVpnIp.isBlank()) currentVpnIp = ip
                    ConnectionLog.record("Exit country: ${PsiphonRegions.name(code)} ($code), probed through the tunnel")
                    repostNotification()
                    true
                } else false
            } finally {
                connection.disconnect()
            }
        } catch (_: Throwable) {
            false
        }
    }

    /**
     * Retry ladder for the exit label: CONNECTED is broadcast the moment the
     * data path is up, but the local listeners and the tunnel itself need a
     * moment before a probe through them can succeed. A few attempts spread
     * over the first minute settle it; every attempt is a no-op once any
     * source (exit_ip, Psiphon's report, the activity, a previous probe) has
     * already named the exit.
     */
    private fun scheduleExitLabelProbe() {
        val generation = sessionGeneration
        val delays = longArrayOf(2_000L, 8_000L, 20_000L, 45_000L)
        for (delay in delays) {
            runCatching {
                ladderScheduler.schedule({
                    if (generation != sessionGeneration || !TunnelStatus.isActive()) return@schedule
                    if (currentCountryIso.isNotBlank()) return@schedule
                    runCatching {
                        exitGeoExecutor.execute {
                            probeExitLabelOnce(generation)
                        }
                    }
                }, delay, TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun evaluateExitCountry(ip: String) {
        val wanted = sessionExitCountry ?: return
        if (exitCountryEvaluated) return
        if (proxyMode || chainMode || psiphonVpnMode) return
        if (!isWarpTransport(currentProtocol)) return
        exitCountryEvaluated = true
        // Snapshotted at entry: the geo lookups below can take up to twice
        // ExitGeo's timeout on a slow carrier, and everything this method then
        // decides — rotate or stay — is a fact about THE SESSION THAT MEASURED
        // the address, not whatever session owns the fields by the time the
        // answer lands. Without the guard a stale answer from a session the
        // user already switched away from tore down the NEXT session's tunnel
        // mid-handshake ("switching protocols with a country set hangs the
        // app"), and after onDestroy() the schedule() on the dead scheduler
        // was the process-killing RejectedExecutionException in the field
        // crash dialog.
        val generation = sessionGeneration

        // Not worker.execute: see the executor's own doc — the verdict must
        // land while the tunnel is still alive, and worker is blocked inside
        // NativeCore.start() for the whole session. runCatching for the same
        // reason as the schedule below: a verdict queued in the teardown race
        // must not kill the process on a rejected execute().
        runCatching {
            exitGeoExecutor.execute {
            // The session that measured this address must still be the live
            // one when the answer arrives — see the snapshot comment above.
            // Re-checked AFTER the geo answer (up to 2×5s later), because the
            // whole point of this check is to drop verdicts whose session died
            // while the HTTP request was in flight.
            if (generation != sessionGeneration) {
                ConnectionLog.record("Exit-country answer arrived after the session changed; ignored")
                return@execute
            }
            val actual = ExitGeo.countryOf(ip)
            if (generation != sessionGeneration) {
                // The lookup itself can span a teardown; the generation check
                // before it only covered the moment of queuing.
                ConnectionLog.record("Exit-country answer arrived after the session changed; ignored")
                return@execute
            }
            if (actual == null) {
                // Unknown is not "wrong": geolocation is down or slow, and
                // tearing up a working tunnel over an unanswered question is
                // the worse failure. Next connect re-asks.
                ConnectionLog.record("Exit country unknown; leaving the tunnel as it is")
                return@execute
            }
            // AI Mode accepts ANY of the AI countries (v1.9.7): GB, US and IT
            // exits all open Gemini, and the seed walk tries them in policy
            // order. The verdict matches as soon as the measured exit lands
            // in one of them — the pin is then banked for the next connect.
            if (actual == wanted || (sessionExitCountry != null && actual in AI_COUNTRIES)) {
                ConnectionLog.record("Exit country $actual matches the preference")
                // On a pinned session the lastconn files are NOT this session's
                // endpoint — the core does not save a forced peer — so the pin
                // being verified is re-banked as-is (its timestamp refreshed).
                // On an unpinned session the lastconn IS this session's edge.
                saveExitPin(if (startedWithExitPin) (exitPin() ?: currentSessionEndpoint()) else currentSessionEndpoint())
                return@execute
            }
            if (exitRotationsLeft <= 0) {
                ConnectionLog.record(
                    "Exit is $actual, wanted $wanted — rotation budget spent; staying on $actual"
                )
                return@execute
            }
            exitRotationsLeft--
            ConnectionLog.record(
                "Exit is $actual, wanted $wanted — rotating the gateway (${exitRotationsLeft + 1} left)"
            )
            clearEndpointCaches()
            // The identity is NOT rolled. This used to delete the registration
            // file on every rotation (v1.9.4), on the theory that the egress
            // country is bound to the registered device. Measured against the
            // real registration API: the answer carries no country field at
            // all — client_v4, peers, ports, but nothing geolocation-shaped —
            // and the v1.9.3 field log shows the same identity reaching GB on
            // GOOL's gateway while MASQUE gateways stayed IR/DE with theirs.
            // The exit follows the GATEWAY, not the identity; rolling the
            // registration burned the working GOOL setup (the WoW regression)
            // and re-registered from an Iranian source address, which only
            // redraws the same regional anycast. The caches cleared above are
            // what actually steer the next dial.
            // If this session connected through a pin, the pin's exit is now
            // proven wrong — the rotation must not re-inject it, or every
            // rotation would land back on the same exit and the whole budget
            // would be spent going in a circle. Drop the pin file (it no
            // longer delivers the wanted country) and fall back to the
            // unpinned config for the reconnect.
            if (startedWithExitPin) {
                clearExitPin("its exit stopped matching the preference")
                startedWithExitPin = false
                storedConfig = unpinnedStoredConfig ?: storedConfig
            }
            // The geo answer can straddle a teardown: the user switching
            // transports while ExitGeo is still inside its HTTP timeouts
            // destroys the service, and onDestroy()'s shutdownNow() kills this
            // scheduler before the line below runs. Scheduling on the dead
            // executor threw RejectedExecutionException out of this worker
            // task — uncaught, it killed the whole process (the field crash:
            // "Task … rejected from ScheduledThreadPoolExecutor[Terminated]").
            // A rejection here is not an error: there is no session left to
            // rotate, so the latch must be rolled back too — a stale pending
            // flag would zero the NEXT session's rotation budget.
            //
            // Latch BEFORE the schedule so the restart's own startTunnel pass
            // inherits the remaining budget instead of resetting it; rolled
            // back if the schedule could not land.
            exitRotationPending.set(true)
            runCatching {
                ladderScheduler.schedule({
                    try {
                        if (userInitiatedStop.get()) {
                            // No-op rot: the user asked for the tunnel off.
                            // The pending latch must not survive into the
                            // next user connect, where it would read as "this
                            // is a rotation's restart" and zero the fresh
                            // budget (the "always (3 left)" v1.9.4 log).
                            exitRotationPending.set(false)
                            return@schedule
                        }
                        if (!connected.get()) {
                            // The tunnel died between verdict and timer. The
                            // session is gone; nothing to rotate — the next
                            // user connect must get the full budget back,
                            // not inherit this dead chase's latch.
                            exitRotationPending.set(false)
                            ConnectionLog.record(
                                "Exit rotation skipped: the tunnel already ended"
                            )
                            return@schedule
                        }
                        requestQuickReconnect("exit country rotation")
                    } catch (e: Exception) {
                        exitRotationPending.set(false)
                        ConnectionLog.record("Exit rotation failed to restart: ${e.message}")
                    }
                }, 800, TimeUnit.MILLISECONDS)
            }.onFailure { exitRotationPending.set(false) }
        }
        }
    }

    /**
     * Whether [protocol] is one whose exit is a WARP edge this app can rotate.
     *
     * The config's names, uppercased: masque, wireguard, gool (Warp-on-Warp),
     * mim (MASQUE-on-MASQUE). Everything else — psiphon, tor, shard, the chain
     * — exits somewhere the rotation cannot influence.
     */
    private fun isWarpTransport(protocol: String): Boolean =
        protocol == "MASQUE" || protocol == "WIREGUARD" ||
            protocol == "GOOL" || protocol == "MIM"

    private fun startAsForeground() {
        val manager = getSystemService(NotificationManager::class.java)
        ensureNotificationChannel(manager)
        // A fresh session starts unverified: until the activity's gate proves
        // payload crosses, the row may only ever say "Connecting…" — a stale
        // verified flag from the previous session would flip it to
        // "VPN connected" at the first mid-connect repost.
        TunnelStatus.uiVerifying = false
        TunnelStatus.sessionVerified = false
        val cancelIntent = Intent(this, MsnGuardVpnService::class.java).apply { action = ACTION_CANCEL_CONNECT }
        val cancelPendingIntent = PendingIntent.getService(
            this, 5, cancelIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(Strings.t("Connecting…"))
            .setContentText(prettyProtocol())
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, Strings.t("Cancel"), cancelPendingIntent)
            .setSmallIcon(R.drawable.ic_notification)
            .setLargeIcon(appBadge())
            .setColor(NOTIFICATION_ACCENT)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(true)
            // No elapsed time yet, and a "0 seconds ago" stamp on a connect
            // attempt is noise.
            .setShowWhen(false)
            .build()
        startForeground(NOTIFICATION_ID, notification)
    }

    /**
     * Create the notification channel so the row survives on the lock screen.
     *
     * Why the old channel did not: it was `IMPORTANCE_LOW`, which Android files as
     * a *silent* notification, and the lock screen's own filter ("Show sensitive /
     * Don't show silent notifications", plus the equivalent on MIUI/EMUI/One UI)
     * drops silent rows entirely on many devices. That is the difference the user
     * sees against other VPN apps: it is the importance class, not the content.
     *
     * So the channel is `IMPORTANCE_DEFAULT` — the alerting class, which the lock
     * screen keeps — with sound and vibration explicitly removed. Alerting without
     * noise is the combination a VPN status row wants; raising importance alone
     * would have made it beep.
     *
     * `lockscreenVisibility = PUBLIC` is the second half: with `PRIVATE` (the
     * default) a device set to hide sensitive content shows "Contents hidden"
     * instead of the status. Nothing here is sensitive — app name, protocol,
     * byte counters — and hiding it defeats the purpose of the request.
     *
     * Battery cost of all this: zero. It changes how an already-posted
     * notification is classified, not how often it is posted.
     */
    private fun ensureNotificationChannel(manager: NotificationManager) {
        // Visibility and importance are frozen at creation time, so the old
        // channel can never be upgraded in place — it is removed instead. Harmless
        // when it was never created (fresh install).
        try { manager.deleteNotificationChannel(CHANNEL_ID_LEGACY) } catch (_: Exception) {}
        val channel = NotificationChannel(
            CHANNEL_ID,
            Strings.t("VPN Service"),
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    /**
     * The ongoing status notification.
     *
     * Takes no traffic figures: byte counters and speeds were removed from the
     * text (see [updateTrafficNotification]), which is what allows the row to be
     * posted only on real state changes instead of every few seconds.
     */
    private fun notification(): Notification {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val disconnectIntent = Intent(this, MsnGuardVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this, 1, disconnectIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val cancelConnectIntent = Intent(this, MsnGuardVpnService::class.java).apply {
            action = ACTION_CANCEL_CONNECT
        }
        val cancelConnectPendingIntent = PendingIntent.getService(
            this, 4, cancelConnectIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val reconnectIntent = Intent(this, MsnGuardVpnService::class.java).apply {
            action = ACTION_RECONNECT
        }
        val reconnectPendingIntent = PendingIntent.getService(
            this, 2, reconnectIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Pause is the first action and the one that changes shape. While the
        // tunnel is up the button offers Pause, which tears the session down but
        // leaves the service in the foreground so this row survives; while it is
        // paused the same slot offers Reconnect, which restarts the session from
        // the config the user last connected with. Same physical row, opposite
        // verb, so the user's muscle memory stays on one button.
        val isPaused = paused.get()
        val pauseIntent = Intent(this, MsnGuardVpnService::class.java).apply {
            action = if (isPaused) ACTION_RECONNECT else ACTION_PAUSE
        }
        val pausePendingIntent = PendingIntent.getService(
            this, 3, pauseIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Second line: the method and its exit country (MASQUE-IR, LANTERN-NL).
        // The ISO code is the notification's currency — it comes from the
        // core's exit_ip event, Psiphon's region report, the activity's
        // lookup, or the service's own probe through the tunnel, so every
        // transport can name its exit even with the app closed.
        val method = prettyProtocol()
        // 3.5.59 item 3: a refused V2 start names its refusal on the row, which
        // keeps a Back action to drop the refused pin and return to the state
        // before the start.
        val refusal = v2RefusalReason
        val subtitle = when {
            refusal != null -> refusal
            currentCountryIso.isNotBlank() -> "$method-$currentCountryIso"
            else -> method
        }

        // Proxy mode must not claim "VPN connected": nothing is tunnelled device-wide,
        // and a user who reads that and then finds Chrome on their real IP would be
        // right to call it a lie. The port is in the title because it is the one
        // thing they need and the only place they can see it while the app is closed.
        //
        // Paused is the same kind of lie in the other direction: the tunnel is DOWN,
        // the device is on its own carrier link, and a row that still says
        // "VPN connected" while offering Reconnect is telling the user two things
        // that cannot both be true. The state goes in the title, not just the
        // button, because a button caption is easy to miss.
        val title = when {
            refusal != null -> Strings.t("Connection failed")
            isPaused -> Strings.t("Paused")
            proxyMode -> Strings.tf("SOCKS proxy on %s", CoreConfig.proxyListenPort(this))
            // 3.2.44: the row must not claim a tunnel the screen is still
            // proving. The service's handshake edge and the UI's verification
            // gate are different moments by design — the gate exists to catch
            // handshake-only tunnels — so while the activity is verifying, the
            // row holds "Connecting…" exactly like the dial. When no activity
            // is verifying (app closed), it falls back to the handshake edge.
            TunnelStatus.uiVerifying && !TunnelStatus.sessionVerified -> Strings.t("Connecting…")
            else -> Strings.t("VPN connected")
        }

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setSmallIcon(R.drawable.ic_notification)
            .setLargeIcon(appBadge())
            // Tints the small icon and the header text in the app's own accent,
            // which is what makes the row read as MSN-GUARD's at a glance.
            .setColor(NOTIFICATION_ACCENT)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            // Same reasoning as the channel: nothing here is sensitive, and PRIVATE
            // would render "Contents hidden" on a device that hides sensitive
            // content — the exact case the user is complaining about.
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(true)

        if (refusal != null) {
            // 3.5.59 item 3: Back drops the refused pin and returns the app to
            // the state before the start; there is no Reconnect that would only
            // replay the same refusal.
            val backIntent = Intent(this, MsnGuardVpnService::class.java).apply {
                action = ACTION_V2_REFUSAL_BACK
            }
            val backPendingIntent = PendingIntent.getService(
                this, 5, backIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            builder.addAction(android.R.drawable.ic_menu_revert, Strings.t("Back"), backPendingIntent)
            builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, Strings.t("Disconnect"), disconnectPendingIntent)
        } else {
            builder.addAction(android.R.drawable.ic_media_pause,
                if (isPaused) Strings.t("Reconnect") else Strings.t("Pause"),
                pausePendingIntent)
            builder.addAction(android.R.drawable.ic_menu_close_clear_cancel, Strings.t("Disconnect"), disconnectPendingIntent)

            // While the tunnel is paused the Reconnect entry point is the Pause slot
            // itself, so the separate Reconnect action is hidden rather than duplicated.
            if (!isPaused) {
                builder.addAction(android.R.drawable.ic_menu_revert, Strings.t("Reconnect"), reconnectPendingIntent)
            }
        }

        // The session timer, ticked by the system rather than by us.
        //
        // This is the whole fix for the lock-screen buzzing. Putting an elapsed
        // time in the text would mean re-posting the notification every second,
        // and on MIUI/EMUI every post of an IMPORTANCE_DEFAULT row wakes the
        // ambient display even with setOnlyAlertOnce — which is exactly what the
        // user saw. setUsesChronometer hands the clock to SystemUI: it counts up
        // on its own from `when`, forever, with zero further posts from us.
        //
        // `when` is derived by mapping the elapsedRealtime stamp we already keep
        // onto wall-clock time; using System.currentTimeMillis() directly would
        // restart the displayed timer on every repost.
        if (connectedSince > 0L && !TunnelStatus.uiVerifying) {
            val elapsed = SystemClock.elapsedRealtime() - connectedSince
            builder.setWhen(System.currentTimeMillis() - elapsed)
                .setUsesChronometer(true)
                .setShowWhen(true)
        } else {
            builder.setShowWhen(false)
        }

        return builder.build()
    }

    /**
     * Human-readable transport name for the notification.
     *
     * [currentProtocol] is upper-cased raw config text ("PSIPHON-OVER-WARP",
     * "TOR", "MASQUE"), which is right for substring matching and wrong for a
     * user-facing line. For Tor it also names the transport that actually
     * carried the circuit, because "Tor" alone hides the difference between a
     * direct connection and one riding a Snowflake proxy.
     *
     * Tor over WARP has no marker in [currentProtocol] — the chain is decided from
     * the preference, not the config string — so [chainMode] is what distinguishes
     * it here.
     *
     * 3.4.65: a DNS connection is named after its own method — StormDNS,
     * CottenDNS, DNSTT, Soar and the rest — read from the active config, not
     * after the marker all of them share ([DnsMethodName]).
     */
    private fun prettyProtocol(): String = when {
        currentProtocol.contains(CHAIN_PROTOCOL_MARKER) -> Strings.t("Psiphon over WARP")
        currentProtocol.contains("TOR") -> {
            val mode = TorManager.activeMode?.let { " (${it.label})" } ?: ""
            if (chainMode) Strings.tf("Tor%s over WARP", mode) else Strings.tf("Tor%s", mode)
        }
        currentProtocol.contains("PSIPHON") -> Strings.t("Psiphon")
        // Plain "SHARD", with no country beside it: the two letters were the
        // publisher's own label for the node rather than a measured exit, so the
        // notification now names the method only — see [notification]. The address
        // used to be printed here, but it is the Cloudflare edge every node in the
        // pool shares, so it told the user nothing while looking like it told them
        // something.
        currentProtocol.contains("SHARD") -> Strings.t("SHARD")
        // A saved V2Ray-family config: the type it was imported as (VLESS, VMess,
        // Hysteria2, …), from the marker the service dispatched on.
        currentProtocol.startsWith("V2-") -> V2Configs.typeLabelOfMarker(currentProtocol)
        currentProtocol.contains("MIM") -> Strings.t("Masque over Masque")
        currentProtocol.contains("MASQUE") -> Strings.t("MASQUE")
        currentProtocol.contains("WIREGUARD") -> Strings.t("WireGuard")
        // A WireGuard connect armed with the masque carrier runs the engine's
        // gool path (that is the whole point of the mapping), so the label
        // would say WoW over a WireGuard session — name what the user picked.
        currentProtocol.contains("GOOL") && CoreConfig.wgOverMasque(this) -> Strings.t("WireGuard")
        currentProtocol.contains("GOOL") -> Strings.t("WARP-on-WARP")
        currentProtocol.isBlank() -> Strings.t("Tunnel")
        // 3.4.65: every DNS method shares the one marker MASTERDNS, so
        // title-casing it told the user "MasterDns" whichever method was
        // carrying the tunnel. The name comes from the active config's engine
        // instead; engineLabel already returns the translated name.
        DnsMethodName.isDns(currentProtocol) -> {
            val configId = runCatching { profiled().getString(MASTERDNS_ACTIVE_CONFIG, "") }
                .getOrNull().orEmpty()
            val engine = MasterDnsConfigs.byId(this, configId)?.engine
            DnsMethodName.displayName(engine, Strings.t("MasterDNS"))
        }
        else -> currentProtocol.lowercase().replaceFirstChar { it.uppercase() }
    }

    /**
     * The app's launcher artwork as a round, full-colour notification badge.
     *
     * Rendered here rather than handed to the system as
     * `Icon.createWithResource(R.mipmap.ic_launcher)` because that resource is an
     * adaptive icon: launchers apply a mask to it, but `setLargeIcon` does not,
     * so on several OEM shells it lands as an unmasked square with the
     * background plate showing at the corners. Compositing background+foreground
     * into a circular bitmap ourselves gives the same round badge on every
     * device.
     *
     * Cached: this is a 128 px bitmap draw, and rebuilding it on every repost
     * would be pure waste on a row that is posted for hours.
     */
    private fun appBadge(): android.graphics.drawable.Icon {
        cachedBadge?.let { return it }
        val size = (resources.displayMetrics.density * 48f).toInt().coerceAtLeast(96)
        val bitmap = android.graphics.Bitmap.createBitmap(
            size, size, android.graphics.Bitmap.Config.ARGB_8888
        )
        val canvas = android.graphics.Canvas(bitmap)

        // Circular clip first, so both layers are trimmed identically.
        val clip = android.graphics.Path().apply {
            addCircle(size / 2f, size / 2f, size / 2f, android.graphics.Path.Direction.CW)
        }
        canvas.clipPath(clip)

        // Adaptive-icon geometry: the artwork is authored on a 108dp canvas of
        // which the inner 72dp is the guaranteed-visible area, i.e. the layers
        // are drawn 1.5x oversized and centred. Reproducing that scale is what
        // keeps the neon ring from being cropped.
        val inset = (-size * 0.25f).toInt()
        val bounds = android.graphics.Rect(inset, inset, size - inset, size - inset)
        listOf(R.drawable.msnguard_icon_bg, R.drawable.msnguard_icon_fg).forEach { id ->
            getDrawable(id)?.apply {
                setBounds(bounds)
                draw(canvas)
            }
        }
        return android.graphics.drawable.Icon.createWithBitmap(bitmap)
            .also { cachedBadge = it }
    }

    private fun Builder.applySplitTunneling(): Builder {
        val settings = SplitTunnelSettings(this@MsnGuardVpnService)
        val mode = settings.mode()
        val packages = settings.packages()

        if (mode == SplitTunnelSettings.Mode.ALL) {
            // GLOBAL: all apps through VPN, but MUST exclude ourselves to prevent routing loop.
            addDisallowedApplication(packageName)
            return this
        }
        if (mode == SplitTunnelSettings.Mode.INCLUDE) {
            // INCLUDE (whitelist): only listed apps go through VPN.
            // Do NOT add our own packageName — it's excluded by default.
            // Do NOT use addDisallowedApplication here (mixing with addAllowedApplication crashes).
        }
        if (packages.isEmpty()) {
            check(mode != SplitTunnelSettings.Mode.INCLUDE) {
                "No apps selected for tunnel. Connection aborted for safety."
            }
            // EXCLUDE with empty list: nothing to exclude beyond ourselves.
            addDisallowedApplication(packageName)
            return this
        }

        var addedCount = 0
        packages.forEach { pkg ->
            try {
                when (mode) {
                    SplitTunnelSettings.Mode.INCLUDE -> {
                        addAllowedApplication(pkg)
                        addedCount++
                    }
                    SplitTunnelSettings.Mode.EXCLUDE -> {
                        if (pkg != packageName) {
                            addDisallowedApplication(pkg)
                            addedCount++
                        }
                    }
                }
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                Log.w(LOG_TAG, "Split tunnel skipped missing app: $pkg")
            } catch (e: Exception) {
                Log.e(LOG_TAG, "Failed to add $pkg to split tunnel: ${e.message}")
            }
        }

        if (mode == SplitTunnelSettings.Mode.INCLUDE && addedCount == 0) {
            error("Selected apps are no longer installed. Connection aborted.")
        }

        // EXCLUDE mode: also disallow our own app to prevent routing loop.
        if (mode == SplitTunnelSettings.Mode.EXCLUDE) {
            addDisallowedApplication(packageName)
        }

        ConnectionLog.record("Split tunnel ${mode.label.lowercase()}: $addedCount app(s)")
        return this
    }

    /**
     * Keep local-network destinations off the tunnel, when the user asked for it.
     *
     * [addresses] is only consulted to recognise a WARP/Zero-Trust CGNAT identity,
     * so the transports that have no such object (SHARD, Psiphon, Tor, the chain's
     * inner leg) pass null and get the ordinary range set.
     *
     * [tun] must be the address plan the caller just gave the Builder, and passing
     * it is not optional on those paths. AOSP's `excludeRoute(p)` is
     * `addRoute(p, RTN_THROW)`, and `addRoute` looks a prefix up by destination and
     * REPLACES the existing entry — the public docs say so outright. Every
     * tun2socks path routes its own subnet (`addRoute(address.subnet, …)`) and puts
     * the resolver inside it (`addDnsServer(address.router)`), and
     * [Tun2SocksManager.selectPrivateAddress] picks from 10/8, 172.16/12,
     * 192.168/16 — the same ranges being excluded here. Excluding the one it chose
     * would turn the TUN's own route into a throw route and take lwIP's resolver
     * with it: DNS dead on a tunnel that still looks connected. Hence the skip.
     *
     * Nothing is lost by skipping it, because selectPrivateAddress only returns a
     * range no live interface is using — never the user's actual LAN.
     */
    private fun Builder.applyLanAccess(
        addresses: NativeCore.TunnelAddresses? = null,
        tun: Tun2SocksManager.PrivateAddress? = null,
    ): Builder {
        if (!lanBypassEnabled()) return this
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            ConnectionLog.record("LAN access uses system local routes on Android 12 and older")
            return this
        }
        val ranges = mutableListOf(
            "10.0.0.0/8",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        )
        // Upstream v0.8.0: WARP/Zero Trust device and gateway addresses live in
        // 172.16.0.0/12. Excluding that range would leak org DNS/gateway onto the
        // LAN, so it is only bypassed when we are not on a WARP CGNAT identity.
        // A null identity cannot be one, so the range is included there.
        if (addresses == null || !isWarpCgnat(addresses)) {
            ranges.add(1, "172.16.0.0/12")
        }
        val tunCidr = tun?.let { "${it.subnet}/${it.prefixLength}" }
        val tunAddress = tun?.ipAddress
        var skipped = false
        ranges.forEach { cidr ->
            // 3.4.75: an exact match was the only case that was kept on the
            // tunnel. The DNS transport's interface is 172.19.0.1/30 — inside
            // the 172.16.0.0/12 range below, but not equal to it — so the old
            // test would have excluded the tunnel's own address and left a
            // device with a VPN interface nothing could reach. Any range that
            // CONTAINS the interface address is the same case, and is kept.
            if (cidr == tunCidr || (tunAddress != null && cidrContains(cidr, tunAddress))) {
                skipped = true
                return@forEach
            }
            val (address, prefix) = cidr.split('/')
            excludeRoute(IpPrefix(InetAddress.getByName(address), prefix.toInt()))
        }
        if (skipped) {
            ConnectionLog.record("LAN access: $tunCidr kept on the tunnel (it is the TUN's own subnet)")
        }
        ConnectionLog.record("LAN routes bypass the VPN")
        return this
    }

    /**
     * Upstream v0.8.0 renamed the LAN preference from `lan_sharing` to
     * `lan_bypass` and migrates the old value on first read. Kept verbatim so
     * the service and the merged MainActivity agree on which key is authoritative.
     */
    private fun lanBypassEnabled(): Boolean {
        val prefs = profiled()
        if (!prefs.contains(LAN_BYPASS_PREF) && prefs.getBoolean("lan_sharing", false)) {
            prefs.edit().putBoolean(LAN_BYPASS_PREF, true).apply()
            return true
        }
        return prefs.getBoolean(LAN_BYPASS_PREF, false)
    }

    /** "Bypass Iran" toggle. Profiled: a routing choice is per-profile settings. */
    private fun iranBypassEnabled(): Boolean = profiled().getBoolean(IRAN_BYPASS_PREF, false)

    /**
     * True when [address] falls inside [cidr] ("10.0.0.0/8").
     *
     * Bit-wise rather than string-wise: the question is only ever asked about
     * the TUN's own address, and a wrong answer here silently cuts the tunnel
     * out of its own routing table. A malformed CIDR answers false, which keeps
     * the route exclusion (the conservative side).
     */
    private fun cidrContains(cidr: String, address: String): Boolean = runCatching {
        val network = cidr.substringBefore('/')
        val prefix = cidr.substringAfter('/', "0").toInt()
        val net = java.net.InetAddress.getByName(network).address
        val host = java.net.InetAddress.getByName(address).address
        if (net.size != host.size || prefix !in 0..(net.size * 8)) return@runCatching false
        val whole = prefix / 8
        for (i in 0 until whole) {
            if (net[i] != host[i]) return@runCatching false
        }
        val rest = prefix % 8
        if (rest == 0) return@runCatching true
        val mask = (0xFF shl (8 - rest)) and 0xFF
        (net[whole].toInt() and mask) == (host[whole].toInt() and mask)
    }.getOrDefault(false)

    /**
     * "Bypass Iran" — send Iranian destinations around the tunnel entirely.
     *
     * Done at the Android VPN layer, not inside any transport. [excludeRoute]
     * tells the kernel not to route these destinations through our TUN at all,
     * which is the only place a rule can cover every transport the app can run:
     * the core's TUN bridge (WireGuard/MASQUE/WoW) never sees a routing rule,
     * Psiphon/Tor/SHARD go through tun2socks, and the chained outer leg is its
     * own socket. One excludeRoute applies to all of them, and to every app on
     * the phone, because none of them ever reach the tunnel.
     *
     * The list is a CIDR file in assets rather than a `geoip:ir` tag because
     * the trimmed geoip.dat shipped for SHARD's rules does not carry the
     * `ir` tag, and a missing tag is a hard xray startup failure — while a
     * missing CIDR file here is only a logged no-op.
     *
     * Off by default for the same reason LAN bypass is: it is a routing
     * decision the user should make. An Iranian site that the tunnel was
     * deliberately carrying — a banking app that blocks foreign source
     * addresses, or an exit-country choice — stops working the moment this is
     * on, and that is the user's call, not ours.
     */
    private fun Builder.applyIranBypass(): Builder {
        if (!iranBypassEnabled()) return this
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            ConnectionLog.record("Iran bypass uses system local routes on Android 12 and older")
            return this
        }
        var appliedV4 = 0
        var appliedV6 = 0
        var skipped = 0
        runCatching {
            assets.open("geoip-iran.cidr").bufferedReader().use { reader ->
                reader.forEachLine { line ->
                    val cidr = line.trim()
                    if (cidr.isEmpty() || cidr.startsWith('#')) return@forEachLine
                    try {
                        // split/parse must stay INSIDE the try: one malformed line
                        // used to throw out of the whole TUN construction and kill
                        // the connect. A bad line is now just one skipped range.
                        val slash = cidr.indexOf('/')
                        if (slash <= 0 || slash == cidr.lastIndex) {
                            skipped++
                            return@forEachLine
                        }
                        val address = cidr.substring(0, slash).trim()
                        val prefixValue = cidr.substring(slash + 1).trim().toIntOrNull()
                        if (address.isEmpty() || prefixValue == null) {
                            skipped++
                            return@forEachLine
                        }
                        val prefixObj = IpPrefix(InetAddress.getByName(address), prefixValue)
                        if (isNeverExcluded(prefixObj)) {
                            skipped++
                            return@forEachLine
                        }
                        excludeRoute(prefixObj)
                        if (prefixObj.address is java.net.Inet6Address) appliedV6++ else appliedV4++
                    } catch (e: Exception) {
                        skipped++
                    }
                }
            }
        }.onFailure {
            // Missing or unreadable asset: keep the connect exactly as it was
            // without a bypass list (no exclusion, no crash).
            ConnectionLog.record("Iran bypass list unavailable: ${it.message ?: it::class.simpleName}")
        }
        ConnectionLog.record(
            "Iran bypass active: $appliedV4 IPv4 + $appliedV6 IPv6 ranges excluded, $skipped skipped"
        )
        return this
    }

    /**
     * Address space that must never become an `excludeRoute` throw route.
     *
     * The tun2socks transports (SHARD, Psiphon, Tor) put the TUN itself on 10/8,
     * 172.16/12 or 192.168/16 and Foxy's mapdns answers live in 100.64/10 —
     * excluding any of those blackholes the tunnel's own address plan and the
     * connect dies in verification (the shipped geo file once carried
     * 10.0.0.0/8 and broke every SHARD connect). IPv6 needs the same care: a ULA
     * or link-local exclusion would blackhole the IPv6 tunnel address, and
     * documentation space has no business in a geo list at all.
     */
    private fun isNeverExcluded(prefix: IpPrefix): Boolean {
        val raw = prefix.address.address
        if (prefix.prefixLength <= 7) return true
        if (raw.size == 4) {
            val a = raw[0].toInt() and 0xFF
            val b = raw[1].toInt() and 0xFF
            return a == 0 ||                                   // 0/8 this network
                a == 10 ||                                     // RFC1918
                (a == 100 && b in 64..127) ||                  // 100.64/10 CGNAT / mapdns
                a == 127 ||                                    // loopback
                (a == 169 && b == 254) ||                      // link-local
                (a == 172 && b in 16..31) ||                   // RFC1918
                (a == 192 && b == 168) ||                      // RFC1918
                a >= 224                                       // multicast + reserved
        }
        if (raw.size != 16) return false
        val first = raw[0].toInt() and 0xFF
        val second = raw[1].toInt() and 0xFF
        return when {
            prefix.prefixLength == 128 -> prefix.address.isAnyLocalAddress ||
                prefix.address.isLoopbackAddress
            (first and 0xFE) == 0xFC -> true                   // fc00::/7 unique local
            first == 0xFE && (second and 0xC0) == 0x80 -> true // fe80::/10 link-local
            first == 0xFE && (second and 0xC0) == 0xC0 -> true // fec0::/10 site-local
            first == 0xFF -> true                              // ff00::/8 multicast
            first == 0x20 && second == 0x01 &&
                (raw[2].toInt() and 0xFF) == 0x0D &&
                (raw[3].toInt() and 0xFF) == 0xB8 -> true      // 2001:db8::/32 documentation
            else -> false
        }
    }

    private fun Builder.applyTunnelAddresses(addresses: NativeCore.TunnelAddresses): Builder {
        val v4 = parseTunnelAddress(addresses.ipv4, 32)
            ?: error("Zero Trust identity has no usable IPv4 address")
        addAddress(v4.first, v4.second)
        addRoute("0.0.0.0", 0)
        val v6 = parseTunnelAddress(addresses.ipv6, 128)
        if (v6 != null) {
            addAddress(v6.first, v6.second)
            addRoute("::", 0)
        }
        return this
    }

    private fun Builder.applyGatewayProxy(
        config: String,
        addresses: NativeCore.TunnelAddresses,
    ): Builder {
        if (!JSONObject(config).optBoolean("gateway", false)) return this
        val parsed = parseSocketAddress(addresses.gatewayProxy) ?: return this
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            setHttpProxy(ProxyInfo.buildDirectProxy(parsed.first, parsed.second))
            ConnectionLog.record("Zero Trust gateway ${parsed.first}:${parsed.second}")
        } else {
            ConnectionLog.record("Gateway filtering in VPN mode needs Android 10 or newer")
        }
        return this
    }

    private fun parseTunnelAddress(raw: String, defaultPrefix: Int): Pair<InetAddress, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val host = trimmed.substringBefore('/')
        val prefix = trimmed.substringAfter('/', missingDelimiterValue = "")
            .toIntOrNull() ?: defaultPrefix
        val address = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
        val maxPrefix = if (address.address.size == 4) 32 else 128
        return address to prefix.coerceIn(0, maxPrefix)
    }

    private fun parseSocketAddress(raw: String): Pair<String, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        return if (trimmed.startsWith('[')) {
            val host = trimmed.substringAfter('[').substringBefore(']')
            val port = trimmed.substringAfter("]:", "").toIntOrNull() ?: return null
            host to port
        } else {
            val separator = trimmed.lastIndexOf(':')
            if (separator <= 0) return null
            val host = trimmed.substring(0, separator)
            val port = trimmed.substring(separator + 1).toIntOrNull() ?: return null
            host to port
        }
    }

    private fun isWarpCgnat(addresses: NativeCore.TunnelAddresses): Boolean {
        val host = addresses.ipv4.substringBefore('/').trim()
        val octets = host.split('.')
        if (octets.size == 4) {
            val first = octets[0].toIntOrNull()
            val second = octets[1].toIntOrNull()
            if (first == 172 && second != null && second in 16..31) return true
        }
        return addresses.gatewayProxy.contains("172.16.") ||
            addresses.gatewayProxy.contains("172.17.") ||
            addresses.gatewayProxy.contains("172.18.")
    }

    /**
     * TUN resolvers.
     *
     * With Hev the engine runs its own mapdns on 198.18.0.2, so that synthetic
     * address is the ONLY resolver published on the interface — a real server
     * listed here would be queried raw over SOCKS UDP, and an Iran-only
     * resolver is unreachable from a foreign WARP egress, so the device would
     * stall on it before trying anything else.
     *
     * Zeptun/Legacy have no mapdns: the real resolvers go on the interface and
     * the engine forwards the UDP/53 traffic over SOCKS. Custom first, then
     * public fallback, so DNS still answers when a custom resolver is
     * unreachable from a foreign egress.
     */
    private fun Builder.applyDns(config: String, addresses: NativeCore.TunnelAddresses, engine: String): Builder {
        // Encrypted DNS (tls:// / https://) can never be spoken by Android's own
        // TUN resolver — it does plain UDP/53 only. When the user configured any,
        // the device is pointed at the in-process virtual resolver instead, which
        // SmartDnsFront answers over DoT/DoH through the WARP egress. Plain UDP
        // entries are unaffected and keep the path below exactly as before.
        if (SmartDnsServer.hasEncrypted(config)) {
            runCatching { addDnsServer(java.net.InetAddress.getByName(CoreConfig.SMART_DNS_RESOLVER)) }
            ConnectionLog.record(
                "DNS: engine=$engine → virtual resolver ${CoreConfig.SMART_DNS_RESOLVER} " +
                    "(encrypted DNS is answered in-process over the tunnel)"
            )
            TunnelDiagnostics.noteDnsMode("virtual resolver")
            return this
        }
        if (engine == TunEnginePref.HEV) {
            runCatching { addDnsServer(java.net.InetAddress.getByName(HevEngine.MAP_DNS_ADDRESS)) }
            ConnectionLog.record("DNS: engine=Hev → mapdns ${HevEngine.MAP_DNS_ADDRESS} only (custom resolvers go to the core)")
            TunnelDiagnostics.noteDnsMode("mapdns")
            return this
        }
        if (engine == TunEnginePref.ZEPTUN) {
            runCatching { addDnsServer(java.net.InetAddress.getByName(HevEngine.MAP_DNS_ADDRESS)) }
            ConnectionLog.record("DNS: engine=Zeptun → mapdns ${HevEngine.MAP_DNS_ADDRESS} only (custom resolvers go to the engine)")
            TunnelDiagnostics.noteDnsMode("mapdns")
            return this
        }
        val raw = JSONObject(config).optString("dns_servers").trim()
        val customs = ArrayList<java.net.InetAddress>()
        val seen = HashSet<String>()
        if (raw.isNotEmpty()) {
            raw.split(',', ';', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() }.forEach { token ->
                // Encrypted entries are meaningless to Android's TUN resolver: it
                // speaks plain UDP/53 and cannot parse a scheme. They are handled
                // by the core, so skip them here rather than feeding "tls" to
                // InetAddress.getByName and silently dropping the entry.
                val loweredToken = token.lowercase()
                if (loweredToken.startsWith("tls://") || loweredToken.startsWith("dot://") ||
                    loweredToken.startsWith("https://") || loweredToken.startsWith("doh:")
                ) {
                    return@forEach
                }
                // Accept bare IP, IP:port, [v6] and [v6]:port — port is ignored for TUN.
                var host = token.trim()
                if (host.startsWith("[")) {
                    host = host.substringAfter("[").substringBefore("]")
                } else if (host.count { it == ':' } > 1 && !host.contains('.')) {
                    // bare v6 without brackets — keep as is
                } else if (host.contains(":")) {
                    host = host.substringBefore(":")
                }
                host = host.trim().removePrefix("[").removeSuffix("]")
                if (host.isEmpty()) return@forEach
                try {
                    val addr = java.net.InetAddress.getByName(host)
                    val key = addr.hostAddress ?: host
                    if (seen.add(key)) customs.add(addr)
                } catch (_: Exception) {}
            }
        }
        // Device queries the TUN resolvers in order — custom first, so an
        // Iran-only resolver (e.g. 111.88.96.50) is asked via the tunnel.
        // Public fallback stays behind it so DNS still answers when the
        // custom resolver is unreachable from a foreign egress.
        //
        // A resolver that answers NOTHING is different: Android stalls the whole
        // lookup on it (and so does its generate_204 validation probe), which is
        // the persistent "!" and the slow first page. One bounded liveness probe
        // before the interface is published is enough to demote the dead ones for
        // THIS connection only — the saved config is never touched, and the next
        // connect starts from the user's order again.
        var aliveCustoms: List<java.net.InetAddress> = customs
        var demotedCustoms: List<java.net.InetAddress> = emptyList()
        if (customs.isNotEmpty()) {
            val assessment = TunnelDnsHealth.assess(customs)
            ConnectionLog.record("DNS health: ${assessment.describe()}")
            // Demote only when there is somewhere better to go: with no live
            // public fallback, a slow custom resolver is still better than none.
            if (assessment.dead.isNotEmpty() && assessment.fallbackAlive) {
                val dead = assessment.dead.toSet()
                aliveCustoms = customs.filter { (it.hostAddress ?: it.toString()) !in dead }
                demotedCustoms = customs.filter { (it.hostAddress ?: it.toString()) in dead }
                ConnectionLog.record(
                    "DNS: moved ${demotedCustoms.size} unresponsive resolver(s) behind the public " +
                        "fallbacks for this connection: " +
                        demotedCustoms.joinToString(", ") { it.hostAddress ?: it.toString() }
                )
            } else if (assessment.dead.isNotEmpty()) {
                ConnectionLog.record(
                    "DNS: no public fallback answered either — keeping the custom order untouched " +
                        "(a slow resolver is still better than none)"
                )
            }
        }
        aliveCustoms.forEach { runCatching { addDnsServer(it) } }
        val fallback = listOf("1.1.1.1", "8.8.8.8")
        fallback.forEach { ip ->
            if (customs.none { it.hostAddress == ip }) runCatching { addDnsServer(java.net.InetAddress.getByName(ip)) }
        }
        if (addresses.ipv6.isNotBlank()) {
            if (customs.none { it.hostAddress == "2606:4700:4700::1111" }) runCatching { addDnsServer(java.net.InetAddress.getByName("2606:4700:4700::1111")) }
            if (customs.none { it.hostAddress == "2001:4860:4860::8888" }) runCatching { addDnsServer(java.net.InetAddress.getByName("2001:4860:4860::8888")) }
        }
        demotedCustoms.forEach { runCatching { addDnsServer(it) } }
        if (customs.isNotEmpty()) {
            val order = (aliveCustoms + demotedCustoms).joinToString(", ") { it.hostAddress ?: it.toString() }
            ConnectionLog.record("DNS: custom $order + fallback, engine=$engine")
            TunnelDiagnostics.noteDnsMode("custom+fallback")
        } else {
            ConnectionLog.record("DNS: TUN public resolvers, engine=$engine")
            TunnelDiagnostics.noteDnsMode("public")
        }
        return this
    }
}

// ── ConnectionLog ──

object ConnectionLog {
    /**
     * 3.4.81: 1,000, not 100. The log page is the only place a user can see what
     * a connect did, and 100 entries covered seconds of a MasterDNS session —
     * before the 3.4.81 summary a single pool line could fill five of them. A
     * thousand holds a whole connect, and the renderer still builds one plain
     * TextView — the engine's per-line clamp is what keeps that affordable, and
     * it stays where it is.
     */
    private const val MAX_ENTRIES = 1000

    /**
     * 3.4.81: 2 MB, not 256 KB. A five-minute session's export was arriving as
     * its last 16 seconds because the mirror filled and the rotation kept only
     * the newer half. 2 MB holds a long session including the boot lines the
     * diagnosis needs — the beginning of the connect, which was exactly what was
     * missing from the 3.4.80 log.
     */
    private const val MAX_FILE_BYTES = 2L * 1024 * 1024
    private val entries = ArrayDeque<String>()
    private var sink: java.io.File? = null

    /**
     * One formatter, reused.
     *
     * SimpleDateFormat is not thread-safe, which is why the usual advice is to make
     * a new one per call — but every write here is already inside a @Synchronized
     * block, so one instance is safe and saves an object plus its parsed pattern on
     * every line. That matters because a single Psiphon connect produces several
     * hundred lines in under two seconds.
     */
    private val stamp = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)

    /**
     * Psiphon notices that are pure bookkeeping.
     *
     * These are not merely noise to read past — they were actively destructive. A
     * single connect emits one `updated server <id>` line per server entry (430 of
     * them in the field log, plus a second wave after the tunnel comes up), and the
     * ring buffer holds 100 entries. Every genuinely useful line — which strategy
     * ran, which country was preferred, why a rung failed — was evicted before the
     * user could ever see it, and each line also cost a JNI hop and a separate file
     * append.
     *
     * Dropped by prefix rather than by log level so the interesting warnings and
     * errors from the same subsystem still arrive.
     */
    private val NOISE = listOf(
        "\"message\":\"updated server ",
        "\"message\":\"Memory metrics at ",
        "\"message\":\"Datastore metrics at ",
        "\"message\":\"DNS metrics at ",
        "\"message\":\"ServerEntryIterator.reset:",
        "\"message\":\"Awaited ScanServerEntries:",
        "\"message\":\"Set dial parameters for ",
        "\"message\":\"port forward failures for ",
    )

    /**
     * Ported from upstream v0.8.0: mirror the ring buffer to a file so logs
     * survive the process being killed. Required — the merged MainActivity calls
     * this on startup. Capped and self-truncating so it cannot grow unbounded.
     *
     * The mirror is also dropped whenever the app's version changed since it was
     * written. That is not housekeeping: lines are coded by [LogRedactor] at the
     * moment they are recorded, so a mirror written by an older build still holds
     * that build's *plain* lines. A field log forwarded after an update was half
     * coded and half readable, which defeats the point of coding it at all.
     */
    @Synchronized
    fun bind(file: java.io.File, versionStamp: String = "") {
        sink = file
        val stampFile = java.io.File(file.parentFile, file.name + ".v")
        val previous = runCatching { stampFile.readText().trim() }.getOrDefault("")
        val stale = versionStamp.isNotEmpty() && previous != versionStamp
        if (stale || (file.exists() && file.length() > MAX_FILE_BYTES)) {
            file.delete()
            entries.clear()
        }
        if (versionStamp.isNotEmpty() && previous != versionStamp) {
            runCatching { stampFile.writeText(versionStamp) }
        }
        // Restore the in-memory buffer from the mirror: after the process is
        // killed (tile connect, always-on VPN) the log screen used to open
        // EMPTY even though the file held the whole dead session — only
        // COPY/SHARE read it. Same freshness rules as bind: a mirror from
        // another version is already gone, so whatever is here is ours.
        if (entries.isEmpty() && file.exists()) {
            runCatching {
                val lines = file.useLines { seq -> seq.filter { it.isNotBlank() }.toList() }
                val tail = if (lines.size > MAX_ENTRIES) lines.takeLast(MAX_ENTRIES) else lines
                tail.forEach { entries.addLast(it) }
            }
        }
    }

    @Synchronized
    fun record(message: String) {
        if (NOISE.any(message::contains)) return
        // Coded, not dropped. The log's whole purpose is that the user forwards it,
        // and in plain form it was a full description of the transport — engine,
        // port layout, pool size and the upstream publisher's channel handle. See
        // LogRedactor for what stays readable and why.
        val line = "${stamp.format(java.util.Date())}  ${LogRedactor.redact(message)}"
        if (entries.size == MAX_ENTRIES) entries.removeFirst()
        entries.addLast(line)
        runCatching { sink?.appendText(line + "\n") }
            // Cap the mirror OUTSIDE bind() too: bind only runs when the
            // activity opens, so a long service-only session (tile connect,
            // always-on VPN) grew connection.log without limit. Rotate at
            // MAX_FILE_BYTES by keeping the newer half.
            .also {
                val f = sink
                if (f != null && f.exists() && f.length() > MAX_FILE_BYTES) {
                    runCatching {
                        val lines = f.useLines { seq -> seq.toList() }
                        val keep = lines.drop(lines.size / 2)
                        f.writeText(keep.joinToString("\n", postfix = "\n"))
                    }
                }
            }
    }

    @Synchronized
    fun snapshot(): List<String> = entries.toList()

    /**
     * Drop every buffered line and truncate the mirror file.
     *
     * Exists because the log screen is read while debugging a specific attempt:
     * with 100 buffered app lines plus the core's own buffer, a fresh connect is
     * unreadable next to the previous one's noise. Clearing before a retry is the
     * difference between a usable log and scrolling.
     *
     * The core's own buffer (NativeCore.lastLog) is not ours to clear, so a
     * cleared screen refills with whatever the core still holds. That is honest:
     * the button clears what this app owns and says so in the toast.
     */
    @Synchronized
    fun clear() {
        entries.clear()
        runCatching { sink?.writeText("") }
    }
}