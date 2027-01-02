package com.msnguard.vpn

import android.content.Context
import android.os.ParcelFileDescriptor

/**
 * Abstraction over the three TUN→SOCKS engines.
 *
 * badvpn (Tun2SocksManager) owns a full lwIP stack; Zeptun and Hev each own
 * theirs. All three expose "take a TUN fd and pump it into a SOCKS5 listener".
 * This interface makes the choice swappable without touching MsnGuardVpnService
 * call sites more than once.
 *
 * Thread-safety: every method is called from MsnGuardVpnService's worker
 * thread, never concurrently. isRunning may be read from any thread.
 */
interface TunEngine {
    val label: String
    val isRunning: Boolean
    fun start(fd: ParcelFileDescriptor, socksPort: Int, mtu: Int, dnsOnly: Boolean): Boolean
    fun stop()
}

object TunEnginePref {
    const val KEY = "tun_engine"
    const val LEGACY = "legacy"   // badvpn Tun2SocksManager
    const val ZEPTUN = "zeptun"
    const val HEV = "hev"
    private val ALL = setOf(LEGACY, ZEPTUN, HEV)

    fun get(ctx: Context): String {
        // 3.4.16: the default TUN engine is now HEV, not BadVPN. Field
        // comparison (3.4.15, WireGuard on the user's Iranian line): on
        // BadVPN every app DNS query rides the full local chain
        // (TUN → lwIP → udpgw → SOCKS UDP associate → tunnel → resolver)
        // and Telegram's first open stalls seconds on "Connecting"; on
        // Hev, mapdns answers DNS locally in-process (the Hev mapdns
        // synthetic resolver is the interface's only resolver) and carries
        // the domain to the SOCKS edge, so Telegram connects instantly —
        // the same class of behavior as Lantern's in-engine DNS and the
        // thing the rival Aether client still lacks. Zeptun behaves the
        // same way (own fake-ip table); BadVPN has no local DNS answer at
        // all and stays available as the explicit compatibility choice.
        // An explicit user pick always wins: only the absent/stored-invalid
        // case lands here.
        val v = ctx.profiled().getString(KEY, HEV) ?: HEV
        return if (v in ALL) v else HEV
    }
    fun label(key: String, ctx: Context): String = when (key) {
        ZEPTUN -> Strings.t("Zeptun")
        HEV    -> Strings.t("Hev Tun2Socks")
        else   -> Strings.t("BadVPN Tun2Socks")
    }
    fun description(key: String): String = when (key) {
        ZEPTUN -> Strings.t("High speed & low latency · Next-gen kernel engine")
        HEV    -> Strings.t("Lightweight & stable · Low battery consumption")
        else   -> Strings.t("High compatibility · Best for older Android versions")
    }
}

object TunEngineManager {
    // Lazily resolved — each engine object is an `object` so class loading
    // does not trigger native load until the engine is actually chosen.

    fun current(ctx: Context): TunEngine = when (TunEnginePref.get(ctx)) {
        TunEnginePref.ZEPTUN -> ZeptunEngine
        TunEnginePref.HEV    -> HevEngine
        else                 -> LegacyEngine
    }

    /** For TunnelStatus / health checks: true if any engine is routing. */
    val isRunningAny: Boolean
        get() = try { LegacyEngine.isRunning || ZeptunEngine.isRunning || HevEngine.isRunning } catch (_: Throwable) { false }

    /** Unified isRunning for the selected engine — with fallback probe. */
    fun isRunning(ctx: Context): Boolean = try { current(ctx).isRunning } catch (_: Throwable) { LegacyEngine.isRunning }

    /**
     * Start an engine. Falls back to legacy on link error, except pinned paths.
     * [shard] runs Hev only, before reading preferences, with no engine fallback.
     *
     * [forceLegacy] is the Tor path's requirement shape, not a preference and not
     * a fallback hint: when it is true the engine chosen in settings is not
     * consulted at all and there is nowhere to fall back to — a Tor session runs
     * on BadVPN or it does not start.
     *
     * Why Tor and only Tor: Tor's device routing needs a UDP path that reaches
     * udpgw, and BadVPN is the only engine here that has one. Hev and Zeptun each
     * answer app DNS with a synthetic address out of their own fake-ip table, so
     * the name resolves to an address only that engine's own kernel can route
     * back; Tor sits behind them as an ordinary SOCKS target and has no such
     * table, so the connection dies at the first packet — the circuit is up, the
     * app says "connected", and no site loads. Every other transport keeps the
     * user's engine (Hev by default) and its fallback behaviour untouched.
     */
    fun start(ctx: Context, fd: ParcelFileDescriptor, socksPort: Int, mtu: Int = Tun2SocksManager.VPN_INTERFACE_MTU, dnsOnly: Boolean = false, psiphon: Boolean = false, forceLegacy: Boolean = false, shard: Boolean = false, proton: Boolean = false): Boolean {
        // The Proton whole-phone tunnel always uses Hev; never read or overwrite
        // the saved engine choice, and never fall back to BadVPN or Zeptun.
        if (proton) {
            ConnectionLog.record("Proton: WHOLE_PHONE pinned to Hev; saved engine preference unchanged")
            return try {
                HevEngine.start(fd, socksPort, mtu, dnsOnly).also { ok ->
                    if (!ok) ConnectionLog.record("Proton: WHOLE_PHONE Hev start returned false; no engine fallback")
                }
            } catch (e: Throwable) {
                ConnectionLog.record("Proton: WHOLE_PHONE Hev start failed: ${e.message}; no engine fallback")
                false
            }
        }
        // SHARD always uses Hev; never read or overwrite the saved engine choice.
        // A failed Hev start must fail this connection, not silently use another engine.
        if (shard) {
            ConnectionLog.record("SHARD: pinned to Hev; saved engine preference unchanged")
            return try {
                HevEngine.startShard(fd, socksPort, mtu).also { ok ->
                    if (!ok) ConnectionLog.record("SHARD: Hev start returned false; no engine fallback")
                }
            } catch (e: Throwable) {
                ConnectionLog.record("SHARD: Hev start failed: ${e.message}; no engine fallback")
                false
            }
        }
        val engine = if (forceLegacy) LegacyEngine else current(ctx)
        try {
            // `psiphon` selects the strict variant of whichever engine is chosen:
            // the core's local listener accepts CONNECT and nothing else, so the
            // engine must not pipeline the handshake or ask for a UDP associate.
            // When the path is forced, `engine` is already LegacyEngine and it
            // gets the plain call.
            val ok = when {
                !psiphon -> engine.start(fd, socksPort, mtu, dnsOnly)
                engine === ZeptunEngine -> ZeptunEngine.startPsiphon(fd, socksPort, mtu, dnsOnly)
                engine === HevEngine -> HevEngine.startPsiphon(fd, socksPort, mtu)
                else -> engine.start(fd, socksPort, mtu, dnsOnly)
            }
            if (ok) return true
            if (forceLegacy) {
                ConnectionLog.record("TunEngine ${engine.label} start returned false — Tor is pinned to it and has no fallback")
                return false
            }
            ConnectionLog.record("TunEngine ${engine.label} start returned false, falling back to Legacy")
            return if (engine !== LegacyEngine) LegacyEngine.start(fd, socksPort, mtu, dnsOnly) else false
        } catch (e: UnsatisfiedLinkError) {
            if (forceLegacy) {
                ConnectionLog.record("TunEngine ${engine.label} missing native lib: ${e.message} — Tor is pinned to it and has no fallback")
                return false
            }
            ConnectionLog.record("TunEngine ${engine.label} missing native lib: ${e.message}, falling back to Legacy")
            return try { LegacyEngine.start(fd, socksPort, mtu, dnsOnly) } catch (_: Throwable) { false }
        } catch (e: Throwable) {
            if (forceLegacy) {
                ConnectionLog.record("TunEngine ${engine.label} start failed: ${e.message} — Tor is pinned to it and has no fallback")
                return false
            }
            ConnectionLog.record("TunEngine ${engine.label} start failed: ${e.message}, falling back to Legacy")
            return try { LegacyEngine.start(fd, socksPort, mtu, dnsOnly) } catch (_: Throwable) { false }
        }
    }

    fun stop(ctx: Context) {
        // Stop the selected engine first; also stop legacy if it happens to be
        // running (e.g. after a fallback). Ordering matters: only one should be
        // active but be defensive.
        try { current(ctx).stop() } catch (_: Throwable) {}
        try { if (LegacyEngine.isRunning) LegacyEngine.stop() } catch (_: Throwable) {}
        // Also stop the *other* engines if they were left running after a pref
        // change mid-session — prevents two lwIP instances asserting have_netif.
        try { if (ZeptunEngine.isRunning) ZeptunEngine.stop() } catch (_: Throwable) {}
        try { if (HevEngine.isRunning) HevEngine.stop() } catch (_: Throwable) {}
    }

    /** No-Context variant — stops all engines (used where no Context is handy). */
    fun stopAll() {
        try { if (LegacyEngine.isRunning) LegacyEngine.stop() } catch (_: Throwable) {}
        try { if (ZeptunEngine.isRunning) ZeptunEngine.stop() } catch (_: Throwable) {}
        try { if (HevEngine.isRunning) HevEngine.stop() } catch (_: Throwable) {}
    }

    /** Refresh Tun2SocksManager.privateAddress so engines that read it (Hev) match Builder's addresses. */
    fun syncPrivateAddress(addr: Tun2SocksManager.PrivateAddress) {
        Tun2SocksManager.privateAddress = addr
    }

    /** Used by MsnGuardVpnService chain/shard/tor to pick a private subnet without duplicating logic. */
    fun selectPrivateAddress(): Tun2SocksManager.PrivateAddress = Tun2SocksManager.selectPrivateAddress()
}
