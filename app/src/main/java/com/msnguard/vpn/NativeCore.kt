package com.msnguard.vpn

object NativeCore {
    init {
        System.loadLibrary("aether")
        System.loadLibrary("aether_jni")
    }

    /**
     * The tunnel addresses the UI shows. Aether 2.3.0 does not return them
     * from the engine (it owns no TUN), so they come from the config the
     * VpnService builds and hands to [prepare].
     */
    var configIpv4: String = "172.16.0.2"
    var configIpv6: String = "2606:4700:110:88b9::2"
    internal set

    data class TunnelAddresses(
        val ipv4: String,
        val ipv6: String,
        val gatewayProxy: String = "",
        val organization: String = "",
    )

    fun prepare(config: String): TunnelAddresses {
        // Aether 2.3.0 has no prepare step: the engine loads or provisions the
        // identity inside aether_core_start and scans inside the job. The
        // addresses the UI shows come from the config the service builds, not
        // from the engine, so this is now informational only.
        nativePrepare(config)
        return TunnelAddresses(
            configIpv4,
            configIpv6,
            gatewayProxy = "",
            organization = "",
        )
    }

    fun requestEmailCode(team: String, email: String) {
    }

    fun confirmEmailCode(code: String): String {
        nativeConfirmEmailCode(code)
        return ""
    }

    fun start(config: String, tunFd: Int): Int {
        // A leftover job is the difference between a fresh connect and a
        // reconnect that always fails. nativeStart returns -1 with
        // "aether already running as job N" whenever g_job != 0, and the engine
        // sets that the moment aether_core_start replies — so a reconnect that
        // races its own teardown, or a job whose exit the host has not polled
        // for yet, hits this on every attempt and the tunnel can never come
        // back. Cancelling and freeing here is idempotent and is the only way
        // to make a reconnect a real restart.
        if (nativeIsRunning()) {
            android.util.Log.w("NativeCore", "start(): a previous aether job is still registered — cancelling before a new one")
            nativeStop()
        }
        return nativeStart(config, tunFd)
    }

    /**
     * Start the core with no Android TUN, exposing a local SOCKS5 listener.
     *
     * The `tun_fd`-less path in main.rs builds the userspace netstack and runs
     * `socks::serve` instead of `tun::bridge`. Psiphon-over-WARP needs exactly
     * that: WARP carries the traffic, Psiphon dials out through this listener as
     * its upstream proxy, and tun2socks owns the device's TUN on the other side.
     *
     * Blocks until the tunnel exits, like [start] — call it on a worker thread.
     */
    fun startProxy(config: String): Int {
        // Same leftover-job guard as start(): this is the path WARP/MASQUE/Gool
        // actually take in 2.3.0 (the engine owns no TUN), so the reconnect
        // loop hits this one.
        if (nativeIsRunning()) {
            android.util.Log.w("NativeCore", "startProxy(): a previous aether job is still registered — cancelling before a new one")
            nativeStop()
        }
        return nativeStartProxy(config)
    }
    fun stop(): Int = nativeStop()
    fun isRunning(): Boolean = nativeIsRunning()
    fun isReady(): Boolean = nativeIsReady()
    fun lastError(): String = nativeLastError()
    fun lastLog(): String = nativeLastLog()
    fun attach(service: MsnGuardVpnService) = nativeAttach(service)
    fun detach() = nativeDetach()

    /**
     * Installs the engine log relay. PattNG reads the core's stdout line by
     * line; an in-process library has none, so the engine calls back instead.
     * Every line it emits then reaches ConnectionLog via
     * [MsnGuardVpnService.onEngineLog], which is what made a MASQUE connect
     * fail in silence — no log line, no lastError, just 90s of nothing.
     */
    fun setLogSink() = nativeSetLogSink()

    /**
     * Installs the socket protector. The engine's own outgoing sockets must be
     * exempt from the Android VPN interface the service establishes, or every
     * dial re-enters the tunnel it is serving and loops back (`Connection
     * refused` for the API, `no clean endpoint found` for every scan
     * candidate). PattNG never dials direct — it chains aether through a
     * loopback socks5 proxy, and loopback is exempt by being loopback; MSN
     * runs the engine in-process, so the exemption must come from protect().
     * No-op when no TUN is up: protectSocket() returns true then anyway.
     */
    fun setSocketProtector() = nativeSetSocketProtector()

    interface CoreCallback {
        fun onEvent(json: String)
    }

    /**
     * Writes one `AETHER_*` variable into the process environment the dlopen'd
     * engine reads. Used by [CoreConfig.applyEnv] before a start.
     */
    fun setEnv(key: String, value: String) = nativeSetEnv(key, value)
    fun unsetEnv(key: String) = nativeUnsetEnv(key)
    /** Remove [key] from the process env so a stale value cannot leak into the next connect. */
    fun clearEnv(key: String) = try { nativeUnsetEnv(key) } catch (_: Throwable) {}

    /** Snapshot of aether's byte counters (AETHER_STATS). Returns [up, down]. */
    fun statsSnapshot(): LongArray? = try { nativeStatsSnapshot() } catch (_: Throwable) { null }

    /**
     * One real MASQUE check with [sni] at [peer], run by the engine itself.
     *
     * This is the same path a connect takes to decide a gateway answers:
     * `api::verify_endpoint` with `Transport::Masque` → `quick_verify_masque_peer`
     * → `masque_h2::verify_h2`, a full H2 CONNECT-IP exchange with the engine's
     * own five-second timeout. A TLS handshake alone says only that the name
     * reached the edge; what filtering breaks at this carrier happens after it,
     * in the masque layer, which is why the raw probe called a blocked name
     * healthy.
     *
     * [identityConfig] is the WARP identity path the service hands the engine as
     * AETHER_CONFIG; the core derives the MASQUE file from it (`aether.toml` →
     * `aether-masque.toml`), exactly as it does on a connect.
     *
     * The name travels with the job, not through `AETHER_MASQUE_SNI`, so a
     * running tunnel keeps its own name. Nothing here starts, stops or
     * reconnects anything. Blocks until the job is done (~5 s worst case):
     * call it on a worker thread.
     *
     * Returns the job's done payload, `{"state":"done","result":{...}}` with
     * `"reachable":true|false` inside, or an error object of the same shape.
     */
    fun verifyMasque(peer: String, sni: String, identityConfig: String): String =
        try {
            nativeVerifyMasque(peer, sni, identityConfig)
        } catch (t: Throwable) {
            "{\"ok\":false,\"error\":\"\"}"
        }

    @JvmStatic private external fun nativePrepare(config: String): Int
    @JvmStatic private external fun nativeSetEnv(key: String, value: String)
    @JvmStatic private external fun nativeUnsetEnv(key: String)
    @JvmStatic private external fun nativeStatsSnapshot(): LongArray
    @JvmStatic private external fun nativeVerifyMasque(peer: String, sni: String, identityConfig: String): String
    @JvmStatic private external fun nativeLastResult(): String
    @JvmStatic private external fun nativeRequestEmailCode(team: String, email: String): Int
    @JvmStatic private external fun nativeConfirmEmailCode(code: String): Int
    @JvmStatic private external fun nativeStart(config: String, tunFd: Int): Int
    @JvmStatic private external fun nativeStartProxy(config: String): Int
    @JvmStatic private external fun nativeStop(): Int
    @JvmStatic private external fun nativeIsRunning(): Boolean
    @JvmStatic private external fun nativeIsReady(): Boolean
    @JvmStatic private external fun nativeLastError(): String
    @JvmStatic private external fun nativeLastLog(): String
    @JvmStatic private external fun nativeAttach(service: MsnGuardVpnService)
    @JvmStatic private external fun nativeDetach()
    @JvmStatic private external fun nativeSetLogSink()
    @JvmStatic private external fun nativeSetSocketProtector()
}
