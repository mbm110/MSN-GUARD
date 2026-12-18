package com.msnguard.vpn

import android.os.ParcelFileDescriptor
import java.io.File

/**
 * Hev-socks5-tunnel engine.
 *
 * Config is a YAML file, not a string: TProxyStartService(String path, int fd).
 * We write a minimal config under filesDir/hev/hev-<port>.yml and let Hev's
 * native thread own it. stop() is blocking (pthread_join), so it must be called
 * off the main thread — MsnGuardVpnService.stopTunnel already runs there.
 *
 * DNS: Hev's mapdns (198.18.0.2) is enabled. Android's Builder still publishes
 * custom resolvers (e.g. 111.88.96.50) as TUN DNS servers; Hev forwards those
 * UDP/53 queries via SOCKS, so Iran-only resolvers that are only reachable
 * through the tunnel will still answer. mapdns handles queries aimed at the
 * synthetic 198.18.0.2 address; everything else is plain SOCKS UDP.
 */
object HevEngine : TunEngine {
    override val label: String = "Hev Tun2Socks"

    /**
     * Synthetic address Hev's mapdns answers on. The VPN Builder publishes this
     * as the interface's only resolver, and Hev maps it back to domain names.
     */
    const val MAP_DNS_ADDRESS = "198.18.0.2"

    @Volatile private var lastConfigPath: String? = null

    /**
     * Chain-path tuning. Set by the service for a chained Psiphon session only,
     * and cleared on every teardown, so no other transport inherits it.
     *
     * Why the chained path wants different values: its upstream is a TCP-only
     * SOCKS listener reached through a WARP leg, and the upload direction is the
     * one that stalls — small writes queue behind a task stack and a TCP buffer
     * sized for the direct case. The three values below were specified by the
     * owner; they are not measured here and are not applied outside this path.
     */
    @Volatile var chainTuning: Boolean = false

    /** 256 KiB — the task stack for the chained path. */
    private const val CHAIN_TASK_STACK_SIZE = 262144

    /** 256 KiB — the lwIP TCP send/receive buffer for the chained path. */
    private const val CHAIN_TCP_BUFFER_SIZE = 262144

    /** 32000 — mapdns cache entries for the chained path. */
    private const val CHAIN_MAPDNS_CACHE_SIZE = 32000

    /** The values everything except the chained path keeps using. */
    private const val DEFAULT_TASK_STACK_SIZE = 81920
    private const val DEFAULT_MAPDNS_CACHE_SIZE = 10000

    // Raw fd detached from the dup and handed to libhev (see start()).
    // detachFd() strips ownership from ParcelFileDescriptor, so we must close
    // it ourselves — same fix as ZeptunEngine.ownedFd (37e2ae8).
    @Volatile private var ownedFd: Int = -1

    // True only while a Psiphon-path start() is writing its config (startPsiphon).
    @Volatile private var strictSocks: Boolean = false

    private fun closeOwnedFd() {
        val fd = ownedFd
        ownedFd = -1
        if (fd < 0) return
        try { ParcelFileDescriptor.adoptFd(fd).close() } catch (_: Throwable) {}
    }

    override val isRunning: Boolean get() = try { hev.htproxy.TProxyService.TProxyIsRunning() } catch (_: Throwable) { false }

    /**
     * Psiphon path only: its SOCKS listener accepts CONNECT and nothing else, so
     * the engine must not open a UDP ASSOCIATE there. `udp: tcp` selects hev's
     * UDP-in-TCP framing instead (hev-config.c: only the exact value "udp" sets
     * udp_in_udp=1). Every other caller keeps `udp: udp` and its behaviour.
     */
    fun startPsiphon(fd: ParcelFileDescriptor, socksPort: Int, mtu: Int): Boolean {
        strictSocks = true
        return try {
            start(fd, socksPort, mtu, false)
        } finally {
            strictSocks = false
        }
    }

    /** SHARD only: reject QUIC locally so browsers can immediately try TCP. */
    fun startShard(fd: ParcelFileDescriptor, socksPort: Int, mtu: Int): Boolean =
        startConfigured(fd, socksPort, mtu, false, rejectUdp443 = true)

    override fun start(fd: ParcelFileDescriptor, socksPort: Int, mtu: Int, dnsOnly: Boolean): Boolean =
        startConfigured(fd, socksPort, mtu, dnsOnly)

    private fun startConfigured(fd: ParcelFileDescriptor, socksPort: Int, mtu: Int, dnsOnly: Boolean, rejectUdp443: Boolean = false): Boolean {
        if (isRunning) {
            // The native Hev thread is process-wide: if FOXY's own engine owns
            // it right now, we must NOT pretend we started it — our stop()
            // would then skip the native teardown through the lease below
            // while Foxy's own teardown is what stops it.
            if (HevNativeLease.isOwnedBy(HevNativeLease.FOXY)) {
                ConnectionLog.record("Hev: the native Hev thread belongs to FOXY — refusing to take it over")
                return false
            }
            return true
        }
        // Prefer AppContext; TunEngineManager already has a Context but the
        // interface does not carry it — keep this indirection so HevEngine
        // stays a pure TunEngine.
        val ctx = AppContext.get() ?: run {
            ConnectionLog.record("Hev: no AppContext, cannot write config")
            return false
        }
        val dup = try { fd.dup() } catch (e: Exception) {
            ConnectionLog.record("Hev: dup fd failed: ${e.message}")
            return false
        }
        val rawFd = try { dup.detachFd() } catch (e: Exception) {
            ConnectionLog.record("Hev: detachFd failed: ${e.message}")
            try { dup.close() } catch (_: Exception) {}
            return false
        }
        ownedFd = rawFd
        val dir = File(ctx.filesDir, "hev").apply { mkdirs() }
        val cfgFile = File(dir, "hev-$socksPort.yml")
        // Minimal YAML that matches hev's sample conf/main.yml:
        // tunnel { name, mtu, ipv4/ipv6, multi-queue off }
        // socks5 { address, port, udp, mark(0)=no fwmark }
        // misc { task-stack, connect-timeout etc — defaults OK }
        // External TUN fd (VPN mode) is already configured by VpnService.Builder
        // with the real WARP addresses (e.g. 172.16.0.2/32). For that path Hev
        // ignores tunnel.ipv4 (tunnel_init returns early when fd>=0), so use a
        // non-conflicting CGNAT address instead of privateAddress (10.0.0.1/8)
        // which would confuse logs and could clash with 10/8 LANs.
        val yaml = buildString {
            appendLine("tunnel:")
            appendLine("  name: tun0")
            appendLine("  mtu: $mtu")
            appendLine("  ipv4: 198.18.0.1/32")
            // Hev requires an ipv6 or it defaults to fd00::1; keep it simple.
            appendLine("  ipv6: \"fd00::1/64\"")
            appendLine("  multi-queue: false")
            if (rejectUdp443) appendLine("  reject-udp443: true")
            appendLine("socks5:")
            appendLine("  address: 127.0.0.1")
            appendLine("  port: $socksPort")
            // hev udp modes: tcp|udp. "udp" = a UDP ASSOCIATE to the upstream SOCKS
            // server; anything else selects UDP-in-TCP. The Psiphon listener takes
            // CONNECT only, so its path must not ask for an associate.
            appendLine("  udp: ${if (strictSocks) "tcp" else "udp"}")
            // No fwmark: upstream sockets are already protect()ed by the
            // VpnService or by Zeptun's protect path. Hev's set_sock_mark
            // would only matter with a real mark value.
            // tcp-buffer-size is a real libhev key (hev_config_get_misc_tcp_buffer_size),
            // and it is written only on the chained path: on the direct path the
            // default is left alone so nothing else changes behaviour.
            appendLine("misc:")
            if (chainTuning) {
                appendLine("  tcp-buffer-size: $CHAIN_TCP_BUFFER_SIZE")
                appendLine("  task-stack-size: $CHAIN_TASK_STACK_SIZE")
            } else {
                appendLine("  task-stack-size: $DEFAULT_TASK_STACK_SIZE")
            }
            appendLine("  connect-timeout: 5000")
            appendLine("  read-write-timeout: 60000")
            appendLine("  log-file: stderr")
            appendLine("  log-level: warn")
            appendLine("mapdns:")
            appendLine("  address: 198.18.0.2")
            appendLine("  port: 53")
            appendLine("  network: 100.64.0.0")
            appendLine("  netmask: 255.192.0.0")
            appendLine("  cache-size: ${if (chainTuning) CHAIN_MAPDNS_CACHE_SIZE else DEFAULT_MAPDNS_CACHE_SIZE}")
        }
        try {
            cfgFile.writeText(yaml)
        } catch (e: Exception) {
            ConnectionLog.record("Hev: write config failed: ${e.message}")
            return false
        }
        lastConfigPath = cfgFile.absolutePath
        return try {
            val ok = hev.htproxy.TProxyService.TProxyStartService(cfgFile.absolutePath, rawFd)
            if (ok) {
                // We now own the process-wide native thread; the lease tells
                // the FOXY engine (and us in stop()) who may stop it.
                HevNativeLease.claim(HevNativeLease.SHARED)
                ConnectionLog.record(
                    "Hev started → SOCKS 127.0.0.1:$socksPort mtu=$mtu" +
                        if (chainTuning) {
                            " (chain profile: task-stack $CHAIN_TASK_STACK_SIZE, tcp-buffer $CHAIN_TCP_BUFFER_SIZE, mapdns cache $CHAIN_MAPDNS_CACHE_SIZE)"
                        } else ""
                )
            } else {
                ConnectionLog.record("Hev start returned false (check logcat hev)")
                // libhev may still hold the fd on a failed start — but ours is
                // unconditionally ours (detachFd), and a leak here leaves the
                // TUN interface and the VPN key up with no engine behind it.
                closeOwnedFd()
            }
            ok
        } catch (e: Throwable) {
            ConnectionLog.record("Hev start exception: ${e.message}")
            closeOwnedFd()
            false
        }
    }

    override fun stop() {
        try {
            // Only the owner may stop the native thread. When FOXY's own engine
            // owns it, leave it up — Foxy's teardown stops it and closes its
            // fd. This guard is what makes the shared engine's teardown unable
            // to bring the FOXY path down.
            if (isRunning && !HevNativeLease.isOwnedBy(HevNativeLease.FOXY)) {
                hev.htproxy.TProxyService.TProxyStopService()
                ConnectionLog.record("Hev stopped")
            }
        } catch (e: Throwable) {
            ConnectionLog.record("Hev stop error: ${e.message}")
        } finally {
            // Best-effort remove the ephemeral config so filesDir does not pile up.
            try { lastConfigPath?.let { File(it).delete() } } catch (_: Exception) {}
            lastConfigPath = null
            // TProxyStopService has unwound its side by now (stop() is called
            // off the main thread and it does pthread_join), and this detached
            // fd is the last reference to the TUN — closing it is what takes
            // the interface, and the status-bar key, down.
            closeOwnedFd()
            // Release ownership unless someone else claimed the thread meanwhile.
            HevNativeLease.release(HevNativeLease.SHARED)
        }
    }
}
