package com.msnguard.vpn

import android.os.ParcelFileDescriptor
import com.github.shadowsocks.bg.Tun2proxy
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 3.4.75: tun2proxy 0.8.1 as the DNS transport's tunnel engine.
 *
 * WhiteDNS puts tun2proxy under the engine's SOCKS5 listener and this object
 * does the same, so the numbers below are the reference's, not ours: a fixed
 * 1500 MTU, a 300 s TCP idle timeout, a 120 s UDP idle timeout, 1024 concurrent
 * sessions, and virtual DNS resolved inside tun2proxy with a 198.18.0.0/15
 * pool. Hev's mapdns is gone from this path: tun2proxy intercepts every UDP/53
 * query itself and hands the hostname to the SOCKS5 proxy as a domain name,
 * which is the same contract mapdns provided with one userspace hop less.
 *
 * The TUN address and the DNS server are fixed by the prompt's WhiteDNS
 * parity: 172.19.0.1/30 with 172.19.0.2 as the virtual DNS. Both are unrelated
 * to the fake-IP pool — tun2proxy answers on ANY destination port 53, so the
 * address is just the one the Builder hands the apps.
 *
 * ## The one thing that is not stock
 *
 * tun2proxy 0.8.1's `general_run_for_api` spawns a thread that calls
 * `std::process::exit(-1)` two seconds after the run loop returns. On a desktop
 * CLI that is the intended "quit shortly after" behaviour; loaded into our app
 * process it would kill the whole app two seconds after every disconnect. The
 * bundled .so is therefore built from the same v0.8.1 tag with that thread
 * removed and nothing else touched — see .github/workflows/tun2proxy-binary.yml.
 */
object Tun2ProxyEngine {

    /**
     * 3.4.89: the fallback interface MTU. 3.4.75 pinned this transport at 1500
     * and dropped the connect-time scan; the VPN-mode field log then showed
     * `MTU: 1500 for StormDNS` against an engine whose own MTU test settled on
     * upload 125 / download 320 for the path it actually carries. The scan is
     * back on this path (see [MsnGuardVpnService.startMasterDnsTunnel]), and
     * this constant is only what the TUN builder and the native start use when
     * no scan value lands — the same fallback every other transport has.
     */
    const val MTU = 1500

    /** Idle TCP timeout in seconds. tun2proxy's own default is 600. */
    const val TCP_TIMEOUT_S = 300

    /** Idle UDP timeout in seconds. tun2proxy's own default is 10. */
    const val UDP_TIMEOUT_S = 120

    /** Concurrent session ceiling. tun2proxy's own default is 200. */
    const val MAX_SESSIONS = 1024

    /** Virtual-DNS pool: tun2proxy's own default, written out so it cannot drift. */
    const val VIRTUAL_DNS_POOL = "198.18.0.0/15"

    /** The TUN's own address, fixed by the reference. */
    const val TUN_ADDRESS = "172.19.0.1"
    const val TUN_SUBNET = "172.19.0.0"
    const val TUN_PREFIX = 30

    /** The address the Builder hands apps as their DNS resolver. */
    const val VIRTUAL_DNS = "172.19.0.2"

    /** What the DNS server's own /32 route is carved from. */
    const val DNS_ROUTE_PREFIX = 32

    /** IPv6 face of the same interface: fixed address, default route. */
    const val IPV6_ADDRESS = "fd00:19::1"
    const val IPV6_PREFIX = 128

    /** Library-side log level; `warn` keeps its per-flow chatter out of our log. */
    const val VERBOSITY = "warn"

    /** How long [stop] waits for the run loop to return before giving up. */
    private const val STOP_JOIN_MS = 1_500L

    /** The logcat tag tun2proxy's own crate writes under. */
    private const val NATIVE_LOG_TAG = "tun2proxy"

    /** How many of its lines the app log keeps; enough for a cause, bounded for the ring. */
    private const val NATIVE_TAIL_LINES = 6

    /** How long the session waits for the native loop to prove it entered (WhiteDNS: 2 s). */
    const val ENTRY_TIMEOUT_MS = 2_000

    /** How long it must stay entered before the session counts as up (WhiteDNS: 100 ms). */
    const val ENTRY_STABLE_MS = 100

    /** How often [awaitEntered] looks at the flag. */
    private const val ENTRY_POLL_MS = 10L

    /**
     * True from the instant the native run loop is entered until it returns.
     *
     * 3.4.79: this is the loop's flag, not the thread's. It used to be set by
     * [start] before the worker even existed, so a run loop that never started
     * still looked live and the watchdog had nothing to see but silence.
     */
    private val entered = AtomicBoolean(false)

    @Volatile private var thread: Thread? = null

    @Volatile private var lastError: String = ""

    val isRunning: Boolean get() = entered.get()

    fun lastError(): String = lastError

    /**
     * The exact CLI the native parser receives.
     *
     * Pure and public so the contract test can pin every number without a
     * device: the flags and their values are the whole behavioural contract of
     * this engine. `--close-fd-on-drop false` is deliberate — the fd belongs to
     * [MsnGuardVpnService] and the TUN must survive a tun2proxy restart.
     */
    fun command(socksPort: Int, tunFd: Int): String = buildString {
        // 3.4.79: the clone's argv begins with the program name, exactly as
        // WhiteDNS passes it. Without it clap takes the first token as the
        // binary's own name and consumes `--proxy`, the parse fails, and the
        // native entry point returns 0 without ever starting the loop — which is
        // what 3.4.78's phone log showed as "run loop returned 0" a second in.
        append("tun2proxy-bin")
        append(" --proxy socks5://127.0.0.1:").append(socksPort)
        // Virtual DNS: tun2proxy answers UDP/53 itself and forwards the NAME.
        // 3.4.77: no --virtual-dns-pool and no --mtu — WhiteDNS's command has
        // neither, and both were ours. The pool falls back to tun2proxy's own
        // default (198.18.0.0/15, see [VIRTUAL_DNS_POOL]); the interface MTU is
        // [MTU] on Builder.setMtu and on the native start, not a CLI flag.
        append(" --dns virtual")
        append(" --tun-fd ").append(tunFd)
        append(" --close-fd-on-drop false")
        append(" --tcp-timeout ").append(TCP_TIMEOUT_S)
        append(" --udp-timeout ").append(UDP_TIMEOUT_S)
        append(" --max-sessions ").append(MAX_SESSIONS)
        append(" --verbosity ").append(VERBOSITY)
        // The interface itself carries an IPv6 address and a ::/0 route; this
        // flag is what makes the proxy side honour it.
        append(" --ipv6-enabled")
    }

    /**
     * Hands [tun]'s fd to tun2proxy and starts its run loop on a thread.
     *
     * 3.4.78: the fd is the interface's own ([ParcelFileDescriptor.getFd]),
     * exactly as WhiteDNS passes `tun.fd`. No dup and no detach — with
     * `--close-fd-on-drop false` the library never closes it, so
     * [MsnGuardVpnService] keeps sole ownership of the interface and closing it
     * stays that side's job. The 3.4.77 dup existed only to give the engine a
     * fd it could close itself, and it never did.
     *
     * Returns false when the fd cannot be read, when a previous run loop will not
     * let go, or when the run loop refuses to start; a later native death
     * surfaces through [isRunning] and [lastError], which the 1 s watchdog reads.
     */
    fun start(tun: ParcelFileDescriptor, socksPort: Int, mtu: Int = MTU): Boolean {
        // 3.4.79: a previous worker that still owns the loop must go first. The
        // old code answered `true` to any second call while the first loop was
        // alive, so the reconnect looked started and then fought the old loop
        // for the same fd. Never return true while another thread owns it.
        val previous = thread
        if (previous != null && previous.isAlive) {
            ConnectionLog.record("Tun2Proxy: a previous run loop is still alive — stopping it first")
            stop()
            if (previous.isAlive) {
                lastError = "the previous run loop would not stop"
                ConnectionLog.record("Tun2Proxy: $lastError")
                return false
            }
        }
        lastError = ""
        val rawFd = try {
            tun.fd
        } catch (t: Throwable) {
            lastError = "could not read the TUN fd: ${t.message}"
            ConnectionLog.record("Tun2Proxy: $lastError")
            return false
        }
        val cli = command(socksPort, rawFd)
        ConnectionLog.record("Tun2Proxy: starting — $cli")
        val worker = Thread({
            try {
                // 3.4.79: raised immediately before the library is entered, and
                // cleared the instant it returns, so the flag can only ever mean
                // "the native loop is inside run". The service waits on it
                // ([awaitEntered]) before it will believe the tunnel is up.
                entered.set(true)
                // 3.4.89: the stack's own MSS comes from the SAME number the
                // interface was built with. A scanned 1456 on the TUN plus a
                // hard 1500 here would put segments on the device that its MTU
                // cannot carry, and the kernel drops them silently.
                val rc = Tun2proxy.run(cli, mtu.toChar())
                // 3.4.78: always, zero included. A clean exit used to write
                // nothing at all, which is why 3.4.77's phone log shows the
                // watchdog's "engine stopped" with no cause above it.
                ConnectionLog.record("Tun2Proxy: run loop returned $rc")
                if (rc != 0) lastError = "the run loop exited with code $rc"
            } catch (t: Throwable) {
                // UnsatisfiedLinkError is an Error, not an Exception: this is
                // exactly the ABI-mismatch case, and it must be reported, not
                // swallowed into a silent dead tunnel.
                lastError = "${t.javaClass.simpleName}: ${t.message}"
                ConnectionLog.record("Tun2Proxy: failed — $lastError")
            } finally {
                // Cleared before the logcat read below, which can take up to two
                // seconds: while the tail is being collected the loop is already
                // gone, and a waiter must not read that window as "still up".
                entered.set(false)
                // 3.4.78: the library's own logcat lines carry the native
                // reason for a return; pull the tail before the thread dies.
                recordNativeTail()
            }
        }, "Tun2Proxy").apply { isDaemon = true }
        thread = worker
        worker.start()
        return true
    }

    /**
     * Waits until the native loop has been entered for [stableMs] without a gap.
     *
     * 3.4.79: what WhiteDNS does before it calls a session ready, and what MSN
     * lacked entirely — it sent CONNECTED as soon as the thread object existed,
     * so a loop that refused to start still produced a "connected" UI. Returns
     * false at [timeoutMs], or early once the worker is gone, which is the
     * parse-failure case: the library returned before it ever entered.
     */
    fun awaitEntered(
        timeoutMs: Int = ENTRY_TIMEOUT_MS,
        stableMs: Int = ENTRY_STABLE_MS,
    ): Boolean {
        val startedAt = System.nanoTime()
        var enteredAt = -1L
        while ((System.nanoTime() - startedAt) / 1_000_000L < timeoutMs) {
            if (entered.get()) {
                val now = System.nanoTime()
                if (enteredAt < 0) enteredAt = now
                if ((now - enteredAt) / 1_000_000L >= stableMs) return true
            } else {
                enteredAt = -1L
                // No loop and no worker left to enter one: fail now instead of
                // burning the rest of the timeout on a thread that is already dead.
                if (thread?.isAlive != true) return false
            }
            try {
                Thread.sleep(ENTRY_POLL_MS)
            } catch (t: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        return false
    }

    /**
     * Cancels the run loop and waits for it, then releases the thread.
     *
     * The join matters: the run loop owns threads that touch the fd, and the
     * service closes the TUN right after this returns. A loop that ignores the
     * cancel is reported and left to its own exit — never blocked on forever.
     *
     * 3.4.78: nothing is closed here. The fd is the service's own TUN fd, not a
     * copy this object adopted, so releasing it is [MsnGuardVpnService]'s job
     * and doing it here would close the interface out from under it.
     */
    fun stop() {
        val worker = thread
        if (worker != null) {
            runCatching { Tun2proxy.stop() }
            runCatching { worker.join(STOP_JOIN_MS) }
            if (worker.isAlive) {
                ConnectionLog.record("Tun2Proxy: run loop still alive after ${STOP_JOIN_MS}ms")
            }
        }
        thread = null
        entered.set(false)
    }

    /**
     * Copies the tail of tun2proxy's own logcat lines into the app log.
     *
     * The library writes through the `tun2proxy` tag and nothing carried those
     * lines into our ring, which is why the 3.4.77 phone log shows a clean
     * return with no native reason anywhere. `-d` dumps the buffer and quits
     * (no reader thread to own or stop), `-t` bounds how much comes back, and
     * `-s <tag>:W` limits it to this one tag at warn and above.
     *
     * Best effort by construction: a missing binary, a refused exec or a
     * logcat that never answers must never affect the tunnel, only the log.
     */
    private fun recordNativeTail(tag: String = NATIVE_LOG_TAG) {
        runCatching {
            val proc = ProcessBuilder(
                "logcat", "-d", "-t", NATIVE_TAIL_LINES.toString(), "-s", "$tag:W"
            ).redirectErrorStream(true).start()
            val lines = proc.inputStream.bufferedReader().use { it.readLines() }
            if (!proc.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) proc.destroy()
            val kept = lines.filter { it.isNotBlank() && !it.startsWith("---------") }
            if (kept.isEmpty()) {
                ConnectionLog.record("Tun2Proxy: no native logcat lines for tag $tag")
                return@runCatching
            }
            for (line in kept) ConnectionLog.record("Tun2Proxy[native]: $line")
        }.onFailure { t ->
            ConnectionLog.record(
                "Tun2Proxy: native log unreadable (${t.javaClass.simpleName}: ${t.message})"
            )
        }
    }
}
