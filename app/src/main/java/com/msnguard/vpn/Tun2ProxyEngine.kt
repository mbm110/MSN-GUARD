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

    /** Fixed for this transport (WhiteDNS parity). No auto MTU scan on this path. */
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

    private val running = AtomicBoolean(false)

    @Volatile private var thread: Thread? = null

    @Volatile private var lastError: String = ""

    val isRunning: Boolean get() = running.get()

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
        append("--proxy socks5://127.0.0.1:").append(socksPort)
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
     * Returns false only when the fd cannot be read or the run loop refuses to
     * start; a later native death surfaces through [isRunning] and [lastError],
     * which the 1 s watchdog reads.
     */
    fun start(tun: ParcelFileDescriptor, socksPort: Int): Boolean {
        if (running.get()) return true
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
        running.set(true)
        val worker = Thread({
            try {
                val rc = Tun2proxy.run(cli, MTU.toChar())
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
                // 3.4.78: the library's own logcat lines carry the native
                // reason for a return; pull the tail before the thread dies.
                recordNativeTail()
                running.set(false)
            }
        }, "Tun2Proxy").apply { isDaemon = true }
        thread = worker
        worker.start()
        return true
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
        running.set(false)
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
