package com.github.shadowsocks.bg;

/**
 * JNI face of libtun2proxy.so — tun2proxy 0.8.1 (MIT).
 *
 * 3.4.75: the DNS transport's tunnel engine. WhiteDNS runs tun2proxy under the
 * engine's SOCKS5 listener; MSN ran Hev with mapdns, which is one extra userspace
 * hop on the same path and a different idle/MTU policy. This class is the thin
 * door to the native side.
 *
 * The names are not ours to choose: the library's own `src/android.rs` exports
 * `Java_com_github_shadowsocks_bg_Tun2proxy_run` and `..._stop`, so both the
 * package and the class name are fixed by the binary. `run` blocks for the life
 * of the tunnel and returns its exit code; `stop` cancels it and returns 0.
 *
 * Signatures as exported there: run(String cliArgs, char tunMtu) -> int and
 * stop() -> int. The char is unsigned 16-bit, which is exactly what an MTU is.
 */
public final class Tun2proxy {

    private Tun2proxy() {}

    static {
        System.loadLibrary("tun2proxy");
    }

    /**
     * Starts the tunnel and blocks until [stop] is called or the run loop dies.
     *
     * [cliArgs] is split with shell rules on the native side, so it is one
     * string of plain space-separated flags — see Tun2ProxyEngine.command() for
     * the exact set. [tunMtu] sizes the userspace stack's MSS; the TUN device
     * itself is sized by the caller when it builds the interface.
     */
    public static native int run(String cliArgs, char tunMtu);

    /** Cancels a running [run], which then returns. Safe to call when idle. */
    public static native int stop();
}
