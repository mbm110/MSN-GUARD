package com.msnguard.vpn

/**
 * Turns off the *platform* HTTP keep-alive pool.
 *
 * Android 8 (API 26/27) ships its own copy of OkHttp as `com.android.okhttp` —
 * that is the stack behind `java.net.HttpURLConnection`, not our `okhttp3`
 * dependency. Its `ConnectionPool` runs a cleanup thread every five minutes
 * that walks the idle connections and calls `Util.closeQuietly`, which
 * dereferences the socket's `InetAddress`. On Android 8, for a connection
 * whose address has already been cleared, that dereference is null and the
 * thread dies with:
 *
 * ```
 * FATAL EXCEPTION: OkHttp ConnectionPool
 * java.lang.NullPointerException: Attempt to invoke virtual method
 *   'java.lang.String java.net.InetAddress.toString()' on a null object
 *   reference
 *   at com.android.okhttp.internal.Util.closeQuietly(Util.java:95)
 *   at com.android.okhttp.ConnectionPool.cleanup(ConnectionPool.java:282)
 * ```
 *
 * That is the reported "app closes about five minutes after connecting" on a
 * Galaxy A7 (2017) / Android 8 — the five minutes is the cleanup interval, not
 * a timer in our code, and it is why the crash hits every transport and both
 * screen states alike. It happens on a framework thread with no frame of ours
 * on the stack, so it cannot be caught, and an `UncaughtExceptionHandler` would
 * only hide it.
 *
 * What we CAN remove is the trigger: an idle pooled connection. `http.keepAlive
 * = false` makes the platform stack send `Connection: close` and keep nothing
 * in the pool, so the cleanup thread has nothing to walk.
 *
 * Scope and cost — deliberate:
 * - This is a per-process `java.net` property. It does not touch `okhttp3`
 *   (Foxy's control plane keeps its own pool and its keep-alive), it does not
 *   touch the Rust/Go engines (native sockets), and it does not touch the
 *   tunnel's data path.
 * - Every affected request pays one extra TCP+TLS handshake because the
 *   connection cannot be reused. Those requests are management and probe calls
 *   only — the policy fetch, the subscription refresh, the update check and the
 *   IP/ping health probes — and none of them is on a transport's connect path.
 */
object HttpKeepAlive {
    /** The JDK property the platform stack reads. */
    const val PROPERTY = "http.keepAlive"

    /** Value that disables pooling. */
    const val DISABLED = "false"

    /**
     * Applies the property. Idempotent, so both the process entry point and a
     * service that outlives an activity restart can call it safely.
     */
    fun disablePlatformPool() {
        System.setProperty(PROPERTY, DISABLED)
    }

    /** True once [disablePlatformPool] has run for this process. */
    fun isDisabled(): Boolean = System.getProperty(PROPERTY) == DISABLED
}
