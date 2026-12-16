package com.msnguard.vpn

import android.app.Application

/**
 * Process entry point.
 *
 * It exists for one line: [HttpKeepAlive.disablePlatformPool] has to run before
 * anything in this process opens a `java.net` connection, because the platform
 * pool it disables is what crashes the process on Android 8 every five minutes
 * once it holds an idle connection (the full trace and reasoning live in
 * `HttpKeepAlive`).
 *
 * `Application.onCreate` is the earliest point the app controls in every entry
 * path — activity start, tile tap, service start after a kill — so setting it
 * here covers probes that a service fires before the UI exists.
 *
 * Kept deliberately free of other startup work: a constructor that fails here
 * would take the whole app down, and the noise fix is small enough to stay
 * readable on its own.
 */
class MsnGuardApp : Application() {
    override fun onCreate() {
        HttpKeepAlive.disablePlatformPool()
        super.onCreate()
        // 3.5.31: repair a stored switch an earlier import wrote with the wrong
        // type, so the first connect after updating cannot crash on it.
        CoreConfig.healPrefTypes(this)
    }
}
