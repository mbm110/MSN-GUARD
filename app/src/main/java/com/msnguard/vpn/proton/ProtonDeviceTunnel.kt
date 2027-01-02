package com.msnguard.vpn.proton

import android.content.Context
import android.content.Intent
import android.os.Build
import com.msnguard.vpn.ConnectionLog
import com.msnguard.vpn.MsnGuardVpnService
import java.util.concurrent.TimeUnit

/**
 * Bridge from the Proton chain's WHOLE_PHONE stage to the app's VpnService TUN.
 *
 * The service owns the Android TUN and forwards device traffic to the inner
 * Proton SOCKS listener (CoreConfig.SOCKS_PORT). Start succeeds only once the
 * service reports the TUN and tun engine ready; failure is explicit.
 */
object ProtonDeviceTunnel {
    const val STATE_STARTING = "starting"
    const val STATE_READY = "ready"
    const val STATE_FAILED = "failed"

    fun start(context: Context, timeoutMs: Long = TimeUnit.SECONDS.toMillis(ChainLimits.IO_BUDGET_SECONDS)): Boolean {
        val app = context.applicationContext
        MsnGuardVpnService.protonTunState = STATE_STARTING
        MsnGuardVpnService.protonTunReason = ""
        val intent = Intent(app, MsnGuardVpnService::class.java)
            .setAction(MsnGuardVpnService.ACTION_PROTON_TUN)
        val launched = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
        }
        if (launched.isFailure) {
            ConnectionLog.record("Proton: WHOLE_PHONE service launch failed")
            return false
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            when (MsnGuardVpnService.protonTunState) {
                STATE_READY -> return true
                STATE_FAILED -> return false
            }
            try {
                Thread.sleep(50)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        ConnectionLog.record("Proton: WHOLE_PHONE device tunnel did not become ready")
        return false
    }

    fun stop(context: Context) {
        val app = context.applicationContext
        val wasActive = MsnGuardVpnService.protonTunState == STATE_READY ||
            MsnGuardVpnService.protonTunState == STATE_STARTING
        val sent = runCatching {
            app.startService(
                Intent(app, MsnGuardVpnService::class.java)
                    .setAction(MsnGuardVpnService.ACTION_PROTON_TUN_STOP)
            )
        }.isSuccess
        if (!wasActive || !sent) {
            MsnGuardVpnService.protonTunState = ""
            return
        }
        // Wait for the service to finish stopping the TUN before a reconnect can
        // start a new one; clearing the state first raced the teardown.
        val deadline = System.currentTimeMillis() +
            TimeUnit.SECONDS.toMillis(ChainLimits.IO_BUDGET_SECONDS)
        while (System.currentTimeMillis() < deadline) {
            if (MsnGuardVpnService.protonTunState.isEmpty()) return
            try {
                Thread.sleep(50)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
        ConnectionLog.record("Proton: WHOLE_PHONE device tunnel stop timed out")
    }
}
