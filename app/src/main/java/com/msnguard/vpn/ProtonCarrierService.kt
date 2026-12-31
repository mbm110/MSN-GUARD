package com.msnguard.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import com.msnguard.vpn.proton.ChainLimits
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * The plain-WARP carrier for the Proton chain, in its own process.
 *
 * The inner Proton tunnel and the carrier are two aether jobs. NativeCore keeps
 * one job per process, so the carrier runs here while the inner tunnel keeps
 * the main process's slot. Both sides meet on the existing carrier port
 * [WarpExitManager.SOCKS_PORT].
 */
class ProtonCarrierService : Service() {

    companion object {
        const val ACTION_START = "com.msnguard.vpn.PROTON_CARRIER_START"
        const val ACTION_STOP = "com.msnguard.vpn.PROTON_CARRIER_STOP"
        const val STATE_FILE = "proton-carrier.state"
        const val STATE_STARTING = "starting"
        const val STATE_READY = "ready"
        const val STATE_FAILED = "failed"
        const val STATE_STOPPED = "stopped"

        private const val CHANNEL_ID = "proton_carrier"
        private const val NOTIFICATION_ID = 4104

        fun state(context: Context): String = runCatching {
            File(context.applicationContext.filesDir, STATE_FILE).readText().trim()
        }.getOrDefault("")

        fun isRunning(context: Context): Boolean = state(context) == STATE_READY
    }

    @Volatile private var generation = 0
    @Volatile private var worker: Thread? = null
    private val stateFile: File get() = File(filesDir, STATE_FILE)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopCarrier()
            else -> startCarrier()
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        generation++
        worker?.interrupt()
        runCatching { NativeCore.stop() }
    }

    private fun writeState(token: Int, value: String) {
        if (token != generation) return
        runCatching { stateFile.writeText(value) }
    }

    private fun startCarrier() {
        val token = ++generation
        worker?.interrupt()
        runCatching { NativeCore.stop() }
        writeState(token, STATE_STARTING)
        startForegroundCarrier()
        val thread = Thread({
            try {
                val port = WarpExitManager.SOCKS_PORT
                val env = CoreConfig.env(this, protocol = "masque", listenOverride = port)
                CoreConfig.applyEnv(env)
                val config = CoreConfig.json(this, "masque", listenOverride = port)
                NativeCore.prepare(config)
                val result = NativeCore.startProxy(config)
                if (result != 0) {
                    ConnectionLog.record("Proton carrier: WARP start failed (${NativeCore.lastError()})")
                    finish(token, STATE_FAILED)
                    return@Thread
                }
                val deadline = SystemClock.elapsedRealtime() +
                    TimeUnit.SECONDS.toMillis(ChainLimits.CARRIER_BUDGET_SECONDS)
                while (token == generation && SystemClock.elapsedRealtime() < deadline) {
                    if (!NativeCore.isRunning()) {
                        ConnectionLog.record("Proton carrier: WARP stopped before ready")
                        finish(token, STATE_FAILED)
                        return@Thread
                    }
                    if (NativeCore.isReady() && portAccepts(port)) {
                        writeState(token, STATE_READY)
                        return@Thread
                    }
                    try {
                        Thread.sleep(100)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return@Thread
                    }
                }
                if (token == generation) {
                    ConnectionLog.record("Proton carrier: WARP did not become ready")
                    runCatching { NativeCore.stop() }
                    finish(token, STATE_FAILED)
                }
            } catch (e: Throwable) {
                ConnectionLog.record("Proton carrier: WARP failed (${e.message ?: "unknown"})")
                runCatching { NativeCore.stop() }
                finish(token, STATE_FAILED)
            }
        }, "proton-carrier")
        worker = thread
        thread.start()
    }

    private fun finish(token: Int, state: String) {
        writeState(token, state)
        if (token == generation) {
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun stopCarrier() {
        generation++
        worker?.interrupt()
        worker = null
        runCatching { NativeCore.stop() }
        runCatching { stateFile.writeText(STATE_STOPPED) }
        stopForegroundCompat()
        stopSelf()
    }

    private fun portAccepts(port: Int): Boolean = runCatching {
        Socket().use { probe ->
            probe.connect(
                InetSocketAddress("127.0.0.1", port),
                TimeUnit.SECONDS.toMillis(ChainLimits.IO_BUDGET_SECONDS).toInt(),
            )
        }
    }.isSuccess

    private fun startForegroundCarrier() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            Strings.t("Preparing Proton VPN…"),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setSound(null, null)
            enableVibration(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
        val open = PendingIntent.getActivity(
            this,
            4104,
            Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(Strings.t("Preparing Proton VPN…"))
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    @Suppress("DEPRECATION")
    private fun stopForegroundCompat() {
        runCatching { stopForeground(true) }
    }
}
