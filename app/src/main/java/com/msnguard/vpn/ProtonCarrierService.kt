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
        const val STATE_FILE = "proton_carrier.state"
        const val REASON_FILE = "proton_carrier.reason"
        const val STATE_STARTING = "starting"
        const val STATE_READY = "ready"
        const val STATE_FAILED = "failed"
        const val STATE_STOPPED = "stopped"

        private const val CHANNEL_ID = "proton_carrier"
        private const val NOTIFICATION_ID = 4104

        fun state(context: Context): String = runCatching {
            File(context.applicationContext.filesDir, STATE_FILE).readText().trim()
        }.getOrDefault("")

        fun reason(context: Context): String = runCatching {
            File(context.applicationContext.filesDir, REASON_FILE).readText().trim()
        }.getOrDefault("")

        fun writeFailure(context: Context, reason: String) {
            runCatching {
                File(context.applicationContext.filesDir, REASON_FILE).writeText(reason)
            }
        }

        fun isRunning(context: Context): Boolean = state(context) == STATE_READY
    }

    @Volatile private var generation = 0
    @Volatile private var worker: Thread? = null
    private val stateFile: File get() = File(filesDir, STATE_FILE)
    private val reasonFile: File get() = File(filesDir, REASON_FILE)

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

    private fun writeReason(token: Int, value: String) {
        if (token != generation) return
        runCatching { reasonFile.writeText(value) }
    }

    private fun fail(token: Int, reason: String) {
        if (token != generation) return
        ConnectionLog.record("Proton carrier: $reason")
        writeReason(token, reason)
        finish(token, STATE_FAILED)
    }

    private fun startCarrier() {
        val token = ++generation
        worker?.interrupt()
        runCatching { NativeCore.stop() }
        runCatching { reasonFile.delete() }
        writeState(token, STATE_STARTING)
        val foregroundError = startForegroundCarrier()
        if (foregroundError != null) {
            fail(token, "foreground service start failed: $foregroundError")
            return
        }
        val thread = Thread({
            try {
                val port = WarpExitManager.SOCKS_PORT
                ConnectionLog.record("Proton carrier: starting WARP MASQUE on 127.0.0.1:$port")
                val env = CoreConfig.env(this, protocol = "masque", listenOverride = port)
                CoreConfig.applyEnv(env)
                val config = CoreConfig.json(this, "masque", listenOverride = port)
                NativeCore.prepare(config)
                val result = NativeCore.startProxy(config)
                if (result != 0) {
                    val detail = NativeCore.lastError().ifBlank { "unknown error" }
                    fail(token, "WARP start failed: $detail")
                    return@Thread
                }
                val deadline = SystemClock.elapsedRealtime() +
                    TimeUnit.SECONDS.toMillis(ChainLimits.CARRIER_BUDGET_SECONDS)
                while (token == generation && SystemClock.elapsedRealtime() < deadline) {
                    if (!NativeCore.isRunning()) {
                        fail(token, "WARP stopped before ready")
                        return@Thread
                    }
                    if (NativeCore.isReady() && portAccepts(port)) {
                        ConnectionLog.record("Proton carrier: WARP listener ready on 127.0.0.1:$port")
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
                    runCatching { NativeCore.stop() }
                    fail(token, "WARP did not become ready")
                }
            } catch (e: Throwable) {
                runCatching { NativeCore.stop() }
                fail(token, "WARP failed: ${e.message ?: e.javaClass.simpleName}")
            }
        }, "proton_carrier")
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
        runCatching { reasonFile.delete() }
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

    /** Builds the carrier notification and starts foreground; returns an error text, or null on success. */
    private fun startForegroundCarrier(): String? = try {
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        null
    } catch (e: Throwable) {
        e.message ?: e.javaClass.simpleName
    }

    @Suppress("DEPRECATION")
    private fun stopForegroundCompat() {
        runCatching { stopForeground(true) }
    }
}
