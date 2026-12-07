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
import java.io.File
import org.json.JSONObject

/**
 * 3.4.64: the resolver scan as a foreground service.
 *
 * Until 3.4.63 the editor's Scan button ran its scan on a thread the page
 * owned, and cancelled it the moment the page changed. With the screen off
 * the activity can be torn down, so a scan of the 7,629-resolver list — many
 * minutes by design — died long before it finished, and the position a Resume
 * would have continued from died with the page's variables.
 *
 * The scan now runs here. The service holds the one [ResolverScanSession],
 * runs the probe the editor chose (the engine's own `--scan-only`, or
 * SlipNet's two-phase scan) on a worker thread, and shows a notification with
 * the scan's progress and a Stop action. The editor page does not own the scan
 * any more: it starts one, or re-attaches to the one already running when it
 * opens, and it reads the session for its progress and Resume.
 *
 * The scan stops only on Stop — from the editor's button or from the
 * notification — or on an error of the probe's own. Leaving the page, turning
 * the screen off and backgrounding the app do not stop it.
 *
 * One scan at a time. A start that arrives while a scan runs tells that scan
 * to stop and gives the new one a session of its own; the earlier worker
 * folds its result into its own session on the way out, so nothing it had
 * found is mixed into the new scan.
 */
class ResolverScanService : Service() {

    companion object {
        private const val CHANNEL_ID = "resolver_scan"
        private const val NOTIFICATION_ID = 4102

        private const val ACTION_START = "com.msnguard.vpn.RESOLVER_SCAN_START"
        private const val ACTION_STOP = "com.msnguard.vpn.RESOLVER_SCAN_STOP"

        /** Sent — package-scoped — when a run ends, so an open editor re-reads the session at once. */
        const val ACTION_EVENT = "com.msnguard.vpn.RESOLVER_SCAN_EVENT"

        private const val EXTRA_ENGINE = "engine"
        private const val EXTRA_DOMAIN = "domain"
        private const val EXTRA_METHOD = "method"
        private const val EXTRA_KEY = "key"
        private const val EXTRA_RESOLVERS = "resolvers"
        private const val EXTRA_ADVANCED = "advanced"
        private const val EXTRA_COTTEN = "cotten"
        private const val EXTRA_SLIPNET = "slipnet"
        private const val EXTRA_WORKERS = "workers"
        private const val EXTRA_RESUME = "resume"

        /** Present (true) on a progress event; absent on the end-of-run event. */
        const val EXTRA_PROGRESS = "progress"

        /**
         * The one scan's state. Owned by the service for as long as the
         * process lives; read by the editor, which never writes it.
         */
        @Volatile var session: ResolverScanSession? = null
            private set

        /** True while a scan is running in this process. */
        val isRunning: Boolean get() = session?.running == true

        /** How the most recent run ended, for an editor that opens after it finished. */
        @Volatile var lastEnd: End? = null
            private set

        data class End(val completed: Boolean, val reason: EngineScanner.StopReason?)

        /**
         * Starts a scan, or resumes the stopped one when [resume] is true.
         * The profile's fields travel as extras: the service must be able to
         * rebuild the scan's TOML without the editor page.
         */
        fun start(
            context: Context,
            config: MasterDnsConfigs.Config,
            key: String,
            resolversText: String,
            workers: Int,
            resume: Boolean,
        ) {
            val intent = Intent(context, ResolverScanService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_ENGINE, config.engine)
                putExtra(EXTRA_DOMAIN, config.domain)
                putExtra(EXTRA_METHOD, config.method)
                putExtra(EXTRA_KEY, key)
                putExtra(EXTRA_RESOLVERS, resolversText)
                putExtra(EXTRA_ADVANCED, config.advanced)
                putExtra(EXTRA_COTTEN, config.cotten.toJson().toString())
                putExtra(EXTRA_SLIPNET, config.slipnet.toJson().toString())
                putExtra(EXTRA_WORKERS, workers)
                putExtra(EXTRA_RESUME, resume)
            }
            context.startForegroundService(intent)
        }

        /** Stops the running scan: the worker polls the flag and whatever was found is kept. */
        fun stop(context: Context) {
            session?.stopFlag?.set(true)
            // Told through the service as well, so a Stop that arrives while
            // this process was recreated still reaches onStartCommand.
            context.startService(
                Intent(context, ResolverScanService::class.java).apply { action = ACTION_STOP }
            )
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> session?.stopFlag?.set(true)
            ACTION_START -> startScan(intent)
        }
        // Not sticky: a process that died mid-scan must not come back with a
        // half-remembered intent and no session — the user starts a new scan.
        return START_NOT_STICKY
    }

    /** The scan's profile, rebuilt from the start intent's extras. */
    private fun configFrom(intent: Intent): MasterDnsConfigs.Config {
        val cottenJson = runCatching { JSONObject(intent.getStringExtra(EXTRA_COTTEN) ?: "{}") }.getOrNull()
        return MasterDnsConfigs.Config(
            id = "resolver-scan",
            remark = "resolver scan",
            domain = intent.getStringExtra(EXTRA_DOMAIN).orEmpty(),
            method = intent.getIntExtra(EXTRA_METHOD, 1),
            resolvers = "",
            advanced = intent.getStringExtra(EXTRA_ADVANCED).orEmpty(),
            fastMode = false,
            engine = intent.getStringExtra(EXTRA_ENGINE).orEmpty().ifEmpty { MasterDnsConfigs.ENGINE_STORM },
            cotten = CottenDnsSettings.fromJson(cottenJson),
            slipnet = SlipNetSettings.fromJson(
                runCatching { JSONObject(intent.getStringExtra(EXTRA_SLIPNET) ?: "{}") }.getOrNull()
            ),
        )
    }

    private fun startScan(intent: Intent) {
        // One scan at a time. The earlier worker folds its result into ITS OWN
        // session on the way out, so nothing it found is mixed into this one.
        session?.takeIf { it.running }?.stopFlag?.set(true)
        val resume = intent.getBooleanExtra(EXTRA_RESUME, false)
        val workers = intent.getIntExtra(EXTRA_WORKERS, ResolverScanTuning.DEFAULT_WORKERS)
        val config = configFrom(intent)
        val key = intent.getStringExtra(EXTRA_KEY).orEmpty()
        val resolversText = intent.getStringExtra(EXTRA_RESOLVERS).orEmpty()
        val previous = session
        // 3.4.66: which probe this is decides the status/notification shape —
        // only the SlipNet two-phase scan counts alive resolvers.
        val isSlipNet = MasterDnsConfigs.isSlipNet(config.engine)
        val s: ResolverScanSession
        val runList: List<String>
        if (resume && previous != null && previous.canResume()) {
            s = previous
            s.resume()
            runList = s.remaining()
        } else {
            s = ResolverScanSession()
            session = s
            s.begin(tokensFor(config.engine, resolversText), tracksAlive = isSlipNet)
            runList = s.list
        }
        // Where this run's progress starts from: what earlier runs already did.
        val scannedBefore = s.scanned.size
        val healthyBefore = s.healthy.size
        startForegroundWithProgress(scannedBefore, s.total, healthyBefore, 0, isSlipNet)
        Thread({
            var end: End
            try {
                if (isSlipNet) {
                    val outcome = SlipNetResolverScan.scan(
                        runList, domain = config.domain,
                        // The realism check is sized like a real query of this profile.
                        querySize = config.slipnet.dnsPayloadSize,
                        onProgress = { p ->
                            // 3.4.66: `done` counts FINAL verdicts (SlipNet's
                            // `settled`), not phase-1 probes — otherwise the
                            // line reads total / total for the whole of phase
                            // 2. `alive` rides along for the status line.
                            postProgress(s, scannedBefore + p.settled, s.total, healthyBefore + p.healthy, p.alive)
                        },
                        cancelled = { s.stopFlag.get() },
                        phase1Workers = ResolverScanTuning.slipnetPhase1For(workers),
                    )
                    s.finish(outcome.healthy, outcome.scanned)
                    end = End(outcome.completed, if (outcome.completed) null else EngineScanner.StopReason.CANCELLED)
                } else {
                    if (!EngineScanner.tryAcquire()) {
                        ConnectionLog.record("Resolver scan: not started — another engine scan is already running")
                        s.finish(emptyList(), emptyList())
                        end = End(false, EngineScanner.StopReason.NOT_STARTED)
                    } else {
                        try {
                            val overrides = ResolverScanTuning.scanOverrides(workers)
                            val outcome = EngineScanner.scan(
                                this, config, key, resolversText,
                                File(cacheDir, "resolver-scan/editor"),
                                onProgress = { p ->
                                    postProgress(s, scannedBefore + p.processed, s.total, healthyBefore + p.healthy)
                                },
                                cancelled = { s.stopFlag.get() },
                                scanOverrides = overrides,
                            )
                            s.finish(outcome.healthy, outcome.scanned)
                            end = End(outcome.completed, outcome.stopReason)
                        } finally {
                            EngineScanner.release()
                        }
                    }
                }
            } catch (e: Exception) {
                ConnectionLog.record("Resolver scan: stopped — the scan failed (${e.message})")
                s.finish(emptyList(), emptyList())
                end = End(false, EngineScanner.StopReason.ENGINE_EXITED)
            }
            if (session === s) lastEnd = end
            sendBroadcast(Intent(ACTION_EVENT).setPackage(packageName))
            if (session === s) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }, "resolver-scan").start()
    }

    /** The probe's own tokens: SlipNet resolves hostnames first; the engine reads its list line by line. */
    private fun tokensFor(engine: String, resolversText: String): List<String> =
        if (MasterDnsConfigs.isSlipNet(engine)) {
            SlipNetSettings.resolverTokens(resolversText).mapNotNull { SlipNetEngine.resolverAddress(it) }
        } else {
            ResolverScanState.engineLines(resolversText)
        }

    // ---- the notification: progress and one Stop action -------------------

    private fun ensureChannel(manager: NotificationManager) {
        val channel = NotificationChannel(
            CHANNEL_ID,
            Strings.t("Resolver scan"),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setSound(null, null)
            enableVibration(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun stopPending(): PendingIntent = PendingIntent.getService(
        this, 4102,
        Intent(this, ResolverScanService::class.java).apply { action = ACTION_STOP },
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /**
     * 3.4.66: [withAlive] prints the SlipNet line with all three numbers
     * («done / total · alive · healthy», the 3.4.63 shape); the engine's probe
     * has no alive count and keeps the two-number line.
     */
    private fun buildNotification(
        done: Int,
        total: Int,
        healthy: Int,
        alive: Int = 0,
        withAlive: Boolean = false,
    ): Notification {
        val open = PendingIntent.getActivity(
            this, 4103,
            Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val progressText = if (withAlive) {
            Strings.tf("Scanning… %s · %s alive · %s healthy", "$done / $total", alive, healthy)
        } else {
            Strings.tf("Scanning… %s · %s healthy", "$done / $total", healthy)
        }
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(Strings.t("Resolver scan"))
            .setContentText(progressText)
            .setContentIntent(open)
            .addAction(
                Notification.Action.Builder(
                    android.R.drawable.ic_menu_close_clear_cancel, Strings.t("Stop"), stopPending()
                ).build()
            )
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_PROGRESS)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setProgress(total.coerceAtLeast(1), done.coerceIn(0, total.coerceAtLeast(1)), false)
            .build()
    }

    private fun startForegroundWithProgress(
        done: Int,
        total: Int,
        healthy: Int,
        alive: Int,
        withAlive: Boolean,
    ) {
        val manager = getSystemService(NotificationManager::class.java)
        ensureChannel(manager)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID, buildNotification(done, total, healthy, alive, withAlive),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, buildNotification(done, total, healthy, alive, withAlive))
        }
    }

    /**
     * One probe report. The session's live counts are written on every call;
     * the notification and the open editor are updated only as often as the
     * session's rate limit allows, and both from the session's own numbers —
     * so the editor's status line and the notification can never disagree.
     *
     * 3.4.65: until this change the counts were only written when a run ended
     * and the editor was never told, so its status line sat on "0 / 0" for the
     * whole scan while the notification counted on.
     *
     * 3.4.66: [alive] rides beside them for the SlipNet scan — a negative value
     * means the probe has no alive count (the engine's), and the session's own
     * [ResolverScanSession.tracksAlive] decides which line is printed.
     */
    private fun postProgress(
        s: ResolverScanSession,
        done: Int,
        total: Int,
        healthy: Int,
        alive: Int = -1,
    ) {
        if (!s.progress(done, healthy, android.os.SystemClock.elapsedRealtime(), alive)) return
        val shownDone = s.done
        val shownHealthy = s.healthyCount
        val shownAlive = s.aliveCount
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(
                    NOTIFICATION_ID,
                    buildNotification(shownDone, total, shownHealthy, shownAlive, s.tracksAlive),
                )
        }
        runCatching {
            sendBroadcast(
                Intent(ACTION_EVENT)
                    .setPackage(packageName)
                    .putExtra(EXTRA_PROGRESS, true)
            )
        }
    }

    override fun onDestroy() {
        session?.stopFlag?.set(true)
        super.onDestroy()
    }
}
