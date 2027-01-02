package com.msnguard.vpn.proton

import android.app.usage.StorageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.storage.StorageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.DisplayMetrics
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import androidx.core.os.LocaleListCompat
import okhttp3.ConnectionPool
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.Proxy
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.KeyStore
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.SSLException
import kotlin.math.sqrt

/**
 * The account records' seal: one AES-256-GCM key in the Android Keystore, and
 * the record id bound as additional data so a sealed file cannot move between
 * records. The stored form is [version][12-byte IV][ciphertext+tag].
 */
class ProtonKeystoreCipher : ProtonCipher {

    @Synchronized
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            // Not behind the screen lock: the tunnel unseals a saved record on
            // its own, before any user has unlocked the device, so a key that
            // required authentication would break every background start. The
            // seal stays bound to the record id and the Keystore's own rest.
            .setUserAuthenticationRequired(false)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply { init(spec) }
            .generateKey()
    }

    override fun seal(id: String, plain: ByteArray): ByteArray {
        require(plain.isNotEmpty() && plain.size <= MAX_RECORD_PLAINTEXT_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(aad(id))
        val sealed = cipher.doFinal(plain)
        try {
            return byteArrayOf(SEALED_VERSION) + cipher.iv + sealed
        } finally {
            sealed.fill(0)
        }
    }

    override fun open(id: String, sealed: ByteArray): ByteArray {
        require(sealed.size > SEALED_HEADER + TAG_BYTES && sealed.size <= MAX_RECORD_CIPHERTEXT_BYTES)
        require(sealed[0] == SEALED_VERSION)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed, 1, IV_BYTES))
        cipher.updateAAD(aad(id))
        val plain = cipher.doFinal(sealed, SEALED_HEADER, sealed.size - SEALED_HEADER)
        require(plain.isNotEmpty() && plain.size <= MAX_RECORD_PLAINTEXT_BYTES)
        return plain
    }

    private fun aad(id: String): ByteArray = "MSN-GUARD/proton-account/v1/$id".toByteArray(Charsets.UTF_8)

    private companion object {
        const val KEY_ALIAS = "msnguard.proton.account.v1"
        const val SEALED_VERSION: Byte = 1
        const val IV_BYTES = 12
        const val TAG_BITS = 128
        const val TAG_BYTES = 16
        const val SEALED_HEADER = 1 + IV_BYTES
    }
}

/**
 * One HTTPS exchange with the Proton account API: HTTP/1.1 only, no redirects,
 * no connection reuse, no hidden retries, identity encoding and the response
 * capped at the engine's limit. Failures map to the engine's transport codes,
 * and only a failure before the connection is marked as not submitted.
 *
 * With [proxy] the whole exchange leaves through it, the way the reference
 * sends its API calls through the upstream proxy when it has one; the name is
 * then resolved there and never on the device. One attempt may take
 * [PROTON_API_ATTEMPT_TIMEOUT_SECONDS].
 */
class ProtonOkHttpTransport(proxy: Proxy? = null) : ProtonTransport {
    private val client: OkHttpClient = OkHttpClient.Builder().also { builder ->
        if (proxy != null) builder.proxy(proxy)
    }
        .connectTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .readTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .writeTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .callTimeout(PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .protocols(listOf(Protocol.HTTP_1_1))
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .build()

    override fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse {
        if (!request.url.startsWith(PROTON_API_ORIGIN + "/")) {
            return ProtonHttpResponse(transportFailure = "api_transport_failed")
        }
        if (cancel?.isCancelled == true) {
            return ProtonHttpResponse(transportFailure = "cancelled")
        }
        val builder = Request.Builder().url(request.url)
        builder.header("Accept-Encoding", "identity")
        builder.header("Connection", "close")
        for ((name, value) in request.headers) builder.header(name, value)
        val method = request.method
        val body = if (method == "GET" || method == "DELETE") {
            null
        } else {
            (request.body ?: ByteArray(0)).toRequestBody("application/json".toMediaType())
        }
        builder.method(method, body)
        val call = client.newCall(builder.build())
        val hook: () -> Unit = { call.cancel() }
        cancel?.onCancel(hook)
        val outcome = try {
            call.execute().use { reply -> read(reply) }
        } catch (error: IOException) {
            if (cancel?.isCancelled == true) {
                ProtonHttpResponse(transportFailure = "cancelled")
            } else {
                val (reason, notSubmitted) = protonTransportFailure(error)
                ProtonHttpResponse(transportFailure = reason, notSubmitted = notSubmitted)
            }
        } finally {
            cancel?.offCancel(hook)
        }
        return outcome
    }

    private fun read(reply: Response): ProtonHttpResponse {
        val lastModified = reply.header("Last-Modified")?.takeIf { validDirectoryValidator(it) }
        val retryAfter = reply.header("Retry-After")?.let { text ->
            if (text.length <= 5 && text.all { it in '0'..'9' }) {
                text.toLongOrNull()?.takeIf { it in 1..3600 }
            } else {
                null
            }
        }
        val encoding = reply.header("Content-Encoding")
        if (encoding != null && !encoding.equals("identity", ignoreCase = true)) {
            return ProtonHttpResponse(status = reply.code, transportFailure = "api_encoding_rejected")
        }
        val declared = reply.header("Content-Length")?.toLongOrNull()
        if (declared != null && declared > PROTON_RESPONSE_LIMIT) {
            return ProtonHttpResponse(status = reply.code, transportFailure = "api_size_limit")
        }
        val bytes = ByteArrayOutputStream()
        val stream = reply.body?.byteStream()
        if (stream != null) {
            stream.use { input ->
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (bytes.size() + read > PROTON_RESPONSE_LIMIT) {
                        return ProtonHttpResponse(status = reply.code, transportFailure = "api_size_limit")
                    }
                    bytes.write(buffer, 0, read)
                }
            }
        }
        return ProtonHttpResponse(
            status = reply.code,
            body = bytes.toByteArray(),
            lastModified = lastModified,
            retryAfter = retryAfter,
        )
    }
}

/** The engine's transport code for one failure, and whether the request never left the device. */
internal fun protonTransportFailure(error: IOException): Pair<String, Boolean> {
    val causes = ArrayList<Throwable>()
    var cause: Throwable? = error
    while (cause != null && causes.size < 8) {
        causes.add(cause)
        cause = cause.cause
    }
    if (error is InterruptedIOException || causes.any { it is SocketTimeoutException }) {
        return "api_timeout" to false
    }
    if (causes.any { it is SSLException }) return "api_tls_failed" to false
    if (causes.any { it is ConnectException || it is UnknownHostException || it is NoRouteToHostException }) {
        return "api_transport_failed" to true
    }
    return "api_transport_failed" to false
}

/**
 * The process's one Proton setup: the store under filesDir/proton-vpn sealed by
 * the Keystore key, the HTTPS transport, and the device facts the API expects.
 */
object ProtonAndroid {
    /** The account picked on the page; a sign-in that finds it prefers its record. */
    @Volatile var selectedId: String? = null

    /** Account ids owned by the live Proton connection; mutations refuse them. */
    val activeIds: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    @Volatile private var shared: ProtonEngine? = null

    /** One engine per process; its store and cipher are created once. */
    fun engine(context: Context): ProtonEngine {
        shared?.let { return it }
        synchronized(this) {
            shared?.let { return it }
            val app = context.applicationContext
            val store = ProtonStore(File(app.filesDir, "proton-vpn"), ProtonKeystoreCipher())
            val built = ProtonEngine(
                store,
                ProtonOkHttpTransport(),
                captureDevice(app),
                selectedId = { ProtonAndroid.selectedId },
                activeIds = { ProtonAndroid.activeIds.toSet() },
            )
            shared = built
            return built
        }
    }

    private fun captureDevice(context: Context): ProtonDevice {
        val configuration = context.resources.configuration
        val calendar = Calendar.getInstance()
        val inputMethods = context.getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
        return ProtonDevice(
            osRelease = Build.VERSION.RELEASE,
            brand = Build.BRAND,
            model = Build.MODEL,
            locale = Locale.getDefault().language,
            isTv = isTv(context),
            appLanguage = LocaleListCompat.getDefault()[0]?.language
                ?: configuration.locales[0].language,
            timezone = TimeZone.getDefault().id,
            deviceName = ProtonDevice.deviceHash(Build.MODEL + "/" + Build.BRAND + " " + Build.DEVICE),
            regionCode = configuration.locales[0].country,
            timezoneOffset = -(calendar.get(Calendar.ZONE_OFFSET) + calendar.get(Calendar.DST_OFFSET)) / 60_000,
            rooted = isRooted(context),
            fontSize = configuration.fontScale.toString(),
            storage = storageBytes(context) / 1_000_000_000.0,
            darkMode = configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES,
            keyboards = inputMethods.enabledInputMethodList.map { it.packageName },
        )
    }

    @Suppress("DEPRECATION")
    private fun isTv(context: Context): Boolean {
        val packages = context.packageManager
        val fireTv = packages.hasSystemFeature("amazon.hardware.fire_tv")
        if (Build.MANUFACTURER == "Amazon") return fireTv
        if (context.resources.configuration.uiMode and Configuration.UI_MODE_TYPE_MASK ==
            Configuration.UI_MODE_TYPE_TELEVISION ||
            packages.hasSystemFeature(PackageManager.FEATURE_TELEVISION) ||
            packages.hasSystemFeature(PackageManager.FEATURE_LEANBACK) || fireTv
        ) {
            return true
        }
        if (!packages.hasSystemFeature(PackageManager.FEATURE_LIVE_TV)) return false
        val metrics = DisplayMetrics()
        (context.getSystemService(Context.WINDOW_SERVICE) as WindowManager).defaultDisplay.getRealMetrics(metrics)
        val width = metrics.widthPixels / metrics.xdpi
        val height = metrics.heightPixels / metrics.ydpi
        return sqrt(width * width + height * height) >= 10f
    }

    private fun storageBytes(context: Context): Long {
        val storage = context.getSystemService(Context.STORAGE_SERVICE) as StorageManager
        val stats = context.getSystemService(Context.STORAGE_STATS_SERVICE) as StorageStatsManager
        return context.getExternalFilesDirs(null).filterNotNull().sumOf { directory ->
            val volume = storage.getStorageVolume(directory)
            when {
                volume == null -> 0L
                volume.isPrimary -> stats.getTotalBytes(StorageManager.UUID_DEFAULT)
                else -> directory.totalSpace
            }
        }
    }

    private fun isRooted(context: Context): Boolean =
        Build.TAGS?.contains("test-keys") == true ||
            rootPaths.any { File(it).exists() } ||
            hasSuCommand() ||
            rootPackages.any { installed(context.packageManager, it) }

    private fun hasSuCommand(): Boolean {
        var process: Process? = null
        return try {
            process = ProcessBuilder("/system/xbin/which", "su").start()
            process.waitFor(500, TimeUnit.MILLISECONDS) &&
                process.inputStream.bufferedReader().use { it.readLine() != null }
        } catch (_: Exception) {
            false
        } finally {
            process?.destroy()
        }
    }

    @Suppress("DEPRECATION")
    private fun installed(packages: PackageManager, name: String): Boolean = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packages.getPackageInfo(name, PackageManager.PackageInfoFlags.of(0))
        } else {
            packages.getPackageInfo(name, 0)
        }
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    private val rootPaths = listOf(
        "/system/app/Superuser.apk",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/data/local/su",
        "/su/bin/su",
        "/su/bin",
        "/system/xbin/daemonsu",
    )

    private val rootPackages = listOf(
        "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus",
        "com.koushikdutta.superuser",
        "com.thirdparty.superuser",
        "eu.chainfire.supersu",
        "com.noshufou.android.su",
    )
}
