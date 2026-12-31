package com.msnguard.vpn.proton

import com.msnguard.vpn.ConnectionLog
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.Base64
import java.util.concurrent.ThreadLocalRandom

const val PROTON_API_ORIGIN = "https://vpn-api.proton.me"
const val PROTON_DIRECTORY_PATH = "/vpn/v2/logicals?WithEntriesForProtocols=WireGuardUDP&WithState=true"
const val PROTON_RESPONSE_LIMIT = 8 * 1024 * 1024
const val PROTON_ANDROID_VERSION = "5.20.74.0"

/** How long one attempt at a call may take, the reference's own budget. */
const val PROTON_API_ATTEMPT_TIMEOUT_SECONDS = 20L

/** Send-error retry policy of the reference's API client: attempts, base backoff and cap. */
const val PROTON_API_ATTEMPTS = 5
const val PROTON_API_BACKOFF_BASE_MS = 900L
const val PROTON_API_BACKOFF_CAP_MS = 15_000L

/** The reference's backoff between send retries: capped exponential with jitter. */
internal fun protonApiBackoffDelay(attempt: Int): Long {
    val exponential = PROTON_API_BACKOFF_BASE_MS shl minOf(attempt, 5)
    val capped = minOf(exponential, PROTON_API_BACKOFF_CAP_MS)
    val jitter = ThreadLocalRandom.current().nextLong(capped / 3 + 1)
    return capped / 2 + jitter
}

/** One refused Proton operation; [reason] is the only field the page shows. */
class ProtonFailure(val reason: String, val code: Int? = null, val httpStatus: Int? = null) : Exception(reason)

/** Cancellation shared by a job thread and the control commands. */
class ProtonCancel {
    @Volatile private var cancelled = false
    private val listeners = ArrayList<() -> Unit>()

    fun cancel() {
        val pending: List<() -> Unit>
        synchronized(this) {
            if (cancelled) return
            cancelled = true
            pending = ArrayList(listeners)
            listeners.clear()
        }
        for (listener in pending) {
            try {
                listener()
            } catch (_: Throwable) {
            }
        }
    }

    val isCancelled: Boolean get() = cancelled
    fun throwIfCancelled() { if (cancelled) throw ProtonFailure("cancelled") }

    /** Hooks one listener for the cancel; runs it at once when the cancel already happened. */
    fun onCancel(listener: () -> Unit) {
        val now = synchronized(this) {
            if (cancelled) {
                true
            } else {
                listeners.add(listener)
                false
            }
        }
        if (now) listener()
    }

    /** Removes a listener whose exchange is over. */
    fun offCancel(listener: () -> Unit) {
        synchronized(this) { listeners.remove(listener) }
    }
}

/** Non-negative integral JSON numbers only, as an unsigned reader accepts them. */
internal fun JSONObject.intField(key: String): Int? = when (val value = opt(key)) {
    is Int -> if (value >= 0) value else null
    is Long -> if (value in 0..Int.MAX_VALUE) value.toInt() else null
    else -> null
}

internal fun JSONObject.longField(key: String): Long? = when (val value = opt(key)) {
    is Int -> if (value >= 0) value.toLong() else null
    is Long -> if (value >= 0) value else null
    else -> null
}

/** Non-empty text up to [max] bytes without control characters, or null. */
internal fun jsonText(value: Any?, max: Int): String? {
    val text = value as? String ?: return null
    if (text.isEmpty() || text.toByteArray(Charsets.UTF_8).size > max) return null
    if (text.any { it.isISOControl() }) return null
    return text
}

data class ProtonIdentity(val appVersion: String, val userAgent: String, val locale: String) {
    fun validate() {
        for ((value, limit) in listOf(appVersion to 128, userAgent to 512)) {
            if (value.isEmpty() || value.length > limit || value.any { it.code !in 32..126 }) {
                throw ProtonFailure("invalid_client_context")
            }
        }
        if (locale.length > 35 ||
            locale.any { !((it in 'a'..'z') || (it in 'A'..'Z') || (it in '0'..'9') || it == '-') }
        ) {
            throw ProtonFailure("invalid_client_context")
        }
    }

    fun valid(): Boolean = try {
        validate(); true
    } catch (_: ProtonFailure) {
        false
    }
}

/** The device facts the Android app sends with every session request. */
class ProtonDevice(
    val osRelease: String,
    val brand: String,
    val model: String,
    val locale: String,
    val isTv: Boolean,
    val appLanguage: String,
    val timezone: String,
    val deviceName: Long,
    val regionCode: String,
    val timezoneOffset: Int,
    val rooted: Boolean,
    val fontSize: String,
    val storage: Double,
    val darkMode: Boolean,
    val keyboards: List<String>,
) {
    private fun tiny(value: String) = value.toByteArray(Charsets.UTF_8).size > 256 || value.any { it.isISOControl() }

    fun validate() {
        for (value in listOf(osRelease, brand, model, locale, appLanguage, timezone, regionCode, fontSize)) {
            if (tiny(value)) throw ProtonFailure("invalid_client_context")
        }
        val parsed = fontSize.toFloatOrNull()
        if (osRelease.isEmpty() || timezone.isEmpty() ||
            timezoneOffset !in -1440..1440 ||
            !storage.isFinite() || storage < 0.0 || storage > 1_000_000_000.0 ||
            parsed == null || !parsed.isFinite() || parsed <= 0f || parsed > 100f ||
            keyboards.size > 128 ||
            keyboards.any { it.isEmpty() || tiny(it) }
        ) {
            throw ProtonFailure("invalid_client_context")
        }
    }

    /** Version, user-agent and locale derived from the facts; refuses invalid ones. */
    fun identity(): ProtonIdentity {
        val raw = "ProtonVPN/$PROTON_ANDROID_VERSION (Android $osRelease; $brand $model)"
        val agent = buildString { for (c in raw) append(if (c.code < 128) c else '?') }
        val client = if (isTv) "android_tv-vpn" else "android-vpn"
        val identity = ProtonIdentity("$client@$PROTON_ANDROID_VERSION+apk", agent, locale)
        identity.validate()
        return identity
    }

    /** The challenge-frame body; `login` adds the sealed-frame discriminator. */
    fun payload(login: Boolean): String {
        val device = JSONObject()
        device.put("appLang", appLanguage)
        device.put("timezone", timezone)
        device.put("deviceName", deviceName)
        device.put("regionCode", regionCode)
        device.put("timezoneOffset", timezoneOffset)
        device.put("isJailbreak", rooted)
        device.put("preferredContentSize", fontSize)
        device.put("storageCapacity", storage)
        device.put("isDarkmodeOn", darkMode)
        device.put("keyboards", JSONArray(keyboards))
        device.put("v", "2.0.7")
        if (login) device.put("type", DEVICE_TYPE)
        return JSONObject().put("Payload", JSONObject().put(FRAME_KEY, device)).toString()
    }

    companion object {
        const val FRAME_KEY = "vpn-android-v4-challenge-0"
        const val DEVICE_TYPE = "me.proton.core.challenge.data.frame.ChallengeFrame.Device"

        fun deviceHash(description: String): Long {
            var weight = 1L
            var device = 0L
            for (byte in description.toByteArray(Charsets.UTF_8)) {
                device += byte.toLong() * weight
                weight = weight * 7 % 100000007L
            }
            return device
        }
    }
}

data class ProtonSession(
    val uid: String = "",
    val accessToken: String = "",
    val refreshToken: String = "",
    val userId: String = "",
) {
    fun validate() {
        for (value in listOf(uid, accessToken, refreshToken, userId)) {
            if (value.isEmpty() || value.length > 8192 || value.any { it.code !in 33..126 }) {
                throw ProtonFailure("invalid_session")
            }
        }
    }

    fun isUsable(): Boolean = try {
        validate(); true
    } catch (_: ProtonFailure) {
        false
    }
}

class ProtonHttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String>,
    val body: ByteArray?,
)

class ProtonHttpResponse(
    val status: Int = 0,
    val body: ByteArray = ByteArray(0),
    val lastModified: String? = null,
    val retryAfter: Long? = null,
    val transportFailure: String? = null,
    val notSubmitted: Boolean = false,
)

fun interface ProtonTransport {
    /** One HTTPS exchange; [cancel] lets the transport drop a call already in flight. */
    fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse
}

/** What the workflow needs from a running job: progress, the TOTP answer and a verification answer. */
interface ProtonInteraction {
    fun phase(name: String)
    fun totp(cancel: ProtonCancel): String
    fun verify(challenge: String, methods: List<String>, cancel: ProtonCancel): Pair<String, String>
}

internal fun validDirectoryValidator(value: String): Boolean {
    if (value.isEmpty() || value.length > 64) return false
    return value.all {
        (it in 'a'..'z') || (it in 'A'..'Z') || (it in '0'..'9') ||
            it == ' ' || it == ',' || it == ':' || it == '-'
    }
}

/**
 * The Proton account API as the Android app uses it: one bearer session, pinned
 * client headers, the challenge payload, the reply-code table and the guarded
 * retirement of every session the job created.
 */
class ProtonClient(
    private val transport: ProtonTransport,
    var identity: ProtonIdentity,
    val device: ProtonDevice,
    var session: ProtonSession = ProtonSession(),
) {
    val retired: MutableList<ProtonSession> = ArrayList()
    var uncertain: Boolean = false
        private set

    private fun decodeUtf8(body: ByteArray): String {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(body)).toString()
        } catch (_: CharacterCodingException) {
            throw ProtonFailure("invalid_api_response")
        }
    }

    /** A non-empty ASCII token up to 8 KiB, or `invalid_api_response`. */
    fun token(value: Any?): String {
        val text = value as? String ?: throw ProtonFailure("invalid_api_response")
        if (text.isEmpty() || text.length > 8192 || text.any { it.code !in 33..126 }) {
            throw ProtonFailure("invalid_api_response")
        }
        return text
    }

    fun tokenField(data: JSONObject, key: String): String = token(data.opt(key))

    /** Takes the session fields out of an auth reply. */
    fun acceptSession(response: JSONObject) {
        val uid = token(response.opt("UID"))
        val access = token(response.opt("AccessToken"))
        val refresh = token(response.opt("RefreshToken"))
        val user = if (response.has("UserID")) token(response.opt("UserID")) else ""
        val replacement = ProtonSession(uid, access, refresh, user)
        if (session.uid.isNotEmpty() && session.uid != replacement.uid) retired.add(session)
        session = replacement
        uncertain = false
    }

    private fun failureReason(code: Int, status: Int): String = when {
        code == 9001 -> "verification_required"
        code == 9002 -> "device_verification_required"
        code == 8002 -> "invalid_credentials"
        code == 8004 -> "session_not_allowed"
        code == 10200 -> "credentialless_disabled"
        code == 12087 -> "human_verification_invalid"
        code == 429 || status == 429 -> "rate_limited"
        else -> "api_rejected"
    }

    fun request(
        method: String,
        path: String,
        body: JSONObject?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ): JSONObject {
        val answer = requestInner(method, path, null, body, interaction, cancel)
        return answer.first ?: throw ProtonFailure("invalid_api_response")
    }

    fun directory(
        validator: String?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ): Pair<JSONObject?, String?> = requestInner("GET", PROTON_DIRECTORY_PATH, validator, null, interaction, cancel)

    private fun requestInner(
        method: String,
        path: String,
        validator: String?,
        body: JSONObject?,
        interaction: ProtonInteraction,
        cancel: ProtonCancel,
    ): Pair<JSONObject?, String?> {
        if (validator != null && !validDirectoryValidator(validator)) throw ProtonFailure("invalid_api_request")
        if (!path.startsWith("/") || path.startsWith("//") ||
            path.contains('\r') || path.contains('\n') || path.contains('#') || path.length > 2048
        ) {
            throw ProtonFailure("invalid_api_request")
        }
        val bytes = if (method == "GET" || method == "DELETE") ByteArray(0) else (body ?: JSONObject.NULL).toString().toByteArray(Charsets.UTF_8)
        var answer = send(method, path, validator, bytes, null, interaction, cancel)
        var verificationRetried = false
        while (answer.first.intField("Code") == 9001) {
            if (!answer.first.has("Details")) throw ProtonFailure("invalid_verification_challenge")
            val details = answer.first.opt("Details") as? JSONObject ?: throw ProtonFailure("invalid_api_response")
            val challenge = token(details.opt("HumanVerificationToken"))
            val methodsArray = details.optJSONArray("HumanVerificationMethods")
                ?: throw ProtonFailure("invalid_verification_challenge")
            if (methodsArray.length() == 0 || methodsArray.length() > 16) throw ProtonFailure("invalid_verification_challenge")
            val methods = ArrayList<String>()
            for (index in 0 until methodsArray.length()) {
                val method = methodsArray.opt(index) as? String ?: throw ProtonFailure("invalid_verification_challenge")
                if (method.isEmpty() || method.length > 32 || method.any { c -> !((c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9')) }) {
                    throw ProtonFailure("invalid_verification_challenge")
                }
                methods.add(method)
            }
            if (methods.none { it == "captcha" || it == "sms" || it == "email" }) {
                throw ProtonFailure("unsupported_verification_method")
            }
            val answerToken = interaction.verify(challenge, methods, cancel)
            cancel.throwIfCancelled()
            answer = send(method, path, validator, bytes, answerToken, interaction, cancel)
            if (!verificationRetried && answer.second in 400..499 &&
                answer.first.intField("Code") == 12087 && !uncertain
            ) {
                cancel.throwIfCancelled()
                verificationRetried = true
                answer = send(method, path, validator, bytes, null, interaction, cancel)
                continue
            }
            break
        }
        if (answer.second == 304) return Pair(null, answer.third)
        val data = answer.first
        val code = data.intField("Code") ?: throw ProtonFailure("invalid_api_response")
        if (answer.second !in 200..299 || code != 1000) {
            throw ProtonFailure(failureReason(code, answer.second), code, answer.second)
        }
        return Pair(data, answer.third)
    }

    private fun send(
        method: String,
        path: String,
        validator: String?,
        body: ByteArray,
        verification: Pair<String, String>?,
        interaction: ProtonInteraction?,
        cancel: ProtonCancel,
    ): Triple<JSONObject, Int, String?> {
        cancel.throwIfCancelled()
        val previouslyUncertain = uncertain
        val changesSession = method == "POST" &&
            (path == "/auth/v4/sessions" || path == "/auth/v4/credentialless" || path == "/auth/v4" || path == "/auth/v4/refresh")
        if (changesSession) uncertain = true
        var attempts = 0
        var sendAttempts = 0
        var neverSubmitted = true
        while (true) {
            cancel.throwIfCancelled()
            val headers = LinkedHashMap<String, String>()
            headers["accept"] = "application/vnd.protonmail.v1+json"
            headers["x-pm-appversion"] = identity.appVersion
            headers["user-agent"] = identity.userAgent
            if (validator != null) headers["if-modified-since"] = validator
            if (method != "GET" && method != "DELETE") headers["content-type"] = "application/json"
            if (identity.locale.isNotEmpty()) headers["x-pm-locale"] = identity.locale
            if (session.uid.isNotEmpty()) {
                headers["x-pm-uid"] = session.uid
                headers["authorization"] = "Bearer " + session.accessToken
            }
            if (verification != null) {
                headers["x-pm-human-verification-token"] = verification.first
                headers["x-pm-human-verification-token-type"] = verification.second
            }
            val response = transport.exchange(
                ProtonHttpRequest(method, PROTON_API_ORIGIN + path, headers, if (method == "GET" || method == "DELETE") null else body),
                cancel,
            )
            if (response.transportFailure != null) {
                if (!response.notSubmitted) neverSubmitted = false
                val failure = response.transportFailure
                val sendFailure = failure != "cancelled" &&
                    failure != "api_size_limit" && failure != "api_encoding_rejected"
                if (sendFailure && sendAttempts + 1 < PROTON_API_ATTEMPTS) {
                    val wait = protonApiBackoffDelay(sendAttempts)
                    sendAttempts += 1
                    ConnectionLog.record(
                        "Proton: api retry $sendAttempts/${PROTON_API_ATTEMPTS - 1} in ${wait}ms - $failure"
                    )
                    waitFor(wait, cancel)
                    continue
                }
                if (changesSession && neverSubmitted) uncertain = previouslyUncertain
                throw ProtonFailure(failure)
            }
            if (response.status == 429 && method == "GET" && verification == null && attempts == 0 &&
                response.retryAfter != null && response.retryAfter <= 30
            ) {
                attempts += 1
                interaction?.phase("rate_limited")
                waitFor((response.retryAfter ?: 1L) * 1000, cancel)
                continue
            }
            if (response.status == 304) {
                if (method != "GET" || path != PROTON_DIRECTORY_PATH || validator == null || response.body.isNotEmpty()) {
                    throw ProtonFailure("invalid_api_response")
                }
                return Triple(JSONObject(), 304, response.lastModified)
            }
            val text = decodeUtf8(response.body)
            val data = try {
                JSONObject(text)
            } catch (_: Exception) {
                throw ProtonFailure("invalid_api_response")
            }
            val code = data.intField("Code")
            if (changesSession && response.status in 400..499 && code != null && code != 1000 && code != 1001) {
                uncertain = false
            }
            return Triple(data, response.status, response.lastModified)
        }
    }

    private fun waitFor(millis: Long, cancel: ProtonCancel) {
        val deadline = System.currentTimeMillis() + millis
        while (true) {
            cancel.throwIfCancelled()
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) return
            try {
                Thread.sleep(minOf(left, 200L))
            } catch (_: InterruptedException) {
                throw ProtonFailure("cancelled")
            }
        }
    }

    /** Revokes every handle this job could create; false when any revocation is unconfirmed. */
    fun revokeAll(cancel: ProtonCancel): Boolean {
        val sessions = ArrayList(retired)
        retired.clear()
        if (session.uid.isNotEmpty()) {
            sessions.add(session)
            session = ProtonSession()
        }
        val seen = HashSet<String>()
        var success = !uncertain
        val deadline = System.currentTimeMillis() + 25_000
        for (item in sessions.reversed()) {
            if (cancel.isCancelled || System.currentTimeMillis() >= deadline) {
                success = false
                break
            }
            if (!seen.add(item.uid)) continue
            session = item
            val answer = try {
                send("DELETE", "/auth/v4", null, ByteArray(0), null, null, cancel)
            } catch (_: ProtonFailure) {
                null
            }
            if (answer == null || answer.second !in 200..299 || answer.first.intField("Code") != 1000) {
                success = false
            }
            session = ProtonSession()
        }
        return success
    }

    fun revokeRetired(cancel: ProtonCancel): Boolean {
        if (retired.isEmpty()) return true
        val current = session
        session = ProtonSession()
        return try {
            revokeAll(cancel)
        } finally {
            session = current
        }
    }

    /** A client for an old handle this job no longer owns: its own identity, its own session. */
    fun forHandle(identity: ProtonIdentity, session: ProtonSession): ProtonClient =
        ProtonClient(transport, identity, device, session)
}
