package com.msnguard.vpn

import android.content.Context
import android.provider.Settings
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * 3.4.51: the lock on a SlipNet profile.
 *
 * The rule this file exists to enforce: a locked profile is still a working
 * profile. Its domain, resolvers, public key and credentials reach the engine
 * exactly as an unlocked one's do — they are simply never rendered, never
 * editable, and never exported in the clear. SlipNet calls this "UI-level only
 * — full data stays in DB for VPN service"; the same split is used here, so a
 * locked profile connects through [MsnGuardVpnService] with no special case.
 *
 * Two independent gates travel with such a profile and both are checked at
 * import AND again at connect, because a profile can sit in storage for weeks:
 *
 *  - `expirationDate` — epoch millis, 0 means "never".
 *  - `boundDeviceId`  — the target phone's id, empty means "any device".
 */
object SlipNetLock {

    /** Device id shape: 16 lowercase hex chars (8 bytes of a SHA-256). */
    private const val DEVICE_ID_HEX_CHARS = 16

    /**
     * SlipNet's DeviceIdUtil: the first 8 bytes of SHA-256(ANDROID_ID), as hex.
     *
     * ANDROID_ID is per-app-signing-key and per-user, so a profile locked here
     * opens on the same app on the same phone — not on another phone, and not
     * after a factory reset. An unreadable id yields "" and every bound profile
     * is then refused rather than let through.
     */
    fun deviceId(context: Context): String {
        val androidId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        } catch (_: Exception) {
            null
        }.orEmpty()
        if (androidId.isBlank()) return ""
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(androidId.toByteArray(Charsets.UTF_8))
        val first = digest.take(8)
        return first.joinToString("") { "%02x".format(it) }
    }

    /** True when the id looks like one of ours — refuses truncated hex. */
    fun isDeviceIdShaped(id: String): Boolean =
        id.length == DEVICE_ID_HEX_CHARS && id.all { it in "0123456789abcdef" }

    // ---- admin password ----

    /** `saltHex:hashHex`, SHA-256(salt + password) — SlipNet's own format. */
    fun hashPassword(password: String): String = SlipNetCrypto.hashPassword(password)

    fun verifyPassword(password: String, storedHash: String): Boolean {
        val parts = storedHash.split(":")
        if (parts.size != 2) return false
        val salt = hexBytes(parts[0]) ?: return false
        val expected = parts[1].lowercase()
        if (expected.length != 64) return false
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(salt)
        val actual = digest.digest(password.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        // Constant-time compare: the hash is not a secret worth a timing oracle,
        // but there is no reason to hand one out either.
        return MessageDigest.isEqual(actual.toByteArray(Charsets.UTF_8), expected.toByteArray(Charsets.UTF_8))
    }

    private fun hexBytes(text: String): ByteArray? {
        if (text.isEmpty() || text.length % 2 != 0) return null
        val out = ByteArray(text.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(text[i * 2], 16)
            val lo = Character.digit(text[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    // ---- the two gates ----

    fun isExpired(config: MasterDnsConfigs.Config, now: Long = System.currentTimeMillis()): Boolean {
        val expiry = config.expirationDate
        return expiry > 0L && now > expiry
    }

    fun boundToAnotherDevice(
        config: MasterDnsConfigs.Config,
        deviceId: String = "",
    ): Boolean {
        val bound = config.boundDeviceId.trim()
        if (bound.isEmpty()) return false
        // An unreadable device id must refuse a bound profile, never wave it in.
        if (deviceId.isEmpty()) return true
        return !bound.equals(deviceId, ignoreCase = true)
    }

    /**
     * The one refusal message for import and for connect, or null when the
     * profile may be used. Both call sites run this, so the two can never
     * disagree about an expired or foreign-bound profile.
     */
    fun refusal(context: Context, config: MasterDnsConfigs.Config): String? {
        if (isExpired(config)) {
            return Strings.t("This profile has expired")
        }
        if (boundToAnotherDevice(config, deviceId(context))) {
            return Strings.t("This profile is locked to another device")
        }
        return null
    }

    // ---- what a locked profile may still be edited ----

    /**
     * SlipNet's `lockedCanEditDns`: a locked DNS profile still lets its owner
     * fix the resolver path. Every MSN SlipNet engine IS a DNS tunnel, so the
     * gate is the engine family — and it is false for Storm/Cotten, whose editor
     * has no such block at all (they stay fully locked).
     */
    fun canEditDns(config: MasterDnsConfigs.Config): Boolean =
        MasterDnsConfigs.isSlipNet(config.engine)

    /**
     * SlipNet's `lockedCanEditCreds`: only the credential rows a locked profile
     * actually uses — the SSH hop of the *_ssh modes, or a SOCKS front when one
     * carries a username. Nothing else (public key, SSH key material, host,
     * port) is editable.
     */
    fun canEditCreds(config: MasterDnsConfigs.Config): Boolean {
        if (!MasterDnsConfigs.isSlipNet(config.engine)) return false
        val s = config.slipnet
        return config.engine.endsWith("_ssh") ||
            s.socksUsername.isNotBlank() ||
            s.socksPassword.isNotBlank()
    }

    /**
     * The header's Username row, in SlipNet's priority order: SSH first, then
     * the SOCKS front. Empty means the row is not printed at all.
     */
    fun usernameOf(config: MasterDnsConfigs.Config): String {
        val s = config.slipnet
        return s.sshUsername.ifBlank { s.socksUsername }.trim()
    }

    // ---- presentation ----

    /** The only line a locked card may print about the profile's contents. */
    fun lockLabel(config: MasterDnsConfigs.Config): String = Strings.t("Locked")

    /**
     * A locked profile's domain must not reach the log. Everything the log says
     * about such a profile names the engine, never the server.
     */
    fun logName(config: MasterDnsConfigs.Config): String =
        if (config.isLocked) {
            Strings.t("locked profile") + " (" + MasterDnsConfigs.engineLabel(config) + ")"
        } else {
            config.domain
        }

    /** A fresh salt for a new lock password, so a caller never reuses one. */
    fun newSalt(): ByteArray = ByteArray(16).also { SecureRandom().nextBytes(it) }
}
