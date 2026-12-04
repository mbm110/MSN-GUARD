package com.msnguard.vpn

import org.json.JSONObject

/**
 * 3.4.51: `msn-enc://` — MSN's own distribution lock for Storm / MasterDNS /
 * Cotten profiles.
 *
 * Those engines are not SlipNet engines and their profiles are not v30 records,
 * so `slipnet-enc://` could never carry them: SlipNet cannot read them at all.
 * This format is MSN-to-MSN only.
 *
 * The envelope is deliberately boring:
 *
 *   plaintext = JSON {v, link, exp, share, dev, hide, hash}
 *   frame     = [0x01][iv 12][ciphertext + GCM tag 16], AES-256-GCM
 *
 * — the SAME frame `slipnet-enc://` uses, sealed with a SEPARATE 32-byte key
 * (`MSN_CONFIG_KEY`, not the SlipNet key). The frame itself lives once, in
 * [SlipNetCrypto.encryptFrame]; this file never touches a Cipher.
 *
 * The lock TERMS ride INSIDE the ciphertext, so a password hash is never
 * visible on the wire. `hash` is salted SHA-256 of the admin password — the
 * unlock gate in the UI, exactly as SlipNet does it. It is NOT the encryption
 * key, and a wrong password reveals nothing.
 *
 * Honest scope, by design: this is a distribution control, not strong
 * secrecy. The key ships in every MSN build and can be pulled out of the APK.
 */
object MsnLockLink {

    const val SCHEME = "msn-enc://"
    const val VERSION = 1

    private const val FIELD_VERSION = "v"
    private const val FIELD_LINK = "link"
    private const val FIELD_EXPIRES = "exp"
    private const val FIELD_SHARE = "share"
    private const val FIELD_DEVICE = "dev"
    private const val FIELD_HIDE = "hide"
    private const val FIELD_HASH = "hash"

    private const val DAY_MILLIS = 24L * 60L * 60L * 1000L

    /**
     * What a link carries: the plain engine link plus the lock's terms.
     *
     * [link] is always a PLAIN link — `masterdns://`, `stormdns://` or
     * `cottendns://`. Nesting an encrypted link inside another one is refused,
     * both when sealing and when opening.
     */
    data class Terms(
        val link: String,
        val expiration: Long,
        val allowSharing: Boolean,
        val boundDeviceId: String,
        val resolversHidden: Boolean,
        val passwordHash: String,
    )

    fun keyPresent(): Boolean = SlipNetCrypto.msnKey().let { it != null && it.size == 32 }

    /**
     * Seal [inner] with a NEW password. [expirationDays] <= 0 means no expiry;
     * a blank password would create an unlockable-by-anyone profile, so it is
     * refused rather than silently dropped (the dialog already keeps Export
     * disabled until a password is typed).
     */
    fun encode(
        inner: String,
        password: String,
        expirationDays: Int,
        allowSharing: Boolean,
        boundDeviceId: String,
        resolversHidden: Boolean,
    ): String? {
        if (password.isBlank()) return null
        val expires = if (expirationDays > 0) {
            System.currentTimeMillis() + expirationDays.toLong() * DAY_MILLIS
        } else {
            0L
        }
        return seal(
            Terms(
                link = inner,
                expiration = expires,
                allowSharing = allowSharing,
                boundDeviceId = boundDeviceId.trim(),
                resolversHidden = resolversHidden,
                passwordHash = SlipNetLock.hashPassword(password),
            ),
        )
    }

    /**
     * Re-seal an ALREADY locked profile: same terms, same hash, no new
     * password. A re-share must never change the lock it was given.
     */
    fun reseal(config: MasterDnsConfigs.Config, inner: String): String? = seal(
        Terms(
            link = inner,
            expiration = config.expirationDate,
            allowSharing = config.allowSharing,
            boundDeviceId = config.boundDeviceId,
            resolversHidden = config.resolversHidden,
            passwordHash = config.lockPasswordHash,
        ),
    )

    private fun seal(terms: Terms): String? {
        val inner = terms.link.trim()
        if (inner.isEmpty()) return null
        // One level only: an envelope around an envelope is never what a
        // sender meant, and it would let a password prompt hide behind another.
        if (inner.startsWith(SCHEME, ignoreCase = true) ||
            inner.startsWith(SlipNetCrypto.SCHEME_ENC, ignoreCase = true) ||
            inner.startsWith(SlipNetCrypto.SCHEME_BUNDLE, ignoreCase = true)
        ) {
            return null
        }
        val json = JSONObject().apply {
            put(FIELD_VERSION, VERSION)
            put(FIELD_LINK, inner)
            put(FIELD_EXPIRES, terms.expiration)
            put(FIELD_SHARE, terms.allowSharing)
            put(FIELD_DEVICE, terms.boundDeviceId)
            put(FIELD_HIDE, terms.resolversHidden)
            put(FIELD_HASH, terms.passwordHash)
        }
        return SlipNetCrypto.makeMsnLink(json.toString())
    }

    /** `msn-enc://…` → its terms, or null for a bad key, tag or version. */
    fun decode(link: String): Terms? {
        val plain = SlipNetCrypto.openMsn(link) ?: return null
        val json = try {
            JSONObject(plain)
        } catch (_: Exception) {
            return null
        }
        if (json.optInt(FIELD_VERSION, -1) != VERSION) return null
        val inner = json.optString(FIELD_LINK).trim()
        if (inner.isEmpty()) return null
        if (inner.startsWith(SCHEME, ignoreCase = true) ||
            inner.startsWith(SlipNetCrypto.SCHEME_ENC, ignoreCase = true) ||
            inner.startsWith(SlipNetCrypto.SCHEME_BUNDLE, ignoreCase = true)
        ) {
            return null
        }
        // A negative expiry is nonsense; 0 is the documented "never".
        val expires = json.optLong(FIELD_EXPIRES, 0L).coerceAtLeast(0L)
        return Terms(
            link = inner,
            expiration = expires,
            allowSharing = json.optBoolean(FIELD_SHARE, false),
            boundDeviceId = json.optString(FIELD_DEVICE).trim(),
            resolversHidden = json.optBoolean(FIELD_HIDE, false),
            passwordHash = json.optString(FIELD_HASH).trim(),
        )
    }
}
