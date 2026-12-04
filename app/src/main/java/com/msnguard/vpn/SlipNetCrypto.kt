package com.msnguard.vpn

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * 3.4.51: SlipNet's two encrypted link formats, decoded with pure Kotlin crypto.
 *
 * `libslipstream.so` is deliberately NOT shipped for this: it would add ~2.4 MB
 * to the APK for one AES call. Only the 32 key BYTES are needed, and those
 * arrive through the build (see `app/build.gradle.kts` — the CI secret
 * `SLIPNET_CONFIG_KEY`, split into four 8-byte segments XORed with four random
 * masks, exactly as SlipNet's own `build.rs` obfuscates it). Neither the key nor
 * a plain hex form of it is ever written to this repository.
 *
 * Wire formats (after the scheme, base64 standard alphabet, NO_WRAP):
 *
 *  - `slipnet-enc://`         [version=0x01][iv=12][ciphertext + tag]
 *  - `slipnet-bundle-enc://`  [version=0x01][salt=16][iv=12][ciphertext + tag]
 *
 * Both are AES-256-GCM, 128-bit tag. The bundle derives its key from the user's
 * password with PBKDF2-HMAC-SHA256, 600_000 rounds — the numbers SlipNet
 * writes, so a bundle made there opens here and the reverse holds too.
 *
 * Every failure is a null (or a typed [BundleResult.Error]): a wrong key, a
 * flipped tag, a truncated frame or an unknown version must never yield a
 * half-parsed profile and must never crash the import.
 */
object SlipNetCrypto {

    const val SCHEME_ENC = "slipnet-enc://"
    const val SCHEME_BUNDLE = "slipnet-bundle-enc://"
    /**
     * 3.4.51: MSN's OWN envelope for Storm/MasterDNS/Cotten profiles.
     *
     * SlipNet cannot read those profiles, so `slipnet-enc://` was never an
     * option for them. This wraps the plain engine link in the SAME
     * AES-256-GCM frame, under a SEPARATE 32-byte key (`MSN_CONFIG_KEY`) — the
     * SlipNet key is not reused. It is MSN-to-MSN only, by design.
     */
    const val SCHEME_MSN = "msn-enc://"

    private const val FORMAT_VERSION = 0x01
    const val IV_BYTES = 12
    const val TAG_BYTES = 16
    const val SALT_BYTES = 16
    const val PBKDF2_ITERATIONS = 600_000
    const val KEY_BITS = 256

    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = TAG_BYTES * 8
    private const val KDF = "PBKDF2WithHmacSHA256"

    /**
     * False when this APK was built without the key. A build in that state can
     * still import plain `slipnet://` links; it refuses encrypted ones with a
     * message instead of failing to decrypt them silently.
     */
    fun keyPresent(): Boolean = BuildConfig.SLIPNET_KEY_PRESENT

    /** The 32 AES bytes, rebuilt from the obfuscated build fields. */
    fun configKey(): ByteArray? {
        if (!keyPresent()) return null
        val seg = hexBytes(BuildConfig.SLIPNET_KEY_SEG) ?: return null
        val mask = hexBytes(BuildConfig.SLIPNET_KEY_MASK) ?: return null
        if (seg.size != 32 || mask.size != 32) return null
        return ByteArray(32) { i -> (seg[i].toInt() xor mask[i].toInt()).toByte() }
    }

    /** A keyless build can still read plaintext links, and says so clearly. */
    const val NO_KEY_MESSAGE = "This build has no SlipNet config key, so encrypted profiles cannot be opened"

    /**
     * 3.4.51: the MSN key — a DIFFERENT 32 bytes from the SlipNet one, from its
     * own secret (`MSN_CONFIG_KEY`), obfuscated the same way at build time.
     *
     * Honest about what this is: the key ships in every MSN install and can be
     * extracted from the APK, exactly as we extracted SlipNet's. The lock is a
     * distribution control — it keeps a profile out of view and out of naive
     * re-sharing — not a secrecy guarantee against a determined reverse
     * engineer. Do not describe it as unbreakable anywhere in the UI.
     */
    fun msnKey(): ByteArray? {
        if (!BuildConfig.MSN_KEY_PRESENT) return null
        val seg = hexBytes(BuildConfig.MSN_KEY_SEG) ?: return null
        val mask = hexBytes(BuildConfig.MSN_KEY_MASK) ?: return null
        if (seg.size != 32 || mask.size != 32) return null
        return ByteArray(32) { i -> (seg[i].toInt() xor mask[i].toInt()).toByte() }
    }

    const val MSN_NO_KEY_MESSAGE = "This build has no MSN config key, so encrypted profiles cannot be opened"

    // ---- single profile ----

    /** `slipnet-enc://<b64>` → the pipe record, or null for any failure. */
    fun openSingle(link: String): String? {
        val payload = payloadOf(link, SCHEME_ENC) ?: return null
        val blob = decodeBase64(payload) ?: return null
        val plain = decryptSingle(blob) ?: return null
        return String(plain, Charsets.UTF_8)
    }

    /** A pipe record → the `slipnet-enc://` link SlipNet itself emits. */
    fun makeSingleLink(record: String): String? {
        val blob = encryptSingle(record.toByteArray(Charsets.UTF_8)) ?: return null
        return SCHEME_ENC + android.util.Base64.encodeToString(blob, android.util.Base64.NO_WRAP)
    }

    fun decryptSingle(blob: ByteArray): ByteArray? = decryptFrame(blob, configKey())

    /**
     * 3.4.51: the ONE AES-GCM frame, under whichever 32-byte key the caller
     * holds. `slipnet-enc://` passes the SlipNet key, `msn-enc://` the MSN key;
     * there is deliberately no second cipher implementation anywhere.
     */
    fun decryptFrame(blob: ByteArray, key: ByteArray?): ByteArray? {
        if (key == null || key.size != 32) return null
        if (blob.isEmpty() || blob[0] != FORMAT_VERSION.toByte()) return null
        if (blob.size < 1 + IV_BYTES + TAG_BYTES) return null
        val iv = blob.copyOfRange(1, 1 + IV_BYTES)
        val sealed = blob.copyOfRange(1 + IV_BYTES, blob.size)
        if (iv.size != IV_BYTES) return null
        if (sealed.size < TAG_BYTES) return null
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
            cipher.doFinal(sealed)
        } catch (_: AEADBadTagException) {
            // Wrong key or tampered data. Deliberately not logged with content.
            null
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: Exception) {
            null
        }
    }

    fun encryptSingle(plain: ByteArray): ByteArray? = encryptFrame(plain, configKey())

    fun encryptFrame(plain: ByteArray, key: ByteArray?): ByteArray? {
        if (key == null || key.size != 32) return null
        return try {
            val iv = ByteArray(IV_BYTES).also { SecureRandom().nextBytes(it) }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, iv))
            val sealed = cipher.doFinal(plain)
            val out = ByteArray(1 + IV_BYTES + sealed.size)
            out[0] = FORMAT_VERSION.toByte()
            System.arraycopy(iv, 0, out, 1, IV_BYTES)
            System.arraycopy(sealed, 0, out, 1 + IV_BYTES, sealed.size)
            out
        } catch (_: Exception) {
            null
        }
    }

    // ---- MSN envelope (Storm / MasterDNS / Cotten) ----

    /** `msn-enc://<b64>` → the sealed plaintext, or null for any failure. */
    fun openMsn(link: String): String? {
        val payload = payloadOf(link, SCHEME_MSN) ?: return null
        val blob = decodeBase64(payload) ?: return null
        val plain = decryptFrame(blob, msnKey()) ?: return null
        return String(plain, Charsets.UTF_8)
    }

    /** Plaintext → the `msn-enc://` link this app emits. */
    fun makeMsnLink(text: String): String? {
        val blob = encryptFrame(text.toByteArray(Charsets.UTF_8), msnKey()) ?: return null
        return SCHEME_MSN + android.util.Base64.encodeToString(blob, android.util.Base64.NO_WRAP)
    }

    // ---- password bundle ----

    /** What a bundle attempt produced: text, a wrong password, or bad data. */
    sealed class BundleResult {
        data class Text(val value: String) : BundleResult()
        /** The frame was well formed; the password was not the one used. */
        data object WrongPassword : BundleResult()
        /** Not a bundle at all: bad version, truncated, unknown alphabet. */
        data object Malformed : BundleResult()
    }

    fun openBundle(link: String, password: String): BundleResult {
        val payload = payloadOf(link, SCHEME_BUNDLE) ?: return BundleResult.Malformed
        val blob = decodeBase64(payload) ?: return BundleResult.Malformed
        return decryptBundle(blob, password)
    }

    fun decryptBundle(blob: ByteArray, password: String): BundleResult {
        if (blob.isEmpty() || blob[0] != FORMAT_VERSION.toByte()) return BundleResult.Malformed
        if (blob.size < 1 + SALT_BYTES + IV_BYTES + TAG_BYTES) return BundleResult.Malformed
        val salt = blob.copyOfRange(1, 1 + SALT_BYTES)
        val iv = blob.copyOfRange(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES)
        val sealed = blob.copyOfRange(1 + SALT_BYTES + IV_BYTES, blob.size)
        if (salt.size != SALT_BYTES) return BundleResult.Malformed
        if (iv.size != IV_BYTES) return BundleResult.Malformed
        if (sealed.size < TAG_BYTES) return BundleResult.Malformed
        if (password.isEmpty()) return BundleResult.WrongPassword
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                deriveKey(password, salt),
                GCMParameterSpec(TAG_BITS, iv),
            )
            BundleResult.Text(String(cipher.doFinal(sealed), Charsets.UTF_8))
        } catch (_: AEADBadTagException) {
            BundleResult.WrongPassword
        } catch (_: GeneralSecurityException) {
            BundleResult.WrongPassword
        } catch (_: Exception) {
            BundleResult.Malformed
        }
    }

    fun encryptBundle(text: String, password: String): ByteArray? {
        if (password.isEmpty()) return null
        return try {
            val salt = ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }
            val iv = ByteArray(IV_BYTES).also { SecureRandom().nextBytes(it) }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, deriveKey(password, salt), GCMParameterSpec(TAG_BITS, iv))
            val sealed = cipher.doFinal(text.toByteArray(Charsets.UTF_8))
            val out = ByteArray(1 + SALT_BYTES + IV_BYTES + sealed.size)
            out[0] = FORMAT_VERSION.toByte()
            System.arraycopy(salt, 0, out, 1, SALT_BYTES)
            System.arraycopy(iv, 0, out, 1 + SALT_BYTES, IV_BYTES)
            System.arraycopy(sealed, 0, out, 1 + SALT_BYTES + IV_BYTES, sealed.size)
            out
        } catch (_: Exception) {
            null
        }
    }

    fun makeBundleLink(text: String, password: String): String? {
        val blob = encryptBundle(text, password) ?: return null
        return SCHEME_BUNDLE + android.util.Base64.encodeToString(blob, android.util.Base64.NO_WRAP)
    }

    private fun deriveKey(password: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_BITS)
        val factory = SecretKeyFactory.getInstance(KDF)
        val raw = factory.generateSecret(spec).encoded
        spec.clearPassword()
        return SecretKeySpec(raw, "AES")
    }

    // ---- link plumbing ----

    fun isSingle(text: String): Boolean = text.trim().startsWith(SCHEME_ENC, ignoreCase = true)

    fun isMsn(text: String): Boolean = text.trim().startsWith(SCHEME_MSN, ignoreCase = true)

    fun isBundle(text: String): Boolean = text.trim().startsWith(SCHEME_BUNDLE, ignoreCase = true)

    private fun payloadOf(link: String, scheme: String): String? {
        val text = link.trim()
        if (!text.startsWith(scheme, ignoreCase = true)) return null
        return text.substring(scheme.length).trim().takeIf { it.isNotEmpty() }
    }

    /** Standard alphabet first (what SlipNet writes), URL-safe second. */
    fun decodeBase64(payload: String): ByteArray? {
        val clean = payload.substringBefore('#').substringBefore('?').trim()
        if (clean.isEmpty()) return null
        val padded = clean.padEnd(clean.length + ((4 - clean.length % 4) % 4), '=')
        return try {
            android.util.Base64.decode(padded, android.util.Base64.NO_WRAP)
        } catch (_: Exception) {
            try {
                android.util.Base64.decode(padded, android.util.Base64.URL_SAFE)
            } catch (_: Exception) {
                null
            }
        }
    }

    /** Hex → bytes, null on an odd length or a non-hex character. */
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

    /** Salted SHA-256 exactly as SlipNet's LockPasswordUtil writes it. */
    fun hashPassword(password: String): String {
        val salt = ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(salt)
        val hash = digest.digest(password.toByteArray(Charsets.UTF_8))
        return salt.joinToString("") { "%02x".format(it) } + ":" +
            hash.joinToString("") { "%02x".format(it) }
    }
}
