package com.msnguard.vpn.proton

import java.security.MessageDigest
import java.util.Base64
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.cert.X509CertificateHolder

/**
 * Validation of the certificate chain returned by the certificate request,
 * before anything is saved. The issuer chain is not verified against any
 * trust root: only the leaf is checked, as the protocol's own rules require.
 */
internal object ProtonCertificate {

    const val MAX_CHAIN_BYTES = 49152
    const val MAX_CHAIN_CERTIFICATES = 8

    /** A cached certificate is reused without a request while it has more than this many seconds left. */
    const val REFRESH_LEAD = 180L

    private const val BEGIN = "-----BEGIN CERTIFICATE-----"
    private const val END = "-----END CERTIFICATE-----"

    private class Rejected(val reason: String) : Exception()

    private fun invalid(): Nothing = throw Rejected("invalid_proton_certificate")

    private fun bodyChar(c: Char): Boolean =
        (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '+' || c == '/' || c == '='

    /** Splits the PEM chain into certificates; each must be canonical and distinct. The first is the leaf. */
    private fun parseChain(chain: String): List<X509CertificateHolder> {
        if (chain.length > MAX_CHAIN_BYTES || chain.any { it.code > 127 }) invalid()
        val text = chain.replace("\r\n", "\n")
        if (text.contains('\r')) invalid()
        val lines = text.split("\n")
        val certificates = ArrayList<X509CertificateHolder>()
        val seen = HashSet<String>()
        var index = 0
        while (index < lines.size) {
            val line = lines[index]
            if (line.isEmpty()) {
                index++
                continue
            }
            if (line != BEGIN) invalid()
            if (certificates.size == MAX_CHAIN_CERTIFICATES) invalid()
            index++
            val body = StringBuilder()
            while (true) {
                if (index >= lines.size) invalid()
                val bodyLine = lines[index]
                index++
                if (bodyLine == END) break
                if (bodyLine.isEmpty() || !bodyLine.all { bodyChar(it) }) invalid()
                body.append(bodyLine)
            }
            val encoded = body.toString()
            val der = try {
                Base64.getDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) {
                invalid()
            }
            if (Base64.getEncoder().encodeToString(der) != encoded) invalid()
            if (!seen.add(encoded)) invalid()
            val holder = try {
                X509CertificateHolder(der)
            } catch (_: Exception) {
                invalid()
            }
            if (!holder.encoded.contentEquals(der)) invalid()
            certificates.add(holder)
        }
        if (certificates.isEmpty()) invalid()
        return certificates
    }

    private fun validateInternal(chain: String, localPublic: ByteArray, expiresAt: Long, refreshAt: Long, now: Long): Pair<Long, Long> {
        val leaf = parseChain(chain)[0]
        val spki = try {
            leaf.subjectPublicKeyInfo
        } catch (_: Exception) {
            invalid()
        }
        if (spki.algorithm.algorithm != EdECObjectIdentifiers.id_Ed25519) {
            throw Rejected("proton_certificate_key_mismatch")
        }
        val raw = spki.publicKeyData.bytes
        if (raw.size != 32 || !MessageDigest.isEqual(raw, localPublic)) {
            throw Rejected("proton_certificate_key_mismatch")
        }
        val notBefore = leaf.notBefore.time / 1000
        val notAfter = leaf.notAfter.time / 1000
        if (notBefore > now || notAfter <= now) {
            throw Rejected("proton_certificate_expired_or_not_yet_valid")
        }
        if (notAfter != expiresAt || refreshAt >= expiresAt) {
            throw Rejected("proton_certificate_time_mismatch")
        }
        if (notBefore > refreshAt) throw Rejected("proton_certificate_time_mismatch")
        if (refreshAt <= now) throw Rejected("proton_certificate_refresh_due")
        return expiresAt to refreshAt
    }

    /**
     * Validates the leaf and the response times exactly as the reference
     * certificate validator does: the leaf must be currently valid on the
     * device clock (`notBefore <= now < notAfter`), `ExpirationTime` must equal
     * the leaf's `notAfter`, `RefreshTime` must be before the expiration and
     * not before the leaf's `notBefore`. Every rejection is reported as the
     * single cryptographic failure reason, including a refresh time already
     * reached. Nothing is re-anchored: a certificate that expired is refused.
     */
    fun validate(chain: String, localPublic: ByteArray, expiresAt: Long, refreshAt: Long, now: Long): Pair<Long, Long> =
        try {
            validateInternal(chain, localPublic, expiresAt, refreshAt, now)
        } catch (_: Rejected) {
            throw ProtonFailure(ProtonCrypto.FAILURE_REASON)
        }

    /**
     * Validation of a cached certificate before reuse: the same rules as
     * [validate], except that a certificate still inside its validity window
     * whose refresh time has passed is accepted (renewal happens after
     * admission rather than blocking connect). Any other rejection is still the
     * cryptographic failure reason.
     */
    fun validateCached(chain: String, localPublic: ByteArray, expiresAt: Long, refreshAt: Long, now: Long): Pair<Long, Long> =
        try {
            validateInternal(chain, localPublic, expiresAt, refreshAt, now)
        } catch (rejected: Rejected) {
            if (rejected.reason != "proton_certificate_refresh_due") {
                throw ProtonFailure(ProtonCrypto.FAILURE_REASON)
            }
            expiresAt to refreshAt
        }

}
