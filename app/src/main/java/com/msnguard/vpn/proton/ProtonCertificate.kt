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

    private fun invalid(): Nothing = throw ProtonFailure("invalid_certificate")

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

    /**
     * Throws [ProtonFailure] with the reason of the first rule the chain breaks.
     * Rules run in order: format, leaf key, validity window, then the response times.
     */
    fun validate(chain: String, localPublic: ByteArray, expiresAt: Long, refreshAt: Long, now: Long) {
        val leaf = parseChain(chain)[0]
        val spki = leaf.subjectPublicKeyInfo
        if (spki.algorithm.algorithm != EdECObjectIdentifiers.id_Ed25519) invalid()
        val raw = spki.publicKeyData.bytes
        if (raw.size != 32 || !MessageDigest.isEqual(raw, localPublic)) invalid()
        val notBefore = leaf.notBefore.time / 1000
        val notAfter = leaf.notAfter.time / 1000
        if (notBefore > now || notAfter <= now) throw ProtonFailure("certificate_expired")
        if (notAfter != expiresAt) throw ProtonFailure("certificate_time")
        if (refreshAt >= expiresAt) throw ProtonFailure("certificate_time")
        if (notBefore > refreshAt) throw ProtonFailure("certificate_time")
        if (refreshAt <= now) throw ProtonFailure("certificate_refresh_due")
    }
}
