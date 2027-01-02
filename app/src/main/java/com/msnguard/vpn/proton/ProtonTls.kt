package com.msnguard.vpn.proton

import java.io.ByteArrayInputStream
import java.net.Socket
import java.security.KeyFactory
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * Client mTLS wrapper for the local agent: the saved session certificate and
 * the account's Ed25519 key are presented to the agent, and the server is
 * verified against the fixed ProtonVPN CA roots in [ProtonAgentRoots] with
 * hostname verification against [tlsName].
 *
 * The response from the account certificate endpoint is the client identity,
 * not the server trust source: its issuer chain never anchors the agent's
 * server certificate. The agent certificate chains to the ProtonVPN Root CA
 * and ProtonVPN Intermediate CA 1, so those two certificates are the trust
 * anchors, exactly as the agent protocol defines them.
 */
object ProtonTls {
    fun wrap(raw: Socket, record: ProtonRecord, tlsName: String): Socket =
        wrap(raw, record, tlsName, ProtonAgentRoots.PEM, {})

    fun wrap(raw: Socket, record: ProtonRecord, tlsName: String, log: (String) -> Unit): Socket =
        wrap(raw, record, tlsName, ProtonAgentRoots.PEM, log)

    internal fun wrap(raw: Socket, record: ProtonRecord, tlsName: String, anchorPem: String): Socket =
        wrap(raw, record, tlsName, anchorPem, {})

    internal fun wrap(
        raw: Socket,
        record: ProtonRecord,
        tlsName: String,
        anchorPem: String,
        log: (String) -> Unit,
    ): Socket {
        val certificates = parseChain(record.certificateChain).toList()
        val seed = try {
            Base64.getDecoder().decode(record.tunnelSeed ?: record.ed25519Seed)
        } catch (_: IllegalArgumentException) {
            throw ProtonFailure("invalid_saved_key")
        }
        if (seed.size != 32) throw ProtonFailure("invalid_saved_key")
        val anchors = trustAnchors(anchorPem)
        return ProtonTls13.connect(raw, certificates, seed, tlsName, anchors, log)
    }

    /** PKCS#8 for the Ed25519 seed: RFC 8410 wraps the 32-byte seed in one OCTET STRING. */
    internal fun privateKey(seed: ByteArray): PrivateKey {
        val info = PrivateKeyInfo(
            AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
            DEROctetString(seed),
        )
        val spec = PKCS8EncodedKeySpec(info.encoded)
        return try {
            KeyFactory.getInstance("Ed25519").generatePrivate(spec)
        } catch (_: NoSuchAlgorithmException) {
            // Platform Ed25519 JCA starts at API 33; the app bundles BC for older devices.
            KeyFactory.getInstance("Ed25519", BouncyCastleProvider()).generatePrivate(spec)
        }
    }

    /** Trust anchors for the server path: only the certificates in [anchorPem]. */
    internal fun trustAnchors(anchorPem: String): List<X509Certificate> = parseChain(anchorPem).toList()

    private fun parseChain(chain: String): Array<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        val out = ArrayList<X509Certificate>()
        val begin = "-----BEGIN CERTIFICATE-----"
        val end = "-----END CERTIFICATE-----"
        var at = chain.indexOf(begin)
        while (at >= 0) {
            val stop = chain.indexOf(end, at)
            if (stop < 0) throw ProtonFailure("invalid_certificate")
            val body = chain.substring(at + begin.length, stop).filterNot { it.isWhitespace() }
            val der = try {
                Base64.getDecoder().decode(body)
            } catch (_: IllegalArgumentException) {
                throw ProtonFailure("invalid_certificate")
            }
            out.add(factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate)
            at = chain.indexOf(begin, stop + end.length)
        }
        if (out.isEmpty()) throw ProtonFailure("invalid_certificate")
        return out.toTypedArray()
    }
}
