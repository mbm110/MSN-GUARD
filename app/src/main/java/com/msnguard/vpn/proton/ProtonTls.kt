package com.msnguard.vpn.proton

import java.io.ByteArrayInputStream
import java.net.Socket
import java.security.KeyFactory
import java.security.NoSuchAlgorithmException
import java.security.PrivateKey
import java.security.KeyStore
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * Client mTLS wrapper for the local agent: the saved session certificate and
 * the account's Ed25519 key are presented to the agent, and the server is
 * verified against the issuer chain returned with that saved certificate,
 * with hostname verification against [tlsName].
 *
 * The agent certificate is issued by the account's own service CA, not by a
 * public root in the platform store, so the platform trust store can never
 * build the path. The issuer certificates are the same ones the certificate
 * response returned beside the leaf; the leaf itself is the client identity.
 */
object ProtonTls {
    fun wrap(raw: Socket, record: ProtonRecord, tlsName: String): Socket {
        val certificates = parseChain(record.certificateChain)
        val seed = try {
            Base64.getDecoder().decode(record.ed25519Seed)
        } catch (_: IllegalArgumentException) {
            throw ProtonFailure("invalid_saved_key")
        }
        if (seed.size != 32) throw ProtonFailure("invalid_saved_key")
        val privateKey = privateKey(seed)
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
        keyStore.setKeyEntry("proton-agent", privateKey, CharArray(0), certificates)
        val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(keyStore, CharArray(0)) }
        val trustManagers = trustManagers(certificates)
        val context = SSLContext.getInstance("TLS").apply {
            init(managers.keyManagers, trustManagers, null)
        }
        val socket = context.socketFactory.createSocket(raw, tlsName, raw.port, true) as SSLSocket
        val parameters = socket.sslParameters
        parameters.endpointIdentificationAlgorithm = "HTTPS"
        socket.sslParameters = parameters
        socket.startHandshake()
        return socket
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

    /**
     * Trust anchors for the server path: every certificate after the leaf in
     * the saved chain. A single-certificate chain has no separate issuer
     * certificate, so that certificate is its own anchor.
     */
    private fun trustManagers(certificates: Array<Certificate>): Array<javax.net.ssl.TrustManager> {
        val issuers = if (certificates.size > 1) certificates.drop(1) else certificates.toList()
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            issuers.forEachIndexed { index, certificate ->
                setCertificateEntry("proton-agent-anchor-$index", certificate)
            }
        }
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(trustStore) }
            .trustManagers
    }

    private fun parseChain(chain: String): Array<Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        val out = ArrayList<Certificate>()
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
            out.add(factory.generateCertificate(ByteArrayInputStream(der)))
            at = chain.indexOf(begin, stop + end.length)
        }
        if (out.isEmpty()) throw ProtonFailure("invalid_certificate")
        return out.toTypedArray()
    }
}
