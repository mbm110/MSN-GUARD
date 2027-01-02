package com.msnguard.vpn.proton

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA1Digest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.RSABlindedEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.PSSSigner
import org.bouncycastle.crypto.signers.RSADigestSigner
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal

/**
 * Minimal TLS 1.3 client for the local agent.
 *
 * The agent requires mTLS with the account's Ed25519 session certificate.
 * Android's platform TLS stack (and the bundled TLS provider) only map RSA and
 * EC client keys into TLS, so the Ed25519 certificate is never presented and
 * the agent answers with alert `certificate_required` after its Finished.
 * This client performs TLS 1.3 (AES-128-GCM-SHA256, X25519) directly on the
 * carrier socket, presents the saved Ed25519 client chain, signs the client
 * CertificateVerify with the account seed, verifies the server chain against
 * the fixed ProtonVPN anchors with hostname verification, and verifies the
 * server CertificateVerify (Ed25519, RSA-PSS, ECDSA) and Finished.
 */
class ProtonTlsAlertException(val alert: String, message: String) : IOException(message)

internal object ProtonTls13 {
    private const val CONTENT_CCS = 0x14
    private const val CONTENT_ALERT = 0x15
    private const val CONTENT_HANDSHAKE = 0x16
    private const val CONTENT_APPLICATION_DATA = 0x17

    private const val HANDSHAKE_CLIENT_HELLO = 1
    private const val HANDSHAKE_SERVER_HELLO = 2
    private const val HANDSHAKE_NEW_SESSION_TICKET = 4
    private const val HANDSHAKE_ENCRYPTED_EXTENSIONS = 8
    private const val HANDSHAKE_CERTIFICATE = 11
    private const val HANDSHAKE_CERTIFICATE_REQUEST = 13
    private const val HANDSHAKE_CERTIFICATE_VERIFY = 15
    private const val HANDSHAKE_FINISHED = 20
    private const val HANDSHAKE_KEY_UPDATE = 24

    private const val SUITE_AES_128_GCM_SHA256 = 0x1301
    private const val GROUP_X25519 = 0x001d
    private const val SCHEME_ED25519 = 0x0807
    private const val SCHEME_RSA_PSS_RSAE_SHA256 = 0x0804
    private const val SCHEME_RSA_PSS_RSAE_SHA384 = 0x0805
    private const val SCHEME_RSA_PSS_RSAE_SHA512 = 0x0806
    private const val SCHEME_RSA_PSS_PSS_SHA256 = 0x0809
    private const val SCHEME_RSA_PSS_PSS_SHA384 = 0x080a
    private const val SCHEME_RSA_PSS_PSS_SHA512 = 0x080b
    private const val SCHEME_ECDSA_SHA256 = 0x0403
    private const val SCHEME_ECDSA_SHA384 = 0x0503
    private const val SCHEME_ECDSA_SHA512 = 0x0603

    private const val MAX_RECORD = 16384 + 256
    private const val MAX_HANDSHAKE_MESSAGE = 1 shl 20

    private val SECURE_RANDOM = SecureRandom()

    fun connect(
        raw: Socket,
        clientChain: List<X509Certificate>,
        seed: ByteArray,
        tlsName: String,
        anchors: List<X509Certificate>,
        log: (String) -> Unit,
    ): Socket {
        if (clientChain.isEmpty()) throw ProtonFailure("invalid_certificate")
        if (seed.size != 32) throw ProtonFailure("invalid_saved_key")
        val expectedPublic = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
        val leafSpki = SubjectPublicKeyInfo.getInstance(clientChain[0].publicKey.encoded)
        if (!leafSpki.publicKeyData.bytes.contentEquals(expectedPublic)) {
            throw ProtonFailure("invalid_saved_key")
        }
        val engine = Engine(raw, clientChain, seed, tlsName, anchors, log)
        engine.handshake()
        return ProtonTls13Socket(raw, engine)
    }

    private class HandshakeMessage(
        val type: Int,
        val body: ByteArray,
        val raw: ByteArray,
    )

    private class Record(val type: Int, val content: ByteArray)

    private class KeyState(secret: ByteArray) {
        private var secret = secret.copyOf()
        private var key = hkdfExpandLabel(this.secret, "key", ByteArray(0), 16)
        private var iv = hkdfExpandLabel(this.secret, "iv", ByteArray(0), 12)
        private var sequence = 0L

        fun key(): ByteArray = key
        fun iv(): ByteArray = iv

        fun nonce(): ByteArray {
            val nonce = iv.copyOf()
            for (index in 0 until 8) {
                val shift = (7 - index) * 8
                nonce[4 + index] = (nonce[4 + index].toInt() xor
                    ((sequence ushr shift) and 0xffL).toInt()).toByte()
            }
            return nonce
        }

        fun advance() {
            if (sequence == Long.MAX_VALUE) throw IOException("tls record sequence exhausted")
            sequence += 1
        }

        fun update() {
            secret = hkdfExpandLabel(secret, "traffic upd", ByteArray(0), 32)
            key = hkdfExpandLabel(secret, "key", ByteArray(0), 16)
            iv = hkdfExpandLabel(secret, "iv", ByteArray(0), 12)
            sequence = 0L
        }
    }

    private class Engine(
        raw: Socket,
        private val clientChain: List<X509Certificate>,
        private val seed: ByteArray,
        private val tlsName: String,
        private val anchors: List<X509Certificate>,
        private val log: (String) -> Unit,
    ) {
        private val rawInput: InputStream = raw.getInputStream()
        private val rawOutput: OutputStream = raw.getOutputStream()
        private val transcript = ByteArrayOutputStream()
        private var handshakeBuffer = ByteArray(0)
        private var handshakePos = 0

        private var readCipher: KeyState? = null
        private var writeCipher: KeyState? = null
        private var clientHandshakeSecret = ByteArray(0)
        private var serverHandshakeSecret = ByteArray(0)
        private var clientApplicationSecret = ByteArray(0)
        private var serverApplicationSecret = ByteArray(0)

        private var appBuffer = ByteArray(0)
        private var appPos = 0
        private var eof = false
        private var closed = false
        private var closedNotifySent = false
        private val readLock = Any()
        private val writeLock = Any()

        private val clientRandom = ByteArray(32).also { SECURE_RANDOM.nextBytes(it) }
        private val sessionId = ByteArray(32).also { SECURE_RANDOM.nextBytes(it) }
        private val ephemeral = X25519PrivateKeyParameters(SECURE_RANDOM)

        fun handshake() {
            val hello = buildClientHello()
            writePlainRecord(CONTENT_HANDSHAKE, hello)
            rawOutput.flush()
            transcript.write(hello)
            log("Proton: agent tls clienthello sent")

            val serverHelloMessage = nextHandshakeMessage()
            if (serverHelloMessage.type != HANDSHAKE_SERVER_HELLO) {
                throw IOException("tls expected server hello")
            }
            val peerPublic = parseServerHello(serverHelloMessage.body)
            transcript.write(serverHelloMessage.raw)
            log("Proton: agent tls serverhello tls13")

            val sharedSecret = x25519SharedSecret(peerPublic)
            deriveHandshakeSecrets(sharedSecret)
            readCipher = KeyState(serverHandshakeSecret)
            writeCipher = KeyState(clientHandshakeSecret)

            var requested = false
            var requestContext = ByteArray(0)
            var serverLeaf: X509Certificate? = null
            var serverVerifyScheme = -1
            var serverVerifySignature: ByteArray? = null

            var serverFinished = false
            while (!serverFinished) {
                val message = nextHandshakeMessage()
                when (message.type) {
                    HANDSHAKE_ENCRYPTED_EXTENSIONS -> {
                        parseEncryptedExtensions(message.body)
                        transcript.write(message.raw)
                    }
                    HANDSHAKE_CERTIFICATE_REQUEST -> {
                        if (requested) throw IOException("tls duplicate certificate request")
                        requestContext = parseCertificateRequest(message.body)
                        requested = true
                        transcript.write(message.raw)
                    }
                    HANDSHAKE_CERTIFICATE -> {
                        if (serverLeaf != null) throw IOException("tls duplicate server certificate")
                        val chain = parseCertificateMessage(message.body)
                        val leaf = chain.firstOrNull() ?: throw IOException("tls empty server certificate")
                        verifyServerChain(chain)
                        verifyHostname(leaf, tlsName)
                        serverLeaf = leaf
                        transcript.write(message.raw)
                        log("Proton: agent tls server certificate verified")
                    }
                    HANDSHAKE_CERTIFICATE_VERIFY -> {
                        val leaf = serverLeaf ?: throw IOException("tls certificate verify before certificate")
                        val (scheme, signature) = parseCertificateVerify(message.body)
                        verifyCertificateVerify(leaf, scheme, signature, false)
                        serverVerifyScheme = scheme
                        serverVerifySignature = signature
                        transcript.write(message.raw)
                        log("Proton: agent tls server verify ok")
                    }
                    HANDSHAKE_FINISHED -> {
                        if (serverLeaf == null || serverVerifyScheme < 0 || serverVerifySignature == null) {
                            throw IOException("tls server finished before certificate verify")
                        }
                        val verifyData = parseFinished(message.body)
                        val expected = finishedVerifyData(serverHandshakeSecret, hashTranscript())
                        if (!MessageDigest.isEqual(verifyData, expected)) {
                            throw IOException("tls server finished invalid")
                        }
                        transcript.write(message.raw)
                        serverFinished = true
                    }
                    else -> throw IOException("tls unexpected handshake message ${message.type}")
                }
            }
            log("Proton: agent tls server finished")

            deriveApplicationSecrets()
            readCipher = KeyState(serverApplicationSecret)

            // Compatibility CCS before the encrypted client flight.
            writePlainRecord(CONTENT_CCS, byteArrayOf(0x01))
            rawOutput.flush()

            if (requested) {
                val clientCertificate = buildClientCertificate(requestContext)
                writeEncrypted(CONTENT_HANDSHAKE, clientCertificate)
                transcript.write(clientCertificate)
                log("Proton: agent tls client certificate sent")

                val clientVerify = buildClientCertificateVerify(hashTranscript())
                writeEncrypted(CONTENT_HANDSHAKE, clientVerify)
                transcript.write(clientVerify)
                log("Proton: agent tls client verify sent")
            }

            val finishedKey = hkdfExpandLabel(clientHandshakeSecret, "finished", ByteArray(0), 32)
            val verifyData = hmacSha256(finishedKey, hashTranscript())
            val clientFinished = handshakeMessage(HANDSHAKE_FINISHED, verifyData)
            writeEncrypted(CONTENT_HANDSHAKE, clientFinished)
            transcript.write(clientFinished)
            rawOutput.flush()
            log("Proton: agent tls client finished")

            writeCipher = KeyState(clientApplicationSecret)
            log("Proton: agent tls handshake ok tls13 aes128gcm")
        }

        private fun buildClientHello(): ByteArray {
            val body = ByteArrayOutputStream()
            body.write(0x03); body.write(0x03)
            body.write(clientRandom)
            body.write(sessionId.size)
            body.write(sessionId)
            body.write(0x00); body.write(0x02)
            body.write((SUITE_AES_128_GCM_SHA256 ushr 8) and 0xff); body.write(SUITE_AES_128_GCM_SHA256 and 0xff)
            body.write(0x01); body.write(0x00)

            val extensions = ByteArrayOutputStream()
            if (!isIpLiteral(tlsName)) {
                val host = tlsName.toByteArray(Charsets.US_ASCII)
                val name = ByteArrayOutputStream()
                name.write(0x00); name.write((host.size ushr 8) and 0xff); name.write(host.size and 0xff)
                name.write(host)
                writeExtension(extensions, 0x0000, lengthPrefixed(2, name.toByteArray()))
            }
            writeExtension(extensions, 0x000a, bytes(0x00, 0x02, 0x00, GROUP_X25519))
            val schemes = intArrayOf(
                SCHEME_ED25519,
                SCHEME_RSA_PSS_RSAE_SHA256,
                SCHEME_RSA_PSS_RSAE_SHA384,
                SCHEME_RSA_PSS_RSAE_SHA512,
                SCHEME_RSA_PSS_PSS_SHA256,
                SCHEME_RSA_PSS_PSS_SHA384,
                SCHEME_RSA_PSS_PSS_SHA512,
                SCHEME_ECDSA_SHA256,
                SCHEME_ECDSA_SHA384,
                SCHEME_ECDSA_SHA512,
            )
            val schemeBytes = ByteArrayOutputStream()
            schemes.forEach { scheme ->
                schemeBytes.write((scheme ushr 8) and 0xff)
                schemeBytes.write(scheme and 0xff)
            }
            writeExtension(extensions, 0x000d, lengthPrefixed(2, schemeBytes.toByteArray()))
            writeExtension(extensions, 0x002b, bytes(0x02, 0x03, 0x04))
            val publicKey = ephemeral.generatePublicKey().encoded
            val keyShare = ByteArrayOutputStream()
            keyShare.write(0x00); keyShare.write(GROUP_X25519)
            keyShare.write(0x00); keyShare.write(publicKey.size)
            keyShare.write(publicKey)
            writeExtension(extensions, 0x0033, lengthPrefixed(2, keyShare.toByteArray()))

            val extensionBytes = extensions.toByteArray()
            body.write((extensionBytes.size ushr 8) and 0xff)
            body.write(extensionBytes.size and 0xff)
            body.write(extensionBytes)
            return handshakeMessage(HANDSHAKE_CLIENT_HELLO, body.toByteArray())
        }

        private fun parseServerHello(body: ByteArray): ByteArray {
            var at = 0
            need(body, at, 2 + 32)
            // HelloRetryRequest has a fixed magic random; we only offer one key share.
            val random = body.copyOfRange(at + 2, at + 2 + 32)
            if (MessageDigest.isEqual(hrrRandom(), random)) {
                throw IOException("tls hello retry unsupported")
            }
            at += 2 + 32
            need(body, at, 1)
            val sessionLength = body[at].toInt() and 0xff
            at += 1
            need(body, at, sessionLength + 3)
            at += sessionLength
            val suite = ((body[at].toInt() and 0xff) shl 8) or (body[at + 1].toInt() and 0xff)
            at += 2
            if (suite != SUITE_AES_128_GCM_SHA256) throw IOException("tls cipher suite unsupported")
            if ((body[at].toInt() and 0xff) != 0) throw IOException("tls compression unsupported")
            at += 1
            need(body, at, 2)
            val extLength = u16(body, at)
            at += 2
            need(body, at, extLength)
            val end = at + extLength
            var version = -1
            var peerKey: ByteArray? = null
            while (at < end) {
                need(body, at, 4)
                val type = u16(body, at)
                val length = u16(body, at + 2)
                at += 4
                need(body, at, length)
                when (type) {
                    0x002b -> {
                        if (length != 2) throw IOException("tls supported versions malformed")
                        version = u16(body, at)
                    }
                    0x0033 -> {
                        if (length < 4) throw IOException("tls key share malformed")
                        val group = u16(body, at)
                        val keyLength = u16(body, at + 2)
                        if (group != GROUP_X25519 || keyLength != 32 || length != 4 + keyLength) {
                            throw IOException("tls key share unsupported")
                        }
                        peerKey = body.copyOfRange(at + 4, at + 4 + keyLength)
                    }
                }
                at += length
            }
            if (at != end) throw IOException("tls server hello malformed")
            if (version != 0x0304) throw IOException("tls server does not support TLS 1.3")
            return peerKey ?: throw IOException("tls server key share missing")
        }

        private fun parseEncryptedExtensions(body: ByteArray) {
            if (body.size < 2) throw IOException("tls encrypted extensions malformed")
            val length = u16(body, 0)
            if (length != body.size - 2) throw IOException("tls encrypted extensions malformed")
            var at = 2
            val end = 2 + length
            while (at < end) {
                if (at + 4 > end) throw IOException("tls extension malformed")
                val type = u16(body, at)
                val extLength = u16(body, at + 2)
                at += 4
                if (at + extLength > end) throw IOException("tls extension malformed")
                when (type) {
                    0x0000 -> if (extLength != 0) throw IOException("tls server name extension malformed")
                    // Servers may advertise their supported groups in EncryptedExtensions.
                    0x000a -> if (extLength < 2 || u16(body, at) != extLength - 2) {
                        throw IOException("tls supported groups malformed")
                    }
                    else -> throw IOException("tls unexpected extension $type")
                }
                at += extLength
            }
        }

        private fun parseCertificateRequest(body: ByteArray): ByteArray {
            var at = 0
            need(body, at, 1)
            val contextLength = body[at].toInt() and 0xff
            at += 1
            need(body, at, contextLength)
            val context = body.copyOfRange(at, at + contextLength)
            at += contextLength
            need(body, at, 2)
            val extLength = u16(body, at)
            at += 2
            need(body, at, extLength)
            val end = at + extLength
            var ed25519 = false
            while (at < end) {
                need(body, at, 4)
                val type = u16(body, at)
                val length = u16(body, at + 2)
                at += 4
                need(body, at, length)
                if (type == 0x000d) {
                    if (length < 2) throw IOException("tls signature algorithms malformed")
                    val listLength = u16(body, at)
                    if (listLength != length - 2 || listLength % 2 != 0) {
                        throw IOException("tls signature algorithms malformed")
                    }
                    var schemeAt = at + 2
                    while (schemeAt < at + length) {
                        if (u16(body, schemeAt) == SCHEME_ED25519) ed25519 = true
                        schemeAt += 2
                    }
                }
                at += length
            }
            if (at != end) throw IOException("tls certificate request malformed")
            if (!ed25519) throw IOException("tls server does not accept ed25519 client signatures")
            return context
        }

        private fun parseCertificateMessage(body: ByteArray): List<X509Certificate> {
            var at = 0
            need(body, at, 1)
            val contextLength = body[at].toInt() and 0xff
            at += 1
            need(body, at, contextLength)
            at += contextLength
            need(body, at, 3)
            val listLength = u24(body, at)
            at += 3
            need(body, at, listLength)
            val end = at + listLength
            val factory = CertificateFactory.getInstance("X.509")
            val chain = ArrayList<X509Certificate>()
            while (at < end) {
                need(body, at, 3)
                val certLength = u24(body, at)
                at += 3
                if (certLength == 0) throw IOException("tls empty certificate entry")
                need(body, at, certLength + 2)
                val der = body.copyOfRange(at, at + certLength)
                at += certLength
                val extLength = u16(body, at)
                at += 2
                need(body, at, extLength)
                at += extLength
                val cert = factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
                chain.add(cert)
            }
            if (at != end || chain.isEmpty()) throw IOException("tls certificate message malformed")
            return chain
        }

        private fun parseCertificateVerify(body: ByteArray): Pair<Int, ByteArray> {
            if (body.size < 4) throw IOException("tls certificate verify malformed")
            val scheme = u16(body, 0)
            val length = u16(body, 2)
            if (length != body.size - 4) throw IOException("tls certificate verify malformed")
            return scheme to body.copyOfRange(4, body.size)
        }

        private fun parseFinished(body: ByteArray): ByteArray {
            if (body.size != 32) throw IOException("tls finished malformed")
            return body
        }

        private fun verifyServerChain(chain: List<X509Certificate>) {
            val now = System.currentTimeMillis()
            val leaf = chain.first()
            checkValid(leaf, now)
            if (leaf.basicConstraints != -1) throw IOException("tls server certificate is a CA")
            val usage = leaf.keyUsage
            if (usage != null && (usage.isEmpty() || !usage[0])) {
                throw IOException("tls server certificate key usage invalid")
            }
            val eku = try { leaf.extendedKeyUsage } catch (_: Exception) { null }
            if (eku != null && "1.3.6.1.5.5.7.3.1" !in eku) {
                throw IOException("tls server certificate extended key usage invalid")
            }
            val presented = chain.drop(1)
            log("Proton: agent tls server chain presented=${chain.size} anchors=${anchors.size}")
            val result = buildPath(leaf, presented, now, 0, emptyList())
            if (!result.anchored) {
                log("Proton: agent tls server chain failed - ${result.reason}")
                throw IOException("tls server chain not anchored: ${result.reason}")
            }
        }

        private class PathResult(val anchored: Boolean, val reason: String = "")

        /**
         * Builds every path from [current] through the presented intermediates and
         * the bundled anchors, like the reference verifier. A candidate must carry
         * the issuer name (canonical DN comparison) and verify the current
         * certificate's signature; the path is anchored only at a bundled anchor.
         * All candidates are tried so a cross-signed or reordered chain still finds
         * its anchor.
         */
        private fun buildPath(
            current: X509Certificate,
            presented: List<X509Certificate>,
            now: Long,
            depth: Int,
            path: List<X509Certificate>,
        ): PathResult {
            if (depth >= 10) return PathResult(false, "chain too long")
            var nameMatch = false
            var signatureFailure = false
            var invalidReason = ""
            for (candidate in presented + anchors) {
                if (candidate.encoded.contentEquals(current.encoded)) continue
                if (path.any { it.encoded.contentEquals(candidate.encoded) }) continue
                if (!sameName(current.issuerX500Principal, candidate.subjectX500Principal)) continue
                nameMatch = true
                if (!verifyCertificateSignature(current, candidate.publicKey)) {
                    signatureFailure = true
                    continue
                }
                if (!isValidAt(candidate, now)) {
                    invalidReason = "issuer certificate expired"
                    continue
                }
                if (anchors.any { it.encoded.contentEquals(candidate.encoded) }) {
                    return PathResult(true)
                }
                if (candidate.basicConstraints < 0) {
                    invalidReason = "issuer is not a CA"
                    continue
                }
                val caUsage = candidate.keyUsage
                if (caUsage != null && (caUsage.size <= 5 || !caUsage[5])) {
                    invalidReason = "issuer key usage invalid"
                    continue
                }
                val next = buildPath(candidate, presented, now, depth + 1, path + candidate)
                if (next.anchored) return next
                if (next.reason.isNotEmpty()) invalidReason = next.reason
            }
            val reason = when {
                !nameMatch -> "no issuer name match"
                invalidReason.isNotEmpty() -> invalidReason
                signatureFailure -> "issuer signature invalid"
                else -> "no issuer"
            }
            return PathResult(false, reason)
        }

        private fun sameName(a: X500Principal, b: X500Principal): Boolean =
            try {
                X500Name.getInstance(a.encoded) == X500Name.getInstance(b.encoded)
            } catch (_: Exception) {
                a == b
            }

        /**
         * Verifies a certificate signature with the BouncyCastle lightweight API
         * instead of the platform X509Certificate.verify, which on Android goes
         * through native X509_verify and rejects some valid issuer algorithms
         * (notably RSASSA-PSS). Supports the RSA, RSA-PSS, ECDSA and Ed25519
         * certificate signature algorithms.
         */
        private fun verifyCertificateSignature(
            cert: X509Certificate,
            issuerKey: java.security.PublicKey,
        ): Boolean {
            return try {
                val key = PublicKeyFactory.createKey(issuerKey.encoded)
                val tbs = cert.tbsCertificate
                val signature = cert.signature
                when (val oid = cert.sigAlgOID) {
                    "1.2.840.113549.1.1.5" -> verifyRsa(key, SHA1Digest(), tbs, signature)
                    "1.2.840.113549.1.1.14" -> verifyRsa(key, SHA224Digest(), tbs, signature)
                    "1.2.840.113549.1.1.11" -> verifyRsa(key, SHA256Digest(), tbs, signature)
                    "1.2.840.113549.1.1.12" -> verifyRsa(key, SHA384Digest(), tbs, signature)
                    "1.2.840.113549.1.1.13" -> verifyRsa(key, SHA512Digest(), tbs, signature)
                    "1.2.840.113549.1.1.10" -> verifyRsaPss(key, cert.sigAlgParams, tbs, signature)
                    "1.2.840.10045.4.1" -> verifyEcdsa(key, SHA1Digest(), tbs, signature)
                    "1.2.840.10045.4.3.1" -> verifyEcdsa(key, SHA224Digest(), tbs, signature)
                    "1.2.840.10045.4.3.2" -> verifyEcdsa(key, SHA256Digest(), tbs, signature)
                    "1.2.840.10045.4.3.3" -> verifyEcdsa(key, SHA384Digest(), tbs, signature)
                    "1.2.840.10045.4.3.4" -> verifyEcdsa(key, SHA512Digest(), tbs, signature)
                    "1.3.101.112" -> {
                        val ed = key as? Ed25519PublicKeyParameters ?: return false
                        Ed25519Signer().run {
                            init(false, ed)
                            update(tbs, 0, tbs.size)
                            verifySignature(signature)
                        }
                    }
                    else -> {
                        log("Proton: agent tls server chain signature algorithm unsupported $oid")
                        false
                    }
                }
            } catch (_: Exception) {
                false
            }
        }

        private fun verifyRsa(
            key: AsymmetricKeyParameter,
            digest: Digest,
            tbs: ByteArray,
            signature: ByteArray,
        ): Boolean {
            val rsa = key as? RSAKeyParameters ?: return false
            val signer = RSADigestSigner(digest)
            signer.init(false, rsa)
            signer.update(tbs, 0, tbs.size)
            return signer.verifySignature(signature)
        }

        private fun verifyRsaPss(
            key: AsymmetricKeyParameter,
            params: ByteArray?,
            tbs: ByteArray,
            signature: ByteArray,
        ): Boolean {
            val rsa = key as? RSAKeyParameters ?: return false
            val pss = if (params == null) RSASSAPSSparams() else RSASSAPSSparams.getInstance(params)
            val hashDigest = digestForOid(pss.hashAlgorithm.algorithm.id) ?: return false
            val maskGen = pss.maskGenAlgorithm
            if (maskGen.algorithm != PKCSObjectIdentifiers.id_mgf1) return false
            val maskParams = AlgorithmIdentifier.getInstance(maskGen.parameters)
            val mgfDigest = digestForOid(maskParams.algorithm.id) ?: return false
            val signer = PSSSigner(
                RSABlindedEngine(),
                hashDigest,
                mgfDigest,
                pss.saltLength.toInt(),
            )
            signer.init(false, rsa)
            signer.update(tbs, 0, tbs.size)
            return signer.verifySignature(signature)
        }

        private fun verifyEcdsa(
            key: AsymmetricKeyParameter,
            digest: Digest,
            tbs: ByteArray,
            signature: ByteArray,
        ): Boolean {
            val ec = key as? ECPublicKeyParameters ?: return false
            val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(signature))
            if (seq.size() != 2) return false
            val r = ASN1Integer.getInstance(seq.getObjectAt(0)).value
            val s = ASN1Integer.getInstance(seq.getObjectAt(1)).value
            val hash = ByteArray(digest.digestSize)
            digest.update(tbs, 0, tbs.size)
            digest.doFinal(hash, 0)
            val signer = ECDSASigner()
            signer.init(false, ec)
            return signer.verifySignature(hash, r, s)
        }

        private fun digestForOid(oid: String): Digest? = when (oid) {
            "1.3.14.3.2.26" -> SHA1Digest()
            "2.16.840.1.101.3.4.2.4" -> SHA224Digest()
            "2.16.840.1.101.3.4.2.1" -> SHA256Digest()
            "2.16.840.1.101.3.4.2.2" -> SHA384Digest()
            "2.16.840.1.101.3.4.2.3" -> SHA512Digest()
            else -> null
        }

        private fun checkValid(cert: X509Certificate, now: Long) {
            try {
                cert.checkValidity(java.util.Date(now))
            } catch (_: Exception) {
                throw IOException("tls certificate expired")
            }
        }

        private fun isValidAt(cert: X509Certificate, now: Long): Boolean =
            try {
                cert.checkValidity(java.util.Date(now))
                true
            } catch (_: Exception) {
                false
            }

        private fun verifyHostname(leaf: X509Certificate, host: String) {
            val target = host.trim().trimEnd('.')
            if (isIpLiteral(target)) {
                val ipBytes = InetAddress.getByName(target).address
                val entry = leaf.subjectAlternativeNames?.any { san ->
                    (san[0] as? Int) == 7 && (san[1] as? String)?.let { ipMatches(it, ipBytes) } == true
                } == true
                if (!entry) throw IOException("tls hostname mismatch")
                return
            }
            val dnsNames = try {
                leaf.subjectAlternativeNames.orEmpty().mapNotNull { san ->
                    if ((san[0] as? Int) == 2) san[1] as? String else null
                }
            } catch (_: Exception) {
                emptyList()
            }
            // The reference verifier matches DNS names only against the SAN
            // extension and never falls back to the subject common name.
            if (dnsNames.none { dnsMatches(it, target) }) {
                throw IOException("tls hostname mismatch")
            }
        }

        private fun dnsMatches(pattern: String, host: String): Boolean {
            val p = pattern.trim().trimEnd('.').lowercase()
            val h = host.lowercase()
            if (p == h) return true
            if (!p.startsWith("*.")) return false
            val suffix = p.substring(1)
            if (suffix.indexOf('*') >= 0 || h.length <= suffix.length || !h.endsWith(suffix)) return false
            val label = h.substring(0, h.length - suffix.length)
            return label.isNotEmpty() && !label.contains('.')
        }

        private fun verifyCertificateVerify(
            leaf: X509Certificate,
            scheme: Int,
            signature: ByteArray,
            client: Boolean,
        ) {
            val content = signedContent(hashTranscript(), client)
            val spki = SubjectPublicKeyInfo.getInstance(leaf.publicKey.encoded)
            val verified = when (scheme) {
                SCHEME_ED25519 -> {
                    val key = PublicKeyFactory.createKey(spki) as? Ed25519PublicKeyParameters
                        ?: throw IOException("tls server key is not ed25519")
                    Ed25519Signer().run {
                        init(false, key)
                        update(content, 0, content.size)
                        verifySignature(signature)
                    }
                }
                SCHEME_RSA_PSS_RSAE_SHA256, SCHEME_RSA_PSS_PSS_SHA256 -> verifyPss(spki, SHA256Digest(), content, signature)
                SCHEME_RSA_PSS_RSAE_SHA384, SCHEME_RSA_PSS_PSS_SHA384 -> verifyPss(spki, SHA384Digest(), content, signature)
                SCHEME_RSA_PSS_RSAE_SHA512, SCHEME_RSA_PSS_PSS_SHA512 -> verifyPss(spki, SHA512Digest(), content, signature)
                SCHEME_ECDSA_SHA256 -> verifyEcdsa("SHA256withECDSA", leaf, content, signature)
                SCHEME_ECDSA_SHA384 -> verifyEcdsa("SHA384withECDSA", leaf, content, signature)
                SCHEME_ECDSA_SHA512 -> verifyEcdsa("SHA512withECDSA", leaf, content, signature)
                else -> throw IOException("tls signature scheme unsupported")
            }
            if (!verified) throw IOException("tls server certificate verify invalid")
        }

        private fun verifyPss(
            spki: SubjectPublicKeyInfo,
            digest: Digest,
            content: ByteArray,
            signature: ByteArray,
        ): Boolean {
            val key = PublicKeyFactory.createKey(spki) as? RSAKeyParameters
                ?: throw IOException("tls server key is not rsa")
            val signer = PSSSigner(RSABlindedEngine(), digest, digest.digestSize)
            signer.init(false, key)
            signer.update(content, 0, content.size)
            return signer.verifySignature(signature)
        }

        private fun verifyEcdsa(
            algorithm: String,
            leaf: X509Certificate,
            content: ByteArray,
            signature: ByteArray,
        ): Boolean {
            return try {
                Signature.getInstance(algorithm).run {
                    initVerify(leaf.publicKey)
                    update(content)
                    verify(signature)
                }
            } catch (_: Exception) {
                false
            }
        }

        private fun buildClientCertificate(context: ByteArray): ByteArray {
            val body = ByteArrayOutputStream()
            body.write(context.size)
            body.write(context)
            val entries = ByteArrayOutputStream()
            for (certificate in clientChain) {
                val der = certificate.encoded
                entries.write((der.size ushr 16) and 0xff)
                entries.write((der.size ushr 8) and 0xff)
                entries.write(der.size and 0xff)
                entries.write(der)
                entries.write(0x00); entries.write(0x00)
            }
            val list = entries.toByteArray()
            body.write((list.size ushr 16) and 0xff)
            body.write((list.size ushr 8) and 0xff)
            body.write(list.size and 0xff)
            body.write(list)
            return handshakeMessage(HANDSHAKE_CERTIFICATE, body.toByteArray())
        }

        private fun buildClientCertificateVerify(transcriptHash: ByteArray): ByteArray {
            val content = signedContent(transcriptHash, true)
            val signer = Ed25519Signer()
            signer.init(true, Ed25519PrivateKeyParameters(seed, 0))
            signer.update(content, 0, content.size)
            val signature = signer.generateSignature()
            val body = ByteArrayOutputStream()
            body.write((SCHEME_ED25519 ushr 8) and 0xff)
            body.write(SCHEME_ED25519 and 0xff)
            body.write((signature.size ushr 8) and 0xff)
            body.write(signature.size and 0xff)
            body.write(signature)
            return handshakeMessage(HANDSHAKE_CERTIFICATE_VERIFY, body.toByteArray())
        }

        private fun signedContent(transcriptHash: ByteArray, client: Boolean): ByteArray {
            val label = if (client) "TLS 1.3, client CertificateVerify" else "TLS 1.3, server CertificateVerify"
            val out = ByteArrayOutputStream()
            out.write(ByteArray(64) { 0x20 })
            out.write(label.toByteArray(Charsets.US_ASCII))
            out.write(0x00)
            out.write(transcriptHash)
            return out.toByteArray()
        }

        private fun x25519SharedSecret(peerPublic: ByteArray): ByteArray {
            val agreement = X25519Agreement()
            agreement.init(ephemeral)
            val secret = ByteArray(agreement.agreementSize)
            try {
                agreement.calculateAgreement(X25519PublicKeyParameters(peerPublic, 0), secret, 0)
            } catch (_: Exception) {
                throw IOException("tls key exchange failed")
            }
            return secret
        }

        private fun deriveHandshakeSecrets(sharedSecret: ByteArray) {
            val zeros = ByteArray(32)
            val emptyHash = sha256(ByteArray(0))
            val earlySecret = hkdfExtract(zeros, zeros)
            val derivedEarly = deriveSecret(earlySecret, "derived", emptyHash)
            val handshakeSecret = hkdfExtract(derivedEarly, sharedSecret)
            val helloHash = hashTranscript()
            clientHandshakeSecret = deriveSecret(handshakeSecret, "c hs traffic", helloHash)
            serverHandshakeSecret = deriveSecret(handshakeSecret, "s hs traffic", helloHash)
            // Retain the handshake secret's derived part for the master secret.
            privateHandshakeSecret = handshakeSecret
        }

        private var privateHandshakeSecret = ByteArray(0)

        private fun deriveApplicationSecrets() {
            val zeros = ByteArray(32)
            val emptyHash = sha256(ByteArray(0))
            val derived = deriveSecret(privateHandshakeSecret, "derived", emptyHash)
            val masterSecret = hkdfExtract(derived, zeros)
            val finishedHash = hashTranscript()
            clientApplicationSecret = deriveSecret(masterSecret, "c ap traffic", finishedHash)
            serverApplicationSecret = deriveSecret(masterSecret, "s ap traffic", finishedHash)
        }

        private fun buildKeyScheduleSecret(secret: ByteArray, label: String, transcriptHash: ByteArray): ByteArray =
            hkdfExpandLabel(secret, label, transcriptHash, 32)

        private fun deriveSecret(secret: ByteArray, label: String, transcriptHash: ByteArray): ByteArray =
            buildKeyScheduleSecret(secret, label, transcriptHash)

        private fun finishedVerifyData(baseSecret: ByteArray, transcriptHash: ByteArray): ByteArray {
            val finishedKey = hkdfExpandLabel(baseSecret, "finished", ByteArray(0), 32)
            return hmacSha256(finishedKey, transcriptHash)
        }

        private fun handshakeMessage(type: Int, body: ByteArray): ByteArray {
            val out = ByteArray(4 + body.size)
            out[0] = type.toByte()
            out[1] = ((body.size ushr 16) and 0xff).toByte()
            out[2] = ((body.size ushr 8) and 0xff).toByte()
            out[3] = (body.size and 0xff).toByte()
            System.arraycopy(body, 0, out, 4, body.size)
            return out
        }

        private fun hashTranscript(): ByteArray = sha256(transcript.toByteArray())

        private fun nextHandshakeMessage(): HandshakeMessage {
            while (handshakeBuffer.size - handshakePos < 4) fillHandshake()
            val type = handshakeBuffer[handshakePos].toInt() and 0xff
            val length = u24(handshakeBuffer, handshakePos + 1)
            if (length > MAX_HANDSHAKE_MESSAGE) throw IOException("tls handshake message too large")
            while (handshakeBuffer.size - handshakePos < 4 + length) fillHandshake()
            val raw = handshakeBuffer.copyOfRange(handshakePos, handshakePos + 4 + length)
            val body = raw.copyOfRange(4, raw.size)
            handshakePos += raw.size
            if (handshakePos == handshakeBuffer.size) {
                handshakeBuffer = ByteArray(0)
                handshakePos = 0
            }
            return HandshakeMessage(type, body, raw)
        }

        private fun fillHandshake() {
            while (true) {
                val record = readRecord()
                if (record.type == CONTENT_HANDSHAKE) {
                    if (record.content.isEmpty()) continue
                    val remaining = handshakeBuffer.size - handshakePos
                    val merged = ByteArray(remaining + record.content.size)
                    System.arraycopy(handshakeBuffer, handshakePos, merged, 0, remaining)
                    System.arraycopy(record.content, 0, merged, remaining, record.content.size)
                    handshakeBuffer = merged
                    handshakePos = 0
                    return
                }
                if (record.type == CONTENT_CCS) continue
                if (record.type == CONTENT_ALERT) {
                    handleAlert(record.content)
                    continue
                }
                throw IOException("tls unexpected record during handshake")
            }
        }

        private fun readRecord(): Record {
            val cipher = readCipher
            val header = ByteArray(5)
            readFully(header)
            val type = header[0].toInt() and 0xff
            val length = ((header[3].toInt() and 0xff) shl 8) or (header[4].toInt() and 0xff)
            if (length > MAX_RECORD) throw IOException("tls record too large")
            val payload = ByteArray(length)
            readFully(payload)
            if (cipher == null) {
                return Record(type, payload)
            }
            if (type == CONTENT_CCS) return Record(CONTENT_CCS, payload)
            if (type == CONTENT_ALERT) return Record(CONTENT_ALERT, payload)
            if (type != CONTENT_APPLICATION_DATA) {
                throw IOException("tls unexpected plaintext record")
            }
            val plain = decrypt(cipher, header, payload)
            val innerType = plain.type
            return Record(innerType, plain.content)
        }

        private fun readFully(buffer: ByteArray) {
            var offset = 0
            while (offset < buffer.size) {
                val read = rawInput.read(buffer, offset, buffer.size - offset)
                if (read < 0) throw IOException("tls stream closed")
                offset += read
            }
        }

        private class Plain(val type: Int, val content: ByteArray)

        private fun decrypt(cipher: KeyState, header: ByteArray, payload: ByteArray): Plain {
            if (payload.size < 16 + 1) throw IOException("tls record malformed")
            val gcm = GCMBlockCipher(AESEngine())
            gcm.init(false, AEADParameters(KeyParameter(cipher.key()), 128, cipher.nonce(), header))
            val output = ByteArray(gcm.getOutputSize(payload.size))
            var written = gcm.processBytes(payload, 0, payload.size, output, 0)
            written += try {
                gcm.doFinal(output, written)
            } catch (_: Exception) {
                throw IOException("tls record authentication failed")
            }
            cipher.advance()
            var end = written - 1
            while (end >= 0 && output[end].toInt() == 0) end--
            if (end < 0) throw IOException("tls record inner type missing")
            val type = output[end].toInt() and 0xff
            return Plain(type, output.copyOfRange(0, end))
        }

        private fun writePlainRecord(type: Int, payload: ByteArray) {
            val header = ByteArray(5)
            header[0] = type.toByte()
            header[1] = 0x03
            header[2] = if (type == CONTENT_HANDSHAKE) 0x01 else 0x03
            header[3] = ((payload.size ushr 8) and 0xff).toByte()
            header[4] = (payload.size and 0xff).toByte()
            rawOutput.write(header)
            rawOutput.write(payload)
        }

        private fun writeEncrypted(innerType: Int, content: ByteArray) {
            synchronized(writeLock) {
                val cipher = writeCipher ?: throw IOException("tls write cipher missing")
                val plain = ByteArray(content.size + 1)
                System.arraycopy(content, 0, plain, 0, content.size)
                plain[content.size] = innerType.toByte()
                val length = plain.size + 16
                val header = ByteArray(5)
                header[0] = CONTENT_APPLICATION_DATA.toByte()
                header[1] = 0x03
                header[2] = 0x03
                header[3] = ((length ushr 8) and 0xff).toByte()
                header[4] = (length and 0xff).toByte()
                val gcm = GCMBlockCipher(AESEngine())
                gcm.init(true, AEADParameters(KeyParameter(cipher.key()), 128, cipher.nonce(), header))
                val output = ByteArray(gcm.getOutputSize(plain.size))
                var written = gcm.processBytes(plain, 0, plain.size, output, 0)
                written += gcm.doFinal(output, written)
                cipher.advance()
                rawOutput.write(header)
                rawOutput.write(output, 0, written)
            }
        }

        private fun handleAlert(payload: ByteArray) {
            if (payload.size < 2) throw IOException("tls alert malformed")
            val description = payload[1].toInt() and 0xff
            if (description == 0) {
                eof = true
                return
            }
            val alert = alertName(description)
            throw ProtonTlsAlertException(alert, "tls alert ${alertName(description)}")
        }

        fun readApplicationByte(): Int = synchronized(readLock) {
            if (appPos >= appBuffer.size) {
                if (!fillApplication()) return -1
            }
            appBuffer[appPos++].toInt() and 0xff
        }

        fun readApplication(buffer: ByteArray, offset: Int, length: Int): Int = synchronized(readLock) {
            if (length == 0) return 0
            if (appPos >= appBuffer.size) {
                if (!fillApplication()) return -1
            }
            val available = appBuffer.size - appPos
            val count = minOf(length, available)
            System.arraycopy(appBuffer, appPos, buffer, offset, count)
            appPos += count
            count
        }

        fun availableApplication(): Int = synchronized(readLock) { appBuffer.size - appPos }

        private fun fillApplication(): Boolean {
            while (true) {
                if (eof) return false
                val record = readRecord()
                when (record.type) {
                    CONTENT_APPLICATION_DATA -> {
                        if (record.content.isNotEmpty()) {
                            appBuffer = record.content
                            appPos = 0
                            return true
                        }
                    }
                    CONTENT_ALERT -> {
                        handleAlert(record.content)
                        if (eof) return false
                    }
                    CONTENT_HANDSHAKE -> handlePostHandshake(record.content)
                    CONTENT_CCS -> {}
                    else -> throw IOException("tls unexpected record")
                }
            }
        }

        private fun handlePostHandshake(content: ByteArray) {
            var at = 0
            while (at < content.size) {
                if (content.size - at < 4) throw IOException("tls post-handshake malformed")
                val type = content[at].toInt() and 0xff
                val length = u24(content, at + 1)
                at += 4
                if (at + length > content.size) throw IOException("tls post-handshake malformed")
                when (type) {
                    HANDSHAKE_NEW_SESSION_TICKET -> {}
                    HANDSHAKE_KEY_UPDATE -> {
                        if (length < 1) throw IOException("tls key update malformed")
                        val requestUpdate = content[at].toInt() and 0xff
                        // The update applies to incoming keys after this message.
                        readCipher?.update()
                        log("Proton: agent tls key update")
                        if (requestUpdate == 1) {
                            writeEncrypted(CONTENT_HANDSHAKE, handshakeMessage(HANDSHAKE_KEY_UPDATE, byteArrayOf(0)))
                            writeCipher?.update()
                            rawOutput.flush()
                        }
                    }
                    else -> throw IOException("tls unexpected post-handshake message $type")
                }
                at += length
            }
        }

        fun writeApplication(buffer: ByteArray, offset: Int, length: Int) = synchronized(writeLock) {
            if (closed) throw IOException("tls stream closed")
            var at = offset
            var remaining = length
            while (remaining > 0) {
                val chunk = minOf(remaining, 16384)
                val data = buffer.copyOfRange(at, at + chunk)
                writeEncryptedLocked(CONTENT_APPLICATION_DATA, data)
                at += chunk
                remaining -= chunk
            }
        }

        private fun writeEncryptedLocked(innerType: Int, content: ByteArray) {
            val cipher = writeCipher ?: throw IOException("tls write cipher missing")
            val plain = ByteArray(content.size + 1)
            System.arraycopy(content, 0, plain, 0, content.size)
            plain[content.size] = innerType.toByte()
            val length = plain.size + 16
            val header = ByteArray(5)
            header[0] = CONTENT_APPLICATION_DATA.toByte()
            header[1] = 0x03
            header[2] = 0x03
            header[3] = ((length ushr 8) and 0xff).toByte()
            header[4] = (length and 0xff).toByte()
            val gcm = GCMBlockCipher(AESEngine())
            gcm.init(true, AEADParameters(KeyParameter(cipher.key()), 128, cipher.nonce(), header))
            val output = ByteArray(gcm.getOutputSize(plain.size))
            var written = gcm.processBytes(plain, 0, plain.size, output, 0)
            written += gcm.doFinal(output, written)
            cipher.advance()
            rawOutput.write(header)
            rawOutput.write(output, 0, written)
        }

        fun flushOutput() = synchronized(writeLock) {
            rawOutput.flush()
        }

        fun close() {
            synchronized(readLock) {
                if (closed) return
                closed = true
                if (!closedNotifySent && writeCipher != null) {
                    closedNotifySent = true
                    try {
                        writeEncryptedLocked(CONTENT_ALERT, byteArrayOf(0x01, 0x00))
                        rawOutput.flush()
                    } catch (_: Exception) {
                    }
                }
            }
        }

        fun log(line: String) = log.invoke(line)

        private fun lengthPrefixed(lengthBytes: Int, data: ByteArray): ByteArray {
            require(lengthBytes == 2)
            val out = ByteArray(2 + data.size)
            out[0] = ((data.size ushr 8) and 0xff).toByte()
            out[1] = (data.size and 0xff).toByte()
            System.arraycopy(data, 0, out, 2, data.size)
            return out
        }

        private fun writeExtension(out: ByteArrayOutputStream, type: Int, data: ByteArray) {
            out.write((type ushr 8) and 0xff)
            out.write(type and 0xff)
            out.write((data.size ushr 8) and 0xff)
            out.write(data.size and 0xff)
            out.write(data)
        }

        private fun bytes(vararg values: Int): ByteArray = ByteArray(values.size) { values[it].toByte() }

        private fun need(buffer: ByteArray, at: Int, count: Int) {
            if (at < 0 || count < 0 || at + count > buffer.size) {
                throw IOException("tls message truncated")
            }
        }

        private fun u16(buffer: ByteArray, at: Int): Int =
            ((buffer[at].toInt() and 0xff) shl 8) or (buffer[at + 1].toInt() and 0xff)

        private fun u24(buffer: ByteArray, at: Int): Int =
            ((buffer[at].toInt() and 0xff) shl 16) or
                ((buffer[at + 1].toInt() and 0xff) shl 8) or
                (buffer[at + 2].toInt() and 0xff)

        private fun isIpLiteral(value: String): Boolean {
            if (value.contains(':')) return true
            val parts = value.split('.')
            if (parts.size != 4) return false
            return parts.all { part -> part.isNotEmpty() && part.all { it.isDigit() } && part.toInt() <= 255 }
        }

        private fun ipMatches(text: String, expected: ByteArray): Boolean {
            return try {
                InetAddress.getByName(text).address.contentEquals(expected)
            } catch (_: Exception) {
                false
            }
        }

        private fun hrrRandom(): ByteArray = byteArrayOf(
            0xcf.toByte(), 0x21, 0xad.toByte(), 0x74, 0xe5.toByte(), 0x9a.toByte(), 0x61, 0x11,
            0xbe.toByte(), 0x1d, 0x8c.toByte(), 0x02, 0x1e, 0x65, 0xb8.toByte(), 0x91.toByte(),
            0xc2.toByte(), 0xa2.toByte(), 0x11, 0x16, 0x7a, 0xbb.toByte(), 0x8c.toByte(), 0x5e,
            0x07, 0x9e.toByte(), 0x09, 0xe2.toByte(), 0xc8.toByte(), 0xa8.toByte(), 0x33, 0x9c.toByte(),
        )
    }

    private class ProtonTls13Socket(private val raw: Socket, private val engine: Engine) : Socket() {
        private var closedFlag = false
        private var inputShutdown = false

        private val input = object : InputStream() {
            override fun read(): Int = engine.readApplicationByte()
            override fun read(b: ByteArray, off: Int, len: Int): Int = engine.readApplication(b, off, len)
            override fun available(): Int = engine.availableApplication()
        }

        private val output = object : OutputStream() {
            override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
            override fun write(b: ByteArray, off: Int, len: Int) = engine.writeApplication(b, off, len)
            override fun flush() = engine.flushOutput()
            override fun close() {
                // The socket owns the TLS stream close.
            }
        }

        override fun getInputStream(): InputStream = input
        override fun getOutputStream(): OutputStream = output

        override fun setSoTimeout(timeout: Int) {
            raw.soTimeout = timeout
        }

        override fun getSoTimeout(): Int = raw.soTimeout

        override fun setTcpNoDelay(on: Boolean) {
            runCatching { raw.tcpNoDelay = on }
        }

        override fun getTcpNoDelay(): Boolean = runCatching { raw.tcpNoDelay }.getOrDefault(false)

        override fun close() {
            if (closedFlag) return
            closedFlag = true
            engine.close()
            runCatching { raw.close() }
        }

        override fun isClosed(): Boolean = closedFlag || raw.isClosed

        override fun isConnected(): Boolean = !closedFlag && raw.isConnected

        override fun isInputShutdown(): Boolean = inputShutdown || closedFlag

        override fun isOutputShutdown(): Boolean = closedFlag

        override fun shutdownInput() {
            inputShutdown = true
        }

        override fun shutdownOutput() {
            engine.close()
        }

        override fun getPort(): Int = raw.port
        override fun getLocalPort(): Int = raw.localPort
        override fun getInetAddress(): InetAddress? = raw.inetAddress
        override fun getLocalAddress(): InetAddress = raw.localAddress
        override fun getRemoteSocketAddress(): SocketAddress? = raw.remoteSocketAddress
        override fun getLocalSocketAddress(): SocketAddress? = raw.localSocketAddress
        override fun toString(): String = "ProtonTls13Socket[tls1.3]"
    }

    private fun alertName(description: Int): String = when (description) {
        0 -> "close_notify"
        10 -> "unexpected_message"
        20 -> "bad_record_mac"
        40 -> "handshake_failure"
        42 -> "bad_certificate"
        43 -> "unsupported_certificate"
        44 -> "certificate_revoked"
        45 -> "certificate_expired"
        46 -> "certificate_unknown"
        47 -> "illegal_parameter"
        48 -> "unknown_ca"
        49 -> "access_denied"
        50 -> "decode_error"
        51 -> "decrypt_error"
        60 -> "handshake_timeout"
        70 -> "protocol_version"
        80 -> "internal_error"
        86 -> "inappropriate_fallback"
        100 -> "missing_extension"
        109 -> "missing_extension"
        110 -> "unsupported_extension"
        112 -> "unrecognized_name"
        113 -> "bad_certificate_status_response"
        115 -> "unknown_psk_identity"
        116 -> "certificate_required"
        120 -> "no_application_protocol"
        else -> "alert_$description"
    }

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
        hmacSha256(if (salt.isEmpty()) ByteArray(32) else salt, ikm)

    private fun hkdfExpand(secret: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.reset()
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val take = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, out, offset, take)
            offset += take
            counter++
        }
        return out
    }

    private fun hkdfExpandLabel(secret: ByteArray, label: String, context: ByteArray, length: Int): ByteArray {
        val fullLabel = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        val info = ByteArrayOutputStream()
        info.write((length ushr 8) and 0xff)
        info.write(length and 0xff)
        info.write(fullLabel.size)
        info.write(fullLabel)
        info.write(context.size)
        info.write(context)
        return hkdfExpand(secret, info.toByteArray(), length)
    }
}
