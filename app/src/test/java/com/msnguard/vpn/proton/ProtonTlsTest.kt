package com.msnguard.vpn.proton

import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.net.InetAddress
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.Date
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

class ProtonTlsTest {

    private val seed = ByteArray(32) { index -> (index + 1).toByte() }
    private val pkcs8Prefix = "302e020100300506032b657004220420"
    private val bc = BouncyCastleProvider()
    private val now = System.currentTimeMillis()

    @Test
    fun privateKeyIsRfc8410SingleOctetString() {
        val key = ProtonTls.privateKey(seed)
        val hex = key.encoded.joinToString("") { "%02x".format(it) }
        assertEquals(pkcs8Prefix + seed.joinToString("") { "%02x".format(it) }, hex)
    }

    @Test
    fun keyFactoryAcceptsTheEncodedSeed() {
        val key = ProtonTls.privateKey(seed)
        val again = KeyFactory.getInstance("Ed25519")
            .generatePrivate(PKCS8EncodedKeySpec(key.encoded))
        assertEquals("EdDSA", again.algorithm)
    }

    @Test
    fun bundledProviderAcceptsTheEncodedSeed() {
        val key = ProtonTls.privateKey(seed)
        val again = KeyFactory.getInstance("Ed25519", BouncyCastleProvider())
            .generatePrivate(PKCS8EncodedKeySpec(key.encoded))
        org.junit.Assert.assertArrayEquals(key.encoded, again.encoded)
    }

    @Test
    fun doubleWrappedSeedWouldBeRejected() {
        // The previous defect: a second OCTET STRING around the 32-byte seed.
        val doubleWrapped = "3030020100300506032b6570042404220420" +
            seed.joinToString("") { "%02x".format(it) }
        try {
            KeyFactory.getInstance("Ed25519")
                .generatePrivate(PKCS8EncodedKeySpec(hexToBytes(doubleWrapped)))
            fail("double-wrapped seed must be rejected")
        } catch (_: Exception) {
        }
    }

    @Test
    fun caSignedServerIsTrustedFromSavedIssuerChain() {
        val case = case()
        val result = handshake(case, "agent.proton.test")
        assertEquals("the agent certificate signed by the saved issuer must verify", null, result.clientError?.toString())
        assertEquals(42, result.read)
        assertNotNull(result.peerCertificates)
    }

    @Test
    fun untrustedServerCaIsRejected() {
        val trusted = case()
        val otherKey = rsaKeyPair()
        val otherCa = cert(
            subject = "CN=Other CA",
            issuer = "CN=Other CA",
            spki = SubjectPublicKeyInfo.getInstance(otherKey.public.encoded),
            signerKey = otherKey.private,
            serial = 11,
            ca = true,
        )
        val serverKey = rsaKeyPair()
        val serverCert = cert(
            subject = "CN=agent.proton.test",
            issuer = "CN=Other CA",
            spki = SubjectPublicKeyInfo.getInstance(serverKey.public.encoded),
            signerKey = otherKey.private,
            serial = 12,
            dnsName = "agent.proton.test",
            eku = KeyPurposeId.id_kp_serverAuth,
        )
        val result = handshake(
            trusted.copy(
                serverKey = serverKey.private,
                serverCert = serverCert,
                serverCa = otherCa,
            ),
            "agent.proton.test",
        )
        assertNotNull("a server certificate from another CA must not be trusted", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun hostnameMismatchIsRejected() {
        val case = case(serverDns = "other.proton.test")
        val result = handshake(case, "agent.proton.test")
        assertNotNull("the HTTPS hostname check must reject a mismatched name", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun clientCertificateIsPresentedToAgent() {
        val case = case()
        val result = handshake(case, "agent.proton.test")
        assertEquals(null, result.clientError?.toString())
        assertEquals(42, result.read)
        val peer = result.peerCertificates
        assertNotNull("the agent must receive the client certificate", peer)
        assertEquals(
            Base64.getEncoder().encodeToString(case.clientLeaf.encoded),
            Base64.getEncoder().encodeToString(peer!![0].encoded),
        )
    }

    private data class TlsCase(
        val serverKey: PrivateKey,
        val serverCert: X509Certificate,
        val serverCa: X509Certificate,
        val clientCa: X509Certificate,
        val clientLeaf: X509Certificate,
        val chainPem: String,
    )

    private class HandshakeResult(
        val clientError: Throwable?,
        val read: Int,
        val peerCertificates: Array<Certificate>?,
    )

    private fun case(serverDns: String = "agent.proton.test"): TlsCase {
        val caKey = rsaKeyPair()
        val caCert = cert(
            subject = "CN=Agent CA",
            issuer = "CN=Agent CA",
            spki = SubjectPublicKeyInfo.getInstance(caKey.public.encoded),
            signerKey = caKey.private,
            serial = 1,
            ca = true,
        )
        val serverKey = rsaKeyPair()
        val serverCert = cert(
            subject = "CN=$serverDns",
            issuer = "CN=Agent CA",
            spki = SubjectPublicKeyInfo.getInstance(serverKey.public.encoded),
            signerKey = caKey.private,
            serial = 2,
            dnsName = serverDns,
            eku = KeyPurposeId.id_kp_serverAuth,
        )
        val clientPublic = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
        val clientLeaf = cert(
            subject = "CN=msn-guard-test",
            issuer = "CN=Agent CA",
            spki = SubjectPublicKeyInfo(AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), clientPublic),
            signerKey = caKey.private,
            serial = 3,
            eku = KeyPurposeId.id_kp_clientAuth,
        )
        val pem = ProtonCrypto.pem("CERTIFICATE", clientLeaf.encoded) + "\n" +
            ProtonCrypto.pem("CERTIFICATE", caCert.encoded)
        return TlsCase(serverKey.private, serverCert, caCert, caCert, clientLeaf, pem)
    }

    private fun rsaKeyPair() = KeyPairGenerator.getInstance("RSA")
        .apply { initialize(2048) }
        .generateKeyPair()

    private fun cert(
        subject: String,
        issuer: String,
        spki: SubjectPublicKeyInfo,
        signerKey: PrivateKey,
        serial: Long,
        ca: Boolean = false,
        dnsName: String? = null,
        eku: KeyPurposeId? = null,
    ): X509Certificate {
        val builder = X509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.valueOf(serial),
            Date(now - 3_600_000L),
            Date(now + 3_600_000L),
            X500Name(subject),
            spki,
        )
        if (ca) {
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            builder.addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign),
            )
        } else {
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        }
        if (dnsName != null) {
            builder.addExtension(
                Extension.subjectAlternativeName,
                false,
                GeneralNames(GeneralName(GeneralName.dNSName, dnsName)),
            )
        }
        if (eku != null) {
            builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(eku))
        }
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(bc).build(signerKey)
        return JcaX509CertificateConverter().setProvider(bc).getCertificate(builder.build(signer))
    }

    private fun record(chainPem: String): ProtonRecord {
        val meta = ProtonNodeMeta(id = "n1", name = "CH-n1", country = "CH", city = "Zurich", load = 5)
        return ProtonRecord(
            version = 5,
            id = UUID.randomUUID().toString(),
            revision = 1,
            name = "Proton guest",
            identity = "login",
            apiIdentity = ProtonIdentity("android-vpn@5.20.74.0+apk", "ProtonVPN/5.20.74.0 (Android 14)", "en"),
            session = ProtonSession("uid-1", "access-1", "refresh-1", "u-1"),
            ed25519Seed = Base64.getEncoder().encodeToString(seed),
            certificateChain = chainPem,
            expiresAt = now / 1000 + 3600,
            refreshAt = now / 1000 + 1800,
            maxTier = 2,
            node = ProtonNode(
                meta = meta,
                state = "",
                domain = "ch.example.com",
                host = "185.159.157.10",
                port = 51820,
                publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() }),
                label = null,
            ),
            serverCatalog = listOf(meta),
            retiredSessions = emptyList(),
            catalogRevision = UUID.randomUUID().toString(),
            permissionsAt = 11,
        )
    }

    private fun handshake(case: TlsCase, tlsName: String): HandshakeResult {
        val serverStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setKeyEntry("server", case.serverKey, CharArray(0), arrayOf(case.serverCert, case.serverCa))
        }
        val serverKeys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            .apply { init(serverStore, CharArray(0)) }
        val serverTrusts = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("client-ca", case.clientCa)
        }
        val serverTrustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(serverTrusts) }
            .trustManagers
        val serverContext = SSLContext.getInstance("TLS").apply {
            init(serverKeys.keyManagers, serverTrustManagers, null)
        }
        val server = serverContext.serverSocketFactory
            .createServerSocket(0, 1, InetAddress.getLoopbackAddress()) as SSLServerSocket
        server.useClientMode = false
        server.needClientAuth = true
        val peer = AtomicReference<Array<Certificate>?>(null)
        val serverError = AtomicReference<Throwable?>(null)
        val thread = Thread {
            try {
                server.accept().use { socket ->
                    val ssl = socket as SSLSocket
                    ssl.startHandshake()
                    peer.set(ssl.session.peerCertificates)
                    ssl.outputStream.write(42)
                    ssl.outputStream.flush()
                }
            } catch (t: Throwable) {
                serverError.set(t)
            }
        }
        thread.isDaemon = true
        thread.start()
        val raw = Socket()
        var clientError: Throwable? = null
        var read = -1
        try {
            raw.connect(java.net.InetSocketAddress(InetAddress.getLoopbackAddress(), server.localPort), 5000)
            raw.soTimeout = 5000
            val wrapped = ProtonTls.wrap(raw, record(case.chainPem), tlsName)
            read = wrapped.getInputStream().read()
            wrapped.close()
        } catch (t: Throwable) {
            clientError = t
        } finally {
            runCatching { raw.close() }
            runCatching { server.close() }
        }
        thread.join(5000)
        return HandshakeResult(clientError, read, peer.get())
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
