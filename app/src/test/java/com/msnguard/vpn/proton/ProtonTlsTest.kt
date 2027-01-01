package com.msnguard.vpn.proton

import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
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
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.Socket
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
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
    fun bundledProtonRootsAreTheFixedAgentAnchors() {
        val roots = parsePem(ProtonAgentRoots.PEM)
        assertEquals("the bundle carries the root and its intermediate", 2, roots.size)
        val root = roots.first { it.subjectX500Principal.name.contains("CN=ProtonVPN Root CA") }
        val intermediate = roots.first {
            it.subjectX500Principal.name.contains("CN=ProtonVPN Intermediate CA 1")
        }
        assertEquals(root.subjectX500Principal, intermediate.issuerX500Principal)
        val anchors = ProtonTls.trustAnchors(ProtonAgentRoots.PEM)
        assertEquals(2, anchors.size)
    }

    @Test
    fun singleClientCertificateTrustsAgentFromSeparateRootSource() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = true)
        val result = handshake(case, "agent.proton.test")
        assertEquals("the agent certificate must verify against the separate root source", null, result.clientError?.toString())
        assertEquals(42, result.read)
        assertNotNull(result.peerCertificates)
    }

    @Test
    fun savedLeafAndClientIntermediateAreIgnoredForServerTrust() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = true, serverWithIntermediate = false)
        val result = handshake(case, "agent.proton.test")
        assertEquals(
            "a saved client issuer chain must not change the agent server trust anchors",
            null,
            result.clientError?.toString(),
        )
        assertEquals(42, result.read)
        assertEquals(2, result.peerCertificates!!.size)
    }

    @Test
    fun agentSendingOnlyLeafAnchorsAtTheBundledIntermediate() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = false)
        val result = handshake(case, "agent.proton.test")
        assertEquals("leaf-only agent chain must anchor at the bundled intermediate", null, result.clientError?.toString())
        assertEquals(42, result.read)
    }

    @Test
    fun savedIssuerChainIsNeverAServerTrustAnchor() {
        // The 3-arg entry point uses the fixed ProtonVPN roots, so a server
        // signed by the saved client issuer must still be rejected.
        val authority = authority("Agent")
        val case = case(
            authority = authority,
            savedWithClientCa = true,
            serverWithIntermediate = true,
            useBundledAnchors = true,
        )
        val result = handshake(case, "agent.proton.test")
        assertNotNull("the saved client issuer chain must not anchor the agent server", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun untrustedServerCaIsRejected() {
        val trusted = authority("Agent")
        val other = authority("Other")
        val case = case(authority = other, savedWithClientCa = false, serverWithIntermediate = true)
        val result = handshake(case.copy(anchorPem = trusted.pem), "agent.proton.test")
        assertNotNull("a server certificate from another CA must not be trusted", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun hostnameMismatchIsRejected() {
        val authority = authority("Agent")
        val case = case(
            authority = authority,
            savedWithClientCa = false,
            serverWithIntermediate = true,
            serverDns = "other.proton.test",
        )
        val result = handshake(case, "agent.proton.test")
        assertNotNull("the HTTPS hostname check must reject a mismatched name", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun clientCertificateIsPresentedToAgent() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = true)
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

    @Test
    fun clientLeafAndClientIssuerArePresentedToAgentWhenSaved() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = true, serverWithIntermediate = true)
        val result = handshake(case, "agent.proton.test")
        assertEquals(null, result.clientError?.toString())
        assertEquals(42, result.read)
        val peer = result.peerCertificates
        assertNotNull(peer)
        assertEquals(2, peer!!.size)
        assertEquals(
            Base64.getEncoder().encodeToString(case.clientLeaf.encoded),
            Base64.getEncoder().encodeToString(peer[0].encoded),
        )
        assertEquals(
            Base64.getEncoder().encodeToString(case.clientCa.encoded),
            Base64.getEncoder().encodeToString(peer[1].encoded),
        )
    }

    @Test
    fun negotiatesTls13WithEd25519ClientCertificate() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = true)
        val result = handshake(case, "agent.proton.test")
        assertEquals(null, result.clientError?.toString())
        assertEquals("TLSv1.3", result.protocol)
        assertEquals(42, result.read)
        assertNotNull(result.peerCertificates)
    }

    @Test
    fun tls12OnlyServerIsRejected() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = true)
        val result = handshake(case, "agent.proton.test") { server ->
            server.enabledProtocols = arrayOf("TLSv1.2")
        }
        assertNotNull("TLS 1.2 must not be negotiated", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun rsaPssSignedAgentCertificateAnchorsAtBundledIntermediate() {
        val authority = authority("Agent")
        val case = case(
            authority = authority,
            savedWithClientCa = false,
            serverWithIntermediate = false,
            signatureAlgorithm = "SHA256withRSAandMGF1",
        )
        val result = handshake(case, "agent.proton.test")
        assertEquals(
            "an RSASSA-PSS signed agent certificate must verify against the bundled anchors",
            null,
            result.clientError?.toString(),
        )
        assertEquals(42, result.read)
    }

    @Test
    fun issuerNameStringEncodingDifferenceStillAnchors() {
        val authority = authority("Agent")
        val subjectEncoded = authority.intermediate.subjectX500Principal.encoded
        val utf8Issuer = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, DERUTF8String("Agent Intermediate CA 1"))
            .build()
        val printableIssuer = X500NameBuilder(BCStyle.INSTANCE)
            .addRDN(BCStyle.CN, DERPrintableString("Agent Intermediate CA 1"))
            .build()
        val issuer = if (!utf8Issuer.encoded.contentEquals(subjectEncoded)) utf8Issuer else printableIssuer
        val case = case(
            authority = authority,
            savedWithClientCa = false,
            serverWithIntermediate = false,
            issuerX500 = issuer,
        )
        assertTrue(
            "the test must exercise a different DN string encoding",
            !issuer.encoded.contentEquals(subjectEncoded),
        )
        val result = handshake(case, "agent.proton.test")
        assertEquals(
            "the issuer name must match canonically like the reference verifier",
            null,
            result.clientError?.toString(),
        )
        assertEquals(42, result.read)
    }

    @Test
    fun crossSignedIntermediateBeforeAnchorStillAnchors() {
        val authority = authority("Agent")
        val otherRootKey = rsaKeyPair()
        val crossSigned = cert(
            subject = authority.intermediate.subjectX500Principal.name,
            issuer = "CN=Other Root CA",
            spki = SubjectPublicKeyInfo.getInstance(authority.intermediate.publicKey.encoded),
            signerKey = otherRootKey.private,
            serial = 30,
            ca = true,
        )
        val case = case(
            authority = authority,
            savedWithClientCa = false,
            serverWithIntermediate = false,
            chainAfterLeaf = listOf(crossSigned),
        )
        val result = handshake(case, "agent.proton.test")
        assertEquals(
            "a cross-signed intermediate must not hide the bundled anchor",
            null,
            result.clientError?.toString(),
        )
        assertEquals(42, result.read)
    }

    @Test
    fun commonNameWithoutSubjectAlternativeNameIsRejected() {
        val authority = authority("Agent")
        val case = case(
            authority = authority,
            savedWithClientCa = false,
            serverWithIntermediate = true,
            serverDns = "agent.proton.test",
            includeSan = false,
        )
        val result = handshake(case, "agent.proton.test")
        assertNotNull("the reference verifier requires a SAN match and never falls back to CN", result.clientError)
        assertEquals(-1, result.read)
    }

    @Test
    fun intermediateThatIsNotCaIsRejected() {
        val authority = authority("Agent")
        val case = case(authority = authority, savedWithClientCa = false, serverWithIntermediate = true)
        val broken = authority.intermediate
        val nonCa = cert(
            subject = broken.subjectX500Principal.name,
            issuer = "CN=Agent Root CA",
            spki = SubjectPublicKeyInfo.getInstance(broken.publicKey.encoded),
            signerKey = authority.rootKey,
            serial = 31,
            ca = false,
        )
        val result = handshake(
            case.copy(serverChain = arrayOf(case.serverChain[0], nonCa), anchorPem = authority.rootPem),
            "agent.proton.test",
        )
        assertNotNull("an intermediate without CA basic constraints must be rejected", result.clientError)
        assertEquals(-1, result.read)
    }

    private class Authority(
        val rootKey: PrivateKey,
        val rootPem: String,
        val intermediateKey: PrivateKey,
        val intermediate: X509Certificate,
        val pem: String,
    )

    private data class TlsCase(
        val serverKey: PrivateKey,
        val serverChain: Array<Certificate>,
        val clientCa: X509Certificate,
        val clientLeaf: X509Certificate,
        val savedChainPem: String,
        val anchorPem: String,
        val useBundledAnchors: Boolean,
    )

    private class HandshakeResult(
        val clientError: Throwable?,
        val read: Int,
        val peerCertificates: Array<Certificate>?,
        val protocol: String? = null,
    )

    private fun authority(prefix: String): Authority {
        val rootKey = rsaKeyPair()
        val rootCert = cert(
            subject = "CN=$prefix Root CA",
            issuer = "CN=$prefix Root CA",
            spki = SubjectPublicKeyInfo.getInstance(rootKey.public.encoded),
            signerKey = rootKey.private,
            serial = 1,
            ca = true,
        )
        val intermediateKey = rsaKeyPair()
        val intermediate = cert(
            subject = "CN=$prefix Intermediate CA 1",
            issuer = "CN=$prefix Root CA",
            spki = SubjectPublicKeyInfo.getInstance(intermediateKey.public.encoded),
            signerKey = rootKey.private,
            serial = 2,
            ca = true,
        )
        val rootPem = ProtonCrypto.pem("CERTIFICATE", rootCert.encoded)
        val pem = rootPem + ProtonCrypto.pem("CERTIFICATE", intermediate.encoded)
        return Authority(rootKey.private, rootPem, intermediateKey.private, intermediate, pem)
    }

    private fun case(
        authority: Authority,
        savedWithClientCa: Boolean,
        serverWithIntermediate: Boolean,
        serverDns: String = "agent.proton.test",
        useBundledAnchors: Boolean = false,
        signatureAlgorithm: String = "SHA256withRSA",
        issuerX500: X500Name? = null,
        includeSan: Boolean = true,
        chainAfterLeaf: List<X509Certificate>? = null,
    ): TlsCase {
        val serverKey = rsaKeyPair()
        val serverCert = cert(
            subject = "CN=$serverDns",
            issuer = authority.intermediate.subjectX500Principal.name,
            issuerX500 = issuerX500,
            spki = SubjectPublicKeyInfo.getInstance(serverKey.public.encoded),
            signerKey = authority.intermediateKey,
            serial = 10,
            dnsName = if (includeSan) serverDns else null,
            eku = KeyPurposeId.id_kp_serverAuth,
            signatureAlgorithm = signatureAlgorithm,
        )
        val serverChain: Array<Certificate> = when {
            chainAfterLeaf != null -> (listOf(serverCert) + chainAfterLeaf).toTypedArray()
            serverWithIntermediate -> arrayOf(serverCert, authority.intermediate)
            else -> arrayOf(serverCert)
        }
        val clientCaKey = rsaKeyPair()
        val clientCa = cert(
            subject = "CN=Client CA",
            issuer = "CN=Client CA",
            spki = SubjectPublicKeyInfo.getInstance(clientCaKey.public.encoded),
            signerKey = clientCaKey.private,
            serial = 20,
            ca = true,
        )
        val clientPublic = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
        val clientLeaf = cert(
            subject = "CN=msn-guard-test",
            issuer = "CN=Client CA",
            spki = SubjectPublicKeyInfo(
                AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
                clientPublic,
            ),
            signerKey = clientCaKey.private,
            serial = 21,
            eku = KeyPurposeId.id_kp_clientAuth,
        )
        val savedPem = ProtonCrypto.pem("CERTIFICATE", clientLeaf.encoded) +
            if (savedWithClientCa) ProtonCrypto.pem("CERTIFICATE", clientCa.encoded) else ""
        return TlsCase(
            serverKey = serverKey.private,
            serverChain = serverChain,
            clientCa = clientCa,
            clientLeaf = clientLeaf,
            savedChainPem = savedPem,
            anchorPem = authority.pem,
            useBundledAnchors = useBundledAnchors,
        )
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
        issuerX500: X500Name? = null,
        signatureAlgorithm: String = "SHA256withRSA",
    ): X509Certificate {
        val builder = X509v3CertificateBuilder(
            issuerX500 ?: X500Name(issuer),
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
        val signer = JcaContentSignerBuilder(signatureAlgorithm).setProvider(bc).build(signerKey)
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

    private fun handshake(
        case: TlsCase,
        tlsName: String,
        configureServer: (SSLServerSocket) -> Unit = {},
    ): HandshakeResult {
        val serverStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setKeyEntry("server", case.serverKey, CharArray(0), case.serverChain)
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
        configureServer(server)
        val peer = AtomicReference<Array<Certificate>?>(null)
        val serverError = AtomicReference<Throwable?>(null)
        val protocol = AtomicReference<String?>(null)
        val thread = Thread {
            try {
                server.accept().use { socket ->
                    val ssl = socket as SSLSocket
                    ssl.startHandshake()
                    peer.set(ssl.session.peerCertificates)
                    protocol.set(ssl.session.protocol)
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
            val rec = record(case.savedChainPem)
            val wrapped = if (case.useBundledAnchors) {
                ProtonTls.wrap(raw, rec, tlsName)
            } else {
                ProtonTls.wrap(raw, rec, tlsName, case.anchorPem)
            }
            read = wrapped.getInputStream().read()
            wrapped.close()
        } catch (t: Throwable) {
            clientError = t
        } finally {
            runCatching { raw.close() }
            runCatching { server.close() }
        }
        thread.join(5000)
        return HandshakeResult(clientError, read, peer.get(), protocol.get())
    }

    private fun parsePem(pem: String): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return factory.generateCertificates(ByteArrayInputStream(pem.toByteArray())).map {
            it as X509Certificate
        }
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
