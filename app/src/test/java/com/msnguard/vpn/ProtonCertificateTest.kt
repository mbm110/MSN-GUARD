package com.msnguard.vpn

import com.msnguard.vpn.proton.PROTON_API_ORIGIN
import com.msnguard.vpn.proton.ProtonCancel
import com.msnguard.vpn.proton.ProtonCipher
import com.msnguard.vpn.proton.ProtonCrypto
import com.msnguard.vpn.proton.ProtonDevice
import com.msnguard.vpn.proton.ProtonEngine
import com.msnguard.vpn.proton.ProtonHttpRequest
import com.msnguard.vpn.proton.ProtonHttpResponse
import com.msnguard.vpn.proton.ProtonJobView
import com.msnguard.vpn.proton.ProtonNode
import com.msnguard.vpn.proton.ProtonNodeMeta
import com.msnguard.vpn.proton.ProtonRecord
import com.msnguard.vpn.proton.ProtonSession
import com.msnguard.vpn.proton.ProtonStore
import com.msnguard.vpn.proton.ProtonTransport
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.Collections
import java.util.Date
import java.util.UUID

/**
 * 3.5.60 — the Proton certificate action: request, parsing, validation,
 * reuse window, failure handling and the atomic save. Only the HTTPS
 * exchange is faked; every case drives [ProtonEngine.command] as the page does.
 */
class ProtonCertificateTest {

    private val now = 1_700_000_000L

    private val seedBytes: ByteArray = ByteArray(32) { (it + 40).toByte() }
    private val seed: String = Base64.getEncoder().encodeToString(seedBytes)
    private val leafPublic: ByteArray = Ed25519PrivateKeyParameters(seedBytes, 0).generatePublicKey().encoded
    private val otherPublic: ByteArray = ByteArray(32) { (it + 7).toByte() }

    private val bc = BouncyCastleProvider()

    private val signer by lazy {
        val pkcs8 = PrivateKeyInfo(
            AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519),
            DEROctetString(seedBytes),
        ).encoded
        val key = KeyFactory.getInstance("Ed25519", bc).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        JcaContentSignerBuilder("Ed25519").setProvider(bc).build(key)
    }

    private val publicKey: String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (it + 1).toByte() })

    private val device = ProtonDevice(
        osRelease = "14",
        brand = "Google",
        model = "Pixel",
        locale = "de-DE",
        isTv = false,
        appLanguage = "en",
        timezone = "UTC",
        deviceName = 123456789L,
        regionCode = "DE",
        timezoneOffset = 0,
        rooted = false,
        fontSize = "1.0",
        storage = 64.0,
        darkMode = false,
        keyboards = listOf("com.example.ime"),
    )

    /** A real Ed25519 leaf certificate; the validator reads only the leaf. */
    private fun leafDer(
        notBefore: Long,
        notAfter: Long,
        pub: ByteArray = leafPublic,
        serial: Long = 1L,
    ): ByteArray {
        val name = X500Name("CN=msn-guard-test")
        val holder = X509v3CertificateBuilder(
            name,
            BigInteger.valueOf(serial),
            Date(notBefore * 1000),
            Date(notAfter * 1000),
            name,
            SubjectPublicKeyInfo(AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519), pub),
        ).build(signer)
        return holder.encoded
    }

    private fun pem(der: ByteArray): String = ProtonCrypto.pem("CERTIFICATE", der)

    private fun chainOf(ders: List<ByteArray>): String = ders.joinToString("\n") { pem(it) }

    private fun chainOf(vararg ders: ByteArray): String = chainOf(ders.toList())

    /** A certificate good now, refreshing later: the normal shape from the server. */
    private fun goodChain(): String = chainOf(leafDer(now - 100, now + 3600))

    private fun meta(id: String): ProtonNodeMeta =
        ProtonNodeMeta(id = id, name = "CH-$id", country = "CH", city = "Zurich", load = 5)

    private fun node(): ProtonNode = ProtonNode(
        meta = meta("n1"),
        state = "",
        domain = "ch.example.com",
        host = "185.159.157.10",
        port = 51820,
        publicKey = publicKey,
        label = null,
    )

    private fun record(
        chain: String = "",
        expiresAt: Long = 0,
        refreshAt: Long = 0,
    ): ProtonRecord = ProtonRecord(
        version = 5,
        id = UUID.randomUUID().toString(),
        revision = 1,
        name = "Proton guest",
        identity = "login",
        apiIdentity = device.identity(),
        session = ProtonSession("uid-1", "access-1", "refresh-1", "u-1"),
        ed25519Seed = seed,
        certificateChain = chain,
        expiresAt = expiresAt,
        refreshAt = refreshAt,
        maxTier = 2,
        node = node(),
        serverCatalog = listOf(meta("n1")),
        retiredSessions = emptyList(),
        catalogRevision = UUID.randomUUID().toString(),
        permissionsAt = 11,
    )

    private class Cipher : ProtonCipher {
        @Volatile var failSeal = false
        override fun seal(id: String, plain: ByteArray): ByteArray {
            if (failSeal) throw IllegalStateException("disk full")
            return plain
        }
        override fun open(id: String, sealed: ByteArray): ByteArray = sealed
    }

    private fun newDir(): File {
        val dir = Files.createTempDirectory("proton-cert").toFile()
        dir.deleteOnExit()
        return dir
    }

    private class FakeTransport(
        private val handle: (ProtonHttpRequest) -> ProtonHttpResponse,
    ) : ProtonTransport {
        val seen: MutableList<ProtonHttpRequest> = Collections.synchronizedList(ArrayList())
        override fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse {
            seen.add(request)
            return handle(request)
        }
    }

    private fun reply(status: Int, body: JSONObject): ProtonHttpResponse = ProtonHttpResponse(
        status = status,
        body = body.toString().toByteArray(Charsets.UTF_8),
    )

    private fun certificateBody(chain: String, expiresAt: Long, refreshAt: Long): JSONObject = JSONObject()
        .put("Code", 1000)
        .put("Certificate", chain)
        .put("ExpirationTime", expiresAt)
        .put("RefreshTime", refreshAt)

    private fun certificateReply(
        chain: String = goodChain(),
        expiresAt: Long = now + 3600,
        refreshAt: Long = now + 1800,
    ): ProtonHttpResponse = reply(200, certificateBody(chain, expiresAt, refreshAt))

    private fun path(request: ProtonHttpRequest): String = request.url.removePrefix(PROTON_API_ORIGIN)

    private fun engineFor(store: ProtonStore, transport: ProtonTransport): ProtonEngine =
        ProtonEngine(store, transport, device, { now }, { null })

    private fun awaitFinished(engine: ProtonEngine, timeoutMs: Long = 20000L): ProtonJobView {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last: ProtonJobView? = null
        while (System.currentTimeMillis() < deadline) {
            val view = engine.snapshot().job
            last = view
            if (view != null && view.state !in setOf("running", "waiting_totp", "waiting_verification", "waiting_node")) {
                Thread.sleep(60)
                return view
            }
            Thread.sleep(10)
        }
        throw AssertionError("job did not finish: $last")
    }

    /** Saves [value], runs one certificate action to its end and returns the finished job. */
    private fun runCertificate(store: ProtonStore, transport: ProtonTransport, value: ProtonRecord): ProtonJobView {
        store.save(value)
        val engine = engineFor(store, transport)
        val start = engine.command("certificate", profileId = value.id)
        assertNotNull("the action must start a job", start.job)
        return awaitFinished(engine)
    }

    private fun certificateCalls(transport: FakeTransport): List<ProtonHttpRequest> =
        transport.seen.filter { path(it) == "/vpn/v1/certificate" }

    @Test
    fun requestBodyIsExactlyTheSpecifiedFields() {
        val store = ProtonStore(newDir(), Cipher())
        val transport = FakeTransport { certificateReply() }

        runCertificate(store, transport, record())

        val calls = certificateCalls(transport)
        assertEquals(1, calls.size)
        val call = calls.single()
        assertEquals("POST", call.method)
        val body = JSONObject(String(call.body!!, Charsets.UTF_8))
        assertEquals(
            setOf("ClientPublicKey", "ClientPublicKeyMode", "DeviceName", "Mode", "Features"),
            body.keys().asSequence().toSet(),
        )
        assertEquals(ProtonCrypto.KeyMaterial.fromSeed(seedBytes)!!.spkiPem(), body.getString("ClientPublicKey"))
        assertEquals("EC", body.getString("ClientPublicKeyMode"))
        assertEquals("MSN-GUARD", body.getString("DeviceName"))
        assertEquals("session", body.getString("Mode"))
        assertEquals(0, body.getJSONArray("Features").length())
    }

    @Test
    fun requestCarriesTheRecordSession() {
        val store = ProtonStore(newDir(), Cipher())
        val transport = FakeTransport { certificateReply() }

        runCertificate(store, transport, record())

        val headers = certificateCalls(transport).single().headers
        assertEquals("uid-1", headers["x-pm-uid"])
        assertEquals("Bearer access-1", headers["authorization"])
    }

    @Test
    fun successSavesChainAndTimesAndReplacesTheDeferredEmptyState() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val chain = goodChain()
        val transport = FakeTransport { certificateReply(chain = chain) }

        val view = runCertificate(store, transport, value)

        assertNull(view.failure)
        val saved = store.load(value.id)
        assertEquals(chain, saved.certificateChain)
        assertEquals(now + 3600, saved.expiresAt)
        assertEquals(now + 1800, saved.refreshAt)
    }

    @Test
    fun saveAndReloadRoundTripKeepsTheCertificate() {
        val dir = newDir()
        val value = record()
        val chain = goodChain()
        val view = runCertificate(ProtonStore(dir, Cipher()), FakeTransport { certificateReply(chain = chain) }, value)
        assertEquals("the run must succeed", null, view.failure)

        val reloaded = ProtonStore(dir, Cipher()).load(value.id)
        assertEquals(chain, reloaded.certificateChain)
        assertEquals(now + 3600, reloaded.expiresAt)
        assertEquals(now + 1800, reloaded.refreshAt)
    }

    @Test
    fun missingOrMistypedResponseFieldsAreAnExplicitInvalidResponse() {
        val missing = listOf("Certificate", "ExpirationTime", "RefreshTime")
        for (field in missing) {
            val store = ProtonStore(newDir(), Cipher())
            val value = record()
            val body = certificateBody(goodChain(), now + 3600, now + 1800)
            body.remove(field)
            val view = runCertificate(store, FakeTransport { reply(200, body) }, value)
            assertEquals("missing $field", "invalid_certificate_response", view.failure)
            assertEquals("", store.load(value.id).certificateChain)
        }
        val mistyped = listOf(
            "Certificate" to JSONObject.NULL,
            "ExpirationTime" to "soon",
            "RefreshTime" to JSONArray(),
        )
        for ((field, bad) in mistyped) {
            val store = ProtonStore(newDir(), Cipher())
            val body = certificateBody(goodChain(), now + 3600, now + 1800)
            body.put(field, bad)
            val view = runCertificate(store, FakeTransport { reply(200, body) }, record())
            assertEquals("mistyped $field", "invalid_certificate_response", view.failure)
        }
    }

    @Test
    fun httpFailureOrWrongApiCodeFailsTheJobAndSavesNothing() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val view = runCertificate(store, FakeTransport { reply(400, JSONObject().put("Code", 2000)) }, value)
        assertNotNull(view.failure)
        assertEquals("", store.load(value.id).certificateChain)
    }

    /** One bad certificate, its expected reason, and the times the response carries. */
    private class Bad(val name: String, val chain: String, val expiresAt: Long, val refreshAt: Long, val reason: String)

    @Test
    fun validationRulesRejectEachBadCertificateAndSaveNothing() {
        val ok = now + 3600
        val cases = listOf(
            Bad("chain over 49152 bytes", pem(leafDer(now - 100, ok)) + "A".repeat(49152), ok, now + 1800, "invalid_certificate"),
            Bad("nine distinct certificates", chainOf((1L..9L).map { leafDer(now - 100, ok, serial = it) }), ok, now + 1800, "invalid_certificate"),
            Bad("whitespace inside the base64 body", pem(leafDer(now - 100, ok)).replaceFirst("\n", "\n\t"), ok, now + 1800, "invalid_certificate"),
            Bad("leaf key is not the local key", chainOf(leafDer(now - 100, ok, pub = otherPublic)), ok, now + 1800, "invalid_certificate"),
            Bad("notBefore after RefreshTime", chainOf(leafDer(now - 100, ok)), ok, now - 200, "certificate_time"),
            Bad("notAfter differs from ExpirationTime", chainOf(leafDer(now - 100, ok)), ok + 1, now + 1800, "certificate_time"),
            Bad("RefreshTime not before ExpirationTime", chainOf(leafDer(now - 100, ok)), ok, ok, "certificate_time"),
        )
        for (case in cases) {
            val store = ProtonStore(newDir(), Cipher())
            val value = record()
            val transport = FakeTransport { certificateReply(case.chain, case.expiresAt, case.refreshAt) }
            val view = runCertificate(store, transport, value)
            assertEquals(case.name, case.reason, view.failure)
            assertEquals(case.name, "", store.load(value.id).certificateChain)
        }
    }

    @Test
    fun eightDistinctCertificatesAreAccepted() {
        val store = ProtonStore(newDir(), Cipher())
        val chain = chainOf((1L..8L).map { leafDer(now - 100, now + 3600, serial = it) })
        val view = runCertificate(store, FakeTransport { certificateReply(chain = chain) }, record())
        assertNull(view.failure)
    }

    @Test
    fun reuseWindowBoundaryIsExactlyOneHundredEightyOneSeconds() {
        for ((remaining, fetches) in listOf(179L to 1, 180L to 1, 181L to 0)) {
            val store = ProtonStore(newDir(), Cipher())
            val expiresAt = now + remaining
            val chain = chainOf(leafDer(now - 100, expiresAt))
            val transport = FakeTransport { certificateReply() }
            val view = runCertificate(store, transport, record(chain, expiresAt, now + 50))
            assertNull("remaining=$remaining", view.failure)
            assertEquals("remaining=$remaining", fetches, certificateCalls(transport).size)
        }
    }

    @Test
    fun aValidCachedCertificateIsReusedWithoutAnyApiCall() {
        val store = ProtonStore(newDir(), Cipher())
        val chain = chainOf(leafDer(now - 100, now + 3600))
        val transport = FakeTransport { error("no call expected") }
        val value = record(chain, now + 3600, now + 1800)
        val view = runCertificate(store, transport, value)
        assertNull(view.failure)
        assertEquals(0, transport.seen.size)
        assertEquals(chain, store.load(value.id).certificateChain)
    }

    @Test
    fun aCachedCertificatePastItsRefreshTimeIsStillReused() {
        val store = ProtonStore(newDir(), Cipher())
        val chain = chainOf(leafDer(now - 100, now + 3600))
        val transport = FakeTransport { error("no call expected") }
        val view = runCertificate(store, transport, record(chain, now + 3600, now - 10))
        assertNull(view.failure)
        assertEquals(0, transport.seen.size)
    }

    @Test
    fun transientRefreshFailureKeepsAStillValidCertificateAndProceeds() {
        val store = ProtonStore(newDir(), Cipher())
        val chain = chainOf(leafDer(now - 100, now + 100))
        val value = record(chain, now + 100, now + 50)
        val transport = FakeTransport { ProtonHttpResponse(transportFailure = "api_timeout") }
        val view = runCertificate(store, transport, value)
        assertNull("a still-usable certificate must not dead-end the connect", view.failure)
        val kept = store.load(value.id)
        assertEquals(chain, kept.certificateChain)
        assertEquals(now + 100, kept.expiresAt)
        assertEquals(now + 50, kept.refreshAt)
    }

    @Test
    fun freshCertificateWithFutureNotBeforeIsAcceptedDespiteClockBehind() {
        val store = ProtonStore(newDir(), Cipher())
        val ok = now + 3600
        val chain = chainOf(leafDer(now + 10, ok))
        val value = record()
        val view = runCertificate(store, FakeTransport { certificateReply(chain, ok, now + 1800) }, value)
        assertNull("a device clock behind the server must not reject a fresh certificate", view.failure)
        val saved = store.load(value.id)
        assertEquals(chain, saved.certificateChain)
        assertEquals(ok, saved.expiresAt)
        assertEquals(now + 1800, saved.refreshAt)
    }

    @Test
    fun freshCertificatePastAbsoluteExpiryUsesLeafLifetime() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val chain = chainOf(leafDer(now - 7200, now - 10))
        val view = runCertificate(
            store,
            FakeTransport { certificateReply(chain, now - 10, now - 3600) },
            value,
        )
        assertNull("a device clock ahead of the server must not dead-end a fresh certificate", view.failure)
        val saved = store.load(value.id)
        val leafLifetime = 7190L
        val refreshDelay = 3600L
        assertEquals(now + leafLifetime, saved.expiresAt)
        assertEquals(now + refreshDelay, saved.refreshAt)
    }

    @Test
    fun certificateLogsStateAndRefreshWithoutSecrets() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val chain = goodChain()
        ConnectionLog.clear()
        val view = runCertificate(store, FakeTransport { certificateReply(chain = chain) }, value)
        assertNull(view.failure)
        val lines = ConnectionLog.snapshot()
        assertTrue(lines.any { it.contains("Proton: certificate refreshed") })
        val joined = lines.joinToString("\n")
        for (secret in listOf("access-1", "refresh-1", seed, chain)) {
            assertFalse("certificate log leaked secret", joined.contains(secret))
        }
    }

    @Test
    fun transientFailureWithoutAValidCertificateIsAnExplicitFailure() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val transport = FakeTransport { ProtonHttpResponse(transportFailure = "api_transport_failed") }
        val view = runCertificate(store, transport, value)
        assertEquals("api_transport_failed", view.failure)
        assertEquals("", store.load(value.id).certificateChain)
    }

    @Test
    fun aSendFailureIsRetriedLikeTheReferenceApiClient() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        var calls = 0
        val transport = FakeTransport {
            calls += 1
            if (calls == 1) ProtonHttpResponse(transportFailure = "api_transport_failed")
            else certificateReply()
        }
        val view = runCertificate(store, transport, value)
        assertNull(view.failure)
        assertEquals(2, certificateCalls(transport).size)
        assertTrue(store.load(value.id).certificateChain.isNotEmpty())
    }

    @Test
    fun expiredLookingFreshCertificateIsAnchoredLocallyAndNeverRevokes() {
        val store = ProtonStore(newDir(), Cipher())
        val value = record()
        val expired = chainOf(leafDer(now - 7200, now - 10))
        val transport = FakeTransport { certificateReply(expired, now - 10, now - 3600) }
        val view = runCertificate(store, transport, value)
        assertNull("refresh is possible, so the certificate must not dead-end", view.failure)
        assertEquals(expired, store.load(value.id).certificateChain)
        assertEquals(0, transport.seen.count { it.method == "DELETE" })
    }

    @Test
    fun aFailedSaveLeavesTheRecordUntouched() {
        val cipher = Cipher()
        val store = ProtonStore(newDir(), cipher)
        val value = record()
        store.save(value)
        cipher.failSeal = true
        val transport = FakeTransport { certificateReply() }
        val engine = engineFor(store, transport)
        engine.command("certificate", profileId = value.id)
        val view = awaitFinished(engine)
        assertEquals("secure_storage_failed", view.failure)
        cipher.failSeal = false
        assertEquals("", store.load(value.id).certificateChain)
        assertEquals(0L, store.load(value.id).expiresAt)
    }
}
