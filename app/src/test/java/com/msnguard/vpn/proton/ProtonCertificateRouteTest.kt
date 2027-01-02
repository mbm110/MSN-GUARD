package com.msnguard.vpn.proton

import java.io.File
import java.nio.file.Files
import java.util.Base64
import java.util.Collections
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The certificate request's route: the page's actions keep the engine's own
 * transport, while one connect-time call can be sent over the carrier's SOCKS
 * door by passing that transport in. Only the exchange is faked.
 */
class ProtonCertificateRouteTest {

    private val seed: String = Base64.getEncoder().encodeToString(ByteArray(32) { (it + 40).toByte() })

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

    private val meta = ProtonNodeMeta(id = "n1", name = "CH-n1", country = "CH", city = "Zurich", load = 5)

    private fun record(): ProtonRecord = ProtonRecord(
        version = 5,
        id = UUID.randomUUID().toString(),
        revision = 1,
        name = "Proton guest",
        identity = "login",
        apiIdentity = device.identity(),
        session = ProtonSession("uid-1", "access-1", "refresh-1", "u-1"),
        ed25519Seed = seed,
        certificateChain = "",
        expiresAt = 0,
        refreshAt = 0,
        maxTier = 2,
        node = ProtonNode(
            meta = meta,
            state = "",
            domain = "ch.example.com",
            host = "185.159.157.10",
            port = 51820,
            publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { (it + 1).toByte() }),
            label = null,
        ),
        serverCatalog = listOf(meta),
        retiredSessions = emptyList(),
        catalogRevision = UUID.randomUUID().toString(),
        permissionsAt = 11,
    )

    private class Cipher : ProtonCipher {
        override fun seal(id: String, plain: ByteArray): ByteArray = plain
        override fun open(id: String, sealed: ByteArray): ByteArray = sealed
    }

    private class MarkerTransport(private val marker: String) : ProtonTransport {
        val seen: MutableList<ProtonHttpRequest> = Collections.synchronizedList(ArrayList())
        override fun exchange(request: ProtonHttpRequest, cancel: ProtonCancel?): ProtonHttpResponse {
            seen.add(request)
            return ProtonHttpResponse(transportFailure = marker)
        }
    }

    private class NoInteraction : ProtonInteraction {
        override fun phase(name: String) = Unit
        override fun totp(cancel: ProtonCancel): String = throw ProtonFailure("verification_unavailable")
        override fun verify(challenge: String, methods: List<String>, cancel: ProtonCancel): Pair<String, String> =
            throw ProtonFailure("verification_unavailable")
    }

    private fun store(): ProtonStore {
        val dir = Files.createTempDirectory("proton-route").toFile()
        dir.deleteOnExit()
        return ProtonStore(dir as File, Cipher())
    }

    private fun reasonOf(block: () -> Unit): String = try {
        block()
        "no failure"
    } catch (failure: ProtonFailure) {
        failure.reason
    }

    @Test
    fun aConnectTimeCallCanGoOverTheCarrier() {
        val store = store()
        val value = record()
        store.save(value)
        val engineTransport = MarkerTransport("engine_transport")
        val carrierTransport = MarkerTransport("carrier_transport")
        val engine = ProtonEngine(store, engineTransport, device, { 1_700_000_000L }, { null })

        val reason = reasonOf {
            engine.ensureCertificate(value.id, NoInteraction(), ProtonCancel(), carrierTransport)
        }

        assertEquals("carrier_transport", reason)
        assertTrue(carrierTransport.seen.isNotEmpty())
        assertTrue(engineTransport.seen.isEmpty())
        assertEquals(
            "/vpn/v1/certificate",
            carrierTransport.seen.first().url.removePrefix(PROTON_API_ORIGIN),
        )
    }

    @Test
    fun withoutOneTheEngineTransportIsUsed() {
        val store = store()
        val value = record()
        store.save(value)
        val engineTransport = MarkerTransport("engine_transport")
        val engine = ProtonEngine(store, engineTransport, device, { 1_700_000_000L }, { null })

        val reason = reasonOf {
            engine.ensureCertificate(value.id, NoInteraction(), ProtonCancel())
        }

        assertEquals("engine_transport", reason)
        assertTrue(engineTransport.seen.isNotEmpty())
    }

    @Test
    fun connectedRotateAndRefreshCallsCanGoOverTheCarrier() {
        val rotateStore = store()
        val rotateValue = record()
        rotateStore.save(rotateValue)
        val rotateEngineTransport = MarkerTransport("engine_transport")
        val rotateCarrier = MarkerTransport("carrier_transport")
        val rotateEngine = ProtonEngine(rotateStore, rotateEngineTransport, device, { 1_700_000_000L }, { null })
        val rotateReason = reasonOf {
            rotateEngine.rotateConnection(
                rotateValue.id,
                rotateValue,
                NoInteraction(),
                ProtonCancel(),
                rotateCarrier,
            )
        }
        assertEquals("carrier_transport", rotateReason)
        assertTrue(rotateCarrier.seen.isNotEmpty())
        assertTrue(rotateEngineTransport.seen.isEmpty())

        val refreshStore = store()
        val refreshValue = record()
        refreshStore.save(refreshValue)
        val refreshEngineTransport = MarkerTransport("engine_transport")
        val refreshCarrier = MarkerTransport("carrier_transport")
        val refreshEngine = ProtonEngine(refreshStore, refreshEngineTransport, device, { 1_700_000_000L }, { null })
        val refreshReason = reasonOf {
            refreshEngine.refreshConnection(
                refreshValue.id,
                refreshValue,
                NoInteraction(),
                ProtonCancel(),
                refreshCarrier,
            )
        }
        assertEquals("carrier_transport", refreshReason)
        assertTrue(refreshCarrier.seen.isNotEmpty())
        assertTrue(refreshEngineTransport.seen.isEmpty())
    }
}
