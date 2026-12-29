package com.msnguard.vpn.proton

import java.security.MessageDigest
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtonInnerWireGuardTest {

    // Dummy fixed seeds and keys only. Never real key material.
    private val edSeed = ByteArray(32) { 7 }
    private val tunnelSeed = ByteArray(32) { 3 }
    private val peerKey = b64(ByteArray(32) { 9 })

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    private fun node(
        publicKey: String = peerKey,
        host: String = "9.9.9.9",
        port: Int = 51820,
    ) = ProtonNode(
        meta = ProtonNodeMeta(id = "n1", name = "NL#1", country = "NL", city = "Amsterdam", load = 10),
        state = "Enabled",
        domain = "node.example.com",
        host = host,
        port = port,
        publicKey = publicKey,
        label = null,
    )

    private fun record(
        node: ProtonNode = node(),
        ed: String = b64(edSeed),
        tunnel: String? = null,
    ) = ProtonRecord(
        id = "11111111-1111-1111-1111-111111111111",
        revision = 1,
        name = "profile",
        identity = "login",
        apiIdentity = ProtonIdentity("appver", "agent", "en"),
        session = ProtonSession(),
        ed25519Seed = ed,
        maxTier = 2,
        node = node,
        serverCatalog = emptyList(),
        retiredSessions = emptyList(),
        catalogRevision = "22222222-2222-2222-2222-222222222222",
        tunnelSeed = tunnel,
        permissionsAt = 0,
    )

    private val resolved = ProtonResolvedEndpoint(host = "9.9.9.9", port = 51820, tlsName = "node.example.com")

    /** Restates the derivation: SHA-512 of the seed, first 32 bytes, clamped. */
    private fun expectedPrivate(seed: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-512").digest(seed).copyOfRange(0, 32)
        d[0] = (d[0].toInt() and 248).toByte()
        d[31] = ((d[31].toInt() and 127) or 64).toByte()
        return b64(d)
    }

    private fun reasonOf(block: () -> Unit): String =
        try {
            block()
            "none"
        } catch (e: ProtonFailure) {
            e.reason
        }

    @Test
    fun clientAddressIsFixedSlash32() {
        assertEquals("10.2.0.2/32", ProtonInnerWireGuard.build(record(), resolved).address)
    }

    @Test
    fun dnsIsFixedServer() {
        assertEquals("10.2.0.1", ProtonInnerWireGuard.build(record(), resolved).dns)
    }

    @Test
    fun allowedIpsAreBothFamilies() {
        assertEquals("0.0.0.0/0, ::/0", ProtonInnerWireGuard.build(record(), resolved).allowedIps)
    }

    @Test
    fun persistentKeepaliveIs60() {
        assertEquals(60, ProtonInnerWireGuard.build(record(), resolved).persistentKeepalive)
    }

    @Test
    fun mtuDefaultsTo1280() {
        assertEquals(1280, ProtonInnerWireGuard.build(record(), resolved).mtu)
    }

    @Test
    fun endpointIsResolvedHostAndPort() {
        assertEquals("9.9.9.9:51820", ProtonInnerWireGuard.build(record(), resolved).endpoint)
    }

    @Test
    fun publicKeyIsPeerNodeKey() {
        assertEquals(peerKey, ProtonInnerWireGuard.build(record(), resolved).publicKey)
    }

    @Test
    fun noPresharedKeyField() {
        val names = ProtonInnerWireGuard.Params::class.java.declaredFields.map { it.name.lowercase() }
        assertTrue(names.none { it.contains("preshared") })
    }

    @Test
    fun privateKeyIsClampedSha512OfEdSeedWhenNoTunnelSeed() {
        assertEquals(expectedPrivate(edSeed), ProtonInnerWireGuard.build(record(), resolved).privateKey)
    }

    @Test
    fun privateKeyPrefersTunnelSeed() {
        val p = ProtonInnerWireGuard.build(record(tunnel = b64(tunnelSeed)), resolved)
        assertEquals(expectedPrivate(tunnelSeed), p.privateKey)
    }

    @Test
    fun badTunnelSeedLengthIsInvalidSavedKey() {
        val r = record(tunnel = b64(ByteArray(31) { 1 }))
        assertEquals("invalid_saved_key", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun badEdSeedLengthIsInvalidSavedKey() {
        val r = record(ed = b64(ByteArray(33) { 1 }))
        assertEquals("invalid_saved_key", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun malformedSeedBase64IsInvalidSavedKey() {
        val r = record(ed = "!!!not-base64!!!")
        assertEquals("invalid_saved_key", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun resolvedEndpointMustMatchStoredNode() {
        val other = ProtonResolvedEndpoint(host = "8.8.8.8", port = 51820, tlsName = "node.example.com")
        assertEquals("profile_revision_mismatch", reasonOf { ProtonInnerWireGuard.build(record(), other) })
        val otherPort = ProtonResolvedEndpoint(host = "9.9.9.9", port = 443, tlsName = "node.example.com")
        assertEquals("profile_revision_mismatch", reasonOf { ProtonInnerWireGuard.build(record(), otherPort) })
    }

    @Test
    fun nonIpv4HostIsInvalidNode() {
        val r = record(node = node(host = "example.com"))
        assertEquals("invalid_node", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun nonBase64PeerKeyIsInvalidNode() {
        val r = record(node = node(publicKey = "!".repeat(44)))
        assertEquals("invalid_node", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun allZeroPeerKeyIsInvalidNode() {
        val r = record(node = node(publicKey = b64(ByteArray(32))))
        assertEquals("invalid_node", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun peerKeyOfWrongDecodedLengthIsInvalidNode() {
        // 44 chars without padding decodes to 33 bytes.
        val r = record(node = node(publicKey = "A".repeat(44)))
        assertEquals("invalid_node", reasonOf { ProtonInnerWireGuard.build(r, resolved) })
    }

    @Test
    fun errorsNeverCarryKeyMaterial() {
        val badSeed = b64(ByteArray(31) { 5 })
        val reason = reasonOf { ProtonInnerWireGuard.build(record(ed = badSeed), resolved) }
        assertFalse(reason.contains(badSeed))
        assertFalse(reason.contains("BQUF"))
    }

    @Test
    fun paramsToStringRedactsPrivateKey() {
        val p = ProtonInnerWireGuard.build(record(), resolved)
        assertFalse(p.toString().contains(p.privateKey))
    }
}
