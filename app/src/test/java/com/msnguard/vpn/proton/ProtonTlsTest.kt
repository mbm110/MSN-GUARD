package com.msnguard.vpn.proton

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import org.bouncycastle.jce.provider.BouncyCastleProvider

class ProtonTlsTest {

    private val seed = ByteArray(32) { index -> (index + 1).toByte() }
    private val pkcs8Prefix = "302e020100300506032b657004220420"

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

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
