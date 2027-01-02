package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.5.70: the fingerprint the one upgrade step matches on.
 *
 * The built-in default DNS profile is gone from the app, so its fingerprint was
 * computed once and is a constant now. Nothing can recompute it, which makes
 * the exact shape of [MasterDnsConfigs.identityDigest] the one thing that must
 * never drift: a changed field, order or separator would silently stop the step
 * from matching anything. Every value here is a dummy one — it pins the shape,
 * not the profile. The expected fingerprint is Base64 for the same reason the
 * app's constant is: a 64-character hex literal in the tree is what a pasted
 * config key looks like, and the tree is scanned for one.
 */
class BuiltInProfileIdentityTest {

    private fun config(
        engine: String = "storm",
        domain: String = "example.invalid",
        method: Int = 1,
        remark: String = "Dummy remark",
        resolvers: String = "",
        resolverSource: String = "7629",
        fastMode: Boolean = true,
        healthyResolvers: Int = 8,
        advanced: String = "DUMMY_KEY = 1",
        isLocked: Boolean = true,
        lockPasswordHash: String = "aa:bb",
        expirationDate: Long = 0L,
        allowSharing: Boolean = false,
        boundDeviceId: String = "",
        resolversHidden: Boolean = false,
    ) = MasterDnsConfigs.Config(
        id = "dummy-id",
        remark = remark,
        domain = domain,
        method = method,
        resolvers = resolvers,
        resolverSource = resolverSource,
        advanced = advanced,
        fastMode = fastMode,
        healthyResolvers = healthyResolvers,
        engine = engine,
        isLocked = isLocked,
        lockPasswordHash = lockPasswordHash,
        expirationDate = expirationDate,
        allowSharing = allowSharing,
        boundDeviceId = boundDeviceId,
        resolversHidden = resolversHidden,
    )

    private val key = "dummy-key"

    /** The fingerprint above, Base64 as the app stores its own constant. */
    private val golden = java.util.Base64.getDecoder()
        .decode("noME4xKEexrIarB4troy4VYVVwzoN98iYsYbrtcv8xg=")
        .joinToString("") { "%02x".format(it) }

    @Test
    fun a_known_config_hashes_to_its_known_fingerprint() {
        assertEquals(golden, MasterDnsConfigs.identityDigest(config(), key))
    }

    @Test
    fun the_fingerprint_is_64_lowercase_hex_characters() {
        val digest = MasterDnsConfigs.identityDigest(config(), key)
        assertEquals(64, digest.length)
        assertTrue(digest.matches(Regex("[0-9a-f]{64}")))
    }

    @Test
    fun every_identity_field_changes_the_fingerprint() {
        val base = MasterDnsConfigs.identityDigest(config(), key)
        val variants = listOf(
            config(engine = "masterdns"),
            config(domain = "other.invalid"),
            config(method = 2),
            config(remark = "Other remark"),
            config(resolvers = "1.1.1.1"),
            config(resolverSource = "4785"),
            config(fastMode = false),
            config(healthyResolvers = 32),
            config(advanced = "DUMMY_KEY = 2"),
            config(isLocked = false),
            config(lockPasswordHash = "cc:dd"),
            config(expirationDate = 1L),
            config(allowSharing = true),
            config(boundDeviceId = "0123456789abcdef"),
            config(resolversHidden = true),
        )
        for (variant in variants) {
            assertNotEquals(base, MasterDnsConfigs.identityDigest(variant, key))
        }
    }

    @Test
    fun the_stored_key_is_part_of_the_fingerprint() {
        assertNotEquals(
            MasterDnsConfigs.identityDigest(config(), key),
            MasterDnsConfigs.identityDigest(config(), "another-key"),
        )
        assertNotEquals(
            MasterDnsConfigs.identityDigest(config(), key),
            MasterDnsConfigs.identityDigest(config(), ""),
        )
    }

    @Test
    fun a_configs_id_is_not_part_of_the_fingerprint() {
        // A config's id is fresh on every import, so two copies of one profile
        // never share it — and must still share a fingerprint.
        val copy = config().copy(id = "another-id")
        assertEquals(
            MasterDnsConfigs.identityDigest(config(), key),
            MasterDnsConfigs.identityDigest(copy, key),
        )
    }
}
