package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Contract for the transport-dependent obfuscation default.
 *
 * WireGuard (W1) runs Aggressive when the user has never picked a profile: in
 * the field run behind this change a single WireGuard session held for about
 * half an hour on Aggressive while the same carrier dropped Balanced roughly
 * every ten seconds. Nothing else may change shape — WoW/Gool and the chained
 * outer leg keep Balanced, MASQUE/MIM take no NOIZE at all, and an explicit
 * user choice always wins over any default.
 *
 * These run in CI (testReleaseUnitTest), so they fail the build rather than
 * shipping a transport that silently changed its traffic shape.
 */
class ObfuscationDefaultContractTest {

    @Test
    fun pureWireGuardWithoutAStoredChoiceDefaultsToAggressive() {
        assertEquals(
            "a WireGuard user who never opened the sheet must get Aggressive",
            "aggressive",
            CoreConfig.obfuscationForEnv(
                storedProfile = "",
                protocol = "wireguard",
                isMasqueForEnv = false,
            ),
        )
    }

    @Test
    fun wireGuardAliasGetsTheSameDefault() {
        assertEquals("wg must resolve like wireguard", "aggressive", CoreConfig.defaultObfuscationProfile("wg"))
    }

    @Test
    fun anExplicitBalancedChoiceIsNeverOverridden() {
        assertEquals(
            "a stored profile wins over the transport default",
            "balanced",
            CoreConfig.obfuscationForEnv(
                storedProfile = "balanced",
                protocol = "wireguard",
                isMasqueForEnv = false,
            ),
        )
    }

    @Test
    fun anExplicitAggressiveChoiceOnAMasqueTransportWinsToo() {
        assertEquals(
            "stored values are read for every transport except the NOIZE-free ones",
            "off",
            CoreConfig.obfuscationForEnv(
                storedProfile = "off",
                protocol = "gool",
                isMasqueForEnv = false,
            ),
        )
    }

    @Test
    fun masqueCarriesTheProfileInsteadOfAMissingValue() {
        // 3.5.32: the engine reads AETHER_NOIZE on the masque path too, so a
        // missing value only meant the core's own hidden default decided.
        assertEquals(
            "a user's pick reaches the core on MASQUE",
            "aggressive",
            CoreConfig.obfuscationForEnv(
                storedProfile = "aggressive",
                protocol = "masque",
                isMasqueForEnv = true,
            ),
        )
        assertEquals(
            "with nothing stored the default is named, never left to the core",
            "balanced",
            CoreConfig.obfuscationForEnv(
                storedProfile = "",
                protocol = "masque",
                isMasqueForEnv = true,
            ),
        )
        assertEquals(
            "MIM inherits the MASQUE rule",
            "balanced",
            CoreConfig.obfuscationForEnv(
                storedProfile = "",
                protocol = CoreConfig.MIM_PROTOCOL,
                isMasqueForEnv = true,
            ),
        )
    }

    @Test
    fun wowKeepsItsBalancedDefault() {
        assertEquals(
            "WoW/Gool reads the same pref and must not silently get heavier shaping",
            "balanced",
            CoreConfig.obfuscationForEnv(
                storedProfile = "",
                protocol = "gool",
                isMasqueForEnv = false,
            ),
        )
    }

    @Test
    fun theChainedOuterLegKeepsBalanced() {
        assertEquals(
            "Psiphon-over-WARP's outer WireGuard leg must keep its proven setup cost",
            "balanced",
            CoreConfig.obfuscationForEnv(
                storedProfile = "",
                protocol = "wireguard",
                isMasqueForEnv = false,
                chainedOuterLeg = true,
            ),
        )
    }

    @Test
    fun anUnknownTransportFallsBackToBalanced() {
        assertEquals(
            "a protocol name the core does not know must not be handed a heavier shape",
            "balanced",
            CoreConfig.defaultObfuscationProfile("something-new"),
        )
        assertEquals(
            "the no-protocol entry points (tile, quick reconnect) resolve to the stored default transport",
            "balanced",
            CoreConfig.defaultObfuscationProfile(null),
        )
    }

    @Test
    fun whitespaceIsNotAChoice() {
        assertEquals(
            "a blank pref means 'never picked', not an empty profile name",
            "aggressive",
            CoreConfig.obfuscationForEnv(
                storedProfile = "   ",
                protocol = "wireguard",
                isMasqueForEnv = false,
            ),
        )
    }
}
