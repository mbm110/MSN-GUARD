package com.msnguard.vpn.foxy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Hostname-bypass matching rules. These run in CI (testReleaseUnitTest), so the
 * label-boundary semantics that keep `notbankmellat.ir` on the relay are pinned
 * by an executable test rather than by reading the Kotlin.
 */
class IranDomainBypassTest {
    private val listed = setOf("bankmellat.ir", "mci.ir", "gov.ir")

    @Test
    fun exactHostMatches() {
        assertTrue(matchesListedHost("bankmellat.ir", listed))
    }

    @Test
    fun subdomainMatches() {
        assertTrue(matchesListedHost("www.bankmellat.ir", listed))
        assertTrue(matchesListedHost("ib.bankmellat.ir", listed))
        assertTrue(matchesListedHost("a.b.c.mci.ir", listed))
    }

    @Test
    fun lookAlikeSuffixDoesNotMatch() {
        assertFalse(matchesListedHost("notbankmellat.ir", listed))
        assertFalse(matchesListedHost("bankmellat.ir.example.com", listed))
        assertFalse(matchesListedHost("evilgov.ir", listed))
    }

    @Test
    fun caseAndTrailingDotAreNormalised() {
        assertTrue(matchesListedHost("WWW.BankMellat.IR.", listed))
    }

    @Test
    fun addressLiteralsNeverMatch() {
        assertFalse(matchesListedHost("5.22.3.10", listed))
        assertFalse(matchesListedHost("2001:db8::1", listed))
        assertFalse(matchesListedHost("100.64.0.7", listed))
    }

    @Test
    fun emptyAndGarbageHostsAreRejected() {
        assertFalse(matchesListedHost("", listed))
        assertFalse(matchesListedHost("   ", listed))
        assertNull(normalizeHostname(""))
        assertNull(normalizeHostname("not a host"))
    }

    @Test
    fun emptyListMatchesNothing() {
        assertFalse(matchesListedHost("bankmellat.ir", emptySet()))
    }
}
