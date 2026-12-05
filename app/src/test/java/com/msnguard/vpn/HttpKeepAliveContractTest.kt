package com.msnguard.vpn

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Android 8 platform HTTP pool kills the process five minutes after a
 * connection goes idle (full trace in `HttpKeepAlive`). The only lever we have
 * is `http.keepAlive=false`, and it is worthless if it is set to anything but
 * the exact string the platform stack reads, or if the caller skips it.
 *
 * This runs in CI (testReleaseUnitTest) on a plain JVM: the property is a
 * `java.net` fact, so it is checkable without Android.
 */
class HttpKeepAliveContractTest {
    private val previous: String? = System.getProperty(HttpKeepAlive.PROPERTY)

    @After
    fun restoreProperty() {
        val saved = previous
        if (saved == null) System.clearProperty(HttpKeepAlive.PROPERTY)
        else System.setProperty(HttpKeepAlive.PROPERTY, saved)
    }

    @Test
    fun disablingThePoolSetsThePropertyThePlatformReads() {
        System.clearProperty(HttpKeepAlive.PROPERTY)
        assertFalse("precondition: the property must start unset", HttpKeepAlive.isDisabled())

        HttpKeepAlive.disablePlatformPool()

        assertEquals(
            "the platform stack only honours the literal string 'false'",
            "false",
            System.getProperty("http.keepAlive"),
        )
        assertTrue(HttpKeepAlive.isDisabled())
    }

    @Test
    fun itIsIdempotentSoASecondEntryPointCannotUndoIt() {
        HttpKeepAlive.disablePlatformPool()
        HttpKeepAlive.disablePlatformPool()
        assertEquals("false", System.getProperty(HttpKeepAlive.PROPERTY))
    }

    @Test
    fun theConstantMatchesThePropertyNameTheJvmReads() {
        // Guards a typo such as "http.keepalive", which the JVM silently ignores.
        assertEquals("http.keepAlive", HttpKeepAlive.PROPERTY)
        assertEquals("false", HttpKeepAlive.DISABLED)
    }
}
