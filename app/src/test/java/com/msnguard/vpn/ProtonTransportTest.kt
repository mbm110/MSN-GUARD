package com.msnguard.vpn

import com.msnguard.vpn.proton.ProtonCancel
import com.msnguard.vpn.proton.ProtonHttpRequest
import com.msnguard.vpn.proton.ProtonOkHttpTransport
import com.msnguard.vpn.proton.protonTransportFailure
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLHandshakeException

class ProtonTransportTest {

    @Test
    fun aTimeoutIsApiTimeoutAndWasSubmitted() {
        assertEquals("api_timeout" to false, protonTransportFailure(SocketTimeoutException("timeout")))
    }

    @Test
    fun aTlsFailureIsApiTlsFailed() {
        assertEquals("api_tls_failed" to false, protonTransportFailure(SSLHandshakeException("bad")))
    }

    @Test
    fun aConnectFailureNeverLeftTheDevice() {
        assertEquals("api_transport_failed" to true, protonTransportFailure(ConnectException("refused")))
        assertEquals("api_transport_failed" to true, protonTransportFailure(UnknownHostException("no host")))
    }

    @Test
    fun anyOtherIoFailureIsATransportFailureThatWasSubmitted() {
        assertEquals("api_transport_failed" to false, protonTransportFailure(IOException("reset")))
        val wrapped = IOException("outer", SSLHandshakeException("inner"))
        assertEquals("api_tls_failed" to false, protonTransportFailure(wrapped))
    }

    @Test
    fun aCancelledExchangeStopsBeforeTheNetwork() {
        val cancel = ProtonCancel()
        cancel.cancel()
        val response = ProtonOkHttpTransport().exchange(
            ProtonHttpRequest("GET", "https://vpn-api.proton.me/auth/v4/sessions", emptyMap(), null),
            cancel,
        )
        assertEquals("cancelled", response.transportFailure)
        assertFalse(response.notSubmitted)
    }

    @Test
    fun aUrlOutsideTheApiOriginIsRefusedBeforeAnyNetwork() {
        val response = ProtonOkHttpTransport().exchange(
            ProtonHttpRequest("GET", "https://example.invalid/auth/v4/sessions", emptyMap(), null),
            null,
        )
        assertNotNull(response.transportFailure)
        assertEquals("api_transport_failed", response.transportFailure)
        assertNull(response.lastModified)
        assertEquals(0, response.status)
    }

    @Test
    fun theCancelSignalRunsEachListenerOnceAndForgetsTheRemoved() {
        val cancel = ProtonCancel()
        var runs = 0
        val listener = { runs += 1 }
        cancel.onCancel(listener)
        cancel.cancel()
        cancel.cancel()
        assertEquals(1, runs)
        var late = 0
        cancel.onCancel { late += 1 }
        assertEquals(1, late)
        val fresh = ProtonCancel()
        var removed = 0
        val hook = { removed += 1 }
        fresh.onCancel(hook)
        fresh.offCancel(hook)
        fresh.cancel()
        assertEquals(0, removed)
        assertTrue(fresh.isCancelled)
    }
}
