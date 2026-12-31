package com.msnguard.vpn.proton

import java.io.IOException
import java.io.InputStream
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The data-path proof: one real HTTP request over the socket under test, and
 * only the reference's 204 answer counts. Real loopback sockets are used here
 * because the whole point of the proof is that a listener alone is not one.
 */
class ProtonDataPathTest {

    private fun withServer(handler: (InputStream, java.io.OutputStream) -> Unit, block: (Int) -> Unit) {
        val server = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"))
        val worker = thread(isDaemon = true) {
            try {
                server.accept().use { client ->
                    handler(client.getInputStream(), client.getOutputStream())
                }
            } catch (_: IOException) {
            } finally {
                runCatching { server.close() }
            }
        }
        try {
            block(server.localPort)
        } finally {
            runCatching { server.close() }
            worker.join(2_000)
        }
    }

    private fun readHead(input: InputStream): String {
        val buffer = ByteArray(1024)
        val read = input.read(buffer)
        return if (read <= 0) "" else String(buffer, 0, read, Charsets.US_ASCII)
    }

    @Test
    fun theRequestIsTheReferenceProbe() {
        val text = String(ProtonDataPath.request(), Charsets.US_ASCII)
        assertEquals(
            "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n" +
                "User-Agent: MSN-GUARD\r\n\r\n",
            text,
        )
    }

    @Test
    fun aTwoHundredAndFourIsTheOnlyProof() {
        withServer({ input, output ->
            readHead(input)
            output.write("HTTP/1.1 204 No Content\r\n\r\n".toByteArray(Charsets.US_ASCII))
            output.flush()
        }) { port ->
            val elapsed = ProtonDataPath.probe({ Socket("127.0.0.1", port) })
            assertTrue("a 204 must verify the data path", elapsed != null)
            assertTrue("the proof measures a round trip", elapsed!! >= 0L)
        }
    }

    @Test
    fun anotherStatusIsNotAProof() {
        withServer({ input, output ->
            readHead(input)
            output.write("HTTP/1.1 200 OK\r\n\r\n".toByteArray(Charsets.US_ASCII))
            output.flush()
        }) { port ->
            assertNull(ProtonDataPath.probe({ Socket("127.0.0.1", port) }))
        }
    }

    @Test
    fun anAnswerThatIsNotHttpIsNotAProof() {
        withServer({ input, output ->
            readHead(input)
            output.write("SSH-2.0-OpenSSH\r\n".toByteArray(Charsets.US_ASCII))
            output.flush()
        }) { port ->
            assertNull(ProtonDataPath.probe({ Socket("127.0.0.1", port) }))
        }
    }

    @Test
    fun aSilentListenerIsNotAProof() {
        withServer({ input, _ ->
            readHead(input)
            Thread.sleep(2_000)
        }) { port ->
            assertNull(ProtonDataPath.probe({ Socket("127.0.0.1", port) }, responseTimeoutMillis = 150))
        }
    }

    @Test
    fun aDoorThatCannotDialIsNotAProof() {
        assertNull(ProtonDataPath.probe({ throw IOException("carrier_refused") }))
    }

    @Test
    fun theHeadIsTheFirstLineOnly() {
        assertEquals(204, ProtonDataPath.statusCode("HTTP/1.1 204 No Content\r\nX-A: b\r\n\r\n"))
        assertNull(ProtonDataPath.statusCode("HTTP/1.1\r\n"))
        assertNull(ProtonDataPath.statusCode(""))
        assertNull(ProtonDataPath.statusCode("220 smtp ready"))
    }

    @Test
    fun theProbeValuesAreTheReferenceOnes() {
        assertEquals("www.gstatic.com", ProtonDataPath.PROBE_HOST)
        assertEquals("/generate_204", ProtonDataPath.PROBE_PATH)
        assertEquals(80, ProtonDataPath.PROBE_PORT)
        assertEquals(204, ProtonDataPath.EXPECTED_STATUS)
        assertEquals(6_000L, ProtonDataPath.RESPONSE_TIMEOUT_MILLIS)
        assertEquals(10_000L, ProtonDataPath.VERIFY_TIMEOUT_MILLIS)
        assertArrayEquals(ProtonDataPath.request(), ProtonDataPath.request())
    }
}
