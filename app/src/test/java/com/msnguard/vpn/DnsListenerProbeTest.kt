package com.msnguard.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

/**
 * 3.4.71: the DNS gate's only sensor, proven on the JVM.
 *
 * The gate no longer waits on an HTTP probe — it waits for the engine's local
 * SOCKS port to accept TCP, every 500 ms with no deadline. That makes this
 * function the whole verdict, so it is tested against real sockets instead of
 * being asserted from source: a port that listens answers, and a port that was
 * closed does not.
 */
class DnsListenerProbeTest {

    private fun freePort(): Int {
        val s = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = s.localPort
        s.close()
        return port
    }

    @Test
    fun a_listening_port_answers() {
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        try {
            assertTrue(DnsListenerProbe.answers(server.localPort, 1_500))
        } finally {
            server.close()
        }
    }

    @Test
    fun a_closed_port_does_not_answer() {
        assertFalse(DnsListenerProbe.answers(freePort(), 300))
    }

    @Test
    fun an_impossible_port_is_just_a_false() {
        // Out of range: the socket refuses it, and the gate must read a refusal
        // as "not up yet", never as an exception escaping the wait.
        assertFalse(DnsListenerProbe.answers(-1, 100))
    }
}
