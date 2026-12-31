package com.msnguard.vpn.proton

import com.msnguard.vpn.SmartSocksWire
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Fakes only: no real socket is opened by these tests. */
class ProtonCarrierSocksTest {

    private class FakeTcp(
        reply: ByteArray,
    ) : Socket() {
        val written = ByteArrayOutputStream()
        private val incoming = reply
        private var closed = false
        var connectedTo: SocketAddress? = null

        override fun connect(endpoint: SocketAddress?, timeout: Int) { connectedTo = endpoint }
        override fun getInputStream(): InputStream = ByteArrayInputStream(incoming)
        override fun getOutputStream(): OutputStream = written
        override fun close() { closed = true }
        override fun isClosed(): Boolean = closed
        override fun setSoTimeout(timeout: Int) = Unit
        override fun getSoTimeout(): Int = 0
        override fun setTcpNoDelay(on: Boolean) = Unit
        override fun getTcpNoDelay(): Boolean = true
    }

    private class FakeUdp : DatagramSocket(null as SocketAddress?) {
        val sent = mutableListOf<ByteArray>()
        val toSend = ArrayDeque<ByteArray>()
        private var closed = false

        override fun send(packet: DatagramPacket) { sent.add(packet.data.copyOf(packet.length)) }
        override fun receive(packet: DatagramPacket) {
            val next = toSend.removeFirstOrNull() ?: throw java.io.IOException("no datagram")
            System.arraycopy(next, 0, packet.data, 0, next.size)
            packet.length = next.size
        }
        override fun close() { closed = true }
        override fun isClosed(): Boolean = closed
    }

    private class FakeSockets(val tcp: FakeTcp, val udp: FakeUdp) : CarrierSockets {
        override fun tcp(): Socket = tcp
        override fun udp(): DatagramSocket = udp
    }

    private fun reply(replyCode: Int, atyp: Int, address: ByteArray, port: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(5); out.write(replyCode); out.write(0); out.write(atyp)
        if (atyp == SmartSocksWire.ATYP_DOMAIN) {
            out.write(address.size); out.write(address)
        } else {
            out.write(address)
        }
        out.write(port shr 8); out.write(port and 0xFF)
        return out.toByteArray()
    }

    private fun greetingOk(): ByteArray = byteArrayOf(5, 0)

    private fun open(
        associate: ByteArray,
        greeting: ByteArray = greetingOk(),
    ): Pair<ProtonUdpAssociation, FakeSockets> {
        val tcp = FakeTcp(greeting + associate)
        val udp = FakeUdp()
        val sockets = FakeSockets(tcp, udp)
        val association = ProtonCarrierSocks.openUdpAssociation(
            sockets = sockets,
            carrierHost = "127.0.0.1",
            carrierPort = 1819,
            clientHost = "0.0.0.0",
            clientPort = 0,
            connectTimeoutMs = 1_000,
            readTimeoutMs = 1_000,
            bufferBytes = 2048,
        )
        return association to sockets
    }

    private val relayV4 = byteArrayOf(127, 0, 0, 1)

    @Test
    fun udpOpenGreetsThenAssociatesAndParsesIpv4Relay() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        val sent = sockets.tcp.written.toByteArray()
        assertArrayEquals(SmartSocksWire.greet(), sent.copyOfRange(0, 3))
        assertArrayEquals(
            SmartSocksWire.requestUdpAssociate("0.0.0.0", 0),
            sent.copyOfRange(3, sent.size),
        )
        assertEquals("127.0.0.1", association.relayHost)
        assertEquals(51900, association.relayPort)
        association.close()
    }

    @Test
    fun udpOpenParsesIpv6Relay() {
        val v6 = ByteArray(16) { 0x20 }
        val (association, _) = open(reply(0, SmartSocksWire.ATYP_IPV6, v6, 51901))
        assertTrue(association.relayHost.contains(":"))
        assertEquals(51901, association.relayPort)
        association.close()
    }

    @Test
    fun udpOpenParsesDomainRelay() {
        val name = "relay.example".toByteArray(Charsets.US_ASCII)
        val (association, _) = open(reply(0, SmartSocksWire.ATYP_DOMAIN, name, 51902))
        assertEquals("relay.example", association.relayHost)
        assertEquals(51902, association.relayPort)
        association.close()
    }

    @Test
    fun sendWrapsWithZeroReservedAndFragmentAndTheDestination() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        val dest = byteArrayOf(10, 2, 0, 1)
        association.send(dest, 65432, byteArrayOf(1, 2, 3))
        val packet = sockets.udp.sent.single()
        assertEquals(0, packet[0].toInt())
        assertEquals(0, packet[1].toInt())
        assertEquals(0, packet[2].toInt())
        assertEquals(SmartSocksWire.ATYP_IPV4, packet[3].toInt())
        assertArrayEquals(dest, packet.copyOfRange(4, 8))
        assertEquals(65432, ((packet[8].toInt() and 0xFF) shl 8) or (packet[9].toInt() and 0xFF))
        assertArrayEquals(byteArrayOf(1, 2, 3), packet.copyOfRange(10, 13))
        association.close()
    }

    @Test
    fun receiveUnwrapsPayloadAndSource() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        sockets.udp.toSend.addLast(SmartSocksWire.udpHeader(byteArrayOf(10, 2, 0, 1), 65432, byteArrayOf(9, 8)))
        val received = association.receive()
        assertNotNull(received)
        assertArrayEquals(byteArrayOf(10, 2, 0, 1), received!!.sourceIp)
        assertEquals(65432, received.sourcePort)
        assertArrayEquals(byteArrayOf(9, 8), received.payload)
        assertEquals(0, association.droppedFragmented)
        assertEquals(0, association.droppedMalformed)
        association.close()
    }

    @Test
    fun fragmentedDatagramIsDroppedAndCounted() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        val header = SmartSocksWire.udpHeader(byteArrayOf(10, 2, 0, 1), 65432, byteArrayOf(7))
        header[2] = 1
        sockets.udp.toSend.addLast(header)
        assertNull(association.receive())
        assertEquals(1, association.droppedFragmented)
        assertEquals(0, association.droppedMalformed)
        association.close()
    }

    @Test
    fun malformedDatagramIsDroppedAndCounted() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        sockets.udp.toSend.addLast(byteArrayOf(0, 0, 0, 9, 1))
        assertNull(association.receive())
        assertEquals(0, association.droppedFragmented)
        assertEquals(1, association.droppedMalformed)
        association.close()
    }

    @Test
    fun closeClosesBothSockets() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        association.close()
        assertTrue(sockets.tcp.isClosed)
        assertTrue(sockets.udp.isClosed)
    }

    @Test
    fun deadControlConnectionFailsExplicitlyOnSend() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        sockets.tcp.close()
        try {
            association.send(byteArrayOf(10, 2, 0, 1), 65432, byteArrayOf(1))
            fail("expected an explicit failure")
        } catch (e: CarrierSocksFailure) {
            assertEquals("control_closed", e.reason)
        }
        association.close()
    }

    @Test
    fun deadControlConnectionFailsExplicitlyOnReceive() {
        val (association, sockets) = open(reply(0, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        sockets.tcp.close()
        try {
            association.receive()
            fail("expected an explicit failure")
        } catch (e: CarrierSocksFailure) {
            assertEquals("control_closed", e.reason)
        }
        association.close()
    }

    @Test
    fun badGreetingReplyIsExplicit() {
        val tcp = FakeTcp(byteArrayOf(5, 0xFF.toByte()))
        val udp = FakeUdp()
        try {
            ProtonCarrierSocks.openUdpAssociation(
                FakeSockets(tcp, udp), "127.0.0.1", 1819, "0.0.0.0", 0, 1_000, 1_000, 2048,
            )
            fail("expected an explicit failure")
        } catch (e: CarrierSocksFailure) {
            assertEquals("method_rejected", e.reason)
        }
    }

    @Test
    fun nonzeroAssociateReplyIsExplicitWithCode() {
        val tcp = FakeTcp(greetingOk() + reply(7, SmartSocksWire.ATYP_IPV4, relayV4, 51900))
        val udp = FakeUdp()
        try {
            ProtonCarrierSocks.openUdpAssociation(
                FakeSockets(tcp, udp), "127.0.0.1", 1819, "0.0.0.0", 0, 1_000, 1_000, 2048,
            )
            fail("expected an explicit failure")
        } catch (e: CarrierSocksFailure) {
            assertEquals(7, e.replyCode)
            assertEquals("associate_refused", e.reason)
        }
    }

    @Test
    fun tcpDialGreetsConnectsAndReturnsTheSocket() {
        val replyBytes = greetingOk() + reply(0, SmartSocksWire.ATYP_IPV4, byteArrayOf(0, 0, 0, 0), 0)
        val tcp = FakeTcp(replyBytes)
        val socket = ProtonCarrierSocks.dial(
            sockets = FakeSockets(tcp, FakeUdp()),
            carrierHost = "127.0.0.1",
            carrierPort = 1819,
            destinationIp = byteArrayOf(10, 2, 0, 1),
            destinationPort = 65432,
            connectTimeoutMs = 1_000,
            readTimeoutMs = 1_000,
        )
        val sent = tcp.written.toByteArray()
        assertArrayEquals(SmartSocksWire.greet(), sent.copyOfRange(0, 3))
        assertArrayEquals(
            SmartSocksWire.requestIpv4(SmartSocksWire.CMD_CONNECT, byteArrayOf(10, 2, 0, 1), 65432),
            sent.copyOfRange(3, sent.size),
        )
        assertNotNull(socket)
        socket.close()
    }

    @Test
    fun tcpDialNonZeroReplyIsExplicitWithCode() {
        val replyBytes = greetingOk() + reply(5, SmartSocksWire.ATYP_IPV4, byteArrayOf(0, 0, 0, 0), 0)
        try {
            ProtonCarrierSocks.dial(
                sockets = FakeSockets(FakeTcp(replyBytes), FakeUdp()),
                carrierHost = "127.0.0.1",
                carrierPort = 1819,
                destinationIp = byteArrayOf(10, 2, 0, 1),
                destinationPort = 65432,
                connectTimeoutMs = 1_000,
                readTimeoutMs = 1_000,
            )
            fail("expected an explicit failure")
        } catch (e: CarrierSocksFailure) {
            assertEquals(5, e.replyCode)
            assertEquals("connect_refused", e.reason)
        }
    }

    @Test
    fun tcpDialNameCarriesTheNameAsADomain() {
        val replyBytes = greetingOk() + reply(0, SmartSocksWire.ATYP_IPV4, byteArrayOf(0, 0, 0, 0), 0)
        val tcp = FakeTcp(replyBytes)
        val socket = ProtonCarrierSocks.dialName(
            sockets = FakeSockets(tcp, FakeUdp()),
            carrierHost = "127.0.0.1",
            carrierPort = 1819,
            name = "www.gstatic.com",
            port = 80,
            connectTimeoutMs = 1_000,
            readTimeoutMs = 1_000,
        )
        val sent = tcp.written.toByteArray()
        assertArrayEquals(SmartSocksWire.greet(), sent.copyOfRange(0, 3))
        assertArrayEquals(
            SmartSocksWire.request(SmartSocksWire.CMD_CONNECT, "www.gstatic.com", 80),
            sent.copyOfRange(3, sent.size),
        )
        assertEquals(SmartSocksWire.ATYP_DOMAIN, sent[3 + 3].toInt() and 0xFF)
        assertNotNull(socket)
        socket.close()
    }

    @Test
    fun destinationIsNeverHardcoded() {
        val replyBytes = greetingOk() + reply(0, SmartSocksWire.ATYP_IPV4, byteArrayOf(0, 0, 0, 0), 0)
        val tcp = FakeTcp(replyBytes)
        ProtonCarrierSocks.dial(
            FakeSockets(tcp, FakeUdp()), "127.0.0.1", 1819,
            byteArrayOf(10, 9, 9, 9), 1234, 1_000, 1_000,
        ).close()
        val sent = tcp.written.toByteArray()
        assertArrayEquals(
            SmartSocksWire.requestIpv4(SmartSocksWire.CMD_CONNECT, byteArrayOf(10, 9, 9, 9), 1234),
            sent.copyOfRange(3, sent.size),
        )
    }
}
