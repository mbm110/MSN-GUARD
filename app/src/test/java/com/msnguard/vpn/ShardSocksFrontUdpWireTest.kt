package com.msnguard.vpn

import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import java.io.Closeable
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Real JVM sockets: the production front and DNS/TCP helper, not a source-shaped mock. */
class ShardSocksFrontUdpWireTest {
    private val resources = CopyOnWriteArrayList<Closeable>()

    @After fun tearDown() {
        ShardSocksFront.stop()
        resources.forEach { runCatching { it.close() } }
        resources.clear()
    }

    @Test fun default_proxy_still_refuses_udp_without_dialling_the_upstream() {
        val core = core()
        val port = freePort()
        // Intentionally omit the new flag: Slipnet/proxy callers keep this path.
        assertTrue(ShardSocksFront.start(core.port, listenPort = port))
        control(port).use { client ->
            request(client, 3)
            assertEquals(1, reply(client)[1].toInt())
        }
        assertFalse("refusal must never dial the core", core.accepted.await(250, TimeUnit.MILLISECONDS))
    }

    @Test fun shard_udp_associate_relays_large_ipv4_ipv6_and_domain_datagrams_verbatim() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            request(client, 3)
            val bind = reply(client)
            assertEquals(0, bind[1].toInt())
            assertArrayEquals(byteArrayOf(127, 0, 0, 1), bind.copyOfRange(4, 8))
            val relayPort = u16(bind, 8)
            assertTrue(relayPort > 0)
            DatagramSocket(0, LOOPBACK).use { udp ->
                udp.soTimeout = 3_000
                val name = "example.invalid".toByteArray()
                val headers = listOf(
                    byteArrayOf(0, 0, 0, 1, 8, 8, 8, 8, 1, -69),
                    byteArrayOf(0, 0, 0, 4) + InetAddress.getByName("2001:db8::1").address + byteArrayOf(1, -69),
                    byteArrayOf(0, 0, 0, 3, name.size.toByte()) + name + byteArrayOf(1, -69),
                )
                for (header in headers) {
                    val wire = header + ByteArray(1_250) { (it % 251).toByte() }
                    udp.send(DatagramPacket(wire, wire.size, LOOPBACK, relayPort))
                    assertArrayEquals(wire, receive(udp))
                }
                assertEquals("one controlled upstream association", 1, core.associates.get())
            }
        }
        assertTrue("client TCP close must close upstream control", core.udpClosed.await(3, TimeUnit.SECONDS))
    }

    @Test fun shard_dns_A_AAAA_and_other_questions_cross_TCP_with_original_wire_ID() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            request(client, 3)
            val bind = reply(client)
            assertEquals(0, bind[1].toInt())
            DatagramSocket(0, LOOPBACK).use { udp ->
                udp.soTimeout = 5_000
                val header = byteArrayOf(0, 0, 0, 1, -58, 18, 0, 2, 0, 53)
                for (type in listOf(1, 28, 65)) {
                    val query = dnsQuery(type)
                    val wire = header + query
                    udp.send(DatagramPacket(wire, wire.size, LOOPBACK, u16(bind, 8)))
                    assertArrayEquals(header + dnsAnswer(query), receive(udp))
                    assertTrue(core.queries.any { it.contentEquals(query) })
                }
                assertEquals("DNS must not use the unreliable UDP exit", 0, core.associates.get())
                assertTrue(core.targets.all { it == "1.1.1.1:53" || it == "8.8.8.8:53" })
            }
        }
    }

    @Test fun too_large_dns_answer_sets_TC_instead_of_silently_dropping() {
        val core = core(largeDns = true)
        val port = start(core)
        control(port).use { client ->
            request(client, 3)
            val bind = reply(client)
            DatagramSocket(0, LOOPBACK).use { udp ->
                udp.soTimeout = 5_000
                val header = byteArrayOf(0, 0, 0, 1, 1, 1, 1, 1, 0, 53)
                val query = dnsQuery(28)
                val wire = header + query
                udp.send(DatagramPacket(wire, wire.size, LOOPBACK, u16(bind, 8)))
                val packet = receive(udp)
                val response = packet.copyOfRange(header.size, packet.size)
                assertTrue(response.size <= 512)
                assertEquals(2, response[2].toInt() and 2)
                assertEquals(1, response[5].toInt())
                assertArrayEquals(query.copyOfRange(12, query.size), response.copyOfRange(12, response.size))
                assertArrayEquals(query.copyOfRange(0, 2), response.copyOfRange(0, 2))
            }
        }
    }

    @Test fun EDNS_udp_limit_preserves_a_complete_answer_that_fits() {
        val core = core(largeDns = true)
        val port = start(core)
        control(port).use { client ->
            request(client, 3)
            val bind = reply(client)
            DatagramSocket(0, LOOPBACK).use { udp ->
                udp.soTimeout = 5_000
                val query = dnsQuery(65).apply { this[11] = 1 } +
                    byteArrayOf(0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0) // OPT, 4096 bytes
                val header = byteArrayOf(0, 0, 0, 1, 1, 1, 1, 1, 0, 53)
                val wire = header + query
                udp.send(DatagramPacket(wire, wire.size, LOOPBACK, u16(bind, 8)))
                val packet = receive(udp)
                val response = packet.copyOfRange(header.size, packet.size)
                assertEquals(1_400, response.size)
                assertEquals(0, response[2].toInt() and 2)
                assertArrayEquals(query.copyOfRange(12, query.size), response.copyOfRange(12, query.size))
            }
        }
    }

    @Test fun tcp53_mapdns_target_is_remapped_and_pipelined_DNS_payload_is_preserved() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            val query = dnsQuery(28)
            val frame = byteArrayOf(0, query.size.toByte()) + query
            // Greeting, CONNECT, and DNS frame in one flush catches raw-stream pump bugs.
            client.getOutputStream().write(byteArrayOf(5, 1, 0, 5, 1, 0, 1, -58, 18, 0, 2, 0, 53) + frame)
            client.getOutputStream().flush()
            val input = DataInputStream(client.getInputStream())
            assertEquals(5, input.readUnsignedByte())
            assertEquals(0, input.readUnsignedByte())
            assertEquals(0, reply(client)[1].toInt())
            val length = input.readUnsignedShort()
            val response = ByteArray(length).also { input.readFully(it) }
            assertArrayEquals(dnsAnswer(query), response)
            assertTrue(core.targets.contains("1.1.1.1:53"))
        }
    }

    @Test fun shard_rejects_unsupported_authentication_without_an_upstream_dial() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            client.getOutputStream().write(byteArrayOf(5, 1, 2))
            client.getOutputStream().flush()
            val reply = ByteArray(2).also { DataInputStream(client.getInputStream()).readFully(it) }
            assertArrayEquals(byteArrayOf(5, -1), reply)
        }
        assertFalse(core.accepted.await(250, TimeUnit.MILLISECONDS))
    }

    @Test fun malformed_or_fragmented_udp_cannot_open_an_upstream_association() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            request(client, 3)
            val bind = reply(client)
            DatagramSocket(0, LOOPBACK).use { udp ->
                val invalid = listOf(
                    byteArrayOf(0, 0, 1, 1, 8, 8, 8, 8, 1, -69, 7),
                    byteArrayOf(1, 0, 0, 1, 8, 8, 8, 8, 1, -69, 7),
                    byteArrayOf(0, 0, 0, 4, 1),
                )
                invalid.forEach { wire -> udp.send(DatagramPacket(wire, wire.size, LOOPBACK, u16(bind, 8))) }
                assertFalse(core.accepted.await(250, TimeUnit.MILLISECONDS))
            }
        }
    }

    @Test fun stop_closes_native_udp_control_and_pending_associations() {
        val core = core()
        val port = start(core)
        val client = control(port)
        request(client, 3)
        val bind = reply(client)
        DatagramSocket(0, LOOPBACK).use { udp ->
            udp.soTimeout = 3_000
            val wire = byteArrayOf(0, 0, 0, 1, 8, 8, 8, 8, 1, -69, 7)
            udp.send(DatagramPacket(wire, wire.size, LOOPBACK, u16(bind, 8)))
            assertArrayEquals(wire, receive(udp))
        }
        ShardSocksFront.stop()
        assertEquals(-1, client.getInputStream().read())
        assertTrue(core.udpClosed.await(3, TimeUnit.SECONDS))
    }

    @Test fun badvpn_shard_dns_uses_the_same_TCP_bridge_preserving_conid_and_ipv6_address() {
        val core = core()
        val port = start(core)
        control(port).use { client ->
            client.getOutputStream().write(byteArrayOf(5, 1, 0))
            client.getOutputStream().flush()
            DataInputStream(client.getInputStream()).readFully(ByteArray(2))
            request(client, 1, byteArrayOf(127, 0, 0, 1), 7300)
            assertEquals(0, reply(client)[1].toInt())
            val address = InetAddress.getByName("2001:db8::53").address + byteArrayOf(0, 53)
            val query = dnsQuery(28)
            val body = byteArrayOf(12, 0x34, 0x12) + address + query
            client.getOutputStream().apply {
                write(byteArrayOf(body.size.toByte(), (body.size shr 8).toByte()) + body)
                flush()
            }
            val input = DataInputStream(client.getInputStream())
            val length = input.readUnsignedByte() or (input.readUnsignedByte() shl 8)
            val response = ByteArray(length).also { input.readFully(it) }
            assertArrayEquals(byteArrayOf(8, 0x34, 0x12) + address + dnsAnswer(query), response)
            assertEquals(0, core.associates.get())
        }
    }

    private fun core(largeDns: Boolean = false): FakeCore = FakeCore(largeDns).also { resources.add(it) }
    private fun start(core: FakeCore): Int = freePort().also {
        assertTrue(ShardSocksFront.start(core.port, listenPort = it, shardSession = true))
    }
    private fun freePort() = ServerSocket(0, 8, LOOPBACK).use { it.localPort }
    private fun control(port: Int): Socket = Socket(LOOPBACK, port).also {
        it.soTimeout = 5_000
        resources.add(it)
    }
    private fun request(client: Socket, command: Int, address: ByteArray = ByteArray(4), port: Int = 0) {
        if (command == 3) {
            client.getOutputStream().write(byteArrayOf(5, 1, 0))
            client.getOutputStream().flush()
            DataInputStream(client.getInputStream()).readFully(ByteArray(2))
        }
        client.getOutputStream().write(byteArrayOf(5, command.toByte(), 0, 1) + address +
            byteArrayOf((port shr 8).toByte(), port.toByte()))
        client.getOutputStream().flush()
    }
    private fun reply(client: Socket): ByteArray = ByteArray(10).also {
        DataInputStream(client.getInputStream()).readFully(it)
    }
    private fun receive(udp: DatagramSocket): ByteArray {
        val packet = DatagramPacket(ByteArray(65_535), 65_535)
        udp.receive(packet)
        return packet.data.copyOf(packet.length)
    }
    private fun u16(bytes: ByteArray, at: Int) = ((bytes[at].toInt() and 255) shl 8) or (bytes[at + 1].toInt() and 255)
    private fun dnsQuery(type: Int) = byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, type.toByte(), 0, 1)
    private fun dnsAnswer(query: ByteArray) = query.copyOf().apply { this[2] = 0x81.toByte(); this[3] = 0x80.toByte() }

    private class FakeCore(private val largeDns: Boolean) : Closeable {
        private val server = ServerSocket(0, 16, LOOPBACK)
        private val sockets = CopyOnWriteArrayList<Closeable>()
        val port get() = server.localPort
        val accepted = CountDownLatch(1)
        val udpClosed = CountDownLatch(1)
        val associates = AtomicInteger()
        val targets = CopyOnWriteArrayList<String>()
        val queries = CopyOnWriteArrayList<ByteArray>()
        init {
            Thread({
                while (!server.isClosed) {
                    val socket = try { server.accept() } catch (_: Exception) { break }
                    accepted.countDown()
                    sockets.add(socket)
                    Thread({ runCatching { serve(socket) } }, "fake-shard-core-flow").apply { isDaemon = true }.start()
                }
            }, "fake-shard-core").apply { isDaemon = true }.start()
        }
        private fun serve(socket: Socket) {
            socket.use {
                socket.soTimeout = 5_000
                val input = DataInputStream(socket.getInputStream())
                val output = socket.getOutputStream()
                check(input.readUnsignedByte() == 5)
                input.readFully(ByteArray(input.readUnsignedByte()))
                // The fake cannot parse a request until it has answered the greeting.
                output.write(byteArrayOf(5, 0)); output.flush()
                check(input.readUnsignedByte() == 5)
                val command = input.readUnsignedByte()
                input.readUnsignedByte()
                val host = when (input.readUnsignedByte()) {
                    1 -> InetAddress.getByAddress(ByteArray(4).also { input.readFully(it) }).hostAddress
                    4 -> InetAddress.getByAddress(ByteArray(16).also { input.readFully(it) }).hostAddress
                    3 -> String(ByteArray(input.readUnsignedByte()).also { input.readFully(it) })
                    else -> error("bad ATYP")
                }
                val targetPort = input.readUnsignedShort()
                targets.add("$host:$targetPort")
                if (command == 3) {
                    associates.incrementAndGet()
                    val udp = DatagramSocket(0, LOOPBACK)
                    sockets.add(udp)
                    val relayPort = udp.localPort
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, (relayPort shr 8).toByte(), relayPort.toByte()))
                    output.flush()
                    Thread({
                        try {
                            while (!udp.isClosed) {
                                val packet = DatagramPacket(ByteArray(65_535), 65_535)
                                udp.receive(packet)
                                udp.send(packet)
                            }
                        } catch (_: Exception) {}
                    }, "fake-shard-udp").apply { isDaemon = true }.start()
                    try { while (input.read() >= 0) {} } finally { udp.close(); udpClosed.countDown() }
                } else {
                    check(command == 1 && targetPort == 53)
                    output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)); output.flush()
                    while (true) {
                        val length = input.readUnsignedShort()
                        val query = ByteArray(length).also { input.readFully(it) }
                        queries.add(query)
                        val response = query.copyOf(if (largeDns) 1_400 else query.size).apply {
                            this[2] = 0x81.toByte(); this[3] = 0x80.toByte()
                        }
                        output.write(byteArrayOf((response.size shr 8).toByte(), response.size.toByte()) + response)
                        output.flush()
                    }
                }
            }
        }
        override fun close() {
            server.close()
            sockets.forEach { runCatching { it.close() } }
        }
    }

    private companion object { val LOOPBACK: InetAddress = InetAddress.getByName("127.0.0.1") }
}
