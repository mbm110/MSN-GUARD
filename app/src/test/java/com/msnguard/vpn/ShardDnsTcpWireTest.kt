package com.msnguard.vpn

import org.junit.Assert.*
import org.junit.Test
import java.net.Inet6Address
import java.util.concurrent.TimeUnit

class ShardDnsTcpWireTest {
    @Test fun aAndAaaaUseNumericSocksAndTcpFramesWithoutCaching() {
        ShardWirePeer().use { peer ->
            listOf(1, 28, 1).forEach { type ->
                val query = SmartDnsMessage.buildQuery("github.com", type, 0x1234)
                val response = ShardDnsTcp.exchange(peer.port, query, 2000)
                assertNotNull(response)
                assertArrayEquals(ShardWirePeer.answer(query), response!!)
                val address = ShardDnsTcp.extractAddresses(response).single()
                assertEquals(type == 28, address is Inet6Address)
            }
            assertTrue(peer.dnsCount.get() >= 3)
            assertTrue(peer.targets.all { it.port == 53 && it.address.size == 4 })
            assertEquals(0, peer.premature.get())
            assertTrue(peer.failures.toString(), peer.failures.isEmpty())
        }
    }

    @Test fun rejectsWrongIdQrNameTypeAndClassRatherThanAcceptingAnyDnsBytes() {
        val query = SmartDnsMessage.buildQuery("github.com", 1, 0x1234)
        val valid = ShardWirePeer.answer(query)
        val wrongId = valid.copyOf().apply { this[0] = 0 }
        val wrongQr = valid.copyOf().apply { this[2] = (this[2].toInt() and 127).toByte() }
        val wrongName = valid.copyOf().apply { this[13] = 'x'.code.toByte() }
        val typeAt = SmartDnsMessage.questionEnd(query) - 4
        val wrongType = valid.copyOf().apply { this[typeAt + 1] = 28 }
        val wrongClass = valid.copyOf().apply { this[typeAt + 3] = 3 }
        val truncated = valid.copyOf().apply { this[2] = (this[2].toInt() or 2).toByte() }
        listOf(wrongId, wrongQr, wrongName, wrongType, wrongClass, truncated).forEach { bad ->
            ShardWirePeer(dns = { _, _ -> bad }).use { peer ->
                assertNull(ShardDnsTcp.exchange(peer.port, query, 1500))
            }
        }
    }

    @Test fun racesSecondResolverInsteadOfWaitingForBlackholedFirst() {
        ShardWirePeer(dns = { resolver, query ->
            if (resolver[0] == 1.toByte()) null else ShardWirePeer.answer(query)
        }).use { peer ->
            val start = System.nanoTime()
            assertNotNull(ShardDnsTcp.exchange(peer.port, SmartDnsMessage.buildQuery("github.com"), 2000))
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1500)
            assertTrue(peer.targets.any { it.address.contentEquals(byteArrayOf(8, 8, 8, 8)) })
        }
    }

    @Test fun failingResolverCannotWinOverValidOtherResolverAndLogsWinner() {
        val logs = java.util.concurrent.CopyOnWriteArrayList<String>()
        ShardWirePeer(dns = { resolver, query ->
            if (resolver[0] == 1.toByte()) SmartDnsMessage.servfailResponse(query) else ShardWirePeer.answer(query)
        }).use { peer ->
            val query = SmartDnsMessage.buildQuery("github.com")
            val response = ShardDnsTcp.exchangeWithLog(peer.port, query, 2000) { logs.add(it) }
            assertNotNull(response)
            assertEquals(0, SmartDnsMessage.rcode(response!!))
            assertTrue(logs.toString(), logs.any { it == "winner resolver=8.8.8.8" })
        }
    }

    @Test fun slowTrickleCannotResetWholeExchangeDeadline() {
        ShardWirePeer(trickle = true).use { peer ->
            val start = System.nanoTime()
            assertNull(ShardDnsTcp.exchange(peer.port, SmartDnsMessage.buildQuery("github.com"), 180))
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1200)
        }
    }

    @Test fun compressedCnameChainResolvesOnlyItsOwnAddressAndRejectsLoops() {
        val query = SmartDnsMessage.buildQuery("github.com", 28, 0x1234)
        val header = SmartDnsMessage.nodataResponse(query).apply { this[7] = 2 }
        val alias = byteArrayOf(4, 101, 100, 103, 101, 0xc0.toByte(), 19)
        val cname = byteArrayOf(0xc0.toByte(), 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, alias.size.toByte()) + alias
        val aliasOffset = header.size + 12
        val owner = byteArrayOf((0xc0 or (aliasOffset ushr 8)).toByte(), aliasOffset.toByte())
        val ipv6 = byteArrayOf(0x20, 1, 0x0d, 0xb8.toByte()) + ByteArray(11) + byteArrayOf(1)
        val address = owner + byteArrayOf(0, 28, 0, 1, 0, 0, 0, 60, 0, 16) + ipv6
        assertArrayEquals(ipv6, ShardDnsTcp.extractAddresses(header + cname + address).single().address)
        val loop = header.copyOf().apply { this[12] = 0xc0.toByte(); this[13] = 12 }
        assertTrue(ShardDnsTcp.extractAddresses(loop).isEmpty())
        val malformed = ShardWirePeer.answer(query).dropLast(1).toByteArray()
        assertTrue(ShardDnsTcp.extractAddresses(malformed).isEmpty())
    }
}
