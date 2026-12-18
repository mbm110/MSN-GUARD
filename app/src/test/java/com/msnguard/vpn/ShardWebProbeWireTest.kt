package com.msnguard.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocketFactory

class ShardWebProbeWireTest {
    @Test fun realTlsSniHostAndGetUseDnsResolvedV4AndV6Targets() {
        ShardWirePeer().use { peer ->
            val logs = CopyOnWriteArrayList<String>()
            val result = ShardWebProbe.checkWith(peer.port, 6000, ShardWirePeer.trustedFactory) { logs.add(it) }
            assertTrue(result.second, result.first)
            assertTrue(peer.requests.any { it.startsWith("GET /robots.txt HTTP/1.1\r\nHost: github.com\r\n") })
            assertTrue(peer.names.contains("github.com"))
            assertTrue(peer.targets.filter { it.port == 443 }.all {
                it.address.contentEquals(byteArrayOf(192.toByte(), 0, 2, 1)) ||
                    it.address.contentEquals(byteArrayOf(0x20, 1, 0x0d, 0xb8.toByte()) + ByteArray(11) + byteArrayOf(2))
            })
            assertTrue(logs.any { it.contains("DNS github.com A:") })
            assertEquals(0, peer.premature.get())
            assertTrue(peer.failures.toString(), peer.failures.isEmpty())
        }
    }

    @Test fun ipv6WorksWhenIpv4RouteIsRejected() {
        ShardWirePeer(rejectV4 = true).use { peer ->
            val logs = CopyOnWriteArrayList<String>()
            val result = ShardWebProbe.checkWith(peer.port, 6000, ShardWirePeer.trustedFactory) { logs.add(it) }
            assertTrue(result.second, result.first)
            assertTrue(peer.targets.any { it.port == 443 && it.address.size == 16 })
            assertTrue(logs.toString(), logs.any { it.contains("HTTPS github.com: IPv6") && it.endsWith("HTTP 200") })
            assertTrue(logs.any { it.contains("AAAA: winner resolver=") })
        }
    }

    @Test fun missingAaaaIsNonfatalAndStillRequiresRealAAnswer() {
        ShardWirePeer(dns = { _, query ->
            if (SmartDnsMessage.questionType(query) == 28) SmartDnsMessage.nodataResponse(query)
            else ShardWirePeer.answer(query)
        }).use { peer ->
            val result = ShardWebProbe.checkWith(peer.port, 6000, ShardWirePeer.trustedFactory) { }
            assertTrue(result.second, result.first)
            assertTrue(peer.targets.any { it.port == 443 && it.address.size == 4 })
            assertFalse(peer.targets.any { it.port == 443 && it.address.size == 16 })
        }
    }

    @Test fun untrustedCertificateIsNotAWebsitePass() {
        ShardWirePeer().use { peer ->
            val result = ShardWebProbe.checkWith(peer.port, 6000,
                SSLSocketFactory.getDefault() as SSLSocketFactory) { }
            assertFalse(result.second, result.first)
            assertTrue(result.second, result.second.contains("SSL"))
            assertTrue(peer.requests.isEmpty())
        }
    }

    @Test fun captiveRedirectErrorsMalformedStatusAndEmptyResponseDoNotPass() {
        listOf(
            "HTTP/1.1 302 Found\r\nLocation: https://portal.example/login\r\n\r\nportal",
            "HTTP/1.1 503 Unavailable\r\n\r\nerror",
            "GARBAGE 200 OK\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nnot an entity body",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\ninvalid",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\nok",
        ).forEach { response ->
            ShardWirePeer(http = response).use { peer ->
                val result = ShardWebProbe.checkWith(peer.port, 6000, ShardWirePeer.trustedFactory) { }
                assertFalse(response, result.first)
            }
        }
    }

    @Test fun chunkedEntityByteAndPositiveContentLengthPass() {
        listOf(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2;test=yes\r\nok\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.0 200 OK\r\n\r\nok",
        ).forEach { response ->
            ShardWirePeer(http = response).use { peer ->
                val result = ShardWebProbe.checkWith(peer.port, 6000, ShardWirePeer.trustedFactory) { }
                assertTrue(response + ": " + result.second, result.first)
            }
        }
    }

    @Test fun dnsFailureCannotBeHiddenBySocksListenerOrTraffic() {
        ShardWirePeer(dns = { _, query -> SmartDnsMessage.servfailResponse(query) }).use { peer ->
            val logs = CopyOnWriteArrayList<String>()
            val result = ShardWebProbe.checkWith(peer.port, 2000, ShardWirePeer.trustedFactory) { logs.add(it) }
            assertFalse(result.second, result.first)
            assertFalse(peer.targets.any { it.port == 443 })
            assertTrue(result.second, result.second.contains("rcode=2"))
            assertTrue(logs.toString(), logs.any { it.contains("DNS github.com A:") && it.contains("failed: rcode=2") })
            assertTrue(logs.toString(), logs.any { it.contains("DNS github.com AAAA:") && it.contains("failed: rcode=2") })
        }
    }

    @Test fun blackholedDnsHasOneWholeProbeDeadline() {
        ShardWirePeer(dns = { _, _ -> null }).use { peer ->
            val start = System.nanoTime()
            val result = ShardWebProbe.checkWith(peer.port, 180, ShardWirePeer.trustedFactory) { }
            assertFalse(result.first)
            assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < 1200)
        }
    }
}
