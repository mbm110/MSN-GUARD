package com.msnguard.vpn.proton

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList

class ProtonAgentSessionTest {

    private val connected = """{"status":{"state":"connected","features":{"bouncing":"L1"}}}"""

    /** Loopback stand-in for the agent. [reply] gets each request body; null means no reply. */
    private class Agent(private val reply: (String) -> String?) : AutoCloseable {
        val server = ServerSocket(0, 4, InetAddress.getLoopbackAddress())
        val seen = CopyOnWriteArrayList<String>()

        private val worker = Thread {
            while (!server.isClosed) {
                val s = try { server.accept() } catch (_: IOException) { return@Thread }
                try {
                    val input = DataInputStream(s.getInputStream())
                    val output = DataOutputStream(s.getOutputStream())
                    while (true) {
                        val header = ByteArray(4)
                        input.readFully(header)
                        val body = ByteArray(ProtonAgentCodec.frameLength(header))
                        input.readFully(body)
                        val text = String(body, Charsets.UTF_8)
                        seen.add(text)
                        val answer = reply(text) ?: continue
                        output.write(ProtonAgentCodec.encodeFrame(answer.toByteArray(Charsets.UTF_8)))
                        output.flush()
                    }
                } catch (_: Exception) {
                    // Client closed, or the reply lambda dropped the connection on purpose.
                } finally {
                    s.close()
                }
            }
        }.apply { isDaemon = true; start() }

        fun dial(): Socket = Socket(InetAddress.getLoopbackAddress(), server.localPort)

        override fun close() { server.close() }
    }

    private fun session(
        agent: Agent,
        label: String? = "L1",
        certificate: () -> Boolean = { true },
        tls: (Socket) -> Socket = { it },
        expires: () -> Long = { 1000L },
        deadlineMillis: Long = 5_000L,
        clock: () -> Long = { System.nanoTime() / 1_000_000L },
        log: (String) -> Unit = {},
    ) = ProtonAgentSession(
        label,
        agent::dial,
        tls,
        certificate,
        expires,
        log = log,
        authorizationDeadlineMillis = deadlineMillis,
        clock = clock,
    )

    private fun onlyStatusReplies(status: String): (String) -> String? =
        { text -> if (text.contains("features-set")) null else status }

    /** First status is jailed; connected only after the client has sent features-set. */
    private fun connectedAfterFeatures(): (String) -> String? {
        var featuresSeen = false
        return { text ->
            when {
                text.contains("features-set") -> {
                    featuresSeen = true
                    null
                }
                featuresSeen -> connected
                else -> """{"status":{"state":"jailed"}}"""
            }
        }
    }

    @Test
    fun a_connected_agent_with_the_matching_label_authorizes() {
        Agent(connectedAfterFeatures()).use { agent ->
            val s = session(agent)
            val result = s.authorize()
            assertTrue(result.authorized)
            assertNull(result.code)
            assertTrue(agent.seen[0].contains("\"status-get\""))
            assertTrue(agent.seen[1].contains("\"features-set\""))
            assertTrue(agent.seen[1].contains("\"bouncing\":\"L1\""))
            assertTrue(agent.seen[2].contains("\"status-get\""))
            s.close()
        }
    }

    @Test
    fun a_jailed_agent_does_not_authorize_and_reports_no_error() {
        val jailed = """{"status":{"state":"jailed"}}"""
        Agent(onlyStatusReplies(jailed)).use { agent ->
            val s = session(agent, deadlineMillis = 100L)
            val result = s.authorize()
            assertFalse(result.authorized)
            assertNull(result.code)
            assertNull(result.reason)
            s.close()
        }
    }

    @Test
    fun a_certificate_code_is_reported_and_recovered_once_per_connect() {
        val refused = """{"error":{"code":86101}}"""
        Agent(onlyStatusReplies(refused)).use { agent ->
            var renewals = 0
            val s = session(agent, certificate = { renewals++; true })
            assertTrue(s.ensureCertificate())
            assertEquals(1, renewals)

            val first = s.authorize()
            assertFalse(first.authorized)
            assertEquals(86101, first.code)
            assertEquals(ProtonAgentCodec.REASON_REJECTED, first.reason)

            assertFalse(s.recover(86101))
            assertEquals(2, renewals)
            // A second recovery in the same connect is refused without renewing.
            assertFalse(s.recover(86102))
            assertEquals(2, renewals)

            // A new connect allows one recovery again.
            assertTrue(s.ensureCertificate())
            assertEquals(3, renewals)
            s.recover(86105)
            assertEquals(4, renewals)
            s.close()
        }
    }

    @Test
    fun a_non_certificate_code_is_not_recovered() {
        Agent(onlyStatusReplies("""{"error":{"code":86106}}""")).use { agent ->
            var renewals = 0
            val s = session(agent, certificate = { renewals++; true })
            assertFalse(s.recover(86106))
            assertEquals(0, renewals)
            s.close()
        }
    }

    @Test
    fun the_socket_carries_the_io_budget_from_the_codec() {
        var seenTimeout = -1
        Agent(onlyStatusReplies(connected)).use { agent ->
            val s = session(agent, tls = { raw -> raw.also { seenTimeout = it.soTimeout } })
            assertTrue(s.authorize().authorized)
            assertEquals(ProtonAgentCodec.IO_BUDGET_MILLIS.toInt(), seenTimeout)
            s.close()
        }
    }

    @Test
    fun a_dropped_connection_is_an_explicit_io_failure() {
        Agent { throw IOException("drop") }.use { agent ->
            val s = session(agent)
            val result = s.authorize()
            assertFalse(result.authorized)
            assertEquals(ProtonAgentSession.REASON_IO, result.reason)
            s.close()
        }
    }

    @Test
    fun a_malformed_body_is_a_protocol_failure() {
        Agent(onlyStatusReplies("not json")).use { agent ->
            val s = session(agent)
            val result = s.authorize()
            assertFalse(result.authorized)
            assertEquals(ProtonAgentCodec.REASON_PROTOCOL, result.reason)
            s.close()
        }
    }

    @Test
    fun a_failed_dial_is_an_explicit_io_failure() {
        val s = ProtonAgentSession("L1", { throw IOException("refused") }, { it }, { true }, { 1000L })
        val result = s.authorize()
        assertFalse(result.authorized)
        assertEquals(ProtonAgentSession.REASON_IO, result.reason)
    }

    @Test
    fun the_poll_reuses_the_open_socket_and_closing_deauthorizes() {
        Agent(onlyStatusReplies(connected)).use { agent ->
            val s = session(agent)
            assertTrue(s.authorize().authorized)
            assertTrue(s.pollStatus().authorized)
            assertEquals(3, agent.seen.count { it.contains("status-get") })
            assertTrue(s.isAuthorized(999L))
            s.close()
            assertFalse(s.isAuthorized(999L))
        }
    }

    @Test
    fun a_poll_without_an_open_socket_is_an_explicit_closed_failure() {
        val s = ProtonAgentSession("L1", { throw IOException("unused") }, { it }, { true }, { 1000L })
        val result = s.pollStatus()
        assertFalse(result.authorized)
        assertEquals(ProtonAgentSession.REASON_CLOSED, result.reason)
    }

    @Test
    fun authorization_stops_at_the_certificate_expiry() {
        Agent(onlyStatusReplies(connected)).use { agent ->
            val s = session(agent, expires = { 1000L })
            assertFalse(s.isAuthorized(0L))
            assertTrue(s.authorize().authorized)
            assertTrue(s.isAuthorized(999L))
            assertFalse(s.isAuthorized(1000L))
            assertEquals(1000L, s.certificateExpiresAt())
            s.close()
        }
    }
    @Test
    fun authorizationStartsWithStatusGetThenFeaturesSetThenStatusGet() {
        Agent(connectedAfterFeatures()).use { agent ->
            val s = session(agent)
            assertTrue(s.authorize().authorized)
            assertEquals(3, agent.seen.size)
            assertTrue(agent.seen[0].contains("\"status-get\""))
            assertTrue(agent.seen[1].contains("\"features-set\""))
            assertTrue(agent.seen[2].contains("\"status-get\""))
            s.close()
        }
    }

    @Test
    fun authorizationWaitsThroughJailedThenAuthorizesAfterFeaturesSet() {
        var statusGets = 0
        Agent { text ->
            when {
                text.contains("features-set") -> null
                text.contains("status-get") -> {
                    statusGets++
                    if (statusGets == 1) """{"status":{"state":"jailed"}}""" else connected
                }
                else -> null
            }
        }.use { agent ->
            val s = session(agent)
            val result = s.authorize()
            assertTrue(result.authorized)
            assertTrue(agent.seen[0].contains("status-get"))
            assertTrue(agent.seen[1].contains("features-set"))
            assertTrue(agent.seen[2].contains("status-get"))
            s.close()
        }
    }

    @Test
    fun authorizationKeepsWaitingThroughRestrictedStatusUntilMatchingLabel() {
        var statusGets = 0
        Agent { text ->
            when {
                text.contains("features-set") -> null
                text.contains("status-get") -> {
                    statusGets++
                    if (statusGets == 1) {
                        """{"status":{"state":"hard-jailed","reason":{"code":86104,"final":false}}}"""
                    } else {
                        connected
                    }
                }
                else -> null
            }
        }.use { agent ->
            val s = session(agent)
            assertTrue(s.authorize().authorized)
            s.close()
        }
    }

    @Test
    fun protocolSubstepsAreLoggedWithoutMessageBodies() {
        val logs = CopyOnWriteArrayList<String>()
        Agent(onlyStatusReplies(connected)).use { agent ->
            val s = session(agent, log = { logs.add(it) })
            assertTrue(s.authorize().authorized)
            s.close()
        }
        assertTrue(logs.any { it.contains("status-get") })
        assertTrue(logs.any { it.contains("features-set") })
        assertTrue(logs.any { it.contains("status") })
        assertTrue(logs.none { it.contains("netshield-level") })
        assertTrue(logs.none { it.contains("bouncing") })
    }

}
