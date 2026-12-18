"""Structural preflight only; actual socket checks live in ShardSocksFrontUdpWireTest.

The VPS must not compile Kotlin. CI's testReleaseUnitTest executes the real JVM
wire suite, including fake core CONNECT/DNS frames, not a Python reimplementation.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/msnguard/vpn/ShardSocksFront.kt"
WIRE = ROOT / "app/src/test/java/com/msnguard/vpn/ShardSocksFrontUdpWireTest.kt"


class ShardFrontIsolation(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_text()

    def block(self, name, next_name):
        return self.source.split(name, 1)[1].split(next_name, 1)[0]

    def test_new_flag_is_last_and_default_off(self):
        match = re.search(r"fun start\((.*?)\): Boolean", self.source, re.S)
        self.assertIsNotNone(match)
        assert match is not None
        signature = match.group(1)
        self.assertRegex(signature, r"listenPort: Int = LISTEN_PORT,\s*shardSession: Boolean = false,?\s*$")
        self.assertIn("if (shardSession) ShardSession(socksPort) else null", self.source)

    def test_udp_acceptance_is_before_unchanged_default_refusal(self):
        handler = self.block("private fun handleClient", "private class UdpEnvelope")
        self.assertLess(handler.index("command == CMD_UDP_ASSOCIATE && owner != null"),
                        handler.index("if (command != CMD_CONNECT)"))
        self.assertIn("if (command == CMD_UDP_ASSOCIATE) reportUdpRefusal(host, port)", handler)
        self.assertIn("replyFailure(output, REP_GENERAL_FAILURE)", handler)

    def test_native_udp_does_not_apply_the_legacy_500_byte_guess(self):
        bridge = self.block("private fun serveNativeUdp", "private fun replySuccess")
        self.assertNotIn("UDP_MAX_PAYLOAD", bridge)
        self.assertIn("udpEnvelope(bytes)", bridge)
        self.assertIn("association.udp.send", bridge)
        self.assertIn("nativeReply =", bridge)
        self.assertIn("owner.slots.tryAcquire()", bridge)
        self.assertIn("owner.slots.release()", bridge)
        self.assertIn("udp.soTimeout = UDP_IDLE_TIMEOUT_MS.toInt()", bridge)

    def test_dns_bridge_uses_existing_budget_and_has_real_TC_response(self):
        native = self.block("private fun serveNativeUdp", "private fun replySuccess")
        legacy = self.block("private fun submitDnsQuery", "private fun sendDnsQuery")
        for branch in (native, legacy):
            self.assertIn("ShardDnsTcp.exchange(owner.socksPort,", branch)
            self.assertIn("ShardProbe.TLS_HANDSHAKE_TIMEOUT_MS", branch)
            self.assertIn("dnsUdpAnswer(", branch)
        truncate = self.block("private fun dnsUdpAnswer", "private fun serveNativeUdp")
        self.assertIn("or 0x82", truncate)
        self.assertIn("answer.copyOf(12)", truncate)
        self.assertIn("u16(at) == 41", truncate)

    def test_mapdns_tcp53_rewrite_and_buffered_pipelined_data_are_shard_only(self):
        handler = self.block("private fun handleClient", "private class UdpEnvelope")
        self.assertIn('owner != null && port == 53 && host == "198.18.0.2"', handler)
        self.assertIn("if (owner != null) input else null, owner", handler)
        relay = self.block("private fun relayThroughNode", "/** SOCKS5 request bytes")
        self.assertIn("bufferedClientIn ?: client.getInputStream()", relay)
        self.assertIn("pipe(upIn, clientOut, rxBytes)", relay)

    def test_session_owns_sockets_and_badvpn_response_not_global_state(self):
        self.assertIn("shardOwner?.close()", self.source)
        self.assertIn("resources.forEach { closeQuietly(it) }", self.source)
        self.assertIn("dnsWorkers.shutdownNow()", self.source)
        self.assertIn("owner.active.get()) writeUdpgwTo(replyOut, replyLock", self.source)
        self.assertIn("val associations = owner?.associations ?: this.associations", self.source)

    def test_real_wire_suite_covers_shard_and_shared_default(self):
        suite = WIRE.read_text()
        for name in (
            "default_proxy_still_refuses_udp_without_dialling_the_upstream",
            "shard_udp_associate_relays_large_ipv4_ipv6_and_domain_datagrams_verbatim",
            "shard_dns_A_AAAA_and_other_questions_cross_TCP_with_original_wire_ID",
            "too_large_dns_answer_sets_TC_instead_of_silently_dropping",
            "EDNS_udp_limit_preserves_a_complete_answer_that_fits",
            "shard_rejects_unsupported_authentication_without_an_upstream_dial",
            "malformed_or_fragmented_udp_cannot_open_an_upstream_association",
            "tcp53_mapdns_target_is_remapped_and_pipelined_DNS_payload_is_preserved",
            "stop_closes_native_udp_control_and_pending_associations",
            "badvpn_shard_dns_uses_the_same_TCP_bridge_preserving_conid_and_ipv6_address",
        ):
            self.assertIn("@Test fun " + name, suite)
        self.assertIn("ServerSocket(0, 16, LOOPBACK)", suite)
        self.assertIn("DatagramSocket(0, LOOPBACK)", suite)
        self.assertNotIn("Thread.sleep", suite)


if __name__ == "__main__":
    unittest.main()
