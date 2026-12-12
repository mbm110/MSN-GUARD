"""3.5.5: the chained front's handshake is two steps, and its pump reads the buffer.

The front wrote its greeting and the CONNECT request into one buffer and flushed
them together, so the listener read three greeting bytes and found ten more — header
plus IPv4 address and port — where it expected its own reply. Every flow died in the
handshake while the tunnel itself was healthy.

The wire behaviour is proved by the JVM test beside this file
(`app/src/test/java/com/msnguard/vpn/ChainSocksFrontHandshakeTest.kt`), which runs the
real object against real sockets and asks the listener what arrived and when. That
test needs a socket and a runtime, so what is pinned here is the shape that makes the
wire behaviour true: the greeting is flushed on its own, the reply is read before the
request is written, and the pump reads the same buffered stream the handshake read.

Run directly (`python3 tests/test_chain_socks_front_355.py`) or under unittest.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
FRONT = (APP / "ChainSocksFront.kt").read_text(encoding="utf-8")
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
CORECFG = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
JVM_TEST = ROOT / "app/src/test/java/com/msnguard/vpn/ChainSocksFrontHandshakeTest.kt"


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


def code_only(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)^\s*//.*$", "", text)


RELAY = code_only(function_body(FRONT, "private fun relay("))
HANDLE = code_only(function_body(FRONT, "private fun handleClient("))


class TheHandshakeIsTwoSteps(unittest.TestCase):
    def test_the_greeting_is_flushed_before_the_request_is_written(self):
        # This is the failure, in one assertion: the greeting's flush has to come
        # before the first byte of the request goes into the buffer.
        greeting_flush = RELAY.index("upOut.flush()")
        request_write = RELAY.index("upOut.write(header)")
        self.assertLess(
            greeting_flush, request_write,
            "the request is buffered before the greeting is flushed — they will leave "
            "in one write and the listener will find leftover bytes after s0",
        )

    def test_the_greeting_reply_is_read_between_the_two_steps(self):
        greeting_flush = RELAY.index("upOut.flush()")
        request_write = RELAY.index("upOut.write(header)")
        between = RELAY[greeting_flush:request_write]
        self.assertIn("upIn.read()", between,
                      "the listener's greeting reply must be read before the request is sent")
        self.assertIn("METHOD_NO_AUTH", between)

    def test_a_refused_greeting_stops_before_any_request(self):
        # If the listener will not speak no-auth there is nothing to send: the
        # failure path must return rather than fall through to the request.
        greeting_flush = RELAY.index("upOut.flush()")
        request_write = RELAY.index("upOut.write(header)")
        between = RELAY[greeting_flush:request_write]
        self.assertIn("REP_GENERAL_FAILURE", between)
        self.assertIn("return", between)

    def test_the_wire_test_covers_the_ordering_property(self):
        # The behavioural proof lives in the JVM test; if it is deleted or stops
        # asserting the ordering, this file's guarantee is gone with it.
        self.assertTrue(JVM_TEST.exists(), "the JVM wire test is missing")
        text = JVM_TEST.read_text(encoding="utf-8")
        self.assertIn("the_request_cannot_reach_the_listener_before_its_greeting_reply", text)
        self.assertIn("earlyBytes", text)
        self.assertIn("payload_sent_with_the_request_is_not_lost", text)


class ThePumpReadsTheBufferedStream(unittest.TestCase):
    def test_the_client_pump_uses_the_stream_the_handshake_read(self):
        # Reading the raw socket skips whatever the BufferedInputStream already
        # holds, so an app's first write — sent with the handshake — is dropped and
        # the flow closes on zero bytes.
        self.assertIn("pipe(clientIn, upOut)", RELAY)
        self.assertNotIn("pipe(client.getInputStream()", RELAY)
        self.assertNotIn("val cIn = client.getInputStream()", RELAY)

    def test_the_handshake_and_the_pump_are_the_same_object(self):
        # clientIn is the DataInputStream over BufferedInputStream built in
        # handleClient and handed to relay — not a second stream built inside relay.
        self.assertIn("val input = DataInputStream(BufferedInputStream(client.getInputStream()))", HANDLE)
        self.assertIn("client.getInputStream()", HANDLE)
        self.assertIn("relay(client, input, output, header, addressBlock)", HANDLE)
        self.assertIn("clientIn: DataInputStream", RELAY)

    def test_the_upstream_direction_also_reads_its_buffered_stream(self):
        # The other half: the reply is read through upIn, and the pump must read
        # that same object, or an early upstream payload is lost the same way.
        self.assertIn("pipe(upIn, clientOut)", RELAY)
        self.assertIn("val upIn = DataInputStream(BufferedInputStream(upstream.getInputStream()))", RELAY)
        self.assertNotIn("pipe(upstream.getInputStream()", RELAY)


class TheRefusalsAreUnchanged(unittest.TestCase):
    def test_udp_and_bind_are_still_answered_with_command_not_supported(self):
        body = code_only(function_body(FRONT, "private fun refuseNonConnect("))
        self.assertIn("reply(output, REP_CMD_NOT_SUPPORTED)", body)

    def test_the_count_and_the_log_cadence_are_unchanged(self):
        body = code_only(function_body(FRONT, "private fun refuseNonConnect("))
        self.assertIn("rejected.incrementAndGet()", body)
        self.assertIn("count == 1L || count % 100L == 0L", body)
        self.assertIn('"$TAG: $name refused (no UDP path on this transport) — total $count this session"', body)

    def test_the_refusals_are_still_counted_at_stop(self):
        body = code_only(function_body(FRONT, "fun stop("))
        self.assertIn("rejected.get()", body)
        self.assertIn("UDP/BIND request(s) refused this session", body)

    def test_nothing_was_removed_from_the_front(self):
        for member in ("fun start(", "fun stop(", "private fun handleClient(",
                       "private fun readAddressBlock(", "private fun refuseNonConnect(",
                       "private fun relay(", "private fun pipe(", "private fun reply(",
                       "private fun closeQuietly("):
            with self.subTest(member=member):
                self.assertIn(member, FRONT)
        self.assertIn("const val LISTEN_PORT = 1828", FRONT)
        self.assertIn("ExitWarmup.rememberHostname(", FRONT)


class TheChainPathAndTheFourPsiphonPathsHold(unittest.TestCase):
    def test_the_front_is_started_and_stopped_by_the_chained_session_only(self):
        self.assertIn("ChainSocksFront.start(", code_only(function_body(SERVICE, "override fun onConnected()")))
        self.assertIn("ChainSocksFront.stop()", code_only(function_body(SERVICE, "private fun stopTunnel(")))
        self.assertIn("if (chainMode)", code_only(function_body(SERVICE, "override fun onConnected()")))

    def test_psiphon_alone_still_has_no_upstream_proxy(self):
        body = code_only(function_body(SERVICE, "private fun buildPsiphonConfig("))
        self.assertTrue(body[body.index("if (chainMode) {"):].startswith('if (chainMode) {\n                put(\n                    "UpstreamProxyURL"'))
        self.assertIn('put("LocalSocksProxyPort", socksPort)', body)

    def test_psiphon_over_warp_still_uses_the_outer_listener(self):
        self.assertIn('"socks5://127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}"', SERVICE)
        self.assertIn("CHAIN_OUTER_LADDER", CORECFG)

    def test_cdn_fronting_and_inproxy_are_untouched(self):
        patch = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")
        with self.subTest(key="FrontedMeekDialOverrides"):
            self.assertIn("FrontedMeekDialOverrides", patch)
        with self.subTest(key="inproxy"):
            self.assertNotIn("inproxy_disabled", patch)
            self.assertIn("inproxyInUse", SERVICE)
        with self.subTest(key="protocols"):
            self.assertIn("PROTOCOLS_FRONTED", SERVICE)

    def test_the_server_list_key_is_still_the_single_string(self):
        self.assertIn('put("RemoteServerListURL", CoreConfig.PSIPHON_REMOTE_SERVER_LIST_URL)', SERVICE)
        self.assertNotIn("RemoteServerListURLs", SERVICE)


class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 607", GRADLE)
        self.assertIn('versionName = "3.5.5"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
