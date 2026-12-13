"""3.5.9: the Psiphon-only path gets the same SOCKS front the chained path has.

What the 3.5.8 device log counted, in one file, one device, one network:

    chained, Hev / Zeptun / BadVPN ....  0 SOCKS protocol rejections, works
    Psiphon-only + Zeptun ............. 122 rejections, no tunnel in 60 s
    Psiphon-only + Hev ................  17 rejections, dead 21 s after connect

The engine asks the upstream SOCKS server for UDP once per UDP flow. Psiphon's
listener is CONNECT-only, so it accepts that request, parses it, refuses it and
closes (`command was 0x05, not 0x01`, buffered `00 01 00 00 00 00 00 00`, which
is the rest of a `05 05 00 01 …` REFUSED reply — hev's FWD_UDP, cmd 5, set in
hev-socks5-client.c for its UDP-in-TCP type). On the chained path our front
answers that command locally in one packet, so the listener never sees it; on
the Psiphon-only path there was no front between the engine and the listener.

3.5.9 removes that difference: both paths point the engine at the front.

Run directly (`python3 tests/test_psiphon_only_front_359.py`) or under unittest.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
FRONT = (APP / "ChainSocksFront.kt").read_text(encoding="utf-8")


class FrontIsOnBothPsiphonPaths(unittest.TestCase):
    def test_engine_port_is_the_front_on_both_paths(self):
        self.assertIn(
            "val enginePort = if (!ChainSocksFront.start(ChainSocksFront.LISTEN_PORT, port))",
            SERVICE,
            "the front must be started before the engine, unconditionally",
        )
        self.assertNotIn(
            "val enginePort = if (chainMode) {",
            SERVICE,
            "the front must not be gated on the chained path any more",
        )

    def test_the_engine_is_started_on_the_front_port(self):
        at = SERVICE.index("val enginePort = if (!ChainSocksFront.start(")
        block = SERVICE[at : at + 900]
        self.assertIn("ChainSocksFront.LISTEN_PORT", block)
        self.assertIn(
            "TunEngineManager.start(this, tunFd, enginePort",
            SERVICE,
            "the engine must be handed the chosen port, not the raw Psiphon one",
        )

    def test_the_fallback_still_names_the_path(self):
        at = SERVICE.index("val enginePort = if (!ChainSocksFront.start(")
        block = SERVICE[at : at + 900]
        self.assertIn('if (chainMode) "Chain" else "Psiphon"', block)
        self.assertIn("SOCKS front unavailable", block)

    def test_the_evidence_for_this_change_is_in_the_comment(self):
        at = SERVICE.index("val enginePort = if (!ChainSocksFront.start(")
        block = SERVICE[max(0, at - 1400) : at]
        self.assertIn("122", block)
        self.assertIn("17", block)
        self.assertIn("0x05", block)

    def test_the_session_log_names_the_port_the_engine_actually_uses(self):
        # The old line printed the Psiphon port, which is no longer what the
        # engine talks to: on a device log the two numbers are the only proof
        # that the front is in the path.
        self.assertIn("engine at 127.0.0.1:$enginePort", SERVICE)
        self.assertIn("(Psiphon listener $port)", SERVICE)


class FrontCountsFakeAddressTargets(unittest.TestCase):
    def test_fake_ranges_are_the_ones_the_engines_write(self):
        at = FRONT.index("private fun isEngineFakeTarget(")
        body = FRONT[at : at + 700]
        # Hev: network 100.64.0.0 / netmask 255.192.0.0 -> 100.64.0.0/10
        self.assertIn("a == 100 && (b and 0xC0) == 64", body)
        # Zeptun: fake_ip range 198.18.0.0/15
        self.assertIn("a == 198 && (b and 0xFE) == 18", body)
        self.assertIn("!= ATYP_IPV4", body, "only IP literals can be classified")

    def test_the_classifier_never_touches_the_relayed_bytes(self):
        at = FRONT.index("private fun relay(")
        block = FRONT[at : at + 500]
        self.assertIn("connects.incrementAndGet()", block)
        self.assertIn("fakeAddressTargets.incrementAndGet()", block)
        self.assertNotIn("header[3] =", block, "the request is forwarded verbatim")
        self.assertNotIn("addressBlock[", block.split("isEngineFakeTarget")[0])

    def test_counters_reset_per_session_and_are_reported(self):
        at = FRONT.index("fun start(")
        block = FRONT[at : at + 400]
        self.assertIn("fakeAddressTargets.set(0)", block)
        self.assertIn("connects.set(0)", block)
        at = FRONT.index("fun stop(")
        block = FRONT[at : at + 900]
        self.assertIn("fakeAddressTargets.get()", block)
        self.assertIn("engine fake address", block)

    def test_the_scope_doc_says_both_paths(self):
        head = FRONT[: FRONT.index("object ChainSocksFront")]
        self.assertIn("Every Psiphon path starts this", head)
        self.assertNotIn("unchained Psiphon session talks to Psiphon's listener directly", head)


if __name__ == "__main__":
    unittest.main()
