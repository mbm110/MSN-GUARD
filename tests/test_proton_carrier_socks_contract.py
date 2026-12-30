"""Contract pins for the reusable carrier SOCKS5 client doors."""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROTON = ROOT / "app/src/main/java/com/msnguard/vpn/proton"
DOOR = PROTON / "ProtonCarrierSocks.kt"
WIRE = ROOT / "app/src/main/java/com/msnguard/vpn/SmartSocksWire.kt"


class ProtonCarrierSocksContract(unittest.TestCase):
    def setUp(self):
        self.text = DOOR.read_text(encoding="utf-8")

    def test_door_file_exists(self):
        self.assertTrue(DOOR.is_file())

    def test_reuses_smart_socks_wire(self):
        for needle in (
            "SmartSocksWire.greet()",
            "SmartSocksWire.requestUdpAssociate(",
            "SmartSocksWire.requestIpv4(",
            "SmartSocksWire.udpHeader(",
            "SmartSocksWire.parseUdp(",
            "SmartSocksWire.readAddress(",
            "SmartSocksWire.readExact(",
        ):
            self.assertIn(needle, self.text)

    def test_wire_file_is_not_modified_by_this_chunk(self):
        # The wire helper is reuse-only; nothing in it may mention the door.
        wire = WIRE.read_text(encoding="utf-8")
        self.assertNotIn("ProtonCarrierSocks", wire)
        self.assertNotIn("CarrierSocksFailure", wire)

    def test_no_hardcoded_ports_or_destination(self):
        for port in ("1819", "1820", "65432"):
            self.assertIsNone(
                re.search(rf"\b{port}\b", self.text),
                f"{port} must be a parameter, not a literal",
            )
        self.assertIn("carrierPort: Int", self.text)
        self.assertIn("destinationPort: Int", self.text)

    def test_sockets_are_injected(self):
        self.assertIn("interface CarrierSockets", self.text)
        self.assertIn("fun tcp(): Socket", self.text)
        self.assertIn("fun udp(): DatagramSocket", self.text)
        self.assertIn("object DefaultCarrierSockets", self.text)

    def test_timeouts_and_buffer_are_parameters(self):
        for needle in ("connectTimeoutMs: Int", "readTimeoutMs: Int", "bufferBytes: Int"):
            self.assertIn(needle, self.text)

    def test_failure_carries_the_reply_code(self):
        self.assertIn("class CarrierSocksFailure(", self.text)
        self.assertIn("val replyCode: Int?", self.text)

    def test_drops_are_counted(self):
        self.assertIn("var droppedFragmented", self.text)
        self.assertIn("var droppedMalformed", self.text)

    def test_no_silent_reconnect(self):
        # Exactly one socket per door: a second attempt would need a second
        # factory call, so there is no path that quietly re-opens the carrier.
        self.assertEqual(1, self.text.count("sockets.tcp()"))
        self.assertEqual(1, self.text.count("sockets.udp()"))

    def test_no_reference_project_name(self):
        self.assertNotIn("usque", self.text.lower())

    def test_healthy_paths_untouched(self):
        for name in (
            "SmartDnsResolver.kt",
            "MasterDnsHttpBridge.kt",
            "ChainSocksFront.kt",
            "ZeptunEngine.kt",
        ):
            text = (ROOT / "app/src/main/java/com/msnguard/vpn" / name).read_text(encoding="utf-8")
            self.assertNotIn("ProtonCarrierSocks", text, name)


if __name__ == "__main__":
    unittest.main()
