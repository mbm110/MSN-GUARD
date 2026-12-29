"""Contract pins for the pure Proton inner WireGuard parameters builder."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROTON = ROOT / "app/src/main/java/com/msnguard/vpn/proton"
BUILDER = PROTON / "ProtonInnerWireGuard.kt"
DIRECTORY = PROTON / "ProtonDirectory.kt"


class ProtonInnerWireGuardContract(unittest.TestCase):
    def test_builder_file_exists(self):
        self.assertTrue(BUILDER.is_file())

    def test_constants_are_pinned(self):
        text = BUILDER.read_text(encoding="utf-8")
        for needle in (
            'CLIENT_ADDRESS = "10.2.0.2/32"',
            'DNS_SERVER = "10.2.0.1"',
            'ALLOWED_IPS = "0.0.0.0/0, ::/0"',
            "PERSISTENT_KEEPALIVE_SECONDS = 60",
            "MTU = 1280",
        ):
            self.assertIn(needle, text)

    def test_build_signature_takes_no_certificate_input(self):
        text = BUILDER.read_text(encoding="utf-8")
        self.assertIn(
            "fun build(record: ProtonRecord, resolved: ProtonResolvedEndpoint)",
            text,
        )

    def test_no_preshared_key_in_builder(self):
        self.assertNotIn("PresharedKey", BUILDER.read_text(encoding="utf-8"))

    def test_peer_key_check_is_in_node_validate(self):
        text = DIRECTORY.read_text(encoding="utf-8")
        self.assertIn("peer.size != 32", text)

    def test_reference_project_name_absent(self):
        for path in (BUILDER, DIRECTORY):
            self.assertNotIn("usque", path.read_text(encoding="utf-8").lower(), path.name)


if __name__ == "__main__":
    unittest.main()
