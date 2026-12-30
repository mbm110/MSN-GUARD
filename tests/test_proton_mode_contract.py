"""Contract pins for the Proton inner-WireGuard arm in the Rust core."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "core/aether/src"
PROTON = SRC / "modes/proton.rs"
PROMPT = SRC / "prompt.rs"
LIB = SRC / "lib.rs"
GOOL = SRC / "modes/gool.rs"
WG = SRC / "wireguard.rs"


class ProtonModeContract(unittest.TestCase):
    def test_the_variant_exists_and_parses(self):
        text = PROMPT.read_text(encoding="utf-8")
        self.assertIn("    Proton,", text)
        self.assertIn('"proton" => Protocol::Proton', text)

    def test_the_arm_takes_no_provisioning_call(self):
        text = LIB.read_text(encoding="utf-8")
        start = text.index("Protocol::Proton => {")
        end = text.index("Protocol::MasqueInMasque =>", start)
        arm = text[start:end]
        self.assertNotIn("load_or_provision", arm)
        self.assertNotIn("provision", arm)

    def test_the_arm_reads_the_two_settings(self):
        text = PROTON.read_text(encoding="utf-8")
        self.assertIn("AETHER_PROTON_IDENTITY", text)
        self.assertIn("AETHER_PROTON_PEER", text)

    def test_the_arm_loads_the_identity_file(self):
        self.assertIn("config::load_strict(", PROTON.read_text(encoding="utf-8"))

    def test_the_dial_goes_through_the_carrier_door_by_reuse(self):
        # establish_wg -> verify_endpoint_keep_session -> bind_via_upstream
        wg_mode = (SRC / "modes/wireguard.rs").read_text(encoding="utf-8")
        self.assertIn("verify_endpoint_keep_session(", wg_mode)
        wg = WG.read_text(encoding="utf-8")
        self.assertIn("crate::upstream::bind_via_upstream(peer)", wg)
        self.assertIn("_detour: session.detour", wg)

    def test_the_arm_never_dials_directly(self):
        text = PROTON.read_text(encoding="utf-8")
        for direct in ("UdpSocket::bind", "TcpStream::connect", "UdpSocket::connect"):
            self.assertNotIn(direct, text)

    def test_the_arm_passes_the_peer_straight_to_establish(self):
        text = PROTON.read_text(encoding="utf-8")
        self.assertIn("establish_wg(", text)
        self.assertIn("session.peer", text)

    def test_the_arm_has_no_endpoint_pool_and_no_race(self):
        text = PROTON.read_text(encoding="utf-8")
        for needle in ("gool_inner_peers", "wg_race", "wg_seeds_v4", "select_wg_peers"):
            self.assertNotIn(needle, text)

    def test_the_arm_requires_a_zero_client_id(self):
        self.assertIn("proton_client_id_not_zero", PROTON.read_text(encoding="utf-8"))

    def test_protected_files_carry_no_proton_change(self):
        for path in (GOOL, WG):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("proton", text.lower(), path.name)

    def test_no_reference_name_in_the_new_files(self):
        forbidden = "us" + "que"
        self.assertNotIn(forbidden, PROTON.read_text(encoding="utf-8").lower())
        self.assertNotIn(forbidden, pathlib.Path(__file__).read_text(encoding="utf-8").lower())


if __name__ == "__main__":
    unittest.main()
