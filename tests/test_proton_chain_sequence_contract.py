"""Contract pins for the Proton chain sequence and gate machine."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROTON = ROOT / "app/src/main/java/com/msnguard/vpn/proton"
SEQ = PROTON / "ProtonChainSequence.kt"
MAIN = ROOT / "app/src/main/java"


class ProtonChainSequenceContract(unittest.TestCase):
    def test_file_exists(self):
        self.assertTrue(SEQ.is_file())

    def test_constants_are_pinned(self):
        text = SEQ.read_text(encoding="utf-8")
        for needle in (
            "HANDSHAKE_TIMEOUT_SECONDS = 35L",
            "HANDSHAKE_REBUILD_DELAY_SECONDS = 1L",
            "CARRIER_BUDGET_SECONDS = 180L",
            "CHAIN_BUDGET_SECONDS = 180L",
            "FIRST_REPLY_TIMEOUT_SECONDS = 10L",
            "NODE_TIMEOUT_SECONDS = 15L",
            "CANDIDATE_CAP_SECONDS = 35L",
            "IO_BUDGET_SECONDS = 10L",
            "STATUS_INTERVAL_SECONDS = 30L",
            "RENEWAL_RETRY_SECONDS = 30L",
            "METADATA_RETRY_SECONDS = 30L",
            "RETRY_MAX_SECONDS = 300L",
            "AUTHORIZATION_DEADLINE_SECONDS = 35L",
            "MAX_FRAME_BYTES = 32768",
            "RECOVERY_CODES = setOf(86101, 86102, 86105)",
            "AGENT_RECOVERY_ATTEMPTS = 1",
        ):
            self.assertIn(needle, text)

    def test_four_locks_and_both_directions(self):
        text = SEQ.read_text(encoding="utf-8")
        for needle in (
            "val carrierHealthy: Boolean",
            "val platformAccepted: Boolean",
            "val agentAuthorized: Boolean",
            "val certificateUnexpired: Boolean",
            "val packetsAllowed",
            "val uploadsAllowed",
            "val downloadsAllowed",
        ):
            self.assertIn(needle, text)

    def test_step_order_is_declared_in_order(self):
        text = SEQ.read_text(encoding="utf-8")
        order = [
            "CARRIER",
            "SELECTION_PROBE",
            "ENDPOINT",
            "CERTIFICATE",
            "TUNNEL_HANDSHAKE",
            "AGENT_AUTHORIZATION",
            "GATE_OPEN",
            "WHOLE_PHONE",
            "DONE",
        ]
        positions = [text.index(f"    {name},") for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_interfaces_exist(self):
        text = SEQ.read_text(encoding="utf-8")
        for needle in ("interface ChainCarrier", "interface ChainAgent", "interface ChainTunnel"):
            self.assertIn(needle, text)

    def test_production_caller_is_only_the_wiring_adapter(self):
        hits = []
        for path in MAIN.rglob("*.kt"):
            if path == SEQ:
                continue
            if "ProtonChainSequence" in path.read_text(encoding="utf-8", errors="ignore"):
                hits.append(path.name)
        self.assertEqual(["ProtonConnect.kt"], hits)

    def test_carrier_door_is_the_existing_warp_entry(self):
        text = SEQ.read_text(encoding="utf-8")
        self.assertIn("WarpExitManager.isRunning", text)

    def test_no_key_material_in_this_machine(self):
        text = SEQ.read_text(encoding="utf-8").lower()
        for needle in ("privatekey", "preshared", "certificate chain"):
            self.assertNotIn(needle, text.replace(" ", ""))


if __name__ == "__main__":
    unittest.main()
