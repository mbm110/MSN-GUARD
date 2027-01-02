"""Page-two Proton cell connect wiring.

The first cell on page two now runs the existing Proton chain pieces: account
state, certificate, selector/endpoint, carrier, inner tunnel and local agent,
with step failures in the log and page state and disconnect in sequence order.
No version bump and no reference project names are allowed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
PROTON = APP / "proton"
CONNECT = PROTON / "ProtonConnect.kt"
TUNNEL = PROTON / "ProtonAetherTunnel.kt"
PROBE = PROTON / "ProtonCarrierProbe.kt"
TLS = PROTON / "ProtonTls.kt"
BUILD = ROOT / "app/build.gradle.kts"
JVM = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonConnectTest.kt"
FORBIDDEN = ("us" + "que", "George" + "Xie")


class ProtonConnectWiringContract(unittest.TestCase):
    def test_files_exist(self):
        for path in (CONNECT, TUNNEL, PROBE, TLS, JVM):
            self.assertTrue(path.is_file(), path.name)

    def test_version_is_unchanged(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertRegex(build, r"versionCode\s*=\s*671\b")
        self.assertRegex(build, r'versionName\s*=\s*"3\.5\.69"')

    def test_page_two_cell_reaches_the_connect_path(self):
        main = MAIN.read_text(encoding="utf-8")
        at = main.find("protonRail = TransportRail(")
        self.assertGreaterEqual(at, 0)
        block = main[at:main.find("        }", at)]
        self.assertIn("initialSelection = -1) { index ->", block)
        self.assertIn("if (index == 0) onProtonCellSelected()", block)
        self.assertIn("private fun onProtonCellTapped()", main)
        self.assertIn("startProtonConnect()", main)
        self.assertIn("disconnectProton()", main)

    def test_main_uses_only_existing_components(self):
        main = MAIN.read_text(encoding="utf-8")
        for needle in (
            "ProtonAndroid.engine(",
            "currentRecord.identity != \"guest\"",
            "currentRecord.identity != \"login\"",
            "currentRecord.rotationPending",
            "engine.ensureCertificate(",
            "ProtonServerSelector(",
            "ProtonCarrierProbe(",
            "ProtonCarrierSocks.dial(",
            "ProtonAgentSession(",
            "ProtonTls.wrap(",
            "ProtonAetherTunnel(",
            "WarpExitManager.start(",
            "WarpExitManager.isRunning",
            "WarpExitManager.stop()",
            "ChainLimits.IO_BUDGET_SECONDS",
            "ProtonPage.failureText(",
            "ConnectionLog.record(",
            "ProtonPage.STOP_LOG_PREFIX",
            "protonPageState = protonPageState.copy(error = text)",
            "showFailure(Strings.t(text))",
        ):
            self.assertIn(needle, main, needle)

    def test_connect_sequence_and_errors_live_in_proton_connect(self):
        text = CONNECT.read_text(encoding="utf-8")
        for needle in (
            "ProtonChainSequence(",
            "record.selectedServer()",
            "selector.choose(",
            "\"guest\"",
            "\"login\"",
            "\"selected_server_unavailable\"",
            "ProtonEndpoint.resolve(",
            "ProtonInnerWireGuard.build(",
            "seq.acceptPlatform()",
            "seq.advance()",
            "Proton: ${failedStep.name} failed - $failure",
            "seq.disconnect()",
            "ChainCloseStep",
        ):
            self.assertIn(needle, text, needle)
        self.assertNotIn("random", text.lower())

    def test_tunnel_and_probe_reuse_existing_constants(self):
        tunnel = TUNNEL.read_text(encoding="utf-8")
        for needle in (
            "CoreConfig.env(",
            "CoreConfig.applyEnv(env)",
            "CoreConfig.SOCKS_PORT",
            "AETHER_PROTON_IDENTITY",
            "AETHER_PROTON_PEER",
            "NativeCore.startProxy(",
            "NativeCore.stop()",
            "NativeCore.isRunning()",
        ):
            self.assertIn(needle, tunnel, needle)
        probe = PROBE.read_text(encoding="utf-8")
        for needle in (
            "ProtonPing.packet(",
            "ProtonPing.EXCHANGE_TIMEOUT_MILLIS",
            "ProtonPing.PACKET_BYTES",
            "ProtonCarrierSocks.openUdpAssociation(",
            "ProtonPing.isResponse(",
        ):
            self.assertIn(needle, probe, needle)
        for literal in ("1_000", "30_000", "65432"):
            self.assertNotIn(literal, probe, literal)

    def test_no_forbidden_reference_names(self):
        for path in (MAIN, CONNECT, TUNNEL, PROBE, TLS, JVM, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")

    def test_no_apk_or_version_bump_setting(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertIn('versionName = "3.5.69"', build)
        self.assertIn("versionCode = 671", build)


if __name__ == "__main__":
    unittest.main()
