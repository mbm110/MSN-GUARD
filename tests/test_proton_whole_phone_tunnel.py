"""Pins for the Proton whole-phone stage after gate open (3.5.70 / 672).

Reference order: carrier first, certificate through carrier, inner connect,
agent gate open, then the Android device TUN. The stage lives in the chain
sequence; the service owns the TUN and tun2socks towards the inner Proton SOCKS
listener; the activity wires it and asks VPN consent first.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
PROTON = APP / "proton"
SEQ = PROTON / "ProtonChainSequence.kt"
CONNECT = PROTON / "ProtonConnect.kt"
DEVICE = PROTON / "ProtonDeviceTunnel.kt"
MAIN = APP / "MainActivity.kt"
SERVICE = APP / "MsnGuardVpnService.kt"
BUILD = ROOT / "app/build.gradle.kts"
FORBIDDEN = ("us" + "que", "clu" + "vex", "George" + "Xie")


class ProtonWholePhoneTunnel(unittest.TestCase):
    def test_version_is_3_5_70_code_672(self):
        build = BUILD.read_text(encoding="utf-8")
        self.assertIn('versionName = "3.5.70"', build)
        self.assertIn("versionCode = 672", build)

    def test_whole_phone_step_follows_gate_open(self):
        text = SEQ.read_text(encoding="utf-8")
        for needle in (
            "interface ChainDevice",
            "WHOLE_PHONE",
            'throw ProtonFailure("device_tunnel_failed")',
            "device?.stop()",
        ):
            self.assertIn(needle, text, needle)
        gate = text.index("ChainStep.GATE_OPEN ->")
        whole = text.index("ChainStep.WHOLE_PHONE ->")
        self.assertLess(gate, whole)

    def test_connect_passes_device_to_sequence(self):
        text = CONNECT.read_text(encoding="utf-8")
        self.assertIn("private val device: ChainDevice? = null", text)
        self.assertIn("ProtonChainSequence(carrier, agent, tunnel, automatic, device, clock)", text)

    def test_device_bridge_waits_for_service_ready(self):
        text = DEVICE.read_text(encoding="utf-8")
        for needle in (
            "MsnGuardVpnService.ACTION_PROTON_TUN",
            "MsnGuardVpnService.ACTION_PROTON_TUN_STOP",
            "STATE_READY",
            "STATE_FAILED",
            "ChainLimits.IO_BUDGET_SECONDS",
            "ConnectionLog.record(",
        ):
            self.assertIn(needle, text, needle)

    def test_service_establishes_tun_and_tun2socks_to_inner_socks(self):
        text = SERVICE.read_text(encoding="utf-8")
        for needle in (
            'const val ACTION_PROTON_TUN = "com.msnguard.vpn.PROTON_TUN"',
            'const val ACTION_PROTON_TUN_STOP = "com.msnguard.vpn.PROTON_TUN_STOP"',
            "private fun startProtonDeviceTunnel()",
            ".establish() ?: error(\"Android could not establish the VPN interface\")",
            "TunEngineManager.start(this, tun!!, CoreConfig.SOCKS_PORT, mtu = mtu, proton = true)",
            "protonTunState = \"ready\"",
            "protonTunState = \"failed\"",
            "sendStatus(STATUS_CONNECTED",
        ):
            self.assertIn(needle, text, needle)
        at = text.index("private fun startProtonDeviceTunnel()")
        block = text[at:text.index("private fun startTunnel(config: String)", at)]
        self.assertNotIn("NativeCore.start", block)

    def test_proton_whole_phone_engine_is_pinned_to_hev(self):
        tun = (APP / "TunEngine.kt").read_text(encoding="utf-8")
        at = tun.index("if (proton) {")
        block = tun[at:tun.index("// SHARD always uses Hev", at)]
        self.assertIn("HevEngine.start(fd, socksPort, mtu, dnsOnly)", block)
        self.assertNotIn("current(ctx)", block)
        self.assertNotIn("LegacyEngine", block)
        self.assertNotIn("ZeptunEngine", block)
        self.assertIn("no engine fallback", block)
        self.assertIn("saved engine preference unchanged", block)
        self.assertLess(at, tun.index("val engine = if (forceLegacy) LegacyEngine else current(ctx)"))

    def test_activity_requests_consent_and_starts_device_tunnel(self):
        main = MAIN.read_text(encoding="utf-8")
        self.assertIn("private var pendingProtonConnect = false", main)
        self.assertIn("ProtonDeviceTunnel.start(context)", main)
        self.assertIn("ProtonDeviceTunnel.stop(context)", main)
        tap = main[main.index("private fun onProtonCellTapped()"):main.index("private fun protonFailureText(")]
        self.assertIn("VpnService.prepare(this)", tap)
        self.assertIn("pendingProtonConnect = true", tap)
        self.assertIn("pendingProtonConnect", main[main.index("VPN_REQUEST && resultCode == RESULT_OK"):main.index("VPN_REQUEST && resultCode == RESULT_OK") + 400])

    def test_no_forbidden_reference_names(self):
        for path in (SEQ, CONNECT, DEVICE, MAIN, SERVICE, Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name.lower(), text, f"{name} in {path.name}")


if __name__ == "__main__":
    unittest.main()
