"""3.4.89: the DNS tunnel scans the TUN's MTU before it connects again.

Field evidence (3.4.88, VPN mode, device log 06:17:26 -> 06:18:44): the
interface was built at a fixed 1500 —

    MTU: 1500 for StormDNS
    MasterDNS: tun engine = tun2proxy 1500 MTU ...

— while the engine's own MTU test, run over the very path the tunnel carries,
settled on `upload 125 / download 320` for the synced pair (resolver rows in
the same log peak at 320 on the download side). 3.4.75 had removed the scan
from this path and pinned the interface; every other transport (TOR, SHARD,
FOXY, PSIPHON, WARP) still sizes its TUN with `MtuAutoScan`.

3.4.89 puts the scan back, unchanged in shape and with the same fallback the
other methods use, and hands the scanned number to BOTH sides:

  * `Builder().setMtu(mtu)` — the device, and
  * `Tun2ProxyEngine.start(..., mtu)` -> `Tun2proxy.run(cli, mtu.toChar())` —
    the userspace stack's MSS.

Sizing only one of the two would let the stack emit a segment the device has
to drop, so the contract below pins both. No number is invented here: the scan
value comes from `MtuAutoScan`, and a scan that lands nothing falls back to
`MtuConfig.get(this, Method.MASTERDNS)` (default 1500), which is exactly the
behaviour 3.4.75 shipped.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")
TUN2PROXY = (ROOT / "app/src/main/java/com/msnguard/vpn/Tun2ProxyEngine.kt").read_text(encoding="utf-8")
SCAN = (ROOT / "app/src/main/java/com/msnguard/vpn/MtuAutoScan.kt").read_text(encoding="utf-8")
CONFIG = (ROOT / "app/src/main/java/com/msnguard/vpn/MtuConfig.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def tunnel_body():
    at = SERVICE.index("private fun startMasterDnsTunnel(")
    opened = SERVICE.index("{", SERVICE.index(")", at))
    depth = 0
    for cursor in range(opened, len(SERVICE)):
        if SERVICE[cursor] == "{":
            depth += 1
        elif SERVICE[cursor] == "}":
            depth -= 1
            if depth == 0:
                return SERVICE[opened:cursor + 1]
    raise AssertionError("startMasterDnsTunnel body not closed")


TUNNEL = tunnel_body()


def mtu_block():
    at = TUNNEL.index("val mtu =")
    return TUNNEL[at:TUNNEL.index("currentTunMtu = mtu", at)]


class TheScanIsBack(unittest.TestCase):
    def test_the_dns_path_scans_with_its_own_method(self):
        block = mtu_block()
        self.assertIn("MtuAutoScan.tunMtu(", block)
        self.assertIn("MtuConfig.Method.MASTERDNS", block)

    def test_the_fallback_is_the_stored_masterdns_value(self):
        # Same shape as the other transports, and the same fallback 3.4.75
        # shipped, so a dead scan cannot land on a value of its own choosing.
        block = mtu_block()
        self.assertIn("MtuConfig.get(this, MtuConfig.Method.MASTERDNS)", block)

    def test_the_scan_runs_before_the_interface_is_built(self):
        self.assertLess(TUNNEL.index("val mtu ="), TUNNEL.index("Builder()"))
        self.assertLess(TUNNEL.index("val mtu ="), TUNNEL.index("setMtu(mtu)"))
        self.assertLess(TUNNEL.index("val mtu ="), TUNNEL.index("establish()"))

    def test_the_fixed_constant_is_no_longer_the_value(self):
        block = mtu_block()
        self.assertNotIn("Tun2ProxyEngine.MTU", block)
        self.assertNotIn("= 1500", block)

    def test_slipnet_keeps_its_profile_value(self):
        # The SlipNet branch is a different engine and a different sizing rule;
        # this change must not reach it.
        block = mtu_block()
        self.assertIn("config.slipnet.normalized().tunMtu", block)

    def test_the_scan_is_the_one_every_other_transport_uses(self):
        # Parity guard: the call is the real helper, not a local stub, and the
        # helper itself still returns the stored value when the probe lands
        # nothing.
        self.assertIn("fun tunMtu(", SCAN)
        self.assertIn("fallback", SCAN)
        for method in ("TOR", "SHARD", "FOXY", "PSIPHON"):
            self.assertIn(f"{method}(KEY_{method}", CONFIG, f"{method} vanished from MtuConfig")


class BothSidesGetTheSameNumber(unittest.TestCase):
    def test_the_engine_is_started_with_the_scanned_mtu(self):
        self.assertIn("Tun2ProxyEngine.start(tun!!, dnsSocksPort, mtu)", TUNNEL)

    def test_the_signature_defaults_to_the_old_constant(self):
        self.assertIn("fun start(tun: ParcelFileDescriptor, socksPort: Int, mtu: Int = MTU)", TUN2PROXY)
        self.assertIn("const val MTU = 1500", TUN2PROXY)

    def test_the_native_start_uses_the_handed_number(self):
        self.assertIn("Tun2proxy.run(cli, mtu.toChar())", TUN2PROXY)
        self.assertNotIn("Tun2proxy.run(cli, MTU.toChar())", TUN2PROXY)

    def test_the_log_line_reports_what_was_built(self):
        # The 3.4.88 log printed the constant, which is why the field log could
        # not tell the scan from the pin. It now prints the value in force.
        self.assertIn('"MasterDNS: tun engine = tun2proxy $mtu MTU "', SERVICE)
        self.assertIn('ConnectionLog.record("MTU: $mtu for ${MasterDnsConfigs.engineLabel(config)}")', SERVICE)


class NothingElseMoved(unittest.TestCase):
    def test_the_engine_keeps_its_other_pins(self):
        for needle in ("const val TCP_TIMEOUT_S = 300",
                       "const val UDP_TIMEOUT_S = 120",
                       "const val MAX_SESSIONS = 1024",
                       'const val VERBOSITY = "warn"'):
            self.assertIn(needle, TUN2PROXY)

    def test_the_proxy_path_is_not_touched(self):
        # The SOCKS-Proxies path builds no TUN, so this change cannot reach it.
        self.assertIn("private fun startMasterDnsProxy(", SERVICE)

    def test_version_moved_one_step(self):
        self.assertIn("versionCode = 599", GRADLE)
        self.assertIn('versionName = "3.4.91"', GRADLE)


if __name__ == "__main__":
    unittest.main()
