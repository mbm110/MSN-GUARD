#!/usr/bin/env python3
"""3.4.77 — the Connected signal, and tun2proxy's command as WhiteDNS has it.

Two regressions shipped in 3.4.75/3.4.76 together:

  1. `startMasterDnsTunnel` stopped sending STATUS_CONNECTED. tun2proxy replaced
     Hev, the six lines after publishProgress(90) went with it, and the app's
     verification never started — the engine was up, the SOCKS port was open,
     and the UI sat on CONNECTING until the user gave up.
  2. `Tun2ProxyEngine.command` carried two arguments WhiteDNS does not have:
     `--mtu 1500` and `--virtual-dns-pool 198.18.0.0/15`. The command must be the
     reference's, argument for argument.

The tests below pin both, and pin that nothing else moved: no background
refresh, no keepalive on this path, the log-or-resolvers boot mode, the 10886
port, SlipNet on Hev.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
TUN2PROXY = (APP / "Tun2ProxyEngine.kt").read_text(encoding="utf-8")
ENGINE = (APP / "MasterDnsEngine.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")


def function_body(text, signature):
    """From `signature` to the closing brace at that signature's own indent."""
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


TUNNEL = function_body(SERVICE, "private fun startMasterDnsTunnel(")
TUNNEL_CODE = code_only(TUNNEL)


class TheConnectedSignal(unittest.TestCase):
    def test_it_is_sent_right_after_progress_90(self):
        at = TUNNEL_CODE.index("publishProgress(90)")
        after = TUNNEL_CODE[at:at + 1200]
        self.assertIn('sendStatus(STATUS_CONNECTED, Strings.tf("MasterDNS connected via %s", config.domain))',
                      after)
        # Nothing may sit between the progress line and the signal except the
        # six statements themselves: a future edit must not push the signal into
        # a branch that the success path never reaches.
        first = after.index("sendStatus(STATUS_CONNECTED")
        between = [ln.strip() for ln in after[:first].splitlines()[1:] if ln.strip()]
        self.assertEqual(['currentVpnIp = ""'], between,
                         f"unexpected statements before the signal: {between}")

    def test_the_six_lines_are_all_there_in_3_4_74_order(self):
        at = TUNNEL_CODE.index("publishProgress(90)")
        block = TUNNEL_CODE[at:]
        order = [
            'currentVpnIp = ""',
            'sendStatus(STATUS_CONNECTED, Strings.tf("MasterDNS connected via %s", config.domain))',
            'ConnectionLog.record(',
            "repostNotification()",
            "startMasterDnsTrafficPolling()",
            "startWatchdog()",
        ]
        positions = []
        cursor = 0
        for needle in order:
            idx = block.index(needle, cursor)
            positions.append(idx)
            cursor = idx
        self.assertEqual(positions, sorted(positions), "the 3.4.74 order changed")

    def test_the_log_line_names_the_engine_and_the_port(self):
        self.assertIn(
            '"MasterDNS: connected — ${MasterDnsConfigs.engineLabel(config)} up on port $dnsSocksPort"',
            TUNNEL_CODE,
        )

    def test_the_signal_is_inside_the_success_path_not_the_catch(self):
        self.assertLess(TUNNEL_CODE.index("sendStatus(STATUS_CONNECTED"),
                        TUNNEL_CODE.index("} catch (e: Exception) {", TUNNEL_CODE.index("publishProgress(90)")))

    def test_the_calls_exist_and_are_the_3_4_76_ones(self):
        for name in ("fun startMasterDnsTrafficPolling(", "fun startWatchdog(", "fun repostNotification("):
            self.assertIn(name, SERVICE, f"{name} disappeared")

    def test_nothing_else_came_back_with_it(self):
        # The 3.4.77 prompt restored six lines, not the 3.4.74 refresh.
        self.assertNotIn("startResolverCacheRefresh", TUNNEL_CODE)
        self.assertNotIn("startResolverCacheRefresh", SERVICE)
        # 3.4.80's correction put the app-side keepalive back on this path on
        # purpose (WhiteDNS runs it in its VPN service), so it is no longer
        # forbidden here — test_mtu_log_and_parity_3480 pins its position.
        self.assertIn("DnsKeepalive.start(dnsSocksPort)", TUNNEL_CODE)


class TheTun2ProxyCommand(unittest.TestCase):
    def setUp(self):
        self.command = function_body(TUN2PROXY, "fun command(socksPort: Int, tunFd: Int)")

    def test_the_two_extra_arguments_are_gone(self):
        code = code_only(self.command)
        self.assertNotIn("--mtu", code)
        self.assertNotIn("--virtual-dns-pool", code)
        self.assertNotIn("append(mtu)", code)

    def test_the_pool_constant_no_longer_reaches_the_command(self):
        code = code_only(self.command)
        self.assertNotIn("VIRTUAL_DNS_POOL", code)

    def test_it_has_exactly_the_reference_arguments(self):
        flags = re.findall(r"--[a-z0-9-]+", code_only(self.command))
        self.assertEqual(
            ["--proxy", "--dns", "--tun-fd", "--close-fd-on-drop", "--tcp-timeout",
             "--udp-timeout", "--max-sessions", "--verbosity", "--ipv6-enabled"],
            flags,
        )

    def test_the_values_are_the_reference_values(self):
        code = code_only(self.command)
        self.assertIn('append(" --proxy socks5://127.0.0.1:").append(socksPort)', code)
        self.assertIn('append(" --dns virtual")', code)
        self.assertIn('append(" --tun-fd ").append(tunFd)', code)
        self.assertIn('append(" --close-fd-on-drop false")', code)
        self.assertIn("--tcp-timeout", code)
        self.assertIn("--udp-timeout", code)
        self.assertIn("--max-sessions", code)
        self.assertIn("--verbosity", code)
        self.assertIn('append(" --ipv6-enabled")', code)
        for const, value in (("TCP_TIMEOUT_S", "300"), ("UDP_TIMEOUT_S", "120"),
                             ("MAX_SESSIONS", "1024"), ('VERBOSITY', '"warn"')):
            self.assertIn(f"const val {const} = {value}", TUN2PROXY, f"{const} changed")

    def test_the_interface_mtu_is_untouched(self):
        # 3.4.77 kept the interface MTU out of the CLI flags. 3.4.89 puts the
        # connect-time scan back on this path, so the TUN is no longer pinned at
        # 1500 — what still holds is that the constant stays the default and the
        # native start is handed the very number the caller built the interface
        # with, never a second hardcoded one.
        self.assertIn("const val MTU = 1500", TUN2PROXY)
        self.assertIn("fun start(tun: ParcelFileDescriptor, socksPort: Int, mtu: Int = MTU)", TUN2PROXY)
        self.assertIn("Tun2proxy.run(cli, mtu.toChar())", TUN2PROXY)
        self.assertNotIn("Tun2proxy.run(cli, MTU.toChar())", TUN2PROXY)
        self.assertIn("Tun2ProxyEngine.start(tun!!, dnsSocksPort, mtu)", SERVICE)
        self.assertNotIn("append(\" --mtu\")", code_only(self.command))

    def test_the_tun_is_still_the_reference_interface(self):
        for needle in ("const val TUN_ADDRESS = \"172.19.0.1\"",
                       "const val VIRTUAL_DNS = \"172.19.0.2\"",
                       "const val IPV6_ADDRESS = \"fd00:19::1\""):
            self.assertIn(needle, TUN2PROXY)


class NothingElseMoved(unittest.TestCase):
    def test_the_boot_mode_is_still_two_attempts_with_a_fallback(self):
        # 3.4.81 made the order fixed; 3.4.82 made it the freshness rule's call
        # again, still two bounded attempts with the fallback logged.
        self.assertIn("attempt(firstMode, whatFor(firstMode))", ENGINE)
        self.assertIn("attempt(fallbackMode, whatFor(fallbackMode))", ENGINE)

    def test_the_port_and_the_watchdog_are_unchanged(self):
        self.assertIn("const val PORT = 10886", ENGINE)
        self.assertIn('currentProtocol.contains("MASTERDNS")', SERVICE)
        self.assertIn("SlipNetEngine.BRIDGE_PORT", SERVICE)

    def test_slipnet_stays_on_hev(self):
        at = TUNNEL_CODE.index('Strings.t("Starting device routing…"), 70)')
        region = TUNNEL_CODE[at:TUNNEL_CODE.index("publishProgress(90)", at)]
        self.assertIn("if (slipnet) {", region)
        self.assertIn("TunEngineManager.start(this, tun!!, dnsSocksPort, mtu = mtu)", region)
        self.assertIn("Hev (mapdns", region)

    def test_the_build_is_3_4_77(self):
        self.assertIn("versionCode = 598", GRADLE)
        self.assertIn('versionName = "3.4.90"', GRADLE)


if __name__ == "__main__":
    unittest.main()
