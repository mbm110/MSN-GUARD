"""3.6: Tor's device routing is pinned to BadVPN, whatever engine is selected.

The field report (Tajikistan, 3.4.5 and 3.5): Tor's circuit reached 100%, the app
said "connected", and no site loaded. Lantern worked in the same app, and the same
bridge worked in another app, so the tunnel was not the problem. The engine was.

Since 3.4.16 the default TUN engine is Hev, and Hev answers app DNS with an
address out of its own fake-ip table. That address is routable only by Hev's own
kernel; Tor sits behind it as an ordinary SOCKS target and cannot resolve it, so
every connection died on its first packet. BadVPN forwards UDP to udpgw, which is
the path Tor's TCP-over-SOCKS needs here.

So the Tor path asks for BadVPN explicitly and does not accept a substitute. These
checks pin three things that fail quietly if they drift: the request itself, the
absence of a fallback, and the fact that every other transport still gets the
engine the user chose.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SERVICE = (APP / "MsnGuardVpnService.kt").read_text(encoding="utf-8")
ENGINE = (APP / "TunEngine.kt").read_text(encoding="utf-8")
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


TOR = function_body(SERVICE, "private fun startTorTunnel()")
TOR_CODE = code_only(TOR)
MANAGER = function_body(ENGINE, "fun start(ctx: Context")
MANAGER_CODE = code_only(MANAGER)


class TheTorPathAsksForTheLegacyEngine(unittest.TestCase):
    def test_the_tor_call_passes_force_legacy(self):
        self.assertIn("forceLegacy = true", TOR_CODE)

    def test_it_is_the_engine_manager_that_is_called(self):
        self.assertIn("TunEngineManager.start(this, tun!!, TorManager.FRONT_SOCKS_PORT", TOR_CODE)

    def test_the_tor_path_never_reads_the_engine_setting(self):
        # Reading the preference here would be the bug returning: the setting is
        # what put Tor on Hev in the first place.
        self.assertNotIn("TunEnginePref", TOR_CODE)

    def test_the_mtu_and_dns_only_arguments_are_untouched(self):
        call = TOR_CODE[TOR_CODE.index("TunEngineManager.start("):]
        call = call[:call.index(")")]
        self.assertIn("mtu = torMtu", call)
        self.assertIn("dnsOnly = true", call)

    def test_the_choice_is_logged_once_for_the_user_who_asks_why(self):
        self.assertIn("the TUN engine setting does not apply", TOR_CODE)


class TheManagerHonoursThePin(unittest.TestCase):
    def test_force_legacy_selects_the_legacy_engine_directly(self):
        self.assertIn("if (forceLegacy) LegacyEngine else current(ctx)", MANAGER_CODE)

    def test_the_parameter_defaults_to_false_so_other_callers_are_unchanged(self):
        self.assertIn("forceLegacy: Boolean = false", MANAGER_CODE)

    def test_every_failure_path_returns_without_trying_another_engine(self):
        # Three ways out: start() false, UnsatisfiedLinkError, Throwable. Each one
        # must stop when forced instead of falling back — a fallback would be the
        # silent "connected but nothing loads" state all over again.
        self.assertEqual(MANAGER_CODE.count("if (forceLegacy) {"), 3)
        self.assertEqual(
            len(re.findall(r"if \(forceLegacy\) \{\s*ConnectionLog\.record\([^)]*\)\s*return false",
                           MANAGER_CODE, flags=re.S)),
            3,
        )

    def test_the_psiphon_zeptun_branch_cannot_take_the_forced_path(self):
        # Not by an extra conjunct — by construction: when forced, `engine` is
        # already LegacyEngine, so no strict branch matches and the call falls to
        # the plain `else -> engine.start(...)`. No engine but Zeptun and Hev has
        # a Psiphon variant, and LegacyEngine has none at all.
        self.assertIn("engine === ZeptunEngine -> ZeptunEngine.startPsiphon", MANAGER_CODE)
        self.assertIn("else -> engine.start(fd, socksPort, mtu, dnsOnly)", MANAGER_CODE)
        self.assertNotIn("forceLegacy &&", MANAGER_CODE)
        self.assertNotIn("LegacyEngine.startPsiphon", MANAGER_CODE)

    def test_the_unforced_callers_still_get_the_fallback(self):
        self.assertEqual(MANAGER_CODE.count("falling back to Legacy"), 3)


class NoOtherTransportIsPinned(unittest.TestCase):
    """The user's engine still decides every transport except Tor."""

    def test_psiphon_shard_slipnet_and_warp_do_not_ask_for_the_pin(self):
        for signature in (
            "private fun startMasterDnsTunnel(",   # SlipNet
            "private fun startShardTunnel(",       # SHARD
            "private fun runWarpWithMtuRetry(",    # WARP ladder
        ):
            with self.subTest(function=signature):
                self.assertNotIn("forceLegacy", code_only(function_body(SERVICE, signature)))

    def test_every_tun_engine_start_outside_tor_is_unchanged(self):
        calls = [c for c in re.findall(r"TunEngineManager\.start\([^\n]*", SERVICE)]
        forced = [c for c in calls if "forceLegacy = true" in c]
        self.assertEqual(len(forced), 1, forced)
        self.assertIn("TorManager.FRONT_SOCKS_PORT", forced[0])

    def test_the_default_engine_is_still_hev(self):
        self.assertIn("getString(KEY, HEV) ?: HEV", ENGINE)


class DnsIsNotTouched(unittest.TestCase):
    """The request was explicit: no DNS work on this change."""

    def test_the_tor_tun_still_names_only_the_tor_resolver(self):
        self.assertEqual(TOR_CODE.count(".addDnsServer("), 1)

    def test_the_tor_path_does_not_apply_the_engine_dependent_dns(self):
        self.assertNotIn("applyDns(", TOR_CODE)


class Version(unittest.TestCase):
    def test_version_is_the_release_version(self):
        self.assertIn("versionCode = 613", GRADLE)
        self.assertIn('versionName = "3.5.11"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
