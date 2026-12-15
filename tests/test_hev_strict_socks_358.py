"""3.5.8: on the Psiphon-only path the Hev engine never asks for UDP ASSOCIATE.

The core's local listener answers CONNECT and nothing else — every other
command is refused and logged (`command was 0x03`). Hev's `udp: udp` makes it
open exactly such an associate, so on this path the engine is started through
its strict variant, which writes `udp: tcp` instead: hev-config.c sets
`udp_in_udp` only for the exact value `udp`, so any other value selects its
UDP-in-TCP framing. Every other caller keeps `udp: udp` untouched.

Run directly (`python3 tests/test_hev_strict_socks_358.py`) or under unittest.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
HEV = (APP / "HevEngine.kt").read_text(encoding="utf-8")
TUN = (APP / "TunEngine.kt").read_text(encoding="utf-8")
ZE = (APP / "ZeptunEngine.kt").read_text(encoding="utf-8")


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


class HevStrictSocks(unittest.TestCase):
    def test_strict_variant_exists_and_is_psiphon_only(self):
        body = function_body(HEV, "fun startPsiphon(")
        self.assertIn("strictSocks = true", body)
        self.assertIn("strictSocks = false", body)
        self.assertIn("finally", body, "the flag must not survive a failed start")
        self.assertIn("start(fd, socksPort, mtu, false)", body)
        self.assertNotIn("udp", body.split("start(fd")[1], "the variant must not re-implement the config")

    def test_udp_mode_follows_the_flag(self):
        self.assertIn(
            'appendLine("  udp: ${if (strictSocks) "tcp" else "udp"}")', HEV,
        )
        self.assertNotIn('appendLine("  udp: udp")', HEV, "the hardcoded associate must be gone")

    def test_the_flag_defaults_to_the_old_behaviour(self):
        self.assertIn("private var strictSocks: Boolean = false", HEV.replace("@Volatile ", ""))

    def test_engine_dispatch_sends_hev_to_the_strict_variant(self):
        self.assertIn("engine === HevEngine -> HevEngine.startPsiphon(fd, socksPort, mtu)", TUN)
        self.assertIn("engine === ZeptunEngine -> ZeptunEngine.startPsiphon(fd, socksPort, mtu, dnsOnly)", TUN)
        # Non-Psiphon traffic must keep the plain call: no flag, no change.
        self.assertIn("!psiphon -> engine.start(fd, socksPort, mtu, dnsOnly)", TUN)
        self.assertIn("else -> engine.start(fd, socksPort, mtu, dnsOnly)", TUN)

    def test_zeptun_reference_is_unchanged(self):
        # The strict variant this was modelled on keeps its own settings.
        body = function_body(ZE, "fun startPsiphon(")
        self.assertIn("udp_mode", ZE)
        self.assertIn("pipeline", ZE)
        self.assertIn("tcp", ZE)
        self.assertTrue(body.startswith("fun startPsiphon("))


if __name__ == "__main__":
    unittest.main(verbosity=2)
