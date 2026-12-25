"""3.5.54: the packetEncoding note must state the value's real fate.

The pinned core (patterniha/Xray-core @ be084ade) has no packetEncoding field:
its MultiplexConfig has five fields and none of them is packetEncoding
(infra/conf/vless.go:197-203). A value in the link therefore reaches nothing.

What it must NOT claim any more: "with mux off ... nothing carries UDP".
In that core the multiplex client is built only when config.Multiplex != nil
(proxy/vless/outbound/outbound.go:120-129); with mux off every UDP target is
still sent as a normal UDP request over the ordinary connection
(proxy/vless/outbound/outbound.go:263-265). So mux is an optimisation, not
the thing that carries UDP.

RED on 087e576: ShardOutboundBuilder.kt:146-152 says
"with mux off there is no multiplex object and nothing carries UDP".
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILDER = (ROOT / "app/src/main/java/com/msnguard/vpn/shard/ShardOutboundBuilder.kt").read_text(
    encoding="utf-8")


def note_block():
    at = BUILDER.index("if (!p.packetEncoding.isNullOrBlank()) {")
    return BUILDER[at:at + 1500]


def flat(text):
    return " ".join(text.replace('" +\n', '').replace('" +', '').replace('"', " ").split())


class ThePacketEncodingNoteTellsTheTruth(unittest.TestCase):

    def test_it_still_says_the_value_frames_nothing(self):
        self.assertIn("frames nothing", flat(note_block()))

    def test_it_no_longer_says_nothing_carries_udp_with_mux_off(self):
        f = flat(note_block())
        self.assertNotIn("nothing carries UDP", f)

    def test_it_says_udp_still_goes_over_the_ordinary_connection(self):
        f = flat(note_block())
        self.assertIn("UDP still goes over the ordinary connection", f)

    def test_it_says_what_mux_off_really_means(self):
        f = flat(note_block())
        self.assertIn("multiplex is built only when the config turns it on", f)

    def test_it_names_the_core_pin(self):
        self.assertIn("be084ade", note_block())


if __name__ == "__main__":
    unittest.main()
