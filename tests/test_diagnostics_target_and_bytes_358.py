"""3.5.8: a refused or timed-out connection names what it was talking to.

Two lines carried no evidence. `channel dial timeout: %s` printed the channel
type and not the destination, and a refused SOCKS command printed only the byte
that was wrong — with 77 of them in one field log, and no way to tell which
client sent them. Both now carry the missing half, and the unknown command is
meant to be identified from the bytes rather than guessed at.

Run directly (`python3 tests/test_diagnostics_target_and_bytes_358.py`).
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATCH = (ROOT / "tools/psiphon-cdn-fronting.patch").read_text(encoding="utf-8")
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")


def added_for(path):
    for chunk in re.split(r"(?m)^diff --git ", PATCH)[1:]:
        if chunk.startswith("a/" + path + " "):
            return [l[1:] for l in chunk.split("\n") if l.startswith("+") and not l.startswith("+++")]
    raise AssertionError("path not in patch: " + path)


class Diagnostics(unittest.TestCase):
    def test_channel_dial_timeout_names_the_destination(self):
        lines = [l for l in added_for("psiphon/tunnel.go") if "channel dial timeout" in l]
        self.assertEqual(len(lines), 1)
        self.assertIn('"channel dial timeout: %s %s", channelType, remoteAddr', lines[0])

    def test_socks_rejection_carries_the_first_bytes(self):
        lines = added_for("psiphon/common/goptlib/socks.go")
        with_bytes = [l for l in lines if "(buffered % x)" in l]
        self.assertEqual(len(with_bytes), 2, "version and command rejections both carry them")
        for l in with_bytes:
            self.assertIn("socksPeekBuffered(rw.Reader)", l)

    def test_peeking_never_consumes_and_never_blocks(self):
        src = "\n".join(added_for("psiphon/common/goptlib/socks.go"))
        at = src.index("func socksPeekBuffered(r *bufio.Reader) []byte {")
        body = src[at: src.index("\n}\n", at)]
        self.assertIn("r.Buffered()", body)
        self.assertIn("r.Peek(n)", body)
        self.assertNotIn("io.ReadFull", body, "peeking must not take the bytes")
        self.assertIn("if n > 16 {", body, "bounded so a large burst cannot flood the log")

    def test_the_0x03_filter_still_filters_only_0x03(self):
        # The filter that keeps hundreds of UDP lines out of the screen must not
        # swallow the 0x05 line this change exists to capture.
        self.assertIn('message.contains("0x03, not 0x01")', SERVICE)
        self.assertNotIn('0x05, not 0x01"', SERVICE)
        self.assertIn('ConnectionLog.record("Psiphon: $message")', SERVICE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
