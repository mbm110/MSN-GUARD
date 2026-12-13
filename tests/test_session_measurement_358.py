"""3.5.8: an ended session leaves one line with the numbers a report needs.

The chained path already wrote one. A Psiphon-only session wrote none, so a
session on that path ended with no record of what carried it, where it exited,
how long it was up, or what crossed it — and the upload figure is the half the
earlier report was missing.

The counters are the core's own byte deltas (`onBytesTransferred`), the protocol
is the one Psiphon reported as active, and the country is the one it reported
exiting in: nothing here is measured a second time or estimated.

Run directly (`python3 tests/test_session_measurement_358.py`).
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVICE = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")


def function_body(text, signature):
    at = text.index(signature)
    pad = at - (text.rindex("\n", 0, at) + 1)
    out = []
    for line in text[at:].splitlines(keepends=True):
        out.append(line)
        if line.rstrip("\n") == " " * pad + "}":
            break
    return "".join(out)


class SessionMeasurement(unittest.TestCase):
    def test_session_line_exists_for_the_psiphon_only_path(self):
        body = function_body(SERVICE, "private fun stopTunnel(")
        self.assertIn('"Psiphon session: protocol=', body)
        for field in ("protocol=", "country=", "tunnel up for ", "warm-up", "upload ", "download "):
            self.assertIn(field, body, "missing field: " + field)

    def test_chain_line_is_untouched(self):
        body = function_body(SERVICE, "private fun stopTunnel(")
        self.assertIn('"Chain session: protocol=', body)
        self.assertIn("Chain timings:", SERVICE)

    def test_the_new_line_cannot_shift_the_chain_clock(self):
        # Two separate clocks: a plain session must never write the chain's.
        self.assertIn("private var psiphonOnlyConnectedAtMs = 0L", SERVICE)
        self.assertIn("if (!chainMode) psiphonOnlyConnectedAtMs = System.currentTimeMillis()", SERVICE)
        body = function_body(SERVICE, "private fun stopTunnel(")
        self.assertIn("if (!chainMode && (psiphonVpnActivated || psiphonTunnel != null))", body)
        self.assertIn("psiphonOnlyConnectedAtMs = 0", body)

    def test_numbers_come_from_the_core_counters_not_from_a_guess(self):
        body = function_body(SERVICE, "override fun onBytesTransferred(sent: Long, received: Long) {")
        self.assertIn("currentTx += sent", body)
        self.assertIn("currentRx += received", body)
        stop = function_body(SERVICE, "private fun stopTunnel(")
        self.assertIn("currentTx / 1024", stop)
        self.assertIn("currentRx / 1024", stop)

    def test_country_and_protocol_are_the_reported_ones(self):
        self.assertIn('"Exit country: $exitedIn ($region)"', SERVICE)
        self.assertIn("currentCountry = exitedIn", SERVICE)
        stop = function_body(SERVICE, "private fun stopTunnel(")
        self.assertIn("currentCountry.ifEmpty", stop)
        self.assertIn("activeTunnelProtocol.ifEmpty", stop)


if __name__ == "__main__":
    unittest.main(verbosity=2)
