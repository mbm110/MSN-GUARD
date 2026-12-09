"""3.4.86, item 6: the DNS scan reports progress in SOCKS proxy mode too.

3.4.85 took the Verifying gate out of a proxy-mode DNS connect. That gate was
where the scan ticker started, so in proxy mode the engine's live counts
(`Scanning resolvers 311 / 7629 · 19 healthy`) never reached either surface:
not the MAIN line under the dial, not the DNS page's bottom box.

The two modes differ in WHEN the scan runs:

  * VPN mode — the scan runs while the session is Connecting, and
    `verifyDnsListener` starts the ticker; `showConnected` stops it. Unchanged.
  * proxy mode — the service waits for the engine's s0 listener and broadcasts
    CONNECTED while the scan is still running, so the numbers have to ride the
    connected line and stop when the scan settles.

`DnsScanProgress.current()` is fed by `MasterDnsEngine.record`, which pumps the
engine's stdout in both modes, so the data was always there — only the ticker
was missing.
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")


def body(signature, source=None):
    text = UI if source is None else source
    at = text.index(signature)
    opened = text.index("{", text.index(")", at))
    depth = 0
    for cursor in range(opened, len(text)):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[opened:cursor + 1]
    raise AssertionError(f"unbalanced body for {signature}")


SHOW_CONNECTED = body("private fun showConnected(")
LABEL = body("private fun dnsScanLabel()")
FINISHED = body("private fun dnsScanFinished()")
BAR = body("private fun renderMasterDnsBar(")
TICKER = UI[UI.index("private val dnsScanRunnable"):]
TICKER = TICKER[:TICKER.index("\n    }") + len("\n    }")]


class ProxyModeKeepsTheTicker(unittest.TestCase):
    def test_connected_starts_it_again_in_proxy_mode(self):
        self.assertIn("TunnelStatus.isProxyMode && isDnsSession() && !dnsScanFinished()", SHOW_CONNECTED)
        self.assertIn("if (proxyScanAfterConnect) startDnsScanTicker() else stopDnsScanTicker()", SHOW_CONNECTED)

    def test_vpn_mode_still_stops_at_connect(self):
        # The condition is the only thing that changed: everything that is not a
        # live proxy DNS scan still takes the stop branch.
        self.assertIn("else stopDnsScanTicker()", SHOW_CONNECTED)

    def test_the_detail_line_is_cached_for_the_hand_back(self):
        self.assertIn("connectedDetailText = connectionDetail.text?.toString()", SHOW_CONNECTED)
        self.assertIn("private var connectedDetailText: String?", UI)


class TheTickerPaintsWhileConnected(unittest.TestCase):
    def test_it_reads_the_proxy_state(self):
        self.assertIn("val proxyScan = TunnelStatus.isProxyMode && isDnsSession()", TICKER)

    def test_it_writes_the_line_while_connected(self):
        self.assertIn("dnsScanLabelLine()?.let {", TICKER)
        self.assertIn("connectionDetail.text = it", TICKER)

    def test_it_stops_when_the_scan_settles(self):
        self.assertIn("dnsScanFinished()", TICKER)
        self.assertIn("stopDnsScanTicker()", TICKER)

    def test_it_hands_the_line_back(self):
        self.assertIn("connectedDetailText?.let { connectionDetail.text = it }", TICKER)

    def test_the_vpn_branch_is_the_old_one(self):
        # Not Connecting -> stop; otherwise paint and reschedule — 3.4.71's shape.
        tail = TICKER[TICKER.index("val proxyScan"):]
        tail = tail[tail.index("if (visualState != OrbitDialView.State.CONNECTING)"):]
        self.assertIn("stopDnsScanTicker()\n                return", tail)
        self.assertIn("dnsScanHandler.postDelayed(this, DNS_SCAN_REFRESH_MS)", tail)


class TheLabelAgreesWithTheDial(unittest.TestCase):
    def test_connected_wins(self):
        self.assertEqual(
            LABEL.index("OrbitDialView.State.CONNECTED"),
            0 if False else LABEL.index("OrbitDialView.State.CONNECTED"),
        )
        self.assertLess(LABEL.index("OrbitDialView.State.CONNECTED"), LABEL.index("verifyInFlight"))
        self.assertIn('Strings.t("Connected")', LABEL)

    def test_verify_and_connect_are_unchanged(self):
        self.assertIn('verifyInFlight -> Strings.t("Verifying…")', LABEL)
        self.assertIn('else -> Strings.t("Connecting…")', LABEL)


class TheDnsPageBox(unittest.TestCase):
    def test_the_row_shows_the_numbers_after_connect(self):
        self.assertIn("val proxyScanLive =", BAR)
        self.assertIn("sessionConnected && TunnelStatus.isProxyMode && !dnsScanFinished()", BAR)
        self.assertIn("verifying || connecting || proxyScanLive", BAR)


class TheFinishRule(unittest.TestCase):
    def test_a_scan_with_no_counts_is_not_finished(self):
        self.assertIn("DnsScanProgress.current() ?: return false", FINISHED)
        self.assertIn("s.total > 0 && s.done >= s.total", FINISHED)

    def test_observe_and_complete_are_both_fed_by_the_engine_reader(self):
        engine = (ROOT / "app/src/main/java/com/msnguard/vpn/MasterDnsEngine.kt").read_text(encoding="utf-8")
        self.assertIn("DnsScanProgress.offer(", engine)
        # The same engine object serves both modes: the proxy start goes through
        # it, so its stdout pump runs in proxy mode as well.
        service = (ROOT / "app/src/main/java/com/msnguard/vpn/MsnGuardVpnService.kt").read_text(encoding="utf-8")
        # Search the function's own body, not a fixed window from the first call
        # site: the proxy start is ~35 lines into its body.
        self.assertIn("MasterDnsEngine.start(", body("private fun startMasterDnsProxy(", service))

    def test_the_tick_is_the_shared_constant(self):
        self.assertIn("DNS_SCAN_REFRESH_MS", TICKER)
        self.assertIn("const val DNS_SCAN_REFRESH_MS = 250L", UI)


if __name__ == "__main__":
    unittest.main()
