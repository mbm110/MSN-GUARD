"""Proton chain: the carrier's real data-path proof and the certificate route.

Device evidence 2026-12-31 15:08: CARRIER went "ready" on a listener alone and
the certificate request left the device directly, so it died as api_timeout
after 5 s. The reference proves a tunnel only with a real HTTP round trip and
sends its API calls through the upstream proxy when one is configured; one
attempt may take 20 s. These pins hold that shape.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
PROTON = APP / "proton"
MAIN = APP / "MainActivity.kt"
DATA_PATH = PROTON / "ProtonDataPath.kt"
SOCKS = PROTON / "ProtonCarrierSocks.kt"
ANDROID = PROTON / "ProtonAndroid.kt"
ENGINE = PROTON / "ProtonEngine.kt"
TUNNEL = PROTON / "ProtonAetherTunnel.kt"
API = PROTON / "ProtonApi.kt"
FORBIDDEN = ("us" + "que", "clu" + "vex")


class ProtonChainRouteProof(unittest.TestCase):
    def test_files_exist(self):
        for path in (DATA_PATH, SOCKS, ANDROID, ENGINE, TUNNEL, MAIN, API):
            self.assertTrue(path.is_file(), path.name)

    def test_the_proof_uses_the_reference_values(self):
        text = DATA_PATH.read_text(encoding="utf-8")
        for needle in (
            'PROBE_HOST = "www.gstatic.com"',
            'PROBE_PATH = "/generate_204"',
            "PROBE_PORT = 80",
            "EXPECTED_STATUS = 204",
            "RESPONSE_TIMEOUT_MILLIS = 6_000L",
            "VERIFY_TIMEOUT_MILLIS = 10_000L",
            r'CRLF = "\r\n"',
            '"GET $PROBE_PATH HTTP/1.1$CRLF"',
            '"Host: $PROBE_HOST$CRLF"',
            '"Connection: close$CRLF"',
        ):
            self.assertIn(needle, text, needle)
        for invented in ("http://", "https://"):
            self.assertNotIn(invented, text, invented)

    def test_the_proof_needs_a_204_and_nothing_less(self):
        text = DATA_PATH.read_text(encoding="utf-8")
        self.assertIn("EXPECTED_STATUS", text)
        self.assertIn("SocketTimeoutException", text)
        self.assertIn("fun probe(", text)
        self.assertIn("fun exchange(", text)
        self.assertNotIn("isConnected", text)

    def test_the_carrier_door_can_carry_a_name(self):
        text = SOCKS.read_text(encoding="utf-8")
        self.assertIn("fun dialName(", text)
        self.assertIn("SmartSocksWire.request(SmartSocksWire.CMD_CONNECT, name, port)", text)

    def test_the_carrier_stage_proves_the_data_path_before_it_reports_ready(self):
        main = MAIN.read_text(encoding="utf-8")
        start = main.find("private fun startProtonConnect()")
        self.assertGreaterEqual(start, 0)
        block = main[start:main.find("private fun startProtonWatchdog", start)]
        for needle in (
            "carrierDataPathMillis()",
            'carrierFailure = "carrier_unavailable"',
            "http 204",
        ):
            self.assertTrue(needle in block, needle)
        for needle in (
            "private fun carrierDataPathMillis(): Long? = ProtonDataPath.probe(",
            "ProtonCarrierSocks.dialName(",
            "name = ProtonDataPath.PROBE_HOST",
        ):
            self.assertTrue(needle in main, needle)

    def test_the_inner_tunnel_stage_proves_the_data_path(self):
        text = TUNNEL.read_text(encoding="utf-8")
        self.assertIn("ProtonDataPath.probe(", text)
        self.assertIn("ProtonCarrierSocks.dialName(", text)
        self.assertIn("CoreConfig.SOCKS_PORT", text)
        self.assertIn("ConnectionLog.record(", text)

    def test_the_certificate_request_goes_through_the_carrier(self):
        main = MAIN.read_text(encoding="utf-8")
        for needle in (
            'Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", WarpExitManager.SOCKS_PORT))',
            "ProtonOkHttpTransport(carrierProxy)",
            "engine.ensureCertificate(id, interaction, cancel, carrierTransport)",
        ):
            self.assertTrue(needle in main, needle)

    def test_one_api_attempt_may_take_the_reference_twenty_seconds(self):
        api = API.read_text(encoding="utf-8")
        self.assertIn("PROTON_API_ATTEMPT_TIMEOUT_SECONDS = 20L", api)
        android = ANDROID.read_text(encoding="utf-8")
        for needle in (
            "class ProtonOkHttpTransport(proxy: Proxy? = null)",
            "PROTON_API_ATTEMPT_TIMEOUT_SECONDS, TimeUnit.SECONDS",
        ):
            self.assertIn(needle, android, needle)
        self.assertNotIn("connectTimeout(5, TimeUnit.SECONDS)", android)
        self.assertNotIn("readTimeout(15, TimeUnit.SECONDS)", android)

    def test_the_engine_can_send_one_call_over_the_carrier(self):
        text = ENGINE.read_text(encoding="utf-8")
        self.assertIn("via: ProtonTransport = transport", text)
        self.assertIn("ProtonClient(via, device.identity(), device, ProtonSession())", text)

    def test_no_forbidden_reference_names(self):
        for path in (DATA_PATH, SOCKS, ANDROID, ENGINE, TUNNEL, MAIN, pathlib.Path(__file__)):
            text = path.read_text(encoding="utf-8").lower()
            for name in FORBIDDEN:
                self.assertNotIn(name, text, f"{path.name}: {name}")


if __name__ == "__main__":
    unittest.main()
