"""3.5.43 (644): the exit country comes from the exit address, never from the
trace endpoint's edge; and the editor's option lists are the reference's own.

Static source contracts (no phone, no Kotlin compiler).
"""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


MAIN = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
ORBIT = read("app/src/main/java/com/msnguard/vpn/OrbitCards.kt")
V2 = read("app/src/main/java/com/msnguard/vpn/V2Configs.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")


def block(source, start, end):
    i = source.index(start)
    j = source.index(end, i)
    return source[i:j]


class ExitCountry(unittest.TestCase):
    TRACE = block(MAIN, "private fun fetchPublicIp(", "private fun openTunnelConnection(")

    def test_the_trace_loc_is_not_taken_as_the_country(self):
        self.assertNotIn('values["loc"]', self.TRACE)
        self.assertNotIn("loc=", self.TRACE)
        self.assertIn('return ip to ""', self.TRACE)

    def test_the_country_is_always_asked_about_the_exit_address(self):
        self.assertNotIn('if (coreExitCountry.isBlank()) resolveExitCountry(ip)', MAIN)
        self.assertIn("resolveExitCountry(ip)", MAIN)
        # resolveExitCountry asks the geo service about the address itself.
        self.assertIn("private fun resolveExitCountry(ip: String)", MAIN)

    def test_an_unknown_country_is_shown_as_unknown(self):
        self.assertIn('tunnelled -> Strings.t("Unknown location")', ORBIT)
        self.assertNotIn('tunnelled -> Strings.t("tunnelled")', ORBIT)
        self.assertIn('"Unknown location" to Triple(', STRINGS)
        self.assertIn('"Unknown location" to "', RU)


class ReferenceOptions(unittest.TestCase):
    """The lists come from the reference's arrays.xml, same order, same items."""

    def test_networks_and_headers(self):
        self.assertIn(
            'fun networkOptions(): List<String> = listOf("tcp", "kcp", "ws", "httpupgrade", "xhttp", "h2", "grpc", "xdrive")',
            V2)
        self.assertIn('fun tcpHeaderOptions(): List<String> = listOf("none", "http")', V2)
        self.assertIn(
            'fun kcpHeaderOptions(): List<String> = listOf("none", "srtp", "utp", "wechat-video", "dtls", "wireguard", "dns")',
            V2)

    def test_grpc_xhttp_and_xdrive(self):
        self.assertIn('fun grpcModeOptions(): List<String> = listOf("gun", "multi")', V2)
        self.assertIn(
            'fun xhttpModeOptions(): List<String> = listOf("auto", "packet-up", "stream-up", "stream-one")',
            V2)
        self.assertIn(
            'fun xdriveServiceOptions(): List<String> = listOf("google-drive", "s3", "template", "local")',
            V2)

    def test_security_and_alpn_lists_keep_the_blank_first_item(self):
        self.assertIn('fun streamSecurityOptions(): List<String> = listOf("", "tls", "reality")', V2)
        self.assertIn('fun uTlsOptions(): List<String> = listOf("", "chrome", ', V2)
        self.assertIn(
            'fun alpnOptions(): List<String> = listOf("", "h3", "h2", "http/1.1", "h3,h2,http/1.1", "h3,h2", "h2,http/1.1")',
            V2)
        self.assertIn(
            'fun curvePreferencesOptions(): List<String> = listOf("", "X25519MLKEM768", "X25519", "X25519MLKEM768,X25519")',
            V2)
        self.assertIn(
            'fun flowOptions(): List<String> = listOf("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")', V2)

    def test_method_target_and_dialer_lists(self):
        self.assertIn(
            'fun vmessSecurityOptions(): List<String> = listOf("chacha20-poly1305", "aes-128-gcm", "auto", "none", "zero")',
            V2)
        self.assertIn('"2022-blake3-chacha20-poly1305")', V2)
        self.assertIn(
            'fun targetStrategyOptions(): List<String> = listOf("AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4")',
            V2)
        self.assertIn('fun browserDialerOptions(): List<String> = listOf("Disable", "OkHttp", "WebView")', V2)
        self.assertIn('fun obfsOptions(): List<String> = listOf("none", "salamander", "gecko")', V2)


if __name__ == "__main__":
    unittest.main()
