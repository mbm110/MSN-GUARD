"""No-build VPS structural guards; behavioral coverage is ShardIpv6Test.kt.

These inspect production branches, not a Python reimplementation of Kotlin.
They do not establish Kotlin compilation or device IPv6 connectivity.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SHARD = ROOT / "app/src/main/java/com/msnguard/vpn/shard"


def code(name):
    source = (SHARD / name).read_text(encoding="utf-8")
    return re.sub(r"/\*.*?\*/|(?m:^\s*//[^\n]*)", "", source, flags=re.S)


class ShardIpv6Contract(unittest.TestCase):
    def test_optional_vless_query_cannot_discard_ipv6_literal(self):
        body = code("ShardFmts.kt").split("internal object VlessFmt", 1)[1].split("internal object TrojanFmt", 1)[0]
        self.assertNotRegex(body, r"if\s*\(uri\.rawQuery\.isNullOrEmpty\(\)\)\s*return null")
        self.assertIn("getQueryParam(uri)", body)
        self.assertIn("ShardUtils.idnHost(uri)", body)
        base = code("ShardFmtBase.kt")
        self.assertIn("val q = uri.rawQuery ?: return emptyMap()", base)

    def test_ipv6_detection_accepts_embedded_ipv4_without_dns(self):
        body = code("ShardUtils.kt").split("fun isPureIpAddress", 1)[1].split("fun isDomainName", 1)[0]
        # URI validates IPv6 grammar (including dotted embedded IPv4) without
        # resolving a hostname. The old hex-only regex mislabels mapped IPs.
        self.assertIn('URI("http://[$v]")', body)
        self.assertNotIn("getByName", body)
        self.assertNotIn('^[0-9a-fA-F:]+$', body)

    def test_uri_brackets_are_removed_before_the_flat_core_address(self):
        utils = code("ShardUtils.kt")
        self.assertIn('uri.host?.removeSurrounding("[", "]")', utils)
        fmts = code("ShardFmts.kt")
        self.assertIn('config.server = m.groupValues[3].removeSurrounding("[", "]")', fmts)
        hysteria = fmts.split("internal object Hysteria2Fmt", 1)[1].split("internal object VmessFmt", 1)[0]
        self.assertIn("host = hostPort.substring(1, close)", hysteria)
        self.assertIn("server = hp.host", hysteria)
        builder = code("ShardOutboundBuilder.kt").split("private fun flatSettings", 1)[1].split("private fun port", 1)[0]
        self.assertIn('put("address", p.server.orEmpty())', builder)
        self.assertNotIn("getIpv6Address", builder)


if __name__ == "__main__":
    unittest.main()
