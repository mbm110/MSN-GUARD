"""Contract tests for the Proton endpoint resolver.

The resolver is pure Kotlin: given one catalogue entry and the client-config
default ports it returns the WireGuard host, port and the local-agent TLS name.
These checks pin its constants and reason codes, reject any socket or DNS use,
and confirm it has no production caller, so the resolver stays unwired until
the chain chunk.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonEndpoint.kt"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn/proton/ProtonEndpointTest.kt"
DIRECTORY = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonDirectory.kt"
WORKFLOW = ROOT / "app/src/main/java/com/msnguard/vpn/proton/ProtonWorkflow.kt"
MAIN_SOURCES = ROOT / "app/src/main/java"
NETWORK_WORDS = (
    "java.net",
    "Socket",
    "InetAddress",
    "getByName",
    "getAllByName",
    "DatagramChannel",
    "DatagramSocket",
    "URL(",
    "HttpURLConnection",
    "Dns",
)


def _read(path):
    return path.read_text(encoding="utf-8") if path.is_file() else ""


class ProtonEndpointContract(unittest.TestCase):
    def setUp(self):
        self.source = _read(SOURCE)
        self.test = _read(TEST)

    def test_source_and_test_exist(self):
        self.assertTrue(SOURCE.is_file(), "endpoint resolver source is missing")
        self.assertTrue(TEST.is_file(), "endpoint resolver JVM test is missing")

    def test_public_surface_and_constants(self):
        self.assertRegex(self.source, r"object\s+ProtonEndpoint\b")
        self.assertRegex(self.source, r"fun\s+resolve\s*\(\s*physical:\s*JSONObject\s*,\s*clientConfig:\s*JSONObject\s*\)")
        self.assertRegex(self.source, r"MAX_PORTS\s*=\s*32\b")
        self.assertRegex(self.source, r"data\s+class\s+ProtonResolvedEndpoint\s*\(\s*val\s+host:\s*String,\s*val\s+port:\s*Int,\s*val\s+tlsName:\s*String")

    def test_reason_codes_are_the_existing_reference_codes_only(self):
        self.assertIn('"invalid_client_configuration"', self.source)
        self.assertIn('"no_free_wireguard_nodes"', self.source)
        self.assertNotRegex(self.source, r'"(invalid_endpoint|endpoint_unresolved|invalid_node_port)"')

    def test_reuses_existing_ipv4_and_public_filter_without_editing_them(self):
        self.assertRegex(self.source, r"ProtonDirectory\.parseIpv4\(")
        self.assertRegex(self.source, r"ProtonDirectory\.isPublic\(")
        directory = _read(DIRECTORY)
        self.assertRegex(directory, r"fun\s+parseIpv4\(text:\s*String\):\s*String\?")
        self.assertRegex(directory, r"fun\s+isPublic\(ip:\s*String\):\s*Boolean")

    def test_first_port_only_no_rotation(self):
        self.assertRegex(self.source, r"val port = ports\.first\(\)")
        for word in ("shuffle", "random", "Random", "rotate", "nextInt"):
            self.assertNotIn(word, self.source, f"port rotation word found: {word}")

    def test_no_network_or_dns_in_resolver(self):
        for word in NETWORK_WORDS:
            self.assertNotIn(word, self.source, f"network word in resolver: {word}")

    def test_production_caller_is_only_the_wiring_adapter(self):
        callers = []
        for path in MAIN_SOURCES.rglob("*.kt"):
            if path == SOURCE:
                continue
            if "ProtonEndpoint" in path.read_text(encoding="utf-8"):
                callers.append(str(path.relative_to(ROOT)))
        self.assertEqual(
            callers,
            ["app/src/main/java/com/msnguard/vpn/proton/ProtonConnect.kt"],
            f"unexpected resolver caller: {callers}",
        )

    def test_selection_path_still_calls_collect_for_tier(self):
        directory = _read(DIRECTORY)
        self.assertRegex(directory, r"fun\s+collectForTier\(")
        self.assertRegex(_read(WORKFLOW), r"ProtonDirectory\.collectForTier\(")

    def test_test_file_pins_the_required_cases(self):
        for name in (
            "explicitWireguardUdpIpv4WinsOverEntryIp",
            "malformedExplicitWireguardEntryNeverFallsBackToEntryIp",
            "nonPublicOrNonIpv4LiteralsAreRejectedWithoutDomainFallback",
            "firstPortOfNodeListIsUsedWithoutRotation",
            "nullNodePortsUseFirstDefaultUdpPortNotSortedOrLast",
            "invalidDefaultUdpPortsFailWithInvalidClientConfiguration",
            "tlsNameIsDomainAndHostIsIpLiteralNeverTheDomain",
            "resolverAgreesWithCollectForTierOnTheSameEntry",
        ):
            self.assertIn(name, self.test)



if __name__ == "__main__":
    unittest.main()
