package com.msnguard.vpn.proton

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.util.Base64

class ProtonEndpointTest {

    private fun physical(): JSONObject = JSONObject()
        .put("ID", "physical")
        .put("Status", 1)
        .put("EntryIP", "8.8.8.8")
        .put("Domain", "agent.example.invalid")
        .put("X25519PublicKey", Base64.getEncoder().encodeToString(ByteArray(32) { 8 }))

    // A physical entry whose EntryPerProtocol is {"WireGuardUDP": raw}.
    private fun withProtocolEntry(raw: String): JSONObject =
        physical().put("EntryPerProtocol", JSONObject("{\"WireGuardUDP\":$raw}"))

    private fun config(udp: String = "[443,51820]"): JSONObject =
        JSONObject("{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":$udp}}}")

    private fun list(count: Int, value: String): String =
        (1..count).joinToString(",", "[", "]") { value }

    private fun reasonOf(block: () -> Unit): String =
        assertThrows(ProtonFailure::class.java) { block() }.reason

    // --- IPv4 source: explicit WireGuardUDP.IPv4 wins; otherwise physical EntryIP ---

    @Test
    fun explicitWireguardUdpIpv4WinsOverEntryIp() {
        val resolved = ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\"}"), config())
        assertEquals("9.9.9.9", resolved.host)
    }

    @Test
    fun entryIpIsUsedWhenProtocolMapHasNoWireguardUdpKey() {
        val cases = listOf(
            physical(),
            physical().put("EntryPerProtocol", JSONObject.NULL),
            physical().put("EntryPerProtocol", JSONObject()),
            physical().put("EntryPerProtocol", JSONObject("{\"WireGuardTCP\":{\"IPv4\":\"9.9.9.9\"}}")),
        )
        for (entry in cases) {
            assertEquals("8.8.8.8", ProtonEndpoint.resolve(entry, config()).host)
        }
    }

    @Test
    fun malformedExplicitWireguardEntryNeverFallsBackToEntryIp() {
        val entries = listOf(
            "null",
            "true",
            "{}",
            "{\"IPv4\":\"127.0.0.1\"}",
            "{\"IPv4\":\"invalid\"}",
            "{\"IPv4\":\"9.9.9.9\",\"Ports\":[]}",
            "{\"IPv4\":\"9.9.9.9\",\"Ports\":[0]}",
            "{\"IPv4\":\"9.9.9.9\",\"Ports\":[443,65536]}",
            "{\"IPv4\":\"9.9.9.9\",\"Ports\":\"443\"}",
            "{\"IPv4\":\"9.9.9.9\",\"Ports\":" + list(33, "443") + "}",
            "{\"Ports\":[443]}",
        )
        for (raw in entries) {
            assertEquals(
                "entry $raw",
                "no_free_wireguard_nodes",
                reasonOf { ProtonEndpoint.resolve(withProtocolEntry(raw), config()) },
            )
        }
    }

    @Test
    fun nonObjectProtocolMapIsRejected() {
        for (raw in listOf("[]", "\"x\"", "true", "7")) {
            val entry = physical().put("EntryPerProtocol", JSONArray("[$raw]").get(0))
            assertEquals(
                "protocols $raw",
                "no_free_wireguard_nodes",
                reasonOf { ProtonEndpoint.resolve(entry, config()) },
            )
        }
    }

    // --- public IPv4 filter, range by range ---

    @Test
    fun nonPublicOrNonIpv4LiteralsAreRejectedWithoutDomainFallback() {
        val addresses = listOf(
            "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.0.1", "::1",
            "peer.example.invalid", "1.2.3.256", "010.1.1.1", "0.1.2.3",
            "100.64.0.1", "100.127.255.255", "172.16.0.1", "172.31.255.255",
            "192.0.0.1", "192.0.2.1", "192.88.99.1", "198.18.0.1",
            "198.19.255.255", "198.51.100.5", "203.0.113.5", "224.0.0.1",
        )
        for (address in addresses) {
            val entry = physical().put("EntryIP", address)
            assertEquals(
                "address $address",
                "no_free_wireguard_nodes",
                reasonOf { ProtonEndpoint.resolve(entry, config()) },
            )
        }
    }

    @Test
    fun publicBoundaryAddressesAreAccepted() {
        val addresses = listOf(
            "100.128.0.1", "172.15.255.255", "172.32.0.1", "192.0.1.1",
            "198.20.0.1", "223.255.255.255", "8.8.8.8",
        )
        for (address in addresses) {
            val entry = physical().put("EntryIP", address)
            assertEquals(address, ProtonEndpoint.resolve(entry, config()).host)
        }
    }

    // --- port choice: first of node list, else first default UDP port ---

    @Test
    fun firstPortOfNodeListIsUsedWithoutRotation() {
        assertEquals(
            1194,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[1194]}"), config()).port,
        )
        assertEquals(
            2000,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[2000,443]}"), config()).port,
        )
    }

    @Test
    fun nullNodePortsUseFirstDefaultUdpPortNotSortedOrLast() {
        assertEquals(
            443,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":null}"), config()).port,
        )
        assertEquals(51820, ProtonEndpoint.resolve(physical(), config("[51820,443]")).port)
        assertEquals(443, ProtonEndpoint.resolve(physical(), config("[443,51820]")).port)
    }

    @Test
    fun portBoundsOneAndSixtyFiveThousandFiveHundredThirtyFiveAreAccepted() {
        assertEquals(
            1,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[1]}"), config()).port,
        )
        assertEquals(
            65535,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[65535]}"), config()).port,
        )
    }

    @Test
    fun thirtyTwoNodePortsAcceptedAndThirtyThreeRejected() {
        assertEquals(
            443,
            ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":" + list(32, "443") + "}"), config()).port,
        )
        assertEquals(
            "no_free_wireguard_nodes",
            reasonOf {
                ProtonEndpoint.resolve(withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":" + list(33, "443") + "}"), config())
            },
        )
    }

    @Test
    fun nonIntegerOrZeroPortsInNodeListAreRejected() {
        for (ports in listOf("[0]", "[65536]", "[-1]", "[443.0]", "\"443\"", "[443,0]")) {
            val entry = withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":$ports}")
            assertEquals(
                "ports $ports",
                "no_free_wireguard_nodes",
                reasonOf { ProtonEndpoint.resolve(entry, config()) },
            )
        }
    }

    @Test
    fun invalidDefaultUdpPortsFailWithInvalidClientConfiguration() {
        val cases = listOf(
            "{}",
            "{\"DefaultPorts\":{\"WireGuard\":{}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":[]}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":" + list(33, "443") + "}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":[0]}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":[65536]}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":[\"443\"]}}}",
            "{\"DefaultPorts\":{\"WireGuard\":{\"UDP\":[443.0]}}}",
        )
        for (raw in cases) {
            assertEquals(
                "config $raw",
                "invalid_client_configuration",
                reasonOf { ProtonEndpoint.resolve(physical(), JSONObject(raw)) },
            )
        }
    }

    @Test
    fun defaultPortsAreReadOnlyWhenNodeHasNoPorts() {
        assertEquals(443, ProtonEndpoint.resolve(physical(), config("[443]")).port)
    }

    // --- local-agent TLS name is the node's Domain only ---

    @Test
    fun tlsNameIsDomainAndHostIsIpLiteralNeverTheDomain() {
        val resolved = ProtonEndpoint.resolve(physical(), config())
        assertEquals("agent.example.invalid", resolved.tlsName)
        assertEquals("8.8.8.8", resolved.host)
    }

    @Test
    fun invalidDomainsAreRejected() {
        val domains = listOf(
            "", "localhost", "-bad.example.invalid", "bad-.example.invalid",
            "a..b.invalid", "a".repeat(64) + ".example.invalid",
            "agent\u0001.example.invalid", "agënt.example.invalid",
            "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(63) + ".invalid",
        )
        for (domain in domains) {
            val entry = physical().put("Domain", domain)
            assertEquals(
                "domain $domain",
                "no_free_wireguard_nodes",
                reasonOf { ProtonEndpoint.resolve(entry, config()) },
            )
        }
        val missing = physical().also { it.remove("Domain") }
        assertEquals("no_free_wireguard_nodes", reasonOf { ProtonEndpoint.resolve(missing, config()) })
    }

    // --- agreement with the existing selection path for the same entry ---

    @Test
    fun resolverAgreesWithCollectForTierOnTheSameEntry() {
        val entries = listOf(
            physical(),
            withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[1194]}"),
            withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":null}"),
            withProtocolEntry("{\"IPv4\":\"127.0.0.1\"}"),
            withProtocolEntry("{\"IPv4\":\"9.9.9.9\",\"Ports\":[]}"),
            physical().put("EntryIP", "10.0.0.1"),
        )
        var agreedUsable = 0
        for (entry in entries) {
            val logical = JSONObject()
                .put("ID", "logical")
                .put("Name", "Synthetic")
                .put("Tier", 0)
                .put("Features", 0)
                .put("ExitCountry", "IS")
                .put("Servers", JSONArray().put(JSONObject(entry.toString())))
            val directory = JSONObject().put("LogicalServers", JSONArray().put(logical))
            val selected = try {
                ProtonDirectory.collectForTier(directory, config(), 0).single()
            } catch (failure: ProtonFailure) {
                assertEquals("entry $entry", "no_free_wireguard_nodes", failure.reason)
                null
            }
            val resolved = try {
                ProtonEndpoint.resolve(JSONObject(entry.toString()), config())
            } catch (failure: ProtonFailure) {
                assertEquals("entry $entry", "no_free_wireguard_nodes", failure.reason)
                null
            }
            assertEquals("entry $entry", selected != null, resolved != null)
            if (selected != null && resolved != null) {
                assertEquals("entry $entry", selected.host, resolved.host)
                assertEquals("entry $entry", selected.port, resolved.port)
                assertEquals("entry $entry", selected.domain, resolved.tlsName)
                agreedUsable++
            }
        }
        assertEquals("at least one entry must be usable on both paths", true, agreedUsable >= 2)
    }
}
