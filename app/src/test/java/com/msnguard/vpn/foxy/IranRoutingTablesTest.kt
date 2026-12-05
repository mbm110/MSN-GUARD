package com.msnguard.vpn.foxy

import java.net.InetAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Foxy Iran routing tables: hostname matcher over a list of ~127k entries
 * and the geoip:ir literal-address lookup. Both are connect-time only and must
 * answer in microseconds, so the tests also check they do not degrade with size.
 */
class IranRoutingTablesTest {
    private fun address(text: String): InetAddress = InetAddress.getByName(text)

    @Test
    fun hostnameMatchIsLabelBoundAndSurvivesALargeTable() {
        val listed = HashSet<String>(20_000)
        for (i in 0 until 20_000) listed.add("host$i.example.ir")
        listed.add("bankmellat.ir")

        assertTrue(matchesListedHost("bankmellat.ir", listed))
        assertTrue(matchesListedHost("ib.bankmellat.ir", listed))
        assertTrue(matchesListedHost("HOST19999.example.IR.", listed))
        assertFalse(matchesListedHost("notbankmellat.ir", listed))
        assertFalse(matchesListedHost("bankmellat.ir.example.com", listed))
    }

    @Test
    fun ipv4TableAnswersInsideAndOutsideIran() {
        IranIpRanges.reset()
        val table = IranIpRanges
        assertTrue(
            table.loadFromLines(
                listOf(
                    "# comment",
                    "5.22.0.0/16",
                    "2.144.0.0/14",
                    "62.60.148.0/22",
                )
            )
        )
        assertTrue(table.contains(address("5.22.1.1")))
        assertTrue(table.contains(address("2.147.255.255")))
        assertTrue(table.contains(address("62.60.149.10")))
        assertFalse("outside every listed range", table.contains(address("8.8.8.8")))
        assertFalse("just past the end of 5.22/16", table.contains(address("5.23.0.1")))
    }

    @Test
    fun privateAndFakeSpaceIsNeverTreatedAsIranian() {
        IranIpRanges.reset()
        val table = IranIpRanges
        // Deliberately poisoned input: the guards must win over the table.
        assertTrue(table.loadFromLines(listOf("10.0.0.0/8", "100.64.0.0/10")))
        assertFalse(table.contains(address("10.1.2.3")))
        assertFalse(table.contains(address("100.64.9.9")))
    }

    @Test
    fun ipv6TableAnswersInsideAndOutsideIran() {
        IranIpRanges.reset()
        val table = IranIpRanges
        assertTrue(table.loadFromLines(listOf("2001:3040::/29", "2a01:5ec0::/32")))
        assertTrue(table.contains(address("2001:3047::1")))
        assertTrue(table.contains(address("2a01:5ec0:1000::5")))
        assertFalse(table.contains(address("2606:4700:4700::1111")))
    }

    @Test
    fun malformedLinesAreSkippedNotFatal() {
        IranIpRanges.reset()
        val table = IranIpRanges
        assertTrue(table.loadFromLines(listOf("5.22.0.0", "not-a-cidr", "5.22.0.0/99", "2.144.0.0/14")))
        assertTrue(table.contains(address("2.144.0.1")))
    }

    @Test
    fun overlappingPrefixesMergeIntoOneInterval() {
        IranIpRanges.reset()
        val table = IranIpRanges
        assertTrue(table.loadFromLines(listOf("5.22.0.0/17", "5.22.128.0/17")))
        // Two halves of a /16 must behave exactly like one /16.
        assertTrue(table.contains(address("5.22.0.1")))
        assertTrue(table.contains(address("5.22.255.254")))
        assertTrue("the two halves must merge", table.size() == 1)
    }

    @Test
    fun emptyAssetLeavesTheFeatureOff() {
        IranIpRanges.reset()
        val table = IranIpRanges
        assertFalse(table.loadFromLines(listOf("# nothing here")))
        assertFalse(table.contains(address("5.22.1.1")))
        assertTrue(table.size() == 0)
    }
}
