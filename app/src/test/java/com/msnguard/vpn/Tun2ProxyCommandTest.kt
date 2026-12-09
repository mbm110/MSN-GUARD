package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 3.4.77 — the tun2proxy command, executed and compared to WhiteDNS's.
 *
 * 3.4.75 shipped two arguments the reference does not pass: `--mtu 1500` and
 * `--virtual-dns-pool 198.18.0.0/15`. The command is the whole behavioural
 * contract of this engine, so it is pinned as one exact string rather than as a
 * set of fragments that a reordering could satisfy.
 */
class Tun2ProxyCommandTest {

    private val expected = "tun2proxy-bin --proxy socks5://127.0.0.1:10886" +
        " --dns virtual" +
        " --tun-fd 12" +
        " --close-fd-on-drop false" +
        " --tcp-timeout 300" +
        " --udp-timeout 120" +
        " --max-sessions 1024" +
        " --verbosity warn" +
        " --ipv6-enabled"

    @Test
    fun the_program_name_is_the_first_token_and_proxy_the_second() {
        val tokens = Tun2ProxyEngine.command(10886, 12).split(" ")
        assertEquals("tun2proxy-bin", tokens[0])
        assertEquals("--proxy", tokens[1])
    }

    @Test
    fun the_command_is_exactly_the_reference_command() {
        assertEquals(expected, Tun2ProxyEngine.command(socksPort = 10886, tunFd = 12))
    }

    @Test
    fun the_two_arguments_white_dns_does_not_have_are_gone() {
        val cli = Tun2ProxyEngine.command(10886, 12)
        assertFalse("--mtu is back", cli.contains("--mtu"))
        assertFalse("--virtual-dns-pool is back", cli.contains("--virtual-dns-pool"))
        assertFalse("198.18 is back", cli.contains("198.18"))
    }

    @Test
    fun the_reference_values_are_unchanged() {
        assertEquals(300, Tun2ProxyEngine.TCP_TIMEOUT_S)
        assertEquals(120, Tun2ProxyEngine.UDP_TIMEOUT_S)
        assertEquals(1024, Tun2ProxyEngine.MAX_SESSIONS)
        assertEquals("warn", Tun2ProxyEngine.VERBOSITY)
    }

    @Test
    fun the_interface_mtu_is_still_1500_and_still_not_a_flag() {
        assertEquals(1500, Tun2ProxyEngine.MTU)
        assertTrue("the TUN's address is still the reference's",
            Tun2ProxyEngine.TUN_ADDRESS == "172.19.0.1" && Tun2ProxyEngine.VIRTUAL_DNS == "172.19.0.2")
    }

    @Test
    fun the_published_port_is_the_one_handed_in() {
        assertTrue(Tun2ProxyEngine.command(10886, 3).startsWith("tun2proxy-bin --proxy socks5://127.0.0.1:10886 "))
        assertTrue(Tun2ProxyEngine.command(10885, 3).contains("socks5://127.0.0.1:10885"))
    }

    @Test
    fun the_fd_is_the_fd_handed_in() {
        assertTrue(Tun2ProxyEngine.command(10886, 41).contains(" --tun-fd 41 "))
    }
}
