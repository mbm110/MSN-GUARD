package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * 3.4.67: the MASQUE TLS name the app will hand the engine.
 *
 * The validation is the engine's own (`masque_sni_of` in
 * core/aether/src/quic.rs) — a name this lets through goes into a ClientHello
 * verbatim, and one the core refuses fails the whole connect instead of showing
 * a settings error, so the two must agree case for case.
 */
class MasqueSniValidationTest {

    @Test
    fun a_plain_domain_is_accepted_and_one_trailing_dot_is_dropped() {
        assertEquals("chatgpt.com", CoreConfig.masqueSniOf("chatgpt.com"))
        assertEquals("chatgpt.com", CoreConfig.masqueSniOf("  chatgpt.com.  "))
        assertEquals("tcr9i.chat.openai.com", CoreConfig.masqueSniOf("tcr9i.chat.openai.com"))
        assertEquals("ws.chatgpt.com", CoreConfig.masqueSniOf("ws.chatgpt.com"))
        assertEquals("a_b-c.example", CoreConfig.masqueSniOf("a_b-c.example"))
    }

    @Test
    fun an_address_is_not_a_domain() {
        // Four numbers are four valid labels, so the address check has to be its
        // own step — this is exactly why the engine tests parse::<IpAddr> first.
        assertNull(CoreConfig.masqueSniOf("1.2.3.4"))
        assertNull(CoreConfig.masqueSniOf("255.255.255.255"))
        // IPv6 fails as a name on its own (colons), and the engine refuses it too.
        assertNull(CoreConfig.masqueSniOf("2606:4700::1"))
        assertNull(CoreConfig.masqueSniOf("[2606:4700::1]"))
    }

    @Test
    fun empty_and_malformed_names_are_refused() {
        assertNull(CoreConfig.masqueSniOf(""))
        assertNull(CoreConfig.masqueSniOf("   "))
        assertNull(CoreConfig.masqueSniOf("."))
        // Strip one trailing dot; a second one is still a trailing dot.
        assertNull(CoreConfig.masqueSniOf("chatgpt.com.."))
        // An empty label is not a label.
        assertNull(CoreConfig.masqueSniOf("chatgpt..com"))
        assertNull(CoreConfig.masqueSniOf(".chatgpt.com"))
        // Illegal characters: a space, a slash, a colon, a unicode letter.
        assertNull(CoreConfig.masqueSniOf("no spaces.com"))
        assertNull(CoreConfig.masqueSniOf("https://chatgpt.com"))
        assertNull(CoreConfig.masqueSniOf("chatgpt.com:443"))
        assertNull(CoreConfig.masqueSniOf("چت.com"))
        // Labels cap at 63 bytes and the whole name at 253.
        assertNull(CoreConfig.masqueSniOf("-".repeat(64) + ".com"))
        assertNull(CoreConfig.masqueSniOf(List(4) { "-".repeat(63) }.joinToString(".") + ".com"))
        // ... and 63 is still fine.
        assertEquals("-".repeat(63) + ".com", CoreConfig.masqueSniOf("-".repeat(63) + ".com"))
    }

    @Test
    fun the_preset_list_is_the_shipped_one_in_order() {
        assertEquals(30, CoreConfig.MASQUE_SNI_PRESETS.size)
        assertEquals("chatgpt.com", CoreConfig.MASQUE_SNI_PRESETS.first())
        assertEquals(CoreConfig.MASQUE_SNI_DEFAULT, CoreConfig.MASQUE_SNI_PRESETS.first())
        // No duplicates: the list was drawn up from 32 entries, three of them repeated.
        assertEquals(CoreConfig.MASQUE_SNI_PRESETS.size, CoreConfig.MASQUE_SNI_PRESETS.toSet().size)
        // 3.4.68: the name every build before 3.4.67 sent is back, as the last
        // entry — a block belongs to the moment, not to the name.
        assertEquals("www.cloudflare.com", CoreConfig.MASQUE_SNI_PRESETS.last())
    }

    @Test
    fun every_preset_is_a_name_the_engine_would_take() {
        for (name in CoreConfig.MASQUE_SNI_PRESETS) {
            assertEquals(name, CoreConfig.masqueSniOf(name))
        }
    }

    @Test
    fun an_unusable_stored_value_becomes_the_default_instead_of_failing() {
        // The pref rule without a Context: whatever the store holds, what reaches
        // the engine is either it, unchanged, or the default — never something it
        // would refuse.
        fun effective(stored: String): String = CoreConfig.masqueSniOf(stored) ?: CoreConfig.MASQUE_SNI_DEFAULT
        assertEquals("chatgpt.com", effective("1.2.3.4"))
        assertEquals("chatgpt.com", effective(""))
        assertEquals("chatgpt.com", effective("   "))
        assertEquals("github.com", effective("github.com"))
        assertEquals("github.com", effective(" github.com. "))
    }
}

/**
 * 3.4.67: where the SNI test dials.
 *
 * The last MASQUE gateway is the core's own lastconn record; a device that has
 * never connected has none, and the probe falls back to a Cloudflare edge
 * address rather than failing.
 */
class MasqueSniProbeTargetTest {

    @Test
    fun the_last_gateway_comes_out_of_the_lastconn_toml() {
        assertEquals(
            MasqueSniProbe.Target("188.114.96.1", 443),
            MasqueSniProbe.peerOf("peer = \"188.114.96.1:443\"\n"),
        )
        assertEquals(
            MasqueSniProbe.Target("188.114.96.1", 2053),
            MasqueSniProbe.peerOf("identity = \"x\"\npeer = \"188.114.96.1:2053\"\n"),
        )
        // An IPv6 peer may come bracketed, with or without a port.
        assertEquals(
            MasqueSniProbe.Target("2606:4700::1", 8443),
            MasqueSniProbe.peerOf("peer = \"[2606:4700::1]:8443\""),
        )
        assertEquals(
            MasqueSniProbe.Target("2606:4700::1", 443),
            MasqueSniProbe.peerOf("peer = \"2606:4700::1\""),
        )
    }

    @Test
    fun an_unreadable_record_means_no_gateway() {
        assertNull(MasqueSniProbe.peerOf(""))
        assertNull(MasqueSniProbe.peerOf("peer = \"\""))
        assertNull(MasqueSniProbe.peerOf("identity = \"only\"\n"))
    }

    @Test
    fun a_nonsense_port_falls_back_to_the_tls_port() {
        assertEquals(443, MasqueSniProbe.peerOf("peer = \"1.2.3.4:0\"")?.port)
        assertEquals(443, MasqueSniProbe.peerOf("peer = \"1.2.3.4:70000\"")?.port)
        assertEquals(443, MasqueSniProbe.peerOf("peer = \"1.2.3.4:\"")?.port)
    }

    @Test
    fun an_ipv6_gateway_is_bracketed_for_the_engine() {
        // The engine parses `host:port` into a SocketAddr: a bare IPv6 literal
        // is not one, and the record itself may or may not have been bracketed.
        assertEquals(
            "[2606:4700::1]:8443",
            MasqueSniProbe.peerText(MasqueSniProbe.Target("2606:4700::1", 8443)),
        )
        assertEquals(
            "162.159.192.1:443",
            MasqueSniProbe.peerText(MasqueSniProbe.Target("162.159.192.1", 443)),
        )
    }

    @Test
    fun the_verdict_names_the_engine_check() {
        // The log and the row say what was measured, so a TLS-era ✓ cannot be
        // mistaken for this one.
        assertEquals("masque-h2", MasqueSniProbe.DETAIL)
        assertEquals(5_000, MasqueSniProbe.TIMEOUT_MS)
    }
}
