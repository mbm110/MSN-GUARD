package com.msnguard.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * 3.5.50 item 18 — the DNS section and the main button keep to their own
 * transports:
 *   1. a refused VPN permission drops the pending settings-link session too;
 *   2. the main button starts main methods only — it never hands the tap to the
 *      DNS section's settings-link start;
 *   3. the DNS triangle starts every DNS-section card (settings link, V2 card,
 *      MasterDNS).
 * The branch lives in permission/UI callbacks, so the checks run over the real
 * source slice of each callback.
 */
class V350Item18Test {

    private fun mainSource(): String {
        val candidates = listOf(
            "src/main/java/com/msnguard/vpn/MainActivity.kt",
            "app/src/main/java/com/msnguard/vpn/MainActivity.kt",
        )
        return candidates.map { File(it) }.firstOrNull { it.exists() }?.readText()
            ?: throw AssertionError("MainActivity.kt not found from " + File(".").absolutePath)
    }

    /** The text of one function: from its declaration to the next top-level fun. */
    private fun funBody(src: String, decl: String): String {
        val start = src.indexOf(decl)
        assertTrue("missing declaration: $decl", start >= 0)
        val next = src.indexOf("\n    private fun ", start + decl.length)
        val next2 = src.indexOf("\n    fun ", start + decl.length)
        val end = listOf(next, next2).filter { it > 0 }.minOrNull() ?: src.length
        return src.substring(start, end)
    }

    @Test fun aRefusedVpnPermissionClearsTheSettingsPendingSessionToo() {
        val src = mainSource()
        val at = src.indexOf("requestCode == VPN_REQUEST")
        assertTrue("the VPN_REQUEST branch must exist", at >= 0)
        val end = src.indexOf("pendingConfig = null", at)
        assertTrue("the VPN_REQUEST branch must end with pendingConfig = null", end > at)
        val slice = src.substring(at, end)
        assertTrue("a refused VPN permission must clear pendingV2Session", slice.contains("pendingV2Session = null"))
        assertTrue("a refused VPN permission must clear pendingSettingsSession too",
            slice.contains("pendingSettingsSession = null"))
    }

    @Test fun theMainButtonNeverStartsASettingsLinkSession() {
        val body = funBody(mainSource(), "private fun onMainDialTapped()")
        assertFalse("the main button must not start a DNS-section settings link", body.contains("onSettingsLinkDialTapped()"))
        assertFalse("the main button must not resolve a DNS-section V2 card", body.contains("selectedV2Config()"))
    }

    @Test fun theDnsTriangleStartsEveryDnsSectionCard() {
        val body = funBody(mainSource(), "private fun onMasterDnsDialTapped()")
        assertTrue("the DNS triangle must start a settings link", body.contains("onSettingsLinkDialTapped()"))
        assertTrue("the DNS triangle must start a V2 card", body.contains("onV2DialTapped()"))
        assertTrue("the DNS triangle must start MasterDNS", body.contains("MASTERDNS"))
    }
}
