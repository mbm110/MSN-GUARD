package com.msnguard.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The DNS section's controls follow PingNG's own: a plain Material 3 button
 * (40dp, pill, 24/8 padding, 13sp `labelLarge`) and a plain Material 3 switch
 * scaled to 0.8. The colours are not PingNG's static light theme but the values
 * measured off the user's screenshots, since the device runs dynamic colour.
 *
 * Those numbers live in [DnsControlStyle] with no Android types in them, so a
 * plain JVM unit test can pin every one of them — this test runs in CI
 * (`testReleaseUnitTest`) without a device or Robolectric.
 */
class DnsControlStyleContractTest {

    @Test
    fun segmentedButtonIsAPingNgPill() {
        assertEquals("PingNG's Material 3 button is 40dp tall", 40, DnsControlStyle.BUTTON_HEIGHT_DP)
        assertEquals(
            "a pill's corner radius is half its height",
            DnsControlStyle.BUTTON_HEIGHT_DP / 2,
            DnsControlStyle.BUTTON_CORNER_DP,
        )
        assertEquals(
            "PingNG's Theme.kt overrides labelLarge to 13sp",
            13f,
            DnsControlStyle.BUTTON_TEXT_SP,
            0f,
        )
        assertEquals("Material 3 button padding is 24dp horizontal", 24, DnsControlStyle.BUTTON_H_PADDING_DP)
        assertEquals("Material 3 button padding is 8dp vertical", 8, DnsControlStyle.BUTTON_V_PADDING_DP)
        assertEquals("the row's 6dp gap is unchanged", 6, DnsControlStyle.BUTTON_GAP_DP)
    }

    @Test
    fun selectedButtonUsesTheMeasuredFillAndInk() {
        assertEquals("measured off the user's PingNG screenshot", 0xFF84D2E6.toInt(), DnsControlStyle.SELECTED_BACKGROUND)
        assertEquals("measured off the user's PingNG screenshot", 0xFF003A49.toInt(), DnsControlStyle.SELECTED_TEXT)
    }

    @Test
    fun selectedLabelIsDarkNotWhite() {
        val text = DnsControlStyle.SELECTED_TEXT
        val r = (text shr 16) and 0xFF
        val g = (text shr 8) and 0xFF
        val b = text and 0xFF
        val luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
        assertTrue("selected text is a near-black blue, luminance was $luminance", luminance < 80.0)
    }

    @Test
    fun switchIsScaledToEightTenths() {
        assertEquals("PingNG draws the switch at Modifier.scale(0.8f)", 0.8f, DnsControlStyle.SWITCH_SCALE, 0f)
    }

    @Test
    fun switchUsesTheMeasuredOnPairAndMaterialDefaultsOff() {
        assertEquals(0xFF84D2E6.toInt(), DnsControlStyle.SWITCH_TRACK_ON)
        assertEquals(0xFF003640.toInt(), DnsControlStyle.SWITCH_THUMB_ON)
        assertEquals(0xFF33353D.toInt(), DnsControlStyle.SWITCH_TRACK_OFF)
        assertEquals(0xFF938F99.toInt(), DnsControlStyle.SWITCH_THUMB_OFF)
    }

    @Test
    fun switchOnTrackMatchesTheSelectedButtonFill() {
        // On the user's device the two are the same colour — that is the point.
        assertEquals(DnsControlStyle.SELECTED_BACKGROUND, DnsControlStyle.SWITCH_TRACK_ON)
    }

    @Test
    fun onThumbIsDarkerThanTheOnTrackSoItStaysVisible() {
        val thumb = DnsControlStyle.SWITCH_THUMB_ON
        val track = DnsControlStyle.SWITCH_TRACK_ON
        val thumbLum = 0.2126 * ((thumb shr 16) and 0xFF) + 0.7152 * ((thumb shr 8) and 0xFF) + 0.0722 * (thumb and 0xFF)
        val trackLum = 0.2126 * ((track shr 16) and 0xFF) + 0.7152 * ((track shr 8) and 0xFF) + 0.0722 * (track and 0xFF)
        assertTrue("thumb $thumbLum must read against track $trackLum", trackLum - thumbLum > 40.0)
    }
}
