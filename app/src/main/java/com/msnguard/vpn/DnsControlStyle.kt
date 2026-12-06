package com.msnguard.vpn

/**
 * Metrics and colours of the DNS section's segmented buttons and two-state
 * switches, matched to PingNG.
 *
 * Where these numbers come from matters, so it is written down here once:
 *
 * - Geometry is PingNG's Material 3 defaults, read from its source: a plain
 *   `Button` is 40dp tall, fully pill-shaped (corner = half the height), 24dp
 *   horizontal and 8dp vertical inner padding, and its text is `labelLarge`,
 *   which PingNG's `Theme.kt` overrides to 13sp. Its switches are a plain
 *   Material 3 `Switch` scaled to 0.8.
 * - The colours are *not* PingNG's static theme. PingNG ships a light scheme
 *   (`primary #B8C5FF`, `secondary #80D4D0`), but the device runs dynamic
 *   colour, so the fill it actually draws was measured from the user's own
 *   screenshots instead: button fill `#84D2E6` with `#003A49` text, switch
 *   track `#84D2E6` with `#003640` thumb. Those measured values are the
 *   target; the static ones are only how the same fill is spelled elsewhere.
 * - The OFF switch colours are plain Material 3 defaults, as PingNG gets them
 *   by not overriding anything.
 *
 * Deliberately free of Android types so a plain JVM unit test can pin every
 * value without a device or Robolectric.
 */
object DnsControlStyle {
    /** Segmented button, in both states. */
    const val BUTTON_HEIGHT_DP = 40
    const val BUTTON_CORNER_DP = 20
    const val BUTTON_TEXT_SP = 13f
    const val BUTTON_H_PADDING_DP = 24
    const val BUTTON_V_PADDING_DP = 8

    /** Gap between two buttons on the same row — unchanged from before. */
    const val BUTTON_GAP_DP = 6

    /** Selected button only; unselected keeps the app's surface variant. */
    const val SELECTED_BACKGROUND = 0xFF84D2E6.toInt()
    const val SELECTED_TEXT = 0xFF003A49.toInt()

    /** Two-state DNS switches, scaled to PingNG's 0.8. */
    const val SWITCH_SCALE = 0.8f
    const val SWITCH_TRACK_ON = 0xFF84D2E6.toInt()
    const val SWITCH_THUMB_ON = 0xFF003640.toInt()
    const val SWITCH_TRACK_OFF = 0xFF33353D.toInt()
    const val SWITCH_THUMB_OFF = 0xFF938F99.toInt()
}
