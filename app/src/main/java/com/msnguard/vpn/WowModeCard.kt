package com.msnguard.vpn

import android.content.Context
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import com.msnguard.vpn.CoreConfig.WowMode
import kotlin.math.roundToInt

/** Physical positions stay fixed even when the surrounding page mirrors. */
internal class WowModeCard(
    context: Context,
    private val palette: AppAppearance.Palette,
    onSelect: (WowMode) -> Unit,
) : LinearLayout(context) {
    private val choices = listOf(
        WowMode.NAT64 to "NAT64",
        WowMode.OFF to Strings.t("OFF"),
        WowMode.MASQUE to Strings.t("GOOL OVER MASQUE"),
    )
    private val density = resources.displayMetrics.density
    private fun px(dp: Int) = (density * dp).roundToInt()

    init {
        orientation = HORIZONTAL
        layoutDirection = View.LAYOUT_DIRECTION_LTR
        setPadding(px(13), px(6), px(14), px(6))
        background = Sculpt.sculptedBackground(
            density, palette.surface, 18, accent = Sculpt.withAlpha(palette.neonViolet, 0.55f),
        )
        for ((mode, title) in choices) {
            val cell = TextView(context).apply {
                text = title
                textDirection = View.TEXT_DIRECTION_FIRST_STRONG
                typeface = Typefaces.medium(context)
                gravity = Gravity.CENTER
                maxLines = 2
                setPadding(px(4), px(2), px(4), px(2))
                setAutoSizeTextTypeUniformWithConfiguration(1, px(14), 1, TypedValue.COMPLEX_UNIT_PX)
                isFocusable = true
                setOnClickListener {
                    if (!isEnabled || isSelected) return@setOnClickListener
                    performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                    onSelect(mode)
                }
            }
            addView(cell, LayoutParams(0, LayoutParams.MATCH_PARENT, 1f).apply {
                marginStart = px(2)
                marginEnd = px(2)
            })
        }
    }

    fun render(selected: WowMode, reason: String?) {
        choices.forEachIndexed { index, (mode, title) ->
            val cell = getChildAt(index) as TextView
            cell.isEnabled = reason == null
            cell.isSelected = selected == mode
            cell.contentDescription = if (reason == null) title else "$title, $reason"
            cell.setTextColor(if (cell.isSelected) palette.ink else palette.muted)
            val hue = when (mode) {
                WowMode.NAT64 -> palette.neonBlue
                WowMode.OFF -> palette.mint
                WowMode.MASQUE -> palette.neonViolet
            }
            cell.background = if (cell.isSelected) {
                Sculpt.sculptedBackground(
                    density, Sculpt.blend(palette.surface, hue, 0.16f), 14,
                    accent = Sculpt.withAlpha(hue, 0.78f), strokeWidth = 2,
                )
            } else {
                Sculpt.recessedBackground(
                    density, Sculpt.recess(palette.surface, 0.22f), 14,
                    accent = Sculpt.withAlpha(palette.ink, 0.10f),
                )
            }
        }
        alpha = if (reason == null) 1f else 0.65f
    }
}
