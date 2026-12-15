package com.msnguard.vpn

import android.content.Context
import android.text.TextUtils
import android.view.ViewGroup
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
    private val cells = ArrayList<TextView>(3)
    private val captionView: TextView
    private fun px(value: Int) = (value * resources.displayMetrics.density).roundToInt()

    private fun caption(mode: WowMode): String {
        val route = when (mode) {
            WowMode.NAT64 -> "NAT64"
            WowMode.OFF -> "WARP"
            WowMode.MASQUE -> "MASQUE"
        }
        return when (AppLanguage.current()) {
            "fa" -> "اتصال WoW از طریق $route"
            "zh" -> "通过 $route 连接 WoW"
            "ru" -> "Подключение WoW через $route"
            else -> "Connect WoW via $route"
        }
    }

    init {
        orientation = VERTICAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(px(13), px(6), px(14), px(6))

        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL
            layoutDirection = View.LAYOUT_DIRECTION_LTR
            gravity = Gravity.CENTER_VERTICAL
        }
        choices.forEachIndexed { index, (mode, title) ->
            val cell = TextView(context).apply {
                text = title
                textSize = 8.5f
                letterSpacing = if (AppLanguage.current() == "en") 0.1f else 0f
                typeface = Typefaces.medium(context)
                gravity = Gravity.CENTER
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                includeFontPadding = false
                isClickable = true
                isFocusable = true
                setOnClickListener {
                    if (!isEnabled || isSelected) return@setOnClickListener
                    performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
                    onSelect(mode)
                }
                contentDescription = title
            }
            val params = LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f).apply {
                if (index > 0) marginStart = px(2)
                if (index < choices.size - 1) marginEnd = px(2)
            }
            row.addView(cell, params)
            cells.add(cell)
        }
        // Same box as the other slot cards, at the control's own 33dp: no weight,
        // so a taller slot leaves the content centred instead of stretching it.
        addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(33)))
        captionView = TextView(context).apply {
            textSize = 9.5f
            if (AppLanguage.current() != "en") {
                setLineSpacing(0f, Typefaces.lineHeightMult())
            }
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.START
            textAlignment = View.TEXT_ALIGNMENT_VIEW_START
        }
        addView(
            captionView,
            LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                marginStart = px(11)
                topMargin = px(2)
            },
        )
    }

    fun render(selected: WowMode, reason: String?) {
        val density = resources.displayMetrics.density
        choices.forEachIndexed { index, (mode, title) ->
            val cell = cells[index]
            cell.isEnabled = reason == null
            cell.isSelected = selected == mode
            cell.contentDescription = if (reason == null) title else "$title, $reason"
            val chosen = cell.isSelected
            // Same wash as GOOL OVER MASQUE — the cell the owner named as right —
            // so NAT64 and OFF stop looking like a different kind of control when
            // they are chosen. The ring and the alpha still say which is which.
            val fill = if (chosen) {
                Sculpt.blend(palette.surface, palette.neonViolet, 0.16f)
            } else {
                Sculpt.recess(palette.surface, 0.22f)
            }
            cell.background = if (chosen) {
                // The rail's selected-method frame, exactly: palette.primary at
                // the rail thumb's alpha and the helper's default thickness, so a
                // chosen state and a chosen method wear one ring.
                Sculpt.sculptedBackground(
                    density = density,
                    fill = fill,
                    radius = 14,
                    accent = Sculpt.withAlpha(palette.primary, 0.45f),
                )
            } else {
                Sculpt.recessedBackground(
                    density,
                    fill,
                    14,
                    accent = Sculpt.withAlpha(palette.ink, 0.10f),
                )
            }
            cell.setTextColor(if (chosen) palette.ink else palette.muted)
        }
        val armed = selected != WowMode.OFF
        background = Sculpt.sculptedRipple(
            density,
            if (armed) Sculpt.blend(palette.surface, palette.violet, 0.16f)
            else Sculpt.blend(palette.surface, palette.ink, 0.02f),
            18,
            palette.violet,
            accent = Sculpt.withAlpha(palette.neonViolet, 0.55f),
        )
        captionView.text = reason ?: caption(selected)
        captionView.setTextColor(palette.muted)
        alpha = if (reason == null) 1f else 0.45f
    }
}
