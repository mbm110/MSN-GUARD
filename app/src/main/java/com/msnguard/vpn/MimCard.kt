package com.msnguard.vpn

import android.content.Context
import android.text.TextUtils
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/**
 * The MASQUE card: one box, three equal cells, one selected.
 *
 * The card's OUTER geometry is not this class's to decide — the home screen adds
 * it with `MATCH_PARENT` width and a fixed 56dp height (the slot shared with the
 * chain/split/gool/wg carriers), and that call site did not change. The interior
 * is what changed: two states became three, and the three cells divide the
 * content box equally (weight 1 each), so no cell can grow at another's expense
 * and the box cannot change size.
 *
 * Cell order is START → middle → END:
 *
 *  - START = FOREIGN IP. The engine is handed `AETHER_HANDSHAKE_VIA` and locked
 *    to HTTP/3, so the QUIC handshake is carried from a German Psiphon hop and
 *    the session then moves to this line while the exit stays where it was — the
 *    engine's own handoff path, nothing re-implemented here.
 *  - middle = OFF, and the default: plain single-hop MASQUE, byte for byte what
 *    every build before this one did.
 *  - END = MASQUE OVER MASQUE, unchanged: a second masque hop inside the first.
 *
 * START/END, not left/right: the home screen mirrors with the UI language (the
 * same RTL rule [TransportRail] follows), so Persian shows the START cell on the
 * right like every other row on the page and English keeps the left/centre/right
 * the design names.
 *
 * The selected cell wears the frame of the rail's selected method — `palette.primary`
 * at the rail thumb's alpha, drawn at the helper's default thickness — so the ring
 * around a chosen state and the ring around the chosen method are one colour and
 * one weight. The cell's fill keeps that state's own hue, and the caption under the
 * row says what the state will do on the next connect.
 */
class MimCard(
    context: Context,
    private val palette: AppAppearance.Palette,
    private val onSelect: (CoreConfig.MasqueMode) -> Unit,
) : LinearLayout(context) {

    /** START → END. The card's own order, independent of the enum's order. */
    private val order = listOf(
        CoreConfig.MasqueMode.FOREIGN,
        CoreConfig.MasqueMode.OFF,
        CoreConfig.MasqueMode.CHAINED,
    )

    private val cells = ArrayList<TextView>(3)
    private val captionView: TextView

    private var mode = CoreConfig.MasqueMode.OFF

    /** Why the card cannot be used, shown in place of the normal caption. */
    private var unavailableReason: String? = null

    /** Whether any of the three states applies to the selected transport. */
    private var applicable = false

    private fun px(value: Int): Int = (value * resources.displayMetrics.density).roundToInt()

    private fun label(mode: CoreConfig.MasqueMode): String = when (mode) {
        CoreConfig.MasqueMode.FOREIGN -> Strings.t("FOREIGN IP")
        CoreConfig.MasqueMode.OFF -> Strings.t("OFF")
        CoreConfig.MasqueMode.CHAINED -> Strings.t("MASQUE OVER MASQUE")
    }

    /**
     * Each cell's hue, taken from the two fixed neon frame accents the home cards
     * are already drawn with, plus neutral ink for OFF.
     *
     * OFF is deliberately colourless: it is the resting state, and a lit accent
     * there would read as "something is armed" when nothing is.
     */
    private fun hue(mode: CoreConfig.MasqueMode): Int = when (mode) {
        CoreConfig.MasqueMode.FOREIGN -> palette.neonBlue
        CoreConfig.MasqueMode.OFF -> palette.ink
        CoreConfig.MasqueMode.CHAINED -> palette.neonViolet
    }

    private fun caption(mode: CoreConfig.MasqueMode): String = when (mode) {
        CoreConfig.MasqueMode.FOREIGN -> Strings.t("handshake from a foreign hop, then your own line")
        CoreConfig.MasqueMode.OFF -> Strings.t("plain masque, one hop")
        CoreConfig.MasqueMode.CHAINED -> Strings.t("two hops — the network sees the outer one")
    }

    init {
        orientation = VERTICAL
        gravity = Gravity.CENTER_VERTICAL
        // Same padding as the two-state card, so the content box that is now
        // split in three is exactly the box that was there before.
        setPadding(px(13), px(6), px(14), px(6))

        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        for ((index, cellMode) in order.withIndex()) {
            val cell = TextView(context).apply {
                text = label(cellMode)
                textSize = 8.5f
                letterSpacing = if (AppLanguage.current() == "fa") 0f else spacing(0.1f)
                typeface = Typefaces.medium(context)
                gravity = Gravity.CENTER
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
                includeFontPadding = false
                isClickable = true
                isFocusable = true
                setOnClickListener { pick(cellMode) }
                contentDescription = label(cellMode)
            }
            // Equal thirds by weight, not by a measured width: the split cannot
            // drift with the locale or with how long a label happens to be. The
            // 2dp gaps sit between the cells only, as start/end margins so they
            // mirror in RTL.
            val params = LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f).apply {
                if (index > 0) marginStart = px(2)
                if (index < order.size - 1) marginEnd = px(2)
            }
            row.addView(cell, params)
            cells.add(cell)
        }
        // 36dp of buttons, exactly, whatever the slot grows to: the height is the
        // control's own size, so the row takes no weight. The extra room the slot
        // adds stays as breathing space around the centred content instead of
        // being handed to the cells and inflating them.
        addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, px(36)))
        captionView = TextView(context).apply {
            textSize = 9.5f
            if (AppLanguage.current() != "en") {
                setLineSpacing(0f, Typefaces.lineHeightMult())
            }
            setSingleLine(true)
            ellipsize = TextUtils.TruncateAt.END
            // RTL ROW RULE: the caption sits at the START edge under the row.
            gravity = Gravity.START
            textAlignment = View.TEXT_ALIGNMENT_VIEW_START
        }
        addView(
            captionView,
            LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply {
                // RTL ROW RULE (3.4.25): start/end margins flip with the locale.
                marginStart = px(11)
                topMargin = px(2)
            },
        )

        paint(mode)
    }

    /**
     * Marks the card unavailable and says why.
     *
     * @param reason shown instead of the usual caption; null means available.
     * @param applicable whether the feature applies to the selected transport.
     *   Defaults to `reason == null` so "locked while connected" (a non-null
     *   reason with applicable=true) still shows the selected cell lit rather
     *   than dimmed — while connected that choice is carrying traffic.
     */
    fun setUnavailable(reason: String?, applicable: Boolean = reason == null) {
        unavailableReason = reason
        this.applicable = applicable
        isEnabled = reason == null
        paint(mode)
    }

    /** Paints the selected cell. Does not notify [onSelect]. */
    fun setMode(value: CoreConfig.MasqueMode) {
        mode = value
        paint(value)
    }

    fun currentMode(): CoreConfig.MasqueMode = mode

    private fun pick(selected: CoreConfig.MasqueMode) {
        // Same guard as the chain card: a focus-based tap (TV remote, keyboard)
        // is delivered even when isEnabled is false, and flipping state there
        // would leave the card and the next config disagreeing.
        if (!isEnabled) return
        if (selected == mode) return
        performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
        mode = selected
        paint(selected)
        onSelect(selected)
    }

    private fun paint(selected: CoreConfig.MasqueMode) {
        // Lit means "this state will be used here" — NOT "interactive". Same
        // distinction as the chain card's, for the same reason: a live MASQUE
        // session is locked but that choice is carrying every packet.
        val lit = applicable || unavailableReason == null
        val density = resources.displayMetrics.density
        for ((index, cellMode) in order.withIndex()) {
            val cell = cells[index]
            val chosen = cellMode == selected
            val accent = hue(cellMode)
            val fill = if (chosen) {
                Sculpt.blend(palette.surface, accent, 0.16f)
            } else {
                Sculpt.recess(palette.surface, 0.22f)
            }
            cell.background = if (chosen && lit) {
                // The rail's selected-method frame, exactly: palette.primary at
                // the alpha the rail's thumb uses, with no strokeWidth argument so
                // it is drawn at the helper's default thickness. The bloom comes
                // from the same accent, so both rings read as one treatment.
                Sculpt.sculptedBackground(
                    density = density,
                    fill = fill,
                    radius = 14,
                    accent = Sculpt.withAlpha(palette.primary, 0.45f),
                )
            } else if (chosen) {
                // Locked but selected: same frame, same colour — only the cell's
                // fill and the card's alpha say it cannot be changed right now.
                Sculpt.recessedBackground(
                    density,
                    fill,
                    14,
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
            cell.setTextColor(if (chosen && lit) palette.ink else palette.muted)
        }
        // The box itself: the same fixed neon-violet frame the other occupants
        // of this slot draw, lit when a state other than OFF is chosen.
        val armed = selected != CoreConfig.MasqueMode.OFF && lit
        background = Sculpt.sculptedRipple(
            density,
            if (armed) Sculpt.blend(palette.surface, palette.violet, 0.16f)
            else Sculpt.blend(palette.surface, palette.ink, 0.02f),
            18,
            palette.violet,
            accent = Sculpt.withAlpha(palette.neonViolet, 0.55f),
        )
        captionView.text = unavailableReason ?: caption(selected)
        // `muted` for the same measured-contrast reason as SmartSplitCard.
        captionView.setTextColor(palette.muted)
        contentDescription = when {
            !applicable -> "MASQUE mode unavailable: $unavailableReason"
            selected == CoreConfig.MasqueMode.FOREIGN ->
                "FOREIGN IP selected: the handshake is assisted from a foreign hop"
            selected == CoreConfig.MasqueMode.CHAINED -> "Masque over Masque selected"
            else -> "MASQUE mode off"
        }
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        alpha = if (enabled) 1f else 0.45f
    }
}

/** Neon letter-spacing scatters Persian's joined letters — clamp for Persian. */
private fun spacing(v: Float): Float = if (AppLanguage.current() != "en") 0f else v
