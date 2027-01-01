package com.msnguard.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.View.LAYOUT_DIRECTION_RTL
import android.view.View.TEXT_ALIGNMENT_VIEW_START
import android.view.View.TEXT_ALIGNMENT_VIEW_END
import android.view.animation.PathInterpolator
import android.widget.LinearLayout
import android.widget.FrameLayout
import android.widget.TextView
import kotlin.math.roundToInt

/**
 * Settings-screen building blocks in the Orbit visual language.
 *
 * The home screen got sculpted glass; the settings pages were still flat
 * rectangles. Rather than restyle every one of the six sub-screens by hand,
 * these three components replace the shared primitives, so Tunnel controls,
 * Theme, Traffic monitor, Split tunneling and Scan Mode all inherit the new
 * look from one place.
 */

/**
 * A section label with a neon tick to its left.
 *
 * The tick is the cheapest way to make a bare uppercase caption read as a
 * deliberate divider rather than stray text, and it ties the settings pages
 * back to the dial's accent colour.
 */
class OrbitSectionHeader(
    context: Context,
    palette: AppAppearance.Palette,
    text: String,
) : LinearLayout(context) {

    private val density = resources.displayMetrics.density

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL

        // v2.0.0: the tick matches the neon-blue frame accent of the home
        // cards, so the settings page and the home page read as one design
        // language instead of two unrelated accents (mint tick vs blue frames).
        addView(TickView(context, palette.primary), LayoutParams(dp(3), dp(13)).apply {
            // 3.4.25 (audit §6.2): start/end margins flip with the layout
            // direction; physical ones do not and put the gap on the wrong
            // side of the value in RTL Persian.
            marginEnd = dp(9)
        })
        addView(TextView(context).apply {
            this.text = text
            val english = AppLanguage.current() == "en"
            textSize = if (english) 11.5f else 15.5f
            setTextColor(
                if (english) {
                    palette.muted
                } else if (AppAppearance.isDark(palette.muted)) {
                    Sculpt.blend(palette.muted, palette.neonBlue, 0.55f)
                } else {
                    palette.muted
                }
            )
            letterSpacing = if (english) 0.14f else 0f
            typeface = if (english) {
                Typeface.create("sans-serif-medium", Typeface.NORMAL)
            } else {
                // SemiBold, not Bold: Persian's distinguishing features are the
                // counters and dots inside the letters, and a 700 weight seals
                // them. 600 keeps an uppercase section label emphatic without
                // flattening ع against غ.
                Typefaces.semiBold(context)
            }
            if (!english) setLineSpacing(0f, Typefaces.lineHeightMult())
        })
    }

    private fun dp(value: Int): Int = (value * density).roundToInt()

    /** A rounded 3dp bar with a soft glow; drawn rather than a drawable so the
     *  glow radius can scale with density. */
    private class TickView(context: Context, private val color: Int) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        private val density = resources.displayMetrics.density

        init {
            setLayerType(LAYER_TYPE_SOFTWARE, null)
        }

        override fun onDraw(canvas: Canvas) {
            paint.color = color
            paint.setShadowLayer(2f * density, 0f, 0f, Sculpt.withAlpha(color, 0.45f))
            val radius = width / 2f
            canvas.drawRoundRect(0f, 0f, width.toFloat(), height.toFloat(), radius, radius, paint)
            paint.clearShadowLayer()
        }
    }
}

/**
 * A sculpted settings row: optional leading glyph, title, optional trailing
 * value, chevron.
 *
 * Replaces the flat `createSettingsButton` rectangle. The value is a separate,
 * dimmer text view on the right instead of being appended to the title with
 * " · ", so long values (a manual endpoint, a theme name) truncate on their own
 * without pushing the title off-screen.
 */
class OrbitSettingsRow(
    context: Context,
    private val palette: AppAppearance.Palette,
    title: String,
    value: String? = null,
    private val destructive: Boolean = false,
    iconRes: Int? = null,
    onClick: () -> Unit,
) : LinearLayout(context) {

    private val density = resources.displayMetrics.density
    private val titleView: TextView
    private val valueView: TextView
    private val valueChip: LinearLayout
    private val accent: Int = if (destructive) palette.dangerText else palette.primary
    private var pressedState = false
    private var focusedState = false

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(14), dp(11), dp(12), dp(11))
        minimumHeight = dp(54)
        isClickable = true
        isFocusable = true
        applySurface()

        iconRes?.let { res ->
            addView(FrameLayout(context).apply {
                background = SettingsPanelDrawable(
                    density,
                    Sculpt.withAlpha(accent, 0.18f),
                    Sculpt.withAlpha(accent, 0.07f),
                    Sculpt.withAlpha(accent, 0.32f),
                    10f,
                    1f,
                    0.10f,
                )
                addView(android.widget.ImageView(context).apply {
                    setImageResource(res)
                    setColorFilter(accent)
                    setPadding(dp(7), dp(7), dp(7), dp(7))
                }, FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ))
            }, LayoutParams(dp(32), dp(32)).apply { marginEnd = dp(12) })
        }

        titleView = TextView(context).apply {
            text = title
            textSize = 15f
            setTextColor(if (destructive) destructiveColor else palette.ink)
            // A row title is the strongest text on the row, but "strong" in
            // Persian is not "heavy": Vazirmatn at 700 closes the counters that
            // separate ک from گ. SemiBold carries the hierarchy without that.
            typeface = Typefaces.semiBold(context)
            val english = AppLanguage.current() == "en"
            if (!english) setLineSpacing(0f, Typefaces.lineHeightMult())
            // Two lines, in every locale. A single-line title next to a wide
            // value pill is what turned "Battery Optimization" into
            // "Battery O..." - the row kept its one-line height by cutting the
            // one word the user came to read. Wrapping costs a taller row only
            // when the title genuinely needs it.
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
            // RTL ROW RULE (3.4.25): the TITLE pins to the START edge of the
            // row in EVERY locale. Without an explicit START gravity a Persian
            // title right-aligns inside its wide box and reads as "centered in
            // the middle of the row" — the exact bug in the screenshots.
            // START follows the row's direction: right edge in fa, left in
            // en/zh/ru. English layout is untouched (START == LEFT there).
            gravity = Gravity.START
            textAlignment = TEXT_ALIGNMENT_VIEW_START
        }
        addView(titleView, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        valueView = TextView(context).apply {
            text = value.orEmpty()
            textSize = 12.5f
            setTextColor(if (destructive) palette.dangerText else palette.primaryText)
            typeface = Typefaces.medium(context)
            val english = AppLanguage.current() == "en"
            if (!english) setLineSpacing(0f, Typefaces.lineHeightMult())
            if (english) {
                setSingleLine(true)
                ellipsize = android.text.TextUtils.TruncateAt.END
            } else {
                maxLines = 2
                ellipsize = null
            }
            // RTL ROW RULE (3.4.25): the VALUE pins to the END edge — the
            // opposite edge from the title, in every locale. English keeps
            // its exact one-line look; fa/zh/ru keep the 2-line wrap.
            gravity = Gravity.END
            textAlignment = TEXT_ALIGNMENT_VIEW_END
            visibility = if (value.isNullOrBlank()) GONE else VISIBLE
        }
        // The value gets at most half the row: past that the title starts
        // truncating, and the title is what the user is scanning for.
        // QOBEAR PATTERN (3.4.26): WRAP_CONTENT + END gravity — the box hugs
        // the text and the title's weight pins it to the row's END edge
        // (RIGHT in English, LEFT in Persian via supportsRtl). One line, the
        // original fixed row height — the half-width/2-line variant made
        // long Persian values wrap and grow the row.
        // The value sits in its own tinted pill instead of floating as grey
        // text: it reads as the row's current state rather than a second
        // sentence, and the chip's accent ties it to the section it lives in.
        valueChip = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(9), dp(3), dp(9), dp(4))
            background = SettingsPanelDrawable(
                density,
                Sculpt.withAlpha(accent, 0.14f),
                Sculpt.withAlpha(accent, 0.08f),
                Sculpt.withAlpha(accent, 0.26f),
                999f,
                1f,
                0.08f,
            )
            addView(valueView)
            visibility = if (value.isNullOrBlank()) GONE else VISIBLE
        }
        addView(valueChip, LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = dp(10) })

        addView(FrameLayout(context).apply {
            background = SettingsPanelDrawable(
                density,
                Sculpt.withAlpha(palette.muted, 0.10f),
                Sculpt.withAlpha(palette.muted, 0.04f),
                Sculpt.withAlpha(palette.divider, 0.9f),
                999f,
                1f,
                0.05f,
            )
            addView(ChevronGlyph(context, Sculpt.withAlpha(palette.muted, 0.85f)), FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        }, LayoutParams(dp(24), dp(24)).apply { marginStart = dp(8) })

        contentDescription = listOfNotNull(title, value).joinToString(", ")
        setOnClickListener { onClick() }
    }

    /**
     * The value pill may take at most 45% of the row.
     *
     * The pill is wrap-content, so a long value ("Background Running") used to
     * claim most of the width and leave the title a sliver. Capping it makes
     * the value ellipsize instead - the title is what the user is scanning
     * for, so it keeps the room.
     */
    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w <= 0) return
        val cap = (w * 0.45f).toInt()
        if (valueView.maxWidth != cap) valueView.maxWidth = cap
    }

    /**
     * Greyed-out row. Used for settings that only apply under a specific TUN
     * engine: the click listener is kept (the user still needs to be told WHY
     * it is inert), so this only changes the look — pass the explanation toast
     * in the listener itself.
     */
    fun setDisabledAppearance(disabled: Boolean) {
        alpha = if (disabled) 0.45f else 1f
        titleView.alpha = if (disabled) 0.65f else 1f
        valueView.alpha = if (disabled) 0.65f else 1f
    }

    /**
     * Repaint the panel. Pressing lifts the accent border and darkens the fill
     * a touch; focus lights the border at full width so keyboard users can see
     * where they are.
     */
    private fun applySurface() {
        val stroke = when {
            pressedState -> Sculpt.withAlpha(accent, 0.60f)
            focusedState -> Sculpt.withAlpha(accent, 0.75f)
            else -> palette.divider
        }
        val top = if (pressedState) {
            Sculpt.darken(palette.surfaceVariant, 0.06f)
        } else {
            Sculpt.blend(palette.surfaceVariant, palette.ink, 0.02f)
        }
        val bottom = if (pressedState) {
            Sculpt.darken(palette.surfaceVariant, 0.10f)
        } else {
            palette.surfaceVariant
        }
        background = SettingsPanelDrawable(
            density,
            top,
            bottom,
            stroke,
            16f,
            if (focusedState) 2f else 1f,
            0.05f,
            if (pressedState) accent else null,
        )
    }

    /** Presses sink inward: the accent border lights and the fill drops. */
    override fun setPressed(pressed: Boolean) {
        super.setPressed(pressed)
        pressedState = pressed
        applySurface()
    }

    override fun onFocusChanged(gainFocus: Boolean, direction: Int, rect: android.graphics.Rect?) {
        super.onFocusChanged(gainFocus, direction, rect)
        focusedState = gainFocus
        applySurface()
    }

    fun setValue(value: String?) {
        valueView.text = value.orEmpty()
        valueView.visibility = if (value.isNullOrBlank()) GONE else VISIBLE
        valueChip.visibility = if (value.isNullOrBlank()) GONE else VISIBLE
        contentDescription = listOfNotNull(titleView.text?.toString(), value).joinToString(", ")
    }

    fun setTitle(title: String) {
        titleView.text = title
        contentDescription = listOfNotNull(title, valueView.text?.toString()?.takeIf { it.isNotBlank() })
            .joinToString(", ")
    }

    /**
     * Grey the row out and stop it accepting taps.
     *
     * A disabled row still says what it *would* control, which is why the title
     * stays put and only the colours fade: hiding the row instead would leave the
     * user wondering where a setting went, and leaving it tappable would open a
     * sheet whose choice has no effect.
     */
    fun setAvailable(available: Boolean) {
        // Deliberately NOT short-circuited on `isEnabled == available`.
        //
        // That guard was a real bug: rows are constructed enabled, so the first
        // setAvailable(true) returned before touching alpha — and the settings page
        // runs a staggered entrance animation that sets every child to alpha 0 and
        // animates it back to 1. A row greyed before the animation was therefore
        // re-lit by it, and the guard then refused to grey it again. The field
        // symptom was Psiphon's and Tor's rows looking live on a MASQUE page while
        // taps did nothing, because isClickable was false underneath a full-opacity
        // row. Re-applying all four properties every time is cheap and idempotent.
        isEnabled = available
        isClickable = available
        isFocusable = available
        // Cancel any entrance animation still in flight, or it lands on 1f after this.
        animate().cancel()
        alpha = if (available) 1f else DISABLED_ROW_ALPHA
    }

    private fun dp(value: Int): Int = (value * density).roundToInt()

    private val destructiveColor: Int get() = palette.dangerText
}

/**
 * Opacity of a row that exists but cannot be used right now.
 *
 * One constant instead of a literal in each setAvailable: the settings page reads
 * as broken when two rows disabled for the same reason are drawn at different
 * opacities, which is what happened while these were separate 0.42f literals.
 */
internal const val DISABLED_ROW_ALPHA = 0.42f

/** A chevron drawn with two strokes; avoids shipping another vector asset. */
private class ChevronGlyph(context: Context, private val color: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val density = resources.displayMetrics.density

    override fun onDraw(canvas: Canvas) {
        paint.color = color
        paint.strokeWidth = 1.6f * density
        val cx = width / 2f - density
        val cy = height / 2f
        val arm = 3.6f * density
        canvas.drawLine(cx - arm / 2, cy - arm, cx + arm / 2, cy, paint)
        canvas.drawLine(cx + arm / 2, cy, cx - arm / 2, cy + arm, paint)
    }
}

/**
 * A sculpted toggle row with a neon track.
 *
 * The old toggle was a grey pill with a white dot. This one lights the track
 * with the accent colour and gives the thumb a shadow, so "on" reads at a
 * glance in a dark room, which is the condition this app is actually used in.
 */
class OrbitToggleRow(
    context: Context,
    private val palette: AppAppearance.Palette,
    title: String,
    subtitle: String,
    checked: Boolean,
    private val onToggle: (Boolean) -> Unit,
) : LinearLayout(context) {

    private val density = resources.displayMetrics.density
    private var isOn = checked
    private val track: FrameLayout
    private val thumb: View
    private val subtitleView: TextView
    private val glyph: PowerGlyphView
    private val badge: FrameLayout
    private val trackWidth = dp(50)
    private val trackHeight = dp(29)
    private val thumbSize = dp(23)
    private val thumbInset = dp(3)

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(14), dp(11), dp(12), dp(11))
        minimumHeight = dp(54)
        background = SettingsPanelDrawable(
            density,
            Sculpt.blend(palette.surfaceVariant, palette.ink, 0.02f),
            palette.surfaceVariant,
            palette.divider,
            16f,
            1f,
            0.05f,
        )

        glyph = PowerGlyphView(context, palette.primary)
        badge = FrameLayout(context).apply {
            addView(glyph, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        }
        addView(badge, LayoutParams(dp(32), dp(32)).apply { marginEnd = dp(12) })

        subtitleView = TextView(context).apply {
            text = subtitle
            textSize = 12.5f
            setTextColor(Sculpt.withAlpha(palette.muted, 0.95f))
            // RTL ROW RULE: the subtitle sits under the START-pinned title.
            gravity = Gravity.START
            textAlignment = TEXT_ALIGNMENT_VIEW_START
        }
        val texts = LinearLayout(context).apply {
            orientation = VERTICAL
            addView(TextView(context).apply {
                text = title
                textSize = 15f
                setTextColor(palette.ink)
                typeface = Typefaces.semiBold(context)
                if (AppLanguage.current() != "en") {
                    setLineSpacing(0f, Typefaces.lineHeightMult())
                }
                // RTL ROW RULE: title pins to the row's START edge.
                gravity = Gravity.START
                textAlignment = TEXT_ALIGNMENT_VIEW_START
            })
            addView(subtitleView, LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(2) })
        }
        addView(texts, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        thumb = View(context)
        track = FrameLayout(context).apply {
            layoutParams = LayoutParams(trackWidth, trackHeight)
            isClickable = true
            isFocusable = true
            addView(thumb, FrameLayout.LayoutParams(thumbSize, thumbSize).apply {
                gravity = Gravity.START or Gravity.CENTER_VERTICAL
                marginStart = thumbInset
            })
            setOnClickListener { toggle() }
        }
        addView(track, LayoutParams(trackWidth, trackHeight).apply { marginStart = dp(12) })

        renderSwitch()
        thumb.post { thumb.translationX = restingThumbX() }
        // Tapping anywhere on the row toggles it. A 27dp track is a small target
        // on a 6" phone, and the whole row already looks tappable.
        isClickable = true
        isFocusable = true
        setOnClickListener { toggle() }
        updateDescription(title)
    }

    private fun toggle() {
        isOn = !isOn
        onToggle(isOn)
        thumb.animate()
            .translationX(restingThumbX())
            .setDuration(190)
            .setInterpolator(PathInterpolator(0.18f, 0.9f, 0.2f, 1f))
            .start()
        renderSwitch()
    }

    private fun restingThumbX(): Float {
        // RTL ROW RULE (3.4.25): the track mirrors with the layout direction,
        // so "on" is the end nearest the row's END edge — left in Persian.
        // Physical translationX does not flip by itself.
        val rtl = layoutDirection == LAYOUT_DIRECTION_RTL
        val travel = (trackWidth - thumbSize - 2 * thumbInset).toFloat()
        if (!isOn) return 0f
        return if (rtl) -travel else travel
    }

    private fun renderSwitch() {
        // Lit: a two-stop accent gradient with a halo ring, so the track reads
        // as a lamp rather than a filled rectangle. Off: a recessed well in the
        // canvas colour, which is darker than the row on both palettes.
        track.background = SettingsPanelDrawable(
            density,
            if (isOn) Sculpt.lighten(palette.primary, 0.16f) else Sculpt.recess(palette.canvas, 0.10f),
            if (isOn) palette.primary else Sculpt.recess(palette.canvas, 0.24f),
            if (isOn) Sculpt.lighten(palette.primary, 0.34f) else palette.divider,
            999f,
            1f,
            if (isOn) 0.22f else 0.03f,
            if (isOn) palette.primary else null,
        )
        // The lit thumb is palette.primaryContainer, not a hardcoded white: it is
        // the colour that sits ON primary, so it is white on the dark palette and
        // still white here — but the OFF thumb has to move. `lighten(muted)` on a
        // light palette produces a pale grey thumb on a pale grey track, i.e. an
        // invisible switch, so the unlit thumb is the card colour with a real
        // border instead.
        thumb.background = SettingsPanelDrawable(
            density,
            if (isOn) palette.primaryContainer else Sculpt.blend(palette.surface, palette.muted, 0.08f),
            if (isOn) Sculpt.darken(palette.primaryContainer, 0.04f) else Sculpt.blend(palette.surface, palette.muted, 0.14f),
            if (isOn) Sculpt.withAlpha(palette.primary, 0.45f) else palette.divider,
            999f,
            1f,
            0.18f,
        )

        // The leading badge mirrors the state: accent-lit when on, quiet when
        // off. It gives the toggle a second, glanceable cue besides the track.
        val tint = if (isOn) palette.primary else palette.muted
        glyph.setColor(if (isOn) palette.primary else Sculpt.withAlpha(palette.muted, 0.8f))
        badge.background = SettingsPanelDrawable(
            density,
            Sculpt.withAlpha(tint, if (isOn) 0.18f else 0.07f),
            Sculpt.withAlpha(tint, if (isOn) 0.07f else 0.03f),
            Sculpt.withAlpha(tint, if (isOn) 0.34f else 0.14f),
            10f,
            1f,
            0.10f,
        )
    }

    private fun updateDescription(title: String) {
        contentDescription = "$title، ${if (isOn) "روشن" else "خاموش"}"
        track.contentDescription = contentDescription
    }

    /**
     * Grey the row out and stop it toggling.
     *
     * Same reasoning as [OrbitSettingsRow.setAvailable]: a switch whose state has
     * no effect is worse than a visibly disabled one, because the user has no way
     * to tell that flipping it did nothing.
     */
    fun setAvailable(available: Boolean) {
        // Not short-circuited, for the reason spelled out in
        // [OrbitSettingsRow.setAvailable]: the page's entrance animation overwrites
        // alpha, so this has to be safe to call repeatedly with the same value.
        isEnabled = available
        isClickable = available
        isFocusable = available
        track.isClickable = available
        track.isFocusable = available
        animate().cancel()
        alpha = if (available) 1f else DISABLED_ROW_ALPHA
    }

    /** Repaint to [value] without invoking the toggle callback. */
    fun setChecked(value: Boolean) {
        if (isOn == value) return
        isOn = value
        thumb.translationX = restingThumbX()
        renderSwitch()
    }

    /**
     * Replace the subtitle after construction.
     *
     * LAN sharing needs this: the row's subtitle carries the actual address the
     * user has to type on the other device, and that address is only known once
     * the proxy is listening. A static subtitle would either be a lie or would
     * force the address into a second row.
     */
    fun setSubtitle(text: String) {
        subtitleView.text = text
    }

    private fun dp(value: Int): Int = (value * density).roundToInt()
}
