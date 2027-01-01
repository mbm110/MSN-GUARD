package com.msnguard.vpn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.graphics.Typeface
import android.text.TextPaint
import android.view.HapticFeedbackConstants
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import kotlin.math.ceil
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * The dial: the one control that matters on the main screen, and the app's
 * whole visual identity compressed into a single object.
 *
 * It redraws the launcher mark as a live instrument. The mark is a woven
 * ribbon "M" folded into a shield on a deep forest field; the dial is that
 * field's lighting (a soft bloom outside the ring), the ribbon (a lit arc that
 * circles the disc), and the mark itself (a shield whose top edge dips into an
 * M-valley, with the mint ribbon M drawn inside it).
 *
 * Layers, painted in order:
 *  1. breathing halo — the field's bloom, outside the ring entirely
 *  2. hairline ring
 *  3. the ribbon arc — idle: a resting fold; connecting: a rotating sweep;
 *     connected: a 300° ring of mint; failed: a broken rose fold
 *  4. the glass core: sculpted body, specular, inner shadow, bevel
 *  5. contents — the woven M-shield when down, the radar sweep while
 *     negotiating, the session timer when up
 *
 * GEOMETRY: the halo and the ribbon grow *beyond* the ring, so the view is
 * measured with [BLEED_DP] of canvas around it — derived from the largest
 * painter, never guessed, so resizing the ring can never re-crop the glow.
 */
class OrbitDialView(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    enum class State { DISCONNECTED, CONNECTING, CONNECTED, DEGRADED, FAILED }

    var state: State = State.DISCONNECTED
        set(value) {
            field = value
            contentDescription = when (value) {
                State.DISCONNECTED, State.FAILED -> "اتصال"
                State.CONNECTING -> "در حال اتصال"
                State.CONNECTED, State.DEGRADED -> "قطع اتصال"
            }
            if (value == State.CONNECTING || value == State.CONNECTED || value == State.DEGRADED) {
                startLoop()
            } else {
                stopLoop()
            }
            invalidate()
        }

    /** Session uptime text drawn inside the core. Empty hides it. */
    var timerText: String = ""
        set(value) {
            if (field == value) return
            field = value
            invalidate()
        }

    /**
     * Connect progress, 0..100, or -1 for "no measurable progress".
     *
     * Only drawn in [State.CONNECTING], and only when non-negative: a transport
     * that cannot report real progress shows the sweep alone rather than a
     * fabricated number. See MsnGuardVpnService.EXTRA_PROGRESS.
     */
    var progressPercent: Int = -1
        set(value) {
            if (field == value) return
            field = value
            invalidate()
        }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val textPaint = TextPaint(Paint.ANTI_ALIAS_FLAG)
    // The dial is hand-drawn glass; it reads Sculpt's lighting model like every
    // other surface. Read once — the palette cannot change without recreate().
    private val light = Sculpt.lighting
    private val density = resources.displayMetrics.density
    private val bounds = RectF()
    private val corePath = Path()

    private var loopFraction = 0f
    private var pulse = 0f
    private var loopAnimator: ValueAnimator? = null

    private val monoTypeface: Typeface = Typefaces.mono(context)
    private val labelTypeface: Typeface
        get() = Typefaces.medium(context)

    init {
        isClickable = true
        isFocusable = true
        isFocusableInTouchMode = false
        contentDescription = "اتصال"
        // Shadow layers need software rendering to be exact; the view is small
        // and repaints at most ~20fps.
        setLayerType(LAYER_TYPE_SOFTWARE, null)
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    private fun accentFor(state: State): Int = when (state) {
        State.DISCONNECTED -> palette.muted
        State.CONNECTING -> palette.amber
        State.CONNECTED -> palette.connected
        State.DEGRADED -> palette.amber
        State.FAILED -> palette.danger
    }

    /**
     * Uniform shrink factor for the whole dial, bleed included.
     *
     * The console asks for this when its natural height would overflow the
     * viewport. Because the factor scales the measured box AND the ring
     * together, the ratio between them is untouched, so the halo keeps exactly
     * the proportional room it has at 1.0 and cannot be cropped by shrinking.
     */
    var sizeScale: Float = 1f
        set(value) {
            val clamped = value.coerceIn(MIN_SIZE_SCALE, 1f)
            if (field != clamped) {
                field = clamped
                requestLayout()
            }
        }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val desired = dp(((RING_DP + BLEED_DP) * 2 * sizeScale).roundToInt())
        val size = resolveSize(desired, widthMeasureSpec)
            .coerceAtMost(resolveSize(desired, heightMeasureSpec))
        // Always square: a non-square canvas would put the ring off-centre.
        setMeasuredDimension(size, size)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val half = minOf(width, height) / 2f
        // The ring is RING_DP scaled by [sizeScale], and the view was measured
        // (RING_DP + BLEED_DP) * sizeScale, so the glow always has its full
        // proportional room. The second term is the safety net for a parent
        // that hands the view less than it asked for.
        val ring = minOf(
            dp(RING_DP) * sizeScale,
            half * RING_DP / (RING_DP + BLEED_DP).toFloat(),
        )
        val geo = ring / dp(RING_DP)
        val accent = accentFor(state)
        val active = state == State.CONNECTED || state == State.DEGRADED

        drawHalo(canvas, cx, cy, ring, accent, geo)
        drawRibbon(canvas, cx, cy, ring, accent, geo)
        drawCore(canvas, cx, cy, ring, accent, active, geo)
        drawContents(canvas, cx, cy, accent, active, geo)
    }

    /**
     * 1. The halo — the field's bloom.
     *
     * Painted from just inside the ring outwards so it reads as light leaving
     * the glass, not a ring behind it. Idle is nearly nothing; connecting and
     * connected breathe on the loop pulse.
     */
    private fun drawHalo(canvas: Canvas, cx: Float, cy: Float, ring: Float, accent: Int, geo: Float) {
        val base = when (state) {
            State.CONNECTING -> 0.10f + 0.07f * pulse
            State.CONNECTED, State.DEGRADED -> 0.14f + 0.06f * pulse
            State.FAILED -> 0.06f
            else -> 0.045f
        }
        val radius = ring + dp(HALO_OUTSET_DP) * geo + pulse * dp(HALO_PULSE_DP) * geo
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx, cy, radius,
            intArrayOf(
                Sculpt.withAlpha(accent, 0.0f),
                Sculpt.withAlpha(accent, base),
                Sculpt.withAlpha(accent, 0f),
            ),
            floatArrayOf(0.55f, 0.82f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, radius, paint)
        paint.shader = null
    }

    /**
     * 2 + 3. The hairline ring and the ribbon arc.
     *
     * The ribbon is the mark's folded strip: one thick round-capped arc whose
     * sweep and colour tell the state. It never fills the circle — an open
     * fold, not a progress bar — except when the tunnel is up, when it closes
     * to a full protective loop.
     */
    private fun drawRibbon(canvas: Canvas, cx: Float, cy: Float, ring: Float, accent: Int, geo: Float) {
        // Hairline separator between the bloom and the glass.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(1).toFloat()
        paint.color = Sculpt.withAlpha(palette.ink, 0.09f)
        canvas.drawCircle(cx, cy, ring, paint)

        val r = ring - dp(8) * geo
        bounds.set(cx - r, cy - r, cx + r, cy + r)
        paint.strokeCap = Paint.Cap.ROUND
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(8.5f).toFloat() * geo

        when (state) {
            State.DISCONNECTED -> {
                // A resting fold, weighted to the upper-left like the mark's
                // own ribbon. Deliberately open — the guard is not up yet.
                paint.color = Sculpt.withAlpha(palette.muted, 0.34f)
                canvas.drawArc(bounds, -142f, 96f, false, paint)
            }
            State.CONNECTING -> {
                // A comet: a 150° ribbon sweeping a full circle, brightest at
                // its head, melting into nothing at its tail.
                val sweep = SweepGradient(
                    cx, cy,
                    intArrayOf(
                        Sculpt.withAlpha(palette.amber, 0f),
                        Sculpt.withAlpha(palette.amber, 0.85f),
                        Sculpt.withAlpha(palette.mint, 0.95f),
                    ),
                    floatArrayOf(0f, 0.6f, 1f),
                )
                sweep.setLocalMatrix(
                    Matrix().apply { setRotate(loopFraction * 360f - 100f, cx, cy) },
                )
                paint.shader = sweep
                canvas.drawArc(bounds, loopFraction * 360f - 250f, 150f, false, paint)
                paint.shader = null
            }
            State.CONNECTED, State.DEGRADED -> {
                // The protective loop: 300° of mint wrapping the glass, with a
                // slow sheen travelling around it.
                val sweep = SweepGradient(
                    cx, cy,
                    intArrayOf(palette.mint, palette.connected, palette.mint),
                    floatArrayOf(0f, 0.5f, 1f),
                )
                sweep.setLocalMatrix(
                    Matrix().apply { setRotate(loopFraction * 36f - 90f, cx, cy) },
                )
                paint.shader = sweep
                canvas.drawArc(bounds, -90f, 300f, false, paint)
                paint.shader = null
            }
            State.FAILED -> {
                // A broken fold: short, dimmed, pointing nowhere.
                paint.color = Sculpt.withAlpha(accent, 0.5f)
                canvas.drawArc(bounds, -128f, 64f, false, paint)
            }
        }
        paint.strokeCap = Paint.Cap.BUTT
    }

    /**
     * 4. The glass core — a sculpted forest-glass disc.
     *
     * Same four layers as every card in the app (body gradient, specular,
     * inner shadow, bevel) drawn onto a circle, so the dial and the cards
     * provably come from one material.
     */
    private fun drawCore(canvas: Canvas, cx: Float, cy: Float, ring: Float, accent: Int, active: Boolean, geo: Float) {
        val r = ring * CORE_RATIO
        // Deeper than a card: the disc sits *in* the canvas, glass over forest.
        val base = Sculpt.blend(palette.surface, palette.canvas, 0.30f)

        paint.style = Paint.Style.FILL
        paint.color = base
        val shadowColor = if (active) {
            Sculpt.withAlpha(accent, 0.30f)
        } else {
            Sculpt.withAlpha(Color.BLACK, 0.55f)
        }
        paint.setShadowLayer(dp(if (active) 22 else 15).toFloat(), 0f, dp(5).toFloat(), shadowColor)
        canvas.drawCircle(cx, cy, r, paint)
        paint.clearShadowLayer()

        // Body gradient, lit from the top-left.
        paint.shader = LinearGradient(
            cx - r, cy - r, cx + r * 0.6f, cy + r,
            intArrayOf(
                Sculpt.lighten(base, light.dialBodyLift),
                base,
                Sculpt.darken(base, light.dialBodyDrop),
            ),
            floatArrayOf(0f, 0.46f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        // Specular highlight — the convex-glass cue.
        paint.shader = RadialGradient(
            cx - r * 0.34f, cy - r * 0.42f, r * 0.95f,
            intArrayOf(
                Sculpt.withAlpha(Color.WHITE, light.dialSpecular),
                Sculpt.withAlpha(Color.WHITE, 0f),
            ),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        // Inner bottom shadow — the fourth sculpt layer.
        paint.shader = RadialGradient(
            cx, cy + r * 0.62f, r * 0.95f,
            intArrayOf(
                Sculpt.withAlpha(Color.BLACK, light.dialInnerShadow),
                Sculpt.withAlpha(Color.BLACK, 0f),
            ),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null

        // Bevel edge, brighter at the top; a mint ring when the tunnel is up.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(1.3f).toFloat()
        paint.shader = LinearGradient(
            cx, cy - r, cx, cy + r,
            intArrayOf(
                Sculpt.withAlpha(Color.WHITE, light.dialEdgeStrong),
                Sculpt.withAlpha(Color.WHITE, light.dialEdgeSoft),
            ),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, paint)
        paint.shader = null
        if (active) {
            paint.strokeWidth = dp(1.2f).toFloat()
            paint.color = Sculpt.withAlpha(accent, 0.34f)
            canvas.drawCircle(cx, cy, r - dp(1), paint)
        }
        if (isFocused) {
            paint.strokeWidth = dp(2).toFloat()
            paint.color = accent
            canvas.drawCircle(cx, cy, r + dp(6), paint)
        }
    }

    /**
     * 5. Contents.
     *
     * CONNECTED draws the session timer. CONNECTING draws the radar sweep —
     * never the shield, because the shield's readable meaning is "done". Down
     * and failed draw the woven M-shield itself.
     */
    private fun drawContents(canvas: Canvas, cx: Float, cy: Float, accent: Int, active: Boolean, geo: Float) {
        if (active && timerText.isNotEmpty()) {
            textPaint.typeface = monoTypeface
            textPaint.textAlign = Paint.Align.CENTER
            textPaint.textSize = 25f * density * geo
            textPaint.color = Sculpt.onGlass(accent)
            textPaint.setShadowLayer(dp(12) * geo, 0f, 0f, Sculpt.withAlpha(accent, 0.45f))
            canvas.drawText(timerText, cx, cy + 7f * density * geo, textPaint)
            textPaint.clearShadowLayer()

            textPaint.typeface = labelTypeface
            textPaint.textSize = 9f * density * geo
            textPaint.letterSpacing = spacing(0.19f)
            textPaint.color = Sculpt.withAlpha(palette.faint, 0.95f)
            canvas.drawText(Strings.t("SESSION"), cx, cy + 27f * density * geo, textPaint)
            textPaint.letterSpacing = spacing(0f)
            return
        }

        if (state == State.CONNECTING) {
            drawSeekingGlyph(canvas, cx, cy, geo)

            textPaint.typeface = labelTypeface
            textPaint.textAlign = Paint.Align.CENTER
            textPaint.textSize = 10f * density * geo
            textPaint.letterSpacing = spacing(0.16f)
            textPaint.color = palette.amberText
            val caption = if (progressPercent >= 0) Strings.tf("CONNECTING %s%%", progressPercent) else Strings.t("CONNECTING")
            canvas.drawText(caption, cx, cy + dp(30) * geo, textPaint)
            textPaint.letterSpacing = spacing(0f)
            return
        }

        drawWovenShield(canvas, cx, cy, geo)

        textPaint.typeface = labelTypeface
        textPaint.textAlign = Paint.Align.CENTER
        textPaint.textSize = 9.5f * density * geo
        textPaint.letterSpacing = spacing(0.18f)
        textPaint.color = when (state) {
            State.FAILED -> palette.dangerText
            else -> Sculpt.withAlpha(palette.faint, 0.95f)
        }
        val cta = when (state) {
            State.FAILED -> Strings.t("RETRY")
            else -> Strings.t("TAP TO CONNECT")
        }
        canvas.drawText(cta, cx, cy + dp(34) * geo, textPaint)
        textPaint.letterSpacing = spacing(0f)
    }

    /**
     * The mark itself: a shield whose top edge dips into the M's valley, with
     * the mint ribbon M drawn inside it.
     *
     * One closed path for the shell and one open stroke for the ribbon — the
     * launcher icon compressed to its two essential curves so it stays crisp
     * at dial size.
     */
    private fun drawWovenShield(canvas: Canvas, cx: Float, cy: Float, geo: Float) {
        val w = dp(34) * geo
        val h = dp(38) * geo
        val top = cy - dp(42) * geo
        val bot = top + h
        val wl = cx - w / 2f
        val wr = cx + w / 2f

        val shellStroke = when (state) {
            State.FAILED -> palette.danger
            else -> Sculpt.withAlpha(palette.muted, 0.9f)
        }

        // Outer shell: rounded shoulders, a top edge that dips in the middle
        // (the M's valley — the shape that makes this read as the mark and not
        // as a generic shield), and a soft point at the bottom.
        val shell = Path().apply {
            moveTo(cx, bot - h * 0.04f)
            cubicTo(cx - w * 0.30f, bot - h * 0.12f, wl, bot - h * 0.34f, wl, bot - h * 0.56f)
            lineTo(wl, top + h * 0.26f)
            cubicTo(wl, top + h * 0.10f, cx - w * 0.32f, top, cx - w * 0.16f, top)
            // left lobe over the valley
            quadTo(cx - w * 0.02f, top + h * 0.04f, cx, top + h * 0.14f)
            quadTo(cx + w * 0.02f, top + h * 0.04f, cx + w * 0.16f, top)
            cubicTo(cx + w * 0.32f, top, wr, top + h * 0.10f, wr, top + h * 0.26f)
            lineTo(wr, bot - h * 0.56f)
            cubicTo(wr, bot - h * 0.34f, cx + w * 0.30f, bot - h * 0.12f, cx, bot - h * 0.04f)
            close()
        }
        paint.style = Paint.Style.STROKE
        paint.strokeJoin = Paint.Join.ROUND
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = dp(2.2f).toFloat()
        paint.color = shellStroke
        canvas.drawPath(shell, paint)

        // The ribbon M inside, in the brand mint — the one element that stays
        // lit even when nothing else does, because it *is* the brand.
        val legY0 = bot - h * 0.30f
        val legY1 = top + h * 0.34f
        val valleyY = top + h * 0.60f
        val ribbon = Path().apply {
            moveTo(cx - w * 0.24f, legY0)
            lineTo(cx - w * 0.24f, legY1)
            lineTo(cx, valleyY)
            lineTo(cx + w * 0.24f, legY1)
            lineTo(cx + w * 0.24f, legY0)
        }
        paint.strokeWidth = dp(3.1f).toFloat()
        paint.color = if (state == State.FAILED) palette.danger else palette.primary
        canvas.drawPath(ribbon, paint)
        paint.strokeJoin = Paint.Join.MITER
        paint.strokeCap = Paint.Cap.BUTT
    }

    /**
     * The CONNECTING glyph: an outward radar sweep.
     *
     * Three arcs leave a small solid core and travel outward, each fading as
     * it goes — "reaching out, no answer yet". Drawn on [loopFraction], which
     * the loop animator already advances in this state, so nothing new is
     * scheduled.
     */
    private fun drawSeekingGlyph(canvas: Canvas, cx: Float, cy: Float, geo: Float) {
        val amber = palette.amber
        paint.style = Paint.Style.FILL
        paint.shader = null
        paint.color = Sculpt.withAlpha(amber, 0.85f)
        canvas.drawCircle(cx, cy - dp(10) * geo, (2.6f + pulse * 0.9f) * density * geo, paint)

        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        val base = dp(11) * geo
        val step = 7.5f * density * geo
        for (index in 0 until 3) {
            val phase = (loopFraction + index / 3f) % 1f
            val radius = base + step * index + phase * step
            val alpha = (0.72f - index * 0.18f) * (1f - phase)
            if (alpha <= 0.02f) continue
            paint.color = Sculpt.withAlpha(amber, alpha)
            paint.strokeWidth = (2.1f - index * 0.35f) * density
            bounds.set(
                cx - radius,
                cy - dp(10) * geo - radius,
                cx + radius,
                cy - dp(10) * geo + radius,
            )
            canvas.drawArc(bounds, -128f, 76f, false, paint)
        }
        paint.strokeCap = Paint.Cap.BUTT
    }

    override fun onTouchEvent(event: MotionEvent): Boolean = when (event.actionMasked) {
        MotionEvent.ACTION_DOWN -> {
            animate().scaleX(0.965f).scaleY(0.965f).setDuration(110).start()
            true
        }
        MotionEvent.ACTION_UP -> {
            animate().scaleX(1f).scaleY(1f).setDuration(190).start()
            performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
            performClick()
            true
        }
        MotionEvent.ACTION_CANCEL -> {
            animate().scaleX(1f).scaleY(1f).setDuration(190).start()
            true
        }
        else -> super.onTouchEvent(event)
    }

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        if (keyCode == KeyEvent.KEYCODE_DPAD_CENTER || keyCode == KeyEvent.KEYCODE_ENTER) {
            performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
            performClick()
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    override fun onFocusChanged(gainFocus: Boolean, direction: Int, previouslyFocusedRect: android.graphics.Rect?) {
        super.onFocusChanged(gainFocus, direction, previouslyFocusedRect)
        invalidate()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        // A view can be detached mid-connection (screen off, returning from
        // Recents) and reattached still CONNECTED. Without this the halo and
        // the sheen stay frozen.
        if (state == State.CONNECTING || state == State.CONNECTED || state == State.DEGRADED) startLoop()
    }

    override fun onDetachedFromWindow() {
        stopLoop()
        super.onDetachedFromWindow()
    }

    private fun startLoop() {
        if (loopAnimator != null) return
        loopAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = if (state == State.CONNECTING) 1_150 else 4_400
            repeatCount = ValueAnimator.INFINITE
            interpolator = null
            addUpdateListener {
                loopFraction = it.animatedFraction
                pulse = if (loopFraction < 0.5f) loopFraction * 2f else (1f - loopFraction) * 2f
                invalidate()
            }
            start()
        }
    }

    private fun stopLoop() {
        loopAnimator?.cancel()
        loopAnimator = null
        loopFraction = 0f
        pulse = 0f
        invalidate()
    }

    private fun dp(value: Float): Int = (value * density).roundToInt()

    private fun dp(value: Int): Int = (value * density).roundToInt()

    companion object {
        /**
         * Ring radius in dp. 112 keeps the full console column inside the
         * viewport of a 1080x2400 phone without scrolling while staying the
         * dominant element on the screen.
         */
        const val RING_DP = 112
        /** How far past the ring the halo's outer edge sits, at rest. */
        const val HALO_OUTSET_DP = 24
        /** Extra reach the halo gains at the top of its breath. */
        const val HALO_PULSE_DP = 7
        /** Slack so a feathered edge or a stroke's outer half never clips. */
        const val BLEED_MARGIN_DP = 4
        /**
         * Extra radius the view is measured with, beyond the ring, so the
         * layers that deliberately paint outside the ring have canvas to land
         * on. Derived from the largest painter, not hand-tuned.
         */
        val BLEED_DP: Int = ceil(
            maxOf(RING_DP * 0.24f, (HALO_OUTSET_DP + HALO_PULSE_DP).toFloat()),
        ).toInt() + BLEED_MARGIN_DP
        /**
         * Floor for [sizeScale]. Below this the dial stops reading as the
         * primary control, so a screen too short even for the shrunk dial is
         * allowed to scroll instead.
         */
        const val MIN_SIZE_SCALE = 0.78f
        /** Core radius as a fraction of the ring. */
        const val CORE_RATIO = 0.72f
    }
}

/** Letter-spacing scatters Persian's joined letters — clamp for Persian. */
private fun spacing(v: Float): Float = if (AppLanguage.current() != "en") 0f else v
