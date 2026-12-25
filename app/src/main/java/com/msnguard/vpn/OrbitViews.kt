package com.msnguard.vpn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Typeface
import android.text.TextUtils
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.view.ViewGroup
import android.view.animation.OvershootInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/**
 * Reusable Orbit surfaces. Everything here is deliberately view-based and hand
 * built: the app ships no Compose runtime and no Material components, and a 49MB
 * APK is already mostly native libraries.
 */

private fun Context.px(value: Int): Int = (value * resources.displayMetrics.density).roundToInt()

private fun Context.orbitLabel(
    text: String,
    size: Float,
    color: Int,
    medium: Boolean = false,
    mono: Boolean = false,
    spacing: Float = 0f,
): TextView = TextView(this).apply {
    this.text = text
    textSize = size
    setTextColor(color)
    letterSpacing = if (AppLanguage.current() != "en") 0f else spacing
    typeface = when {
        mono -> Typefaces.mono(context)
        medium -> Typefaces.medium(context)
        else -> Typefaces.regular(context)
    }
    if (AppLanguage.current() != "en") {
        setLineSpacing(0f, Typefaces.lineHeightMult())
    }
}

/**
 * One at-a-glance counter with a sparkline floor.
 *
 * Each tile owns its own accent — mint for DOWN, violet for UP, amber for SPEED,
 * exactly as the approved mock. All three used to share `palette.primary`, which
 * is why every bar row looked identical and flat. The caption takes the accent
 * too, and the bars fade from the accent to a neighbouring hue across the row.
 */
class MetricTile(
    context: Context,
    private val palette: AppAppearance.Palette,
    keyText: String,
    private val accent: Int,
    private val accentSecondary: Int = accent,
    /**
     * The readable sibling of [accent], used for the key label only.
     *
     * Defaults to [accent] so the dark palette and any existing call site are
     * unchanged; the light palette passes a darkened value.
     */
    private val accentText: Int = accent,
    /**
     * Flat cells live INSIDE a stats tray (the double-bezel shell) and draw no
     * surface of their own — the tray owns the fill, the hairline and the
     * ripple; the tile contributes only its label, value and bars. Standalone
     * tiles (any caller that does not pass flat) keep the old sculpted card.
     */
    flat: Boolean = false,
    onClick: () -> Unit,
) : LinearLayout(context) {

    private val row: LinearLayout
    private val valueView: TextView
    private val unitView: TextView
    private val bars: MicroBarsView

    init {
        orientation = VERTICAL
        if (!flat) {
            val fill = Sculpt.blend(palette.surface, palette.ink, 0.03f)
            // The tile keeps its accent where it belongs — the caption and the
            // bars — and loses it from the frame. Three cards with three coloured
            // borders turned the data row into a candy shelf; a quiet hairline lets
            // the numbers carry the colour instead.
            background = Sculpt.flatRipple(
                resources.displayMetrics.density, fill, 20, palette.primary,
            )
        }
        setPadding(context.px(13), context.px(11), context.px(13), 0)
        isClickable = true
        isFocusable = true
        setOnClickListener { onClick() }

        // Caption in the tile's own accent: the mock coloured .k per tile.
        // accentText, not accent: this is 8.5sp bold lettering, the strictest
        // contrast case in the app. On the light palette the vivid accent sits at
        // 3.4:1 (fine for the bars below, not for letters); accentText is 6:1.
        // The sparkline keeps `accent`, which is where the colour identity lives.
        addView(context.orbitLabel(keyText, 8.5f, Sculpt.withAlpha(accentText, 0.92f), medium = true, spacing = 0.13f))

        row = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.BOTTOM
        }
        valueView = context.orbitLabel("0", 21f, palette.ink, medium = true, mono = true)
        unitView = context.orbitLabel("B", 9f, Sculpt.withAlpha(palette.faint, 0.95f), medium = true, spacing = 0.08f)
        row.addView(valueView)
        row.addView(unitView, LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { marginStart = context.px(3); bottomMargin = context.px(3) })
        addView(row, LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = context.px(1) })

        bars = MicroBarsView(context, accent, accentSecondary).apply { seed() }
        addView(bars, LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            context.px(16),
        ).apply { topMargin = context.px(5); bottomMargin = context.px(9) })
    }

    private companion object {
        /** Number size as designed; anything that already fits stays exactly here. */
        const val VALUE_MAX_SP = 21f

        /** Floor for the shrink in [fitValueView] — still readable in motion. */
        const val VALUE_MIN_SP = 11f
        const val VALUE_STEP_SP = 1f
    }

    /** [value] is pre-scaled for display; [unit] is its suffix, e.g. "GB". */
    fun setValue(value: String, unit: String) {
        valueView.text = value
        unitView.text = unit
        fitValueView()
    }

    /**
     * Shrinks the number until it and its unit share the row.
     *
     * The number is 21sp inside a tile one third of the screen wide. Past four
     * digits — any session past ~12 MB reads `12288`-style values — or on a
     * narrow screen with a raised system font scale (sp grows with it), the
     * digits fill the row, push the unit off the tile and the overflow gets
     * clipped by the tile background. Values that already fit keep the exact
     * 21sp they had; longer ones step down 1sp at a time to the smallest size
     * that fits both texts, never below 11sp. Measured with Paint.measureText
     * of the real mono typeface against the real row width, so density, font
     * scale and the localized letter spacing all resolve themselves.
     */
    private fun fitValueView() {
        row.post {
            val rowWidth = row.width
            if (rowWidth <= 0) return@post
            val gap = (unitView.layoutParams as? LinearLayout.LayoutParams)?.marginStart ?: 0
            val unitWidth = if (unitView.width > 0) unitView.width
                else unitView.paint.measureText(unitView.text.toString()).toInt()
            val available = rowWidth - unitWidth - gap -
                valueView.paddingLeft - valueView.paddingRight
            var size = VALUE_MAX_SP
            while (size >= VALUE_MIN_SP) {
                valueView.textSize = size
                val needed = valueView.paint.measureText(valueView.text.toString()).toInt()
                if (needed <= available) break
                size -= VALUE_STEP_SP
            }
        }
    }

    fun push(sample: Float) = bars.push(sample)

    fun resetBars() = bars.reset()

    fun dim(active: Boolean) {
        alpha = if (active) 1f else 0.55f
    }
}

/**
 * Segmented transport picker with a lit thumb that slides between cells.
 *
 * The thumb is a sibling view positioned by translation rather than a background
 * on the selected cell, so the movement is animatable and the cells stay dumb
 * text views. Each cell also gets its own sculpted press state — tapping
 * WireGuard used to give no visual feedback at all because the cells were bare
 * TextViews with no background.
 *
 * ## Why it grids instead of staying one row
 *
 * At five transports the row was already tight; SHARD made six, and six cells of
 * 10.5sp across a phone's width truncates every label to about four characters
 * ("WIRE…", "PSIP…"). A picker whose labels cannot be read is not a picker.
 *
 * So the rail lays out as a grid of [perRow] columns and as many rows as that
 * needs, and the thumb moves in both axes. With six entries at the default of
 * three per row that is two rows of three — each cell twice as wide as before,
 * so nothing is ellipsised, and the control still reads as one object rather
 * than two separate pickers.
 *
 * The caller passes labels only; the grid shape is derived. [rowCount] is public
 * so the screen can size the view without duplicating the arithmetic.
 */
class TransportRail(
    context: Context,
    private val palette: AppAppearance.Palette,
    private val labels: List<String>,
    private val perRow: Int = 3,
    private val onPick: (Int) -> Unit,
) : FrameLayout(context) {

    private val thumb: View
    private val cells = mutableListOf<TextView>()
    private var selectedIndex = 0
    private var thumbAnimator: ValueAnimator? = null

    /**
     * Hairlines between the cells.
     *
     * Drawn before children (so the lit thumb and the labels sit on top of them)
     * and inset from the control's own edges, which is what makes six labels in one
     * recessed box read as a grid rather than a word soup. Inner edges only —
     * a line flush against the rounded border would clip against it.
     *
     * v2.0.0: the colour is a fixed dim white, not `palette.faint`. `faint` is a
     * low-saturation teal-grey that all but vanished against the neon frame, and
     * it was the same value the borders used, so grid and frame merged into one
     * muddy outline. A constant near-white keeps the grid legible in both themes
     * and at every connection state.
     */
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = context.resources.displayMetrics.density * 0.75f
        color = if (palette.lighting == Sculpt.LIGHT_LIGHTING)
            Sculpt.withAlpha(Color.BLACK, 0.16f) else Sculpt.withAlpha(Color.WHITE, 0.22f)
    }

    /** How many rows the labels need at [perRow] columns. */
    val rowCount: Int = if (labels.size == 7) {
        2
    } else if (labels.isEmpty()) {
        1
    } else {
        (labels.size + perRow - 1) / perRow
    }

    /** Columns actually laid out. Never more than there are labels. */
    private val columns: Int = perRow.coerceAtMost(labels.size.coerceAtLeast(1))
    private fun rowFor(index: Int): Int = if (labels.size == 7) {
        if (index < 3) 0 else 1
    } else index / columns
    private fun columnsFor(row: Int): Int = if (labels.size == 7 && row == 1) 4 else columns
    private fun columnFor(index: Int): Int = if (labels.size == 7 && index >= 3) index - 3 else index % columns
    private fun widthFor(index: Int): Float =
        (width - paddingLeft - paddingRight).coerceAtLeast(0).toFloat() / columnsFor(rowFor(index))

    /** Width of one cell, derived from the padded content box. */
    private val cellWidth: Float
        get() {
            val inner = width - paddingLeft - paddingRight
            if (inner <= 0) return 0f
            return inner.toFloat() / columns
        }

    /** Height of one cell. Rows are equal-weighted, so this is just a division. */
    private val cellHeight: Float
        get() {
            val inner = height - paddingTop - paddingBottom
            if (inner <= 0) return 0f
            return inner.toFloat() / rowCount
        }

    init {
        val fill = Sculpt.recess(palette.surface, 0.30f)
        // 24dp rather than the pill radius: a two-row control with a 999 radius
        // reads as a lozenge with dead corners. Kept at 999 when there is only one
        // row, so nothing about the single-row look changes.
        val radius = if (rowCount > 1) 24 else 999
        // The rail's lit frame comes from the brand mint now. It was neon
        // blue — a colour the woven-forest palette doesn't own — and it made
        // the rail read as chrome borrowed from another app.
        background = Sculpt.recessedBackground(
            resources.displayMetrics.density, fill, radius,
            accent = Sculpt.withAlpha(palette.primary, 0.38f),
        )
        setPadding(context.px(5), context.px(5), context.px(5), context.px(5))
        // ViewGroups skip onDraw by default; the separators are drawn there.
        setWillNotDraw(false)

        thumb = View(context).apply {
            background = Sculpt.flatBackground(
                resources.displayMetrics.density,
                Sculpt.blend(palette.surface, palette.primary, 0.16f),
                if (rowCount > 1) 20 else 999,
                Sculpt.withAlpha(palette.primary, 0.45f),
            )
        }
        // No margins here: the FrameLayout padding already insets children. An
        // earlier version added another 5dp on three sides on top of the padding,
        // which is why the lit thumb sat short of the cell it was under.
        addView(thumb, LayoutParams(0, 0))

        val grid = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        val starts = if (labels.size == 7) listOf(0, 3) else labels.indices.step(columns).toList()
        starts.forEachIndexed { rowIndex, start ->
            val row = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
            for (index in start until (start + columnsFor(rowIndex))) {
                if (index >= labels.size) {
                    // Short last row: a weighted spacer, so the cells that do exist
                    // keep the same width as every other row's instead of stretching
                    // to fill and leaving the thumb the wrong size under them.
                    row.addView(
                        View(context),
                        LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f),
                    )
                    continue
                }
                val cell = object : TextView(context) {
                    override fun setPressed(pressed: Boolean) {
                        super.setPressed(pressed)
                        background = if (pressed) {
                            Sculpt.flatBackground(
                                resources.displayMetrics.density,
                                Sculpt.recess(palette.surface, 0.18f),
                                if (rowCount > 1) 20 else 999,
                                pressed = true,
                            )
                        } else {
                            null
                        }
                    }
                }.apply {
                    this.text = labels[index]
                    textSize = 12.5f
                    setTextColor(palette.faint)
                    letterSpacing = spacing(0.05f)
                    typeface = Typefaces.medium(context)
                    gravity = Gravity.CENTER
                    if (AppLanguage.current() == "en") {
                        setSingleLine(true)
                        ellipsize = TextUtils.TruncateAt.END
                    } else {
                        // One line in every language: a wrapped rail label
                        // ("WireGuard" over two rows) wrecked the grid. Shrink
                        // to fit instead of letting it wrap.
                        setSingleLine(true)
                        ellipsize = TextUtils.TruncateAt.END
                        setAutoSizeTextTypeUniformWithConfiguration(
                            9, 12, 1, android.util.TypedValue.COMPLEX_UNIT_SP,
                        )
                    }
                    isClickable = true
                    isFocusable = true
                    setOnClickListener {
                        if (!isEnabled) return@setOnClickListener
                        performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                        select(index, animate = true)
                        onPick(index)
                    }
                }
                cells.add(cell)
                row.addView(
                    cell,
                    LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f),
                )
            }
            grid.addView(
                row,
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f),
            )
        }
        addView(grid, LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
    }

    /**
     * Sizes the thumb here, before children are measured — not in
     * [onSizeChanged].
     *
     * onSizeChanged runs *during* a layout pass, and a requestLayout() issued from
     * inside one is swallowed: the thumb kept its initial 0×0 and stayed invisible
     * until some later, unrelated pass happened to remeasure it. That is why the
     * default selection had no frame around it on a cold start while tapping any
     * cell made one appear — the tap's pressed-state background change was the
     * unrelated pass. Setting the size before super.onMeasure() means the thumb is
     * measured correctly on the very first pass.
     */
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val innerWidth = MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight
        val innerHeight = MeasureSpec.getSize(heightMeasureSpec) - paddingTop - paddingBottom
        if (innerWidth > 0 && innerHeight > 0) {
            val cw = (innerWidth.toFloat() / columnsFor(rowFor(selectedIndex))).roundToInt()
            val ch = (innerHeight.toFloat() / rowCount).roundToInt()
            val params = thumb.layoutParams
            if (params.width != cw || params.height != ch) {
                params.width = cw
                params.height = ch
            }
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (cellWidth <= 0f || cellHeight <= 0f) return
        thumb.translationX = columnFor(selectedIndex) * widthFor(selectedIndex)
        thumb.translationY = rowFor(selectedIndex) * cellHeight
    }

    /**
     * Hairlines between the cells.
     *
     * Drawn before children (so the lit thumb and the labels sit on top of them)
     * and inset from the control's own edges, which is what makes six labels in one
     * recessed box read as a grid rather than a word soup. Inner edges only —
     * a line flush against the rounded border would clip against it.
     */
    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cw = cellWidth
        val ch = cellHeight
        if (cw <= 0f || ch <= 0f) return
        val inset = ch * 0.22f
        val insetX = cw * 0.18f
        for (row in 0 until rowCount) {
            val rowColumns = columnsFor(row)
            val rowWidth = (width - paddingLeft - paddingRight).toFloat() / rowColumns
            for (column in 1 until rowColumns) {
                val x = paddingLeft + column * rowWidth
                val y = paddingTop + row * ch
                canvas.drawLine(x, y + inset, x, y + ch - inset, gridPaint)
            }
        }
        for (row in 1 until rowCount) {
            val y = paddingTop + row * ch
            canvas.drawLine(paddingLeft + insetX, y, (width - paddingRight) - insetX, y, gridPaint)
        }
    }

    fun select(index: Int, animate: Boolean) {
        if (index !in labels.indices) return
        selectedIndex = index
        cells.forEachIndexed { i, cell ->
            cell.setTextColor(if (i == index) palette.ink else palette.faint)
        }
        val slotX = widthFor(index)
        val slotY = cellHeight
        val params = thumb.layoutParams
        params.width = slotX.roundToInt()
        thumb.layoutParams = params
        if (slotX <= 0f || slotY <= 0f) return
        val targetX = columnFor(index) * slotX
        val targetY = rowFor(index) * slotY
        thumbAnimator?.cancel()
        if (!animate) {
            thumb.translationX = targetX
            thumb.translationY = targetY
            return
        }
        val fromX = thumb.translationX
        val fromY = thumb.translationY
        thumbAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 330
            interpolator = OvershootInterpolator(1.1f)
            addUpdateListener {
                val t = it.animatedValue as Float
                thumb.translationX = fromX + (targetX - fromX) * t
                thumb.translationY = fromY + (targetY - fromY) * t
            }
            start()
        }
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        alpha = if (enabled) 1f else 0.5f
        cells.forEach { it.isEnabled = enabled }
    }

    override fun onDetachedFromWindow() {
        thumbAnimator?.cancel()
        thumbAnimator = null
        super.onDetachedFromWindow()
    }
}

/** Neon letter-spacing scatters Persian's joined letters — clamp for Persian. */
private fun spacing(v: Float): Float = if (AppLanguage.current() != "en") 0f else v

/**
 * The woven M-shield drawn small and still — the launcher mark reduced to two
 * strokes, for places where the full dial cannot sit (the header wordmark, a
 * settings dashboard).
 *
 * Same two curves as [OrbitDialView]'s glyph: a shield shell whose top edge
 * dips into the M's valley, and the mint ribbon M inside it. Drawn in code so
 * the mark always matches the dial it stands beside, at any density.
 */
class BrandMarkView(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val d = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return

        // Shell: rounded shoulders, top edge dipping into the valley, soft
        // bottom point — the mark's outer contour in one closed path.
        val shell = Path().apply {
            val wl = 0f
            val wr = w
            val top = d
            val bot = h - d
            moveTo(w / 2f, bot - (bot - top) * 0.04f)
            cubicTo(wl + w * 0.30f, bot - (bot - top) * 0.12f, wl, bot - (bot - top) * 0.34f, wl, bot - (bot - top) * 0.56f)
            lineTo(wl, top + (bot - top) * 0.26f)
            cubicTo(wl, top + (bot - top) * 0.10f, wl + w * 0.32f, top, wl + w * 0.16f, top)
            quadTo(w / 2f - w * 0.02f, top + (bot - top) * 0.04f, w / 2f, top + (bot - top) * 0.14f)
            quadTo(w / 2f + w * 0.02f, top + (bot - top) * 0.04f, wr - w * 0.16f, top)
            cubicTo(wr - w * 0.32f, top, wr, top + (bot - top) * 0.10f, wr, top + (bot - top) * 0.26f)
            lineTo(wr, bot - (bot - top) * 0.56f)
            cubicTo(wr, bot - (bot - top) * 0.34f, wr - w * 0.30f, bot - (bot - top) * 0.12f, w / 2f, bot - (bot - top) * 0.04f)
            close()
        }
        paint.strokeWidth = 1.7f * d
        paint.color = Sculpt.withAlpha(palette.muted, 0.9f)
        canvas.drawPath(shell, paint)

        // The ribbon M: the one element that always wears the brand mint.
        val legY0 = h - d - (h - 2 * d) * 0.30f
        val legY1 = d + (h - 2 * d) * 0.34f
        val valleyY = d + (h - 2 * d) * 0.60f
        val ribbon = Path().apply {
            moveTo(w * 0.26f, legY0)
            lineTo(w * 0.26f, legY1)
            lineTo(w / 2f, valleyY)
            lineTo(w * 0.74f, legY1)
            lineTo(w * 0.74f, legY0)
        }
        paint.strokeWidth = 2.3f * d
        paint.color = palette.primary
        canvas.drawPath(ribbon, paint)
    }
}

/**
 * The four dashboard category glyphs, drawn in the same 1.7dp hairline the
 * rest of the app's code-drawn icons use: shield (Protection), a forking route
 * (Tunnel & data), the dial (Transport), and stacked lines (App & data). Drawn
 * in code so they re-tint with the palette like every other glyph here.
 */
class SettingsGlyphView(
    context: Context,
    private var palette: AppAppearance.Palette,
    private val glyph: Glyph,
) : View(context) {

    enum class Glyph { SHIELD, ROUTE, DIAL, APP }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val d = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        paint.strokeWidth = 1.7f * d
        paint.color = Sculpt.withAlpha(palette.primary, 0.9f)
        when (glyph) {
            Glyph.SHIELD -> {
                // Small shield outline, mirroring the dial's shell.
                val path = Path().apply {
                    val top = h * 0.08f
                    val bot = h * 0.94f
                    val wl = w * 0.08f
                    val wr = w * 0.92f
                    moveTo(w / 2f, bot - (bot - top) * 0.04f)
                    cubicTo(w / 2f - w * 0.30f, bot - (bot - top) * 0.12f, wl, bot - (bot - top) * 0.34f, wl, bot - (bot - top) * 0.56f)
                    lineTo(wl, top + (bot - top) * 0.26f)
                    cubicTo(wl, top + (bot - top) * 0.10f, wl + w * 0.32f, top, wl + w * 0.16f, top)
                    lineTo(wr - w * 0.16f, top)
                    cubicTo(wr - w * 0.32f, top, wr, top + (bot - top) * 0.10f, wr, top + (bot - top) * 0.26f)
                    lineTo(wr, bot - (bot - top) * 0.56f)
                    cubicTo(wr, bot - (bot - top) * 0.34f, wr - w * 0.30f, bot - (bot - top) * 0.12f, w / 2f, bot - (bot - top) * 0.04f)
                    close()
                }
                canvas.drawPath(path, paint)
            }
            Glyph.ROUTE -> {
                // A trunk that forks: one stem, two branches.
                canvas.drawLine(w * 0.5f, h * 0.90f, w * 0.5f, h * 0.55f, paint)
                canvas.drawLine(w * 0.5f, h * 0.55f, w * 0.16f, h * 0.16f, paint)
                canvas.drawLine(w * 0.5f, h * 0.55f, w * 0.84f, h * 0.16f, paint)
                paint.style = Paint.Style.FILL
                canvas.drawCircle(w * 0.16f, h * 0.16f, 1.9f * d, paint)
                canvas.drawCircle(w * 0.84f, h * 0.16f, 1.9f * d, paint)
                paint.style = Paint.Style.STROKE
            }
            Glyph.DIAL -> {
                // The dial in miniature: outer ring, inner dot, one open arc.
                canvas.drawCircle(w * 0.5f, h * 0.5f, h * 0.36f, paint)
                paint.style = Paint.Style.FILL
                canvas.drawCircle(w * 0.5f, h * 0.5f, 2.1f * d, paint)
                paint.style = Paint.Style.STROKE
                canvas.drawArc(
                    w * 0.5f - h * 0.46f, h * 0.5f - h * 0.46f,
                    w * 0.5f + h * 0.46f, h * 0.5f + h * 0.46f,
                    -125f, 70f, false, paint,
                )
            }
            Glyph.APP -> {
                // Stacked lines, the last one short: a list of settings.
                canvas.drawLine(w * 0.14f, h * 0.24f, w * 0.86f, h * 0.24f, paint)
                canvas.drawLine(w * 0.14f, h * 0.52f, w * 0.86f, h * 0.52f, paint)
                canvas.drawLine(w * 0.14f, h * 0.80f, w * 0.58f, h * 0.80f, paint)
            }
        }
    }
}
