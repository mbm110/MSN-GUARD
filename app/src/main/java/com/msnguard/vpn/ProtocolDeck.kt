package com.msnguard.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Shader
import android.text.TextPaint
import android.view.Choreographer
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.animation.OvershootInterpolator
import kotlin.math.sin

/**
 * The connection-method picker.
 *
 * Rebuilt around the launcher mark's palette: one mint accent, one recessed
 * track, and a single lit tile that slides between cells. The old deck tinted
 * every transport (sky, red, amber, violet, pink) so the control read as a row
 * of warning lights; this one keeps the whole surface inside the icon's
 * forest/mint family, which makes the selected method the only thing that
 * glows.
 *
 * The deck is a segmented control: the eight cells sit inside one recessed
 * tray, unselected cells are quiet, and the selection is carried by four cues
 * at once - a lit gradient, a mint hairline, a filled marker dot and a slow
 * sheen - so it stays unambiguous without relying on hue alone.
 *
 * Everything is painted from a handful of floats, so the control costs one
 * invalidate per frame and never allocates during a touch.
 */
class ProtocolDeck(
    context: Context,
    private var palette: AppAppearance.Palette,
    private val labels: List<String>,
    private val onPick: (Int) -> Unit,
) : View(context) {

    private companion object {
        const val COLUMNS = 4
        const val TWO_PI = 6.2831855f
    }

    private val rowCount: Int = if (labels.isEmpty()) 1 else (labels.size + COLUMNS - 1) / COLUMNS
    private val gapPx = dpf(5f)
    private val trayInset = dpf(5f)
    private val trayRadius = dpf(20f)
    private val cellRadius = dpf(15f)

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val labelPaint = TextPaint(Paint.ANTI_ALIAS_FLAG)
    private val rect = RectF()
    private val clipPath = Path()

    private var cellW = 0f
    private var cellH = 0f

    /** Target cell of the lit tile. Assigning slides the tile there. */
    var selectedIndex: Int = 0
        set(value) {
            if (labels.isEmpty()) return
            val clamped = value.coerceIn(0, labels.size - 1)
            if (clamped == field) return
            val previous = field
            field = clamped
            slideThumb(previous, clamped)
            contentDescription = labels[clamped]
            invalidate()
        }

    private var thumbFromX = 0f
    private var thumbFromY = 0f
    private var thumbToX = 0f
    private var thumbToY = 0f
    private var thumbT = 1f
    private var thumbRaw = 1f

    private var pressedIndex = -1

    // One idle clock drives the sheen and the marker's breathing dot.
    private var idleT = 0f

    private val choreographer by lazy { Choreographer.getInstance() }
    private var tickerRunning = false
    private var lastNanos = 0L
    private val thumbInterp = OvershootInterpolator(1.02f)

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!tickerRunning) return
            if (lastNanos == 0L) lastNanos = frameTimeNanos
            val dt = ((frameTimeNanos - lastNanos) / 1_000_000f).coerceIn(0f, 100f)
            lastNanos = frameTimeNanos
            idleT += dt / 4_200f
            if (idleT >= 1f) idleT -= 1f
            if (thumbRaw < 1f) {
                thumbRaw = (thumbRaw + dt / 300f).coerceAtMost(1f)
                thumbT = thumbInterp.getInterpolation(thumbRaw)
            }
            invalidate()
            choreographer.postFrameCallback(this)
        }
    }

    init {
        isClickable = true
        isFocusable = true
        labelPaint.typeface = Typefaces.semiBold(context)
        labelPaint.textAlign = Paint.Align.LEFT
        contentDescription = labels.firstOrNull()
    }

    /** Height the deck wants, including its tray padding. */
    val preferredHeight: Int
        get() = paddingTop + paddingBottom + (trayInset * 2f).toInt() +
            (rowCount * dpf(40f) + (rowCount - 1) * gapPx).toInt()

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val w = MeasureSpec.getSize(widthMeasureSpec)
        val innerW = (w - paddingLeft - paddingRight - 2 * trayInset).coerceAtLeast(0f)
        cellW = if (innerW > 0) (innerW - (COLUMNS - 1) * gapPx) / COLUMNS else 0f
        cellH = dpf(40f)
        val h = when (MeasureSpec.getMode(heightMeasureSpec)) {
            MeasureSpec.EXACTLY -> MeasureSpec.getSize(heightMeasureSpec)
            else -> preferredHeight
        }
        setMeasuredDimension(w, h)
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (cellW <= 0f) return
        thumbToX = cellLeft(selectedIndex % COLUMNS)
        thumbToY = cellTop(selectedIndex / COLUMNS)
        thumbFromX = thumbToX
        thumbFromY = thumbToY
        thumbT = 1f
    }

    private fun cellLeft(col: Int) = paddingLeft + trayInset + col * (cellW + gapPx)
    private fun cellTop(row: Int) = paddingTop + trayInset + row * (cellH + gapPx)
    private fun renderedThumbX() = thumbFromX + (thumbToX - thumbFromX) * thumbT
    private fun renderedThumbY() = thumbFromY + (thumbToY - thumbFromY) * thumbT

    private fun slideThumb(from: Int, to: Int) {
        if (cellW <= 0f) return
        val startX = renderedThumbX()
        val startY = renderedThumbY()
        thumbFromX = if (thumbT >= 1f) cellLeft(from % COLUMNS) else startX
        thumbFromY = if (thumbT >= 1f) cellTop(from / COLUMNS) else startY
        thumbToX = cellLeft(to % COLUMNS)
        thumbToY = cellTop(to / COLUMNS)
        thumbT = 0f
        thumbRaw = 0f
        startTicker()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        if (cellW <= 0f || labels.isEmpty()) return
        val enabled = if (isEnabled) 1f else 0.42f
        val accent = palette.primary
        val live = palette.connected

        // 1. The tray: one recessed surface that holds every cell, so the deck
        // reads as a single instrument instead of eight loose chips.
        rect.set(
            paddingLeft + trayInset * 0.5f,
            paddingTop + trayInset * 0.5f,
            width - paddingRight - trayInset * 0.5f,
            height - paddingBottom - trayInset * 0.5f,
        )
        fillPaint.style = Paint.Style.FILL
        fillPaint.shader = LinearGradient(
            rect.left, rect.top, rect.left, rect.bottom,
            intArrayOf(
                Sculpt.withAlpha(Sculpt.blend(palette.surface, palette.canvas, 0.55f), 0.72f * enabled),
                Sculpt.withAlpha(Sculpt.blend(palette.surface, palette.canvas, 0.30f), 0.62f * enabled),
            ),
            null, Shader.TileMode.CLAMP,
        )
        canvas.drawRoundRect(rect, trayRadius, trayRadius, fillPaint)
        fillPaint.shader = null
        linePaint.strokeWidth = dpf(1f)
        linePaint.color = Sculpt.withAlpha(palette.divider, 0.95f * enabled)
        canvas.drawRoundRect(rect, trayRadius, trayRadius, linePaint)

        // The tray is a well, and a well catches light along its far edge. One
        // hairline is enough to make the cells read as sitting inside it rather
        // than floating on top of a flat rectangle.
        linePaint.strokeWidth = dpf(1f)
        linePaint.color = Sculpt.withAlpha(Color.WHITE, 0.055f * enabled)
        canvas.drawLine(
            rect.left + trayRadius * 0.7f,
            rect.top + dpf(1f),
            rect.right - trayRadius * 0.7f,
            rect.top + dpf(1f),
            linePaint,
        )

        // 2. A soft halo under the lit tile. One stroke, no radial bloom: the
        // glow should suggest depth, not a lamp.
        val thumbLeft = renderedThumbX()
        val thumbTop = renderedThumbY()
        val thumbRight = thumbLeft + cellW
        val thumbBottom = thumbTop + cellH
        rect.set(thumbLeft, thumbTop, thumbRight, thumbBottom)
        linePaint.strokeWidth = dpf(4f)
        linePaint.color = Sculpt.withAlpha(accent, 0.10f * enabled)
        canvas.drawRoundRect(rect, cellRadius, cellRadius, linePaint)

        // 3. The lit tile: mint gradient, crisp hairline, lit top edge.
        fillPaint.shader = LinearGradient(
            thumbLeft, thumbTop, thumbLeft, thumbBottom,
            intArrayOf(
                Sculpt.withAlpha(accent, 0.26f * enabled),
                Sculpt.withAlpha(accent, 0.09f * enabled),
            ),
            null, Shader.TileMode.CLAMP,
        )
        canvas.drawRoundRect(rect, cellRadius, cellRadius, fillPaint)
        fillPaint.shader = null
        linePaint.strokeWidth = dpf(1.4f)
        linePaint.color = Sculpt.withAlpha(accent, 0.82f * enabled)
        canvas.drawRoundRect(rect, cellRadius, cellRadius, linePaint)
        linePaint.strokeWidth = dpf(1f)
        linePaint.color = Sculpt.withAlpha(Color.WHITE, 0.10f * enabled)
        rect.inset(dpf(1.6f), dpf(1.6f))
        canvas.drawRoundRect(rect, cellRadius - dpf(1.6f), cellRadius - dpf(1.6f), linePaint)
        rect.set(thumbLeft, thumbTop, thumbRight, thumbBottom)

        // 4. A slow sheen, only for the first third of the cycle: a highlight
        // that never stops moving reads as a loading state.
        if (idleT < 0.32f) {
            canvas.save()
            clipPath.reset()
            clipPath.addRoundRect(rect, cellRadius, cellRadius, Path.Direction.CW)
            canvas.clipPath(clipPath)
            val sweep = idleT / 0.32f
            val sweepX = thumbLeft - cellW + (3f * cellW) * sweep
            fillPaint.shader = LinearGradient(
                sweepX - cellW * 0.35f, 0f, sweepX + cellW * 0.35f, 0f,
                intArrayOf(
                    Sculpt.withAlpha(Color.WHITE, 0f),
                    Sculpt.withAlpha(Color.WHITE, 0.09f * enabled),
                    Sculpt.withAlpha(Color.WHITE, 0f),
                ),
                floatArrayOf(0f, 0.5f, 1f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawRect(thumbLeft, thumbTop, thumbRight, thumbBottom, fillPaint)
            fillPaint.shader = null
            canvas.restore()
        }

        // 5. The quiet cells.
        for (i in labels.indices) {
            if (i == selectedIndex) continue
            val l = cellLeft(i % COLUMNS)
            val t = cellTop(i / COLUMNS)
            rect.set(l, t, l + cellW, t + cellH)
            if (i == pressedIndex) {
                fillPaint.style = Paint.Style.FILL
                fillPaint.color = Sculpt.withAlpha(accent, 0.10f * enabled)
                canvas.drawRoundRect(rect, cellRadius, cellRadius, fillPaint)
            }
            drawCellContent(canvas, i, l, t, enabled, selected = false)
        }

        // 6. The selected cell's content last, so the breathing marker sits on
        // top of the sheen.
        drawCellContent(canvas, selectedIndex, thumbLeft, thumbTop, enabled, selected = true)
    }

    private fun drawCellContent(
        canvas: Canvas,
        index: Int,
        left: Float,
        top: Float,
        enabled: Float,
        selected: Boolean,
    ) {
        val label = labels[index]
        labelPaint.textSize = dpf(11.6f)
        val maxTextW = cellW - dpf(22f)
        var measured = labelPaint.measureText(label)
        while (measured > maxTextW && labelPaint.textSize > dpf(9f)) {
            labelPaint.textSize -= dpf(0.4f)
            measured = labelPaint.measureText(label)
        }

        val dotR = dpf(if (selected) 2.6f else 2.2f)
        val dotGap = dpf(5.5f)
        val totalW = dotR * 2f + dotGap + measured
        val startX = left + (cellW - totalW) / 2f
        val cy = top + cellH / 2f
        val dotCx = startX + dotR

        fillPaint.style = Paint.Style.FILL
        fillPaint.shader = null
        if (selected) {
            val breath = 0.78f + 0.22f * sin((idleT * TWO_PI).toDouble()).toFloat()
            // Halo, then the lit dot: the marker is the one place the deck uses
            // the brighter "tunnel up" mint, which makes the selection read even
            // in peripheral vision.
            fillPaint.color = Sculpt.withAlpha(palette.connected, 0.18f * breath * enabled)
            canvas.drawCircle(dotCx, cy, dotR + dpf(2.6f), fillPaint)
            fillPaint.color = Sculpt.withAlpha(palette.connected, breath * enabled)
            canvas.drawCircle(dotCx, cy, dotR, fillPaint)
        } else {
            linePaint.strokeWidth = dpf(1.1f)
            linePaint.color = Sculpt.withAlpha(palette.muted, 0.55f * enabled)
            canvas.drawCircle(dotCx, cy, dotR, linePaint)
        }

        labelPaint.color = if (selected) {
            Sculpt.withAlpha(palette.ink, enabled)
        } else {
            Sculpt.withAlpha(Sculpt.blend(palette.muted, palette.primary, 0.18f), enabled)
        }
        val fm = labelPaint.fontMetrics
        val textY = cy - (fm.ascent + fm.descent) / 2f
        canvas.drawText(label, startX + dotR * 2f + dotGap, textY, labelPaint)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!isEnabled) return false
        val hit = indexAt(event.x, event.y)
        return when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (hit < 0) return false
                pressedIndex = hit
                invalidate()
                true
            }
            MotionEvent.ACTION_MOVE -> {
                if (pressedIndex != hit) {
                    pressedIndex = hit
                    invalidate()
                }
                true
            }
            MotionEvent.ACTION_UP -> {
                val pressed = pressedIndex
                pressedIndex = -1
                invalidate()
                if (pressed >= 0 && pressed == hit) {
                    performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
                    performClick()
                    onPick(pressed)
                }
                true
            }
            MotionEvent.ACTION_CANCEL -> {
                pressedIndex = -1
                invalidate()
                true
            }
            else -> super.onTouchEvent(event)
        }
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    private fun indexAt(x: Float, y: Float): Int {
        if (cellW <= 0f) return -1
        val col = ((x - paddingLeft - trayInset) / (cellW + gapPx)).toInt()
        val row = ((y - paddingTop - trayInset) / (cellH + gapPx)).toInt()
        if (col !in 0 until COLUMNS || row !in 0 until rowCount) return -1
        val index = row * COLUMNS + col
        return if (index in labels.indices) index else -1
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startTicker()
    }

    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        stopTicker()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == VISIBLE) startTicker() else stopTicker()
    }

    private fun startTicker() {
        if (tickerRunning) return
        tickerRunning = true
        lastNanos = 0L
        choreographer.removeFrameCallback(frameCallback)
        choreographer.postFrameCallback(frameCallback)
    }

    private fun stopTicker() {
        tickerRunning = false
        choreographer.removeFrameCallback(frameCallback)
    }

    private fun dpf(value: Float): Float = value * resources.displayMetrics.density
}
