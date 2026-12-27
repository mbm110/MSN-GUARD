package com.msnguard.vpn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.Shader
import android.graphics.drawable.Drawable
import android.os.SystemClock
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * Light turquoise of the pager arrows and of the flow beside the page dots
 * (3.5.58). One value, so the buttons and the sparks cannot drift apart.
 */
internal val FLOW_TURQUOISE = 0xFF3DE8DC.toInt()

/** Cells on one page of the methods grid: two rows of four. */
internal const val METHOD_PAGE_CELLS = 8

/**
 * Page two's cells (3.5.58): the dedicated method in the first cell, the other
 * seven empty. The names are product names and stay in Latin in every language,
 * exactly like the eight labels of page one (see railLabel).
 */
internal fun protonPageLabels(): List<String> =
    listOf("Proton") + List(METHOD_PAGE_CELLS - 1) { "" }

/**
 * Where each page sits inside the pager, and what stays in the viewport at rest.
 *
 * Pages are laid out side by side at physical coordinates, so the one thing that
 * guarantees "no piece of the other page remains once the switch settles" is
 * that the resting scroll equals exactly one full viewport per page. The layout
 * pass, the settle target and the swipe clamp all read this object (3.5.58)
 * instead of repeating the arithmetic; [restPeek] is the invariant the JVM test
 * proves — 0 at rest, 1 when a settle lands one pixel short.
 */
internal object MethodPageGeometry {

    /** Left edge of [page] in the pager's content coordinates. */
    fun left(page: Int, viewport: Int): Int = page * viewport

    /** Right-most scroll the pager may hold: the last page fills the viewport. */
    fun maxScroll(pageCount: Int, viewport: Int): Int = (pageCount - 1) * viewport

    /** Pixels of the OTHER pages that fall inside the viewport at [scrollX]. */
    fun restPeek(page: Int, viewport: Int, scrollX: Int, pageCount: Int): Int {
        if (viewport <= 0) return 0
        val viewLeft = scrollX
        val viewRight = scrollX + viewport
        var peek = 0
        for (other in 0 until pageCount) {
            if (other == page) continue
            val left = left(other, viewport)
            val overlap = minOf(viewRight, left + viewport) - maxOf(viewLeft, left)
            if (overlap > 0) peek += overlap
        }
        return peek
    }
}

/**
 * Two-page method pager on the home console.
 *
 * Page one is the existing eight-cell [TransportRail] grid, unchanged. Page two
 * (3.5.58) is the same eight-cell frame with the dedicated method in its first
 * cell and the rest empty — also a [TransportRail], so its cells are the same
 * size and sit at the same gaps; nothing here creates a connection. Pages sit
 * side by side at physical coordinates (index * width, see [MethodPageGeometry]),
 * so the pager does not depend on layout direction; the rail keeps its own RTL
 * mirroring inside its page. Swiping left/right or calling [showPage] moves
 * between the pages.
 */
class MethodPager(
    context: Context,
    private val pages: List<View>,
) : FrameLayout(context) {

    /** Fired after the visible page changes (swipe settle or [showPage]). */
    var onPageChanged: (Int) -> Unit = {}

    val pageCount: Int get() = pages.size

    var page: Int = 0
        private set

    private val slop = ViewConfiguration.get(context).scaledTouchSlop
    private val flingVelocity = ViewConfiguration.get(context).scaledMinimumFlingVelocity
    private var downX = 0f
    private var downY = 0f
    private var downScroll = 0
    private var dragging = false
    private var settle: ValueAnimator? = null
    private var velocity: VelocityTracker? = null
    /** Width the pages were last laid out at (3.5.58: the resize re-seat gate). */
    private var laidOutWidth = 0

    init {
        setWillNotDraw(true)
        pages.forEach {
            addView(it, FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            ))
        }
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        val w = right - left
        val h = bottom - top
        pages.forEachIndexed { index, child ->
            val pageLeft = MethodPageGeometry.left(index, w)
            child.layout(pageLeft, 0, pageLeft + w, h)
        }
        // 3.5.58: the activity handles rotation and window resizes itself
        // (configChanges), so the pager can be laid out at a new width while
        // scrollX still holds the old page offset — the viewport would then show
        // a strip of the neighbouring page's frame on one side. Re-seat the rest
        // position when the width actually moved; a plain relayout (a text change
        // somewhere on the console) must not cut a running settle.
        if (w != laidOutWidth) {
            laidOutWidth = w
            settle?.cancel()
            settle = null
            scrollTo(MethodPageGeometry.left(page, w), 0)
        }
    }

    /** Move to [index]; [animate] scrolls over 260ms instead of snapping. */
    fun showPage(index: Int, animate: Boolean) {
        if (index !in 0 until pageCount) return
        val changed = index != page
        page = index
        val target = MethodPageGeometry.left(index, width)
        settle?.cancel()
        settle = null
        if (!animate || width <= 0) {
            scrollTo(target, 0)
        } else {
            settle = ValueAnimator.ofInt(scrollX, target).apply {
                duration = 260L
                interpolator = DecelerateInterpolator()
                addUpdateListener { scrollTo(it.animatedValue as Int, 0) }
                start()
            }
        }
        if (changed) onPageChanged(index)
    }

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        if (!isEnabled || pageCount < 2) return false
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = ev.x
                downY = ev.y
                downScroll = scrollX
                dragging = false
                settle?.cancel()
                settle = null
                velocity?.recycle()
                velocity = VelocityTracker.obtain().also { it.addMovement(ev) }
            }
            MotionEvent.ACTION_MOVE -> {
                velocity?.addMovement(ev)
                val dx = ev.x - downX
                val dy = ev.y - downY
                if (!dragging && abs(dx) > slop && abs(dx) > abs(dy)) {
                    dragging = true
                    // A horizontal drag belongs to the pager, not the vertical ScrollView.
                    parent?.requestDisallowInterceptTouchEvent(true)
                    return true
                }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                dragging = false
                releaseVelocity()
            }
        }
        return dragging
    }

    override fun onTouchEvent(ev: MotionEvent): Boolean {
        if (!isEnabled || pageCount < 2) return false
        when (ev.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                downX = ev.x
                downY = ev.y
                downScroll = scrollX
                dragging = false
                settle?.cancel()
                settle = null
                velocity?.recycle()
                velocity = VelocityTracker.obtain().also { it.addMovement(ev) }
                return true
            }
            MotionEvent.ACTION_MOVE -> {
                velocity?.addMovement(ev)
                val dx = (downX - ev.x).toInt()
                scrollTo((downScroll + dx).coerceIn(0, maxScroll()), 0)
                return true
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                val vx = releaseVelocity()
                parent?.requestDisallowInterceptTouchEvent(false)
                if (ev.actionMasked == MotionEvent.ACTION_CANCEL) {
                    showPage(page, animate = true)
                    return true
                }
                val target = when {
                    abs(vx) > flingVelocity -> if (vx < 0) page + 1 else page - 1
                    else -> ((scrollX + width / 2f) / width).toInt()
                }.coerceIn(0, pageCount - 1)
                showPage(target, animate = true)
                return true
            }
        }
        return true
    }

    private fun maxScroll(): Int = MethodPageGeometry.maxScroll(pageCount, width)

    private fun releaseVelocity(): Float {
        val tracker = velocity ?: return 0f
        tracker.computeCurrentVelocity(1000)
        val vx = tracker.xVelocity
        tracker.recycle()
        velocity = null
        return vx
    }

    override fun onDetachedFromWindow() {
        settle?.cancel()
        settle = null
        velocity?.recycle()
        velocity = null
        super.onDetachedFromWindow()
    }
}

/**
 * Glowing circular arrow button for the methods pager.
 *
 * The face is a light-turquoise [LinearGradient] disc over a light-turquoise
 * [RadialGradient] halo, both drawn in code; the glyph is a tinted vector
 * [Drawable]. Pressing the button lifts both the halo and the face — no bitmap,
 * no blur layer, no extra library. It is disabled and dimmed at the ends of the
 * pager and while the console is locked.
 */
class GlowArrowButton(
    context: Context,
    iconRes: Int,
    description: String,
    onClick: () -> Unit,
) : View(context) {

    private val density = resources.displayMetrics.density
    // 3.5.58: light turquoise instead of the green the arrows used to take from
    // the palette. Halo, face gradient, rim and press lift are unchanged.
    private val glow = FLOW_TURQUOISE
    private val icon: Drawable = requireNotNull(context.getDrawable(iconRes)).mutate().apply {
        setTint(Color.WHITE)
    }
    private val haloPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rimPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.2f * density
    }
    private val iconBounds = Rect()

    init {
        contentDescription = description
        isClickable = true
        isFocusable = true
        setOnClickListener {
            if (!isEnabled) return@setOnClickListener
            performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
            onClick()
        }
    }

    override fun drawableStateChanged() {
        super.drawableStateChanged()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val box = min(width, height).toFloat()
        if (box <= 0f) return
        val cx = width / 2f
        val cy = height / 2f
        val pressed = isPressed
        val lit = if (pressed) Sculpt.lighten(glow, 0.25f) else glow
        val halo = if (pressed) HALO_PRESSED else HALO_REST
        haloPaint.shader = RadialGradient(
            cx, cy, box / 2f,
            intArrayOf(Sculpt.withAlpha(lit, halo), Sculpt.withAlpha(lit, 0f)),
            floatArrayOf(0.45f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, box / 2f, haloPaint)
        haloPaint.shader = null

        val r = box * DISC_RADIUS
        bodyPaint.shader = LinearGradient(
            cx - r, cy - r, cx + r, cy + r,
            Sculpt.lighten(glow, if (pressed) 0.62f else 0.40f),
            Sculpt.darken(glow, 0.30f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, r, bodyPaint)
        bodyPaint.shader = null
        rimPaint.color = Sculpt.withAlpha(
            Sculpt.lighten(glow, 0.55f),
            if (pressed) 0.95f else 0.65f,
        )
        canvas.drawCircle(cx, cy, r - rimPaint.strokeWidth / 2f, rimPaint)

        val iconSize = (r * 1.25f).roundToInt()
        iconBounds.set(
            (cx - iconSize / 2f).roundToInt(),
            (cy - iconSize / 2f).roundToInt(),
            (cx + iconSize / 2f).roundToInt(),
            (cy + iconSize / 2f).roundToInt(),
        )
        icon.bounds = iconBounds
        icon.alpha = if (isEnabled) 255 else 170
        icon.draw(canvas)
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        alpha = if (enabled) 1f else 0.38f
        invalidate()
    }

    companion object {
        const val HALO_REST = 0.30f
        const val HALO_PRESSED = 0.62f
        const val DISC_RADIUS = 0.34f
    }
}

/**
 * Page indicator under the methods grid: one dot per pager page, the active
 * one a glowing green pill. The count comes from the pager, never a constant.
 */
class PageDots(
    context: Context,
    private val palette: AppAppearance.Palette,
) : View(context) {

    private val density = resources.displayMetrics.density
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val dot = 6f * density
    private val activeWidth = 18f * density
    private val gap = 7f * density
    private var count = 0
    private var active = 0

    fun render(active: Int, count: Int) {
        if (this.count == count && this.active == active) return
        val countChanged = this.count != count
        this.count = count
        this.active = active
        if (countChanged) requestLayout()
        invalidate()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val wanted = if (count <= 0) 0 else
            (activeWidth + (count - 1) * (dot + gap)).roundToInt() + paddingLeft + paddingRight
        val h = if (MeasureSpec.getMode(heightMeasureSpec) == MeasureSpec.EXACTLY) {
            MeasureSpec.getSize(heightMeasureSpec)
        } else {
            (dot * 2f).roundToInt()
        }
        setMeasuredDimension(View.resolveSize(wanted, widthMeasureSpec), h)
    }

    override fun onDraw(canvas: Canvas) {
        if (count <= 0) return
        val total = activeWidth + (count - 1) * (dot + gap)
        var x = (width - total) / 2f
        val cy = height / 2f
        for (i in 0 until count) {
            if (i == active) {
                dotPaint.shader = LinearGradient(
                    x, cy, x + activeWidth, cy,
                    Sculpt.lighten(palette.connected, 0.45f),
                    palette.connected,
                    Shader.TileMode.CLAMP,
                )
                canvas.drawRoundRect(x, cy - dot / 2f, x + activeWidth, cy + dot / 2f,
                    dot / 2f, dot / 2f, dotPaint)
                dotPaint.shader = null
                x += activeWidth + gap
            } else {
                dotPaint.color = Sculpt.withAlpha(palette.faint, 0.55f)
                canvas.drawCircle(x + dot / 2f, cy, dot / 2f, dotPaint)
                x += dot + gap
            }
        }
    }
}

/**
 * Data-flow sparkles in the two empty spaces beside the page dots (3.5.58).
 *
 * Each gap runs from the arrow on its own side to the dots in the middle: small
 * light-turquoise points are born at the button and travel inward, fading in at
 * the button and out at the dots. It is points, not a line — no [Path], no wave,
 * one Paint and a handful of circles. Lit only while a session is carrying, and
 * the ticker runs only while the bar is attached AND on screen, so a
 * disconnected, hidden or backgrounded console pays nothing.
 */
class MethodFlowTrail(
    context: Context,
) : View(context) {

    private val density = resources.displayMetrics.density
    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var leftFrom = 0f
    private var leftTo = 0f
    private var rightFrom = 0f
    private var rightTo = 0f
    private var lit = false
    private var running = false

    private val ticker = object : Runnable {
        override fun run() {
            if (!running) return
            invalidate()
            postDelayed(this, TICK_MS)
        }
    }

    init {
        isClickable = false
        isFocusable = false
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    /** The two gaps in this view's coordinates: arrow edge -> dots edge. */
    fun setGaps(fromLeft: Float, toLeft: Float, fromRight: Float, toRight: Float) {
        if (leftFrom == fromLeft && leftTo == toLeft &&
            rightFrom == fromRight && rightTo == toRight) return
        leftFrom = fromLeft
        leftTo = toLeft
        rightFrom = fromRight
        rightTo = toRight
        invalidate()
    }

    fun setLit(value: Boolean) {
        if (lit == value) return
        lit = value
        syncTicker()
        invalidate()
    }

    private fun syncTicker() {
        val shouldRun = lit && isShown
        if (shouldRun == running) return
        running = shouldRun
        removeCallbacks(ticker)
        if (running) post(ticker)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        syncTicker()
    }

    override fun onDetachedFromWindow() {
        running = false
        removeCallbacks(ticker)
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        syncTicker()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        syncTicker()
    }

    override fun onDraw(canvas: Canvas) {
        if (!lit || width <= 0 || height <= 0) return
        val phase = (SystemClock.uptimeMillis() % CYCLE_MS) / CYCLE_MS.toFloat()
        drawGap(canvas, leftFrom, leftTo, phase)
        drawGap(canvas, rightFrom, rightTo, phase)
    }

    /** One side: [from] is the arrow's inner edge, [to] the nearest dot edge. */
    private fun drawGap(canvas: Canvas, from: Float, to: Float, phase: Float) {
        val span = to - from
        if (abs(span) < 1f) return
        val count = (abs(span) / (SPACING_DP * density)).roundToInt().coerceIn(3, MAX_DOTS)
        val midY = height / 2f
        for (i in 0 until count) {
            val t = (phase + i / count.toFloat()) % 1f
            val x = from + span * t
            // Fades in at the button and out at the dots: the eye reads a stream
            // running from the arrow towards the middle, never a hard start.
            val fade = sin(t * PI).toFloat()
            val jitter = ((i * 37) % 11) / 10f - 0.5f
            dotPaint.color = Sculpt.withAlpha(FLOW_TURQUOISE, 0.9f * fade)
            canvas.drawCircle(
                x, midY + jitter * height * 0.42f,
                (1.1f + (i % 3) * 0.55f) * density, dotPaint,
            )
        }
    }

    companion object {
        /** ~19 fps, the cadence the removed footer wave ran at. */
        const val TICK_MS = 53L
        const val CYCLE_MS = 1900L
        const val SPACING_DP = 24f
        const val MAX_DOTS = 12
    }
}

/**
 * The bar under the methods grid: physical left/right glowing arrows with the
 * page dots centred between them. The arrows are laid out with LEFT/RIGHT
 * gravity so they point where the next page physically is, in both layout
 * directions. [setEnabled] applies the console's connect lock; [render] dims
 * whichever arrow has nowhere left to go.
 */
class MethodPageBar(
    context: Context,
    palette: AppAppearance.Palette,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
) : FrameLayout(context) {

    private val previous = GlowArrowButton(
        context, R.drawable.ic_transfer_left,
        Strings.t("Previous methods page"), onPrevious,
    )
    private val next = GlowArrowButton(
        context, R.drawable.ic_transfer_right,
        Strings.t("Next methods page"), onNext,
    )
    private val dots = PageDots(context, palette)
    /** Added first: it paints behind both arrows and behind the dots. */
    private val trail = MethodFlowTrail(context)
    private var page = 0
    private var pages = 0
    private var barEnabled = true

    init {
        val size = (40 * resources.displayMetrics.density).roundToInt()
        addView(trail, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ))
        addView(previous, FrameLayout.LayoutParams(size, size).apply {
            gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL
        })
        addView(next, FrameLayout.LayoutParams(size, size).apply {
            gravity = Gravity.RIGHT or Gravity.CENTER_VERTICAL
        })
        addView(dots, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.MATCH_PARENT,
        ).apply { gravity = Gravity.CENTER })
    }

    /**
     * 3.5.58: the two empty spaces are measured from the children that were
     * actually laid out — never assumed from a screen width or a font scale.
     */
    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        trail.setGaps(
            previous.right.toFloat(),
            dots.left.toFloat(),
            next.left.toFloat(),
            dots.right.toFloat(),
        )
    }

    /** 3.5.58: the flow follows the session state, not the visible page. */
    fun setFlowLit(lit: Boolean) {
        trail.setLit(lit)
    }

    fun render(page: Int, pages: Int) {
        this.page = page
        this.pages = pages
        dots.render(page, pages)
        applyArrowState()
    }

    private fun applyArrowState() {
        previous.isEnabled = barEnabled && page > 0
        next.isEnabled = barEnabled && page < pages - 1
    }

    override fun setEnabled(enabled: Boolean) {
        super.setEnabled(enabled)
        barEnabled = enabled
        applyArrowState()
        dots.alpha = if (enabled) 1f else 0.5f
    }
}
