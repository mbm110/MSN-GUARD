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
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import kotlin.math.abs
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * Two-page method pager on the home console.
 *
 * Page one is the existing eight-cell [TransportRail] grid, unchanged. Page two
 * is a reserved, inert slot that the next change fills with the dedicated
 * method button — nothing in this class creates a connection. Pages sit side
 * by side at physical coordinates (index * width), so the pager does not depend
 * on layout direction; the rail keeps its own RTL mirroring inside its page.
 * Swiping left/right or calling [showPage] moves between the pages.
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
            child.layout(index * w, 0, index * w + w, h)
        }
    }

    /** Move to [index]; [animate] scrolls over 260ms instead of snapping. */
    fun showPage(index: Int, animate: Boolean) {
        if (index !in 0 until pageCount) return
        val changed = index != page
        page = index
        val target = index * width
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

    private fun maxScroll(): Int = (pageCount - 1) * width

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
 * The face is a green [LinearGradient] disc over a green [RadialGradient]
 * halo, both drawn in code; the glyph is a tinted vector [Drawable]. Pressing
 * the button lifts both the halo and the face — no bitmap, no blur layer, no
 * extra library. It is disabled and dimmed at the ends of the pager and while
 * the console is locked.
 */
class GlowArrowButton(
    context: Context,
    private val palette: AppAppearance.Palette,
    iconRes: Int,
    description: String,
    onClick: () -> Unit,
) : View(context) {

    private val density = resources.displayMetrics.density
    private val glow = palette.connected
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
        context, palette, R.drawable.ic_transfer_left,
        Strings.t("Previous methods page"), onPrevious,
    )
    private val next = GlowArrowButton(
        context, palette, R.drawable.ic_transfer_right,
        Strings.t("Next methods page"), onNext,
    )
    private val dots = PageDots(context, palette)
    private var page = 0
    private var pages = 0
    private var barEnabled = true

    init {
        val size = (40 * resources.displayMetrics.density).roundToInt()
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
