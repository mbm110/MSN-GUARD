package com.msnguard.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import android.transition.ChangeBounds
import android.transition.TransitionManager
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.animation.PathInterpolator
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/**
 * An expandable settings section in the Orbit visual language.
 *
 * Wraps [OrbitSectionHeader]'s neon-tick + uppercase caption with a chevron and
 * a collapsible body, so the settings page stops being a two-screen-long
 * unstructured list. Sections are independent — any number can be open at once —
 * because collapsing one to reveal another costs a scroll you cannot undo
 * mid-tap, and a single-open accordion makes comparing two sections impossible.
 *
 * Pure programmatic Views, matching everything else in this package: the app
 * ships no layout XML, and adding it for one screen would split the styling
 * story in two. Dark-card styling, toggles and subtitles are untouched — this
 * only owns the header and the visibility of the body it is given.
 *
 * Usage, the same place a `sectionLabel(...)` used to go:
 *
 * ```
 * content.addView(expandableSection(Strings.t("PROTECTION")) { body ->
 *     body.addView(killSwitchRow)
 *     body.addView(autoReconnectRow)
 * })
 * ```
 */
class ExpandableSection(
    context: Context,
    private val palette: AppAppearance.Palette,
    title: String,
    /** Drawn expanded on first show. Protection is the section a first-time
     *  user actually needs to see; the rest stay shut until they are looked for. */
    initiallyExpanded: Boolean = false,
    /** Notified after every toggle. Used by the settings page to re-fit its
     *  entrance animation window to the new content height. */
    private val onExpansionChanged: ((expanded: Boolean) -> Unit)? = null,
    /** Optional small brand icon drawn between the neon tick and the title —
     *  the transport sections (PSIPHON, TOR, FOXY, LANTERN, SHARD) each carry
     *  their own mark so a long settings page can be scanned by shape.
     *  [iconSizeDp] overrides the caption-line-sized default for art whose
     *  vector has natural whitespace (FOXY's fox fills only ~76% of its box). */
    private val iconRes: Int? = null,
    private val iconSizeDp: Int? = null,
    private val body: (LinearLayout) -> Unit,
) : LinearLayout(context) {

    private var sectionTitle: String = title
    private val density = resources.displayMetrics.density

    private val content: LinearLayout
    private val chevron: View
    private val headerRow: SettingsSectionHeader
    private val accent: Int = settingsAccent(palette, title)
    private var expanded = initiallyExpanded

    init {
        orientation = VERTICAL

        content = LinearLayout(context).apply {
            orientation = VERTICAL
            // A GONE body measures zero, so a fast double-tap that out-runs the
            // transition cannot leave a gap where rows were about to appear.
            visibility = if (initiallyExpanded) VISIBLE else GONE
        }

        val header = SettingsSectionHeader(context, palette, title, iconRes, iconSizeDp, accent).apply {
            isClickable = true
            isFocusable = true
            // A small, springy press: the header is the section's door, and a
            // 1.5% squeeze is enough to feel it without looking like a bug.
            setOnTouchListener { view, event ->
                when (event.actionMasked) {
                    MotionEvent.ACTION_DOWN -> view.animate()
                        .scaleX(0.985f).scaleY(0.985f).setDuration(90).start()
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> view.animate()
                        .scaleX(1f).scaleY(1f).setDuration(160)
                        .setInterpolator(PathInterpolator(0.2f, 0.9f, 0.2f, 1f)).start()
                }
                false
            }
            contentDescription = "$sectionTitle ${if (expanded) "باز" else "بسته"} — برای تغییر، ضربه بزنید"
        }
        headerRow = header
        chevron = header.chevronView()
        chevron.rotation = if (initiallyExpanded) 180f else 0f
        header.setOnClickListener { toggle() }
        header.setExpanded(initiallyExpanded)

        addView(header, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addView(content, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            topMargin = dp(8)
        })

        body(content)
        header.setCount(content.childCount)
    }

    /** Flips [expanded] and animates both the body height and the chevron. */
    fun toggle() {
        // beginDelayedTransition has to capture the parent *before* the
        // visibility change, or there is no snapshot to animate from. The parent
        // is null while the section is still detached, and toggling then would
        // leave the body in a state the transition never captured — so it is
        // skipped and the body simply arrives at its final visibility.
        val parent = parent as? ViewGroup
        expanded = !expanded
        if (parent != null) {
            // ChangeBounds animates the size/position of the views only. The
            // default AutoTransition also fades every child in, and on a deep
            // body — the Tunnel Controls page carries four rows plus their own
            // sub-views — those fades stack into a visible smear that reads as
            // the phone thinking about it. Height-only is what the gesture
            // actually needs: the rows arrive because the body grew, not
            // because they individually dissolved in.
            TransitionManager.beginDelayedTransition(parent, ChangeBounds().apply {
                interpolator = PathInterpolator(0.2f, 0f, 0f, 1f)
                // 150 ms matches the chevron; the two read as one gesture
                // rather than two speeds layered on top of each other.
                duration = 150
            })
        }
        content.visibility = if (expanded) VISIBLE else GONE
        headerRow.setExpanded(expanded)
        if (expanded) staggerBody()
        chevron.animate()
            .rotation(if (expanded) 180f else 0f)
            .setDuration(150)
            .setInterpolator(PathInterpolator(0.2f, 0f, 0f, 1f))
            .start()
        contentDescription = "$sectionTitle ${if (expanded) "باز" else "بسته"} — برای تغییر، ضربه بزنید"
        onExpansionChanged?.invoke(expanded)
    }

    /**
     * Rows arrive one after another instead of all at once.
     *
     * Each row animates to its OWN target opacity: a disabled row is drawn at
     * [DISABLED_ROW_ALPHA], and animating everything to 1f would re-light rows
     * that are deliberately greyed.
     */
    private fun staggerBody() {
        for (i in 0 until content.childCount) {
            val child = content.getChildAt(i)
            val target = if (child.isEnabled) 1f else DISABLED_ROW_ALPHA
            child.alpha = 0f
            child.translationY = dp(8).toFloat()
            child.animate()
                .alpha(target)
                .translationY(0f)
                .setDuration(240)
                .setStartDelay(30L + i * 24L)
                .setInterpolator(PathInterpolator(0.2f, 0.9f, 0.2f, 1f))
                .start()
        }
    }

    /** Force a state without animating — used when restoring a saved state. */
    fun setExpanded(value: Boolean, animate: Boolean = true) {
        if (expanded == value) return
        if (animate) toggle() else {
            expanded = value
            content.visibility = if (value) VISIBLE else GONE
            chevron.rotation = if (value) 180f else 0f
            headerRow.setExpanded(value)
        }
    }

    fun isExpanded(): Boolean = expanded

    /**
     * Hand the caller the body so it can add rows to it after construction.
     *
     * Rows are added in [body] for the common case, but the Psiphon section's
     * availability depends on live state that is resolved after the page is
     * built, so it needs a handle.
     */
    fun body(block: LinearLayout.() -> Unit) {
        content.block()
        headerRow.setCount(content.childCount)
    }

    private fun dp(value: Int): Int = (value * density).roundToInt()

    /**
     * The clickable header: neon tick, uppercase caption, trailing chevron.
     *
     * Layout mirrors [OrbitSectionHeader] exactly. The caption gets weight 1 so
     * the chevron is pinned to the far right without a second container — one
     * weight-less LinearLayout cheaper in the view tree.
     */
    private inner class HeaderRow(
        context: Context,
        palette: AppAppearance.Palette,
        text: String,
        iconRes: Int? = null,
        iconSizeDp: Int? = null,
    ) : LinearLayout(context) {

        private val chevron: ChevronView = ChevronView(context, palette.primary)

        init {
            orientation = HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            // Left/right inset equal to the rows' horizontal padding so the tick
            // and the rows' own left edge line up; vertical padding is smaller
            // because a header is a divider, not a full tappable surface.
            setPadding(dp(16), dp(13), dp(14), dp(13))

            addView(TickView(context, palette.primary), LayoutParams(dp(3), dp(13)).apply {
                // RTL ROW RULE (3.4.25): the gap after the tick is start-side —
                // physical rightMargin does not flip in RTL.
                marginEnd = dp(9)
            })
            // The optional brand mark: sized to sit IN the caption's line —
            // 15dp against the English 11.5sp caption, 17dp against fa/zh's
            // taller 15.5sp line box, so the header's height never changes.
            if (iconRes != null) {
                val english = AppLanguage.current() == "en"
                // An explicit override beats the caption-line sizing: FOXY's fox
                // art fills only ~76% of its vector box, so at the default 15/17dp
                // it read visibly smaller than PSIPHON's full-bleed mark (user
                // report). 22dp restores the same VISUAL weight without touching
                // the other sections.
                val size = iconSizeDp?.let { dp(it) }
                    ?: (if (english) dp(15) else dp(17))
                addView(android.widget.ImageView(context).apply {
                    setImageResource(iconRes)
                    // VectorDrawable scaling is crisp; no software layer needed.
                    importantForAccessibility = android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO
                }, LayoutParams(size, size).apply { marginEnd = dp(7) })
            }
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
                    Typefaces.semiBold(context)
                }
                if (!english) setLineSpacing(0f, Typefaces.lineHeightMult())
                isSingleLine = true
            }, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(chevron, LayoutParams(dp(18), dp(18)).apply { marginStart = dp(8) })
        }

        fun chevronView(): ChevronView = chevron

        private fun dp(value: Int): Int = (value * density).roundToInt()
    }

    /**
     * The cyan chevron that rotates as the section opens and closes.
     *
     * Rotation is applied to the View, not redrawn in onDraw: rotating the drawn
     * path instead would force a redraw per frame, and the view clips to its own
     * bounds, so a 180° rotation of a symmetric chevron lands on the same pixels.
     */
    private inner class ChevronView(context: Context, private val color: Int) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
        }
        private val density = resources.displayMetrics.density

        init {
            // The glow is a shadow layer, and shadow layers need software.
            setLayerType(View.LAYER_TYPE_SOFTWARE, null)
        }

        override fun onDraw(canvas: Canvas) {
            paint.color = color
            paint.strokeWidth = 1.9f * density
            // No shadow glow: the chevron is an affordance, not a lamp.
            val cx = width / 2f
            val cy = height / 2f
            val arm = 3.6f * density
            canvas.drawLine(cx - arm, cy + arm, cx, cy - arm, paint)
            canvas.drawLine(cx, cy - arm, cx + arm, cy + arm, paint)
        }
    }

    /**
     * A rounded 3dp bar with a soft glow. Drawn rather than a drawable so the
     * glow radius scales with density. Identical to OrbitSectionHeader's own
     * tick, kept duplicated rather than shared so the two can diverge if a
     * section header ever needs a different accent.
     */
    private inner class TickView(context: Context, private val color: Int) : View(context) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
        private val density = resources.displayMetrics.density

        init {
            setLayerType(View.LAYER_TYPE_SOFTWARE, null)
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
