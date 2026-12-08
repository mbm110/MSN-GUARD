package com.msnguard.vpn

import android.content.Context
import android.util.AttributeSet
import android.view.View
import android.view.ViewGroup

/**
 * A row-wrapping container: children keep their own measured width and flow onto
 * a new line when the current one is full.
 *
 * Built for the 29 MASQUE SNI pills, whose widths differ by a factor of four
 * (`chess.com` … `android.chat.openai.com`). A horizontal scroll would hide most
 * of the list, and a fixed grid would clip the long names or leave a column of
 * empty space next to the short ones; laying each pill out at its own width puts
 * every name on screen at once.
 *
 * Deliberately not a Flexbox: no weights, no RTL mirroring. The pills mirror
 * their own text through the normal layout direction; the RUN order stays
 * left-to-right, which is how a list of Latin domains reads inside a Persian
 * sentence anyway.
 */
class WrapLayout @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : ViewGroup(context, attrs) {

    /** Space between two children on the same line. */
    var horizontalGap: Int = 0
        set(value) {
            field = value
            requestLayout()
        }

    /** Space between two lines. */
    var verticalGap: Int = 0
        set(value) {
            field = value
            requestLayout()
        }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        val available = (width - paddingLeft - paddingRight).coerceAtLeast(0)
        val childWidth = MeasureSpec.makeMeasureSpec(available, MeasureSpec.AT_MOST)
        val childHeight = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)

        var lineWidth = 0
        var lineHeight = 0
        var stacked = 0
        for (index in 0 until childCount) {
            val child = getChildAt(index)
            if (child.visibility == View.GONE) continue
            measureChild(child, childWidth, childHeight)
            val needed = if (lineWidth == 0) child.measuredWidth else lineWidth + horizontalGap + child.measuredWidth
            if (needed > available && lineWidth > 0) {
                stacked += lineHeight + verticalGap
                lineWidth = child.measuredWidth
                lineHeight = child.measuredHeight
            } else {
                lineWidth = needed
                lineHeight = maxOf(lineHeight, child.measuredHeight)
            }
        }
        setMeasuredDimension(
            resolveSize(width, widthMeasureSpec),
            resolveSize(stacked + lineHeight + paddingTop + paddingBottom, heightMeasureSpec),
        )
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val available = (r - l - paddingLeft - paddingRight).coerceAtLeast(0)
        var x = paddingLeft
        var y = paddingTop
        var lineHeight = 0
        for (index in 0 until childCount) {
            val child = getChildAt(index)
            if (child.visibility == View.GONE) continue
            val width = child.measuredWidth
            val height = child.measuredHeight
            if (x > paddingLeft && x + width > paddingLeft + available) {
                x = paddingLeft
                y += lineHeight + verticalGap
                lineHeight = 0
            }
            child.layout(x, y, x + width, y + height)
            x += width + horizontalGap
            lineHeight = maxOf(lineHeight, height)
        }
    }
}
