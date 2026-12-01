package com.msnguard.vpn

import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.animation.PathInterpolator
import kotlin.math.roundToInt

/**
 * Small, shared motion and surface details.
 *
 * The app ships no XML layouts, so every one of these would otherwise be
 * copy-pasted per screen. Keeping them here is what lets a single tweak reach
 * the header, the sheets, the pickers and every sub-page at once.
 */

fun Context.polishDp(value: Int): Int = (value * resources.displayMetrics.density).roundToInt()

/**
 * A springy press: the view dips slightly and springs back.
 *
 * The dip is deliberately tiny (2.5% by default). Anything larger reads as a
 * broken layout on a 6" phone, and the whole point is that the surface feels
 * physical, not that it moves.
 */
fun View.springPress(scale: Float = 0.975f, haptic: Boolean = false) {
    setOnTouchListener { view, event ->
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                view.animate().cancel()
                view.animate().scaleX(scale).scaleY(scale).setDuration(90)
                    .setInterpolator(PathInterpolator(0.2f, 0.9f, 0.2f, 1f)).start()
                if (haptic) view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> view.animate()
                .scaleX(1f).scaleY(1f).setDuration(190)
                .setInterpolator(PathInterpolator(0.2f, 0.9f, 0.2f, 1f)).start()
        }
        false
    }
}

/**
 * A hairline that fades out at both ends.
 *
 * A rule that stops dead at the screen edge reads as a hard box; fading it
 * reads as a seam in the surface, which is the language the rest of the app
 * already speaks.
 */
fun Context.fadingRule(color: Int, heightDp: Int = 2, alpha: Float = 0.55f): View = View(this).apply {
    background = GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, intArrayOf(
        Sculpt.withAlpha(color, 0f),
        Sculpt.withAlpha(color, alpha),
        Sculpt.withAlpha(color, alpha),
        Sculpt.withAlpha(color, 0f),
    ))
    minimumHeight = polishDp(heightDp)
}

/** A short vertical hairline, for separating two header controls. */
fun Context.verticalRule(color: Int, heightDp: Int = 18): View = View(this).apply {
    background = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(
        Sculpt.withAlpha(color, 0f),
        Sculpt.withAlpha(color, 0.45f),
        Sculpt.withAlpha(color, 0f),
    ))
    minimumWidth = polishDp(1)
    minimumHeight = polishDp(heightDp)
}

/** A small lit dot with a soft ring, used for live-state markers. */
fun Context.litDot(color: Int, sizeDp: Int, ring: Boolean = true): View = View(this).apply {
    val size = polishDp(sizeDp)
    background = GradientDrawable().apply {
        shape = GradientDrawable.OVAL
        setColor(color)
        if (ring) setStroke(polishDp(1), Sculpt.withAlpha(color, 0.30f))
    }
    minimumWidth = size
    minimumHeight = size
}
