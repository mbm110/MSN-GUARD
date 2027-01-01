package com.msnguard.vpn

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.drawable.Drawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.View.TEXT_ALIGNMENT_VIEW_START
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.min
import kotlin.math.roundToInt

/**
 * The surface every redesigned settings card is painted on.
 *
 * A flat colour with a hairline border reads as a wireframe; the old sculpted
 * glass read as glossy plastic. This sits between the two: a very shallow
 * vertical gradient (two neighbouring tones of the same surface), one hairline,
 * a soft top highlight that fakes a lit edge, and an optional halo ring in the
 * section's accent colour. Everything is drawn with plain Paint objects, so it
 * stays on the hardware layer — no shadow layers, no software fallback.
 */
class SettingsPanelDrawable(
    private val density: Float,
    private val fillTop: Int,
    private val fillBottom: Int,
    private val stroke: Int,
    private val radiusDp: Float,
    private val strokeDp: Float = 1f,
    private val highlight: Float = 0.05f,
    private val halo: Int? = null,
) : Drawable() {

    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val highlightPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rect = RectF()
    private val clip = Path()

    override fun draw(canvas: Canvas) {
        val b = bounds
        if (b.width() <= 0 || b.height() <= 0) return
        val sw = strokeDp * density
        val radius = radiusDp * density
        rect.set(b.left + sw / 2f, b.top + sw / 2f, b.right - sw / 2f, b.bottom - sw / 2f)

        fillPaint.shader = LinearGradient(
            0f, rect.top, 0f, rect.bottom,
            fillTop, fillBottom, Shader.TileMode.CLAMP,
        )
        canvas.drawRoundRect(rect, radius, radius, fillPaint)
        fillPaint.shader = null

        if (highlight > 0f) {
            clip.reset()
            clip.addRoundRect(rect, radius, radius, Path.Direction.CW)
            canvas.save()
            canvas.clipPath(clip)
            val band = rect.top + rect.height() * 0.52f
            highlightPaint.shader = LinearGradient(
                0f, rect.top, 0f, band,
                Sculpt.withAlpha(Color.WHITE, highlight), Color.TRANSPARENT,
                Shader.TileMode.CLAMP,
            )
            canvas.drawRect(rect.left, rect.top, rect.right, band, highlightPaint)
            canvas.restore()
            highlightPaint.shader = null
        }

        halo?.let {
            strokePaint.color = Sculpt.withAlpha(it, 0.16f)
            strokePaint.strokeWidth = 3.4f * density
            canvas.drawRoundRect(rect, radius, radius, strokePaint)
        }

        strokePaint.color = stroke
        strokePaint.strokeWidth = sw
        canvas.drawRoundRect(rect, radius, radius, strokePaint)
    }

    override fun setAlpha(alpha: Int) {
        fillPaint.alpha = alpha
        strokePaint.alpha = alpha
        highlightPaint.alpha = alpha
        invalidateSelf()
    }

    override fun setColorFilter(colorFilter: ColorFilter?) {
        fillPaint.colorFilter = colorFilter
        strokePaint.colorFilter = colorFilter
        highlightPaint.colorFilter = colorFilter
        invalidateSelf()
    }

    @Deprecated("Deprecated in Java")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}

/**
 * The accent colour a settings section carries.
 *
 * The transport sections already had their own brand marks; this extends the
 * same idea to every section so the page can be scanned by colour the way the
 * home screen's transport rail can. Titles are matched on their English keys,
 * which are stable across languages.
 */
fun settingsAccent(palette: AppAppearance.Palette, title: String): Int {
    val key = title.lowercase()
    // Every accent here belongs to the launcher mark's mint/teal family. The
    // old map reached for amber, violet, orange and pink, which turned the
    // settings page into a colour wheel that fought the forest canvas.
    return when {
        key.contains("protect") -> palette.mint
        key.contains("rout") -> palette.neonBlue
        key.contains("connect") -> palette.violet
        key.contains("psiphon") -> palette.neonViolet
        key.contains("tor") -> palette.neonBlue
        key.contains("foxy") -> palette.violet
        key.contains("lantern") -> palette.mint
        key.contains("shard") -> palette.neonBlue
        key.contains("appear") -> palette.violet
        key.contains("backup") -> palette.neonViolet
        key.contains("about") -> palette.primary
        key.contains("shap") -> palette.violet
        else -> palette.primary
    }
}

/**
 * A small abstract "node" mark for sections that ship no brand icon.
 *
 * A ring with a lit centre and two satellites: it reads as a network hop, which
 * is what every section on this page configures, and it costs one View instead
 * of a vector asset per section.
 */
class SectionGlyphView(context: Context, private val color: Int) : View(context) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val density = resources.displayMetrics.density

    override fun onDraw(canvas: Canvas) {
        val cx = width / 2f
        val cy = height / 2f
        val radius = min(width, height) * 0.29f

        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1.5f * density
        paint.color = color
        canvas.drawCircle(cx, cy, radius, paint)

        paint.style = Paint.Style.FILL
        canvas.drawCircle(cx, cy, 1.9f * density, paint)

        val orbit = radius + 2.4f * density
        paint.color = Sculpt.withAlpha(color, 0.72f)
        canvas.drawCircle(cx + orbit * 0.70f, cy - orbit * 0.70f, 1.15f * density, paint)
        canvas.drawCircle(cx - orbit * 0.70f, cy + orbit * 0.70f, 1.15f * density, paint)
    }
}

/**
 * A power glyph for toggle rows: a broken ring with a stem, the universal
 * "on/off" mark. Drawn so the toggle's leading badge can carry the state as
 * well as the track does.
 */
class PowerGlyphView(context: Context, private var color: Int) : View(context) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val density = resources.displayMetrics.density

    fun setColor(next: Int) {
        if (next == color) return
        color = next
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val cx = width / 2f
        val cy = height / 2f
        val radius = min(width, height) * 0.27f
        paint.color = color
        paint.strokeWidth = 1.7f * density
        canvas.drawArc(
            cx - radius, cy - radius, cx + radius, cy + radius,
            300f, 300f, false, paint,
        )
        canvas.drawLine(cx, cy - radius - 1.5f * density, cx, cy - 0.5f * density, paint)
    }
}

/**
 * The redesigned settings section header.
 *
 * A section used to be a bare caption with a tick. This is a card: an accent
 * rail, a tinted glyph badge, the title, a live "N settings" line and a
 * circular chevron chip. The accent comes from [settingsAccent], so each
 * section carries its own colour and the page can be scanned by hue.
 */
class SettingsSectionHeader(
    context: Context,
    private val palette: AppAppearance.Palette,
    private val title: String,
    private val iconRes: Int?,
    private val iconSizeDp: Int?,
    private val accent: Int,
) : LinearLayout(context) {

    private val density = resources.displayMetrics.density
    private val chevron = ChevronMark(context, palette.muted)
    private val subtitleView: TextView
    private var expanded = false

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(dp(12), dp(10), dp(10), dp(10))
        minimumHeight = dp(60)

        addView(View(context).apply {
            background = SettingsPanelDrawable(
                density,
                Sculpt.lighten(accent, 0.18f),
                accent,
                Sculpt.withAlpha(accent, 0.55f),
                999f,
                1f,
                0.30f,
                accent,
            )
        }, LayoutParams(dp(4), dp(30)).apply { marginEnd = dp(10) })

        val badge = FrameLayout(context).apply {
            background = SettingsPanelDrawable(
                density,
                Sculpt.withAlpha(accent, 0.20f),
                Sculpt.withAlpha(accent, 0.06f),
                Sculpt.withAlpha(accent, 0.35f),
                11f,
                1f,
                0.12f,
            )
            if (iconRes != null) {
                addView(ImageView(context).apply {
                    setImageResource(iconRes)
                    setColorFilter(accent)
                    setPadding(dp(7), dp(7), dp(7), dp(7))
                    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                }, FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ))
            } else {
                addView(SectionGlyphView(context, accent), FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ))
            }
        }
        addView(badge, LayoutParams(dp(36), dp(36)).apply { marginEnd = dp(11) })

        subtitleView = TextView(context).apply {
            textSize = 10.5f
            setTextColor(Sculpt.withAlpha(accent, 0.90f))
            typeface = Typefaces.medium(context)
            letterSpacing = if (AppLanguage.current() == "en") 0.04f else 0f
            gravity = Gravity.START
            textAlignment = TEXT_ALIGNMENT_VIEW_START
            isSingleLine = true
            visibility = GONE
        }
        val texts = LinearLayout(context).apply {
            orientation = VERTICAL
            addView(TextView(context).apply {
                text = title
                textSize = 15.5f
                setTextColor(palette.ink)
                typeface = Typefaces.semiBold(context)
                if (AppLanguage.current() != "en") setLineSpacing(0f, Typefaces.lineHeightMult())
                gravity = Gravity.START
                textAlignment = TEXT_ALIGNMENT_VIEW_START
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
            })
            addView(subtitleView, LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(1) })
        }
        addView(texts, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        val chip = FrameLayout(context).apply {
            background = SettingsPanelDrawable(
                density,
                Sculpt.withAlpha(accent, 0.16f),
                Sculpt.withAlpha(accent, 0.07f),
                Sculpt.withAlpha(accent, 0.30f),
                999f,
                1f,
                0.08f,
            )
            addView(chevron, FrameLayout.LayoutParams(dp(15), dp(15), Gravity.CENTER))
        }
        addView(chip, LayoutParams(dp(28), dp(28)).apply { marginStart = dp(8) })

        renderSurface()
    }

    fun chevronView(): View = chevron

    fun setExpanded(value: Boolean) {
        expanded = value
        chevron.rotation = if (value) 180f else 0f
        renderSurface()
    }

    /** Shows how many rows the section holds, translated through Strings. */
    fun setCount(count: Int) {
        if (count <= 0) {
            subtitleView.visibility = View.GONE
            return
        }
        // "1 settings" read as a typo in a card header. One row says "setting".
        subtitleView.text = Strings.tf(if (count == 1) "%s setting" else "%s settings", count)
        subtitleView.visibility = View.VISIBLE
    }

    private fun renderSurface() {
        background = SettingsPanelDrawable(
            density,
            Sculpt.blend(palette.surface, accent, if (expanded) 0.10f else 0.05f),
            Sculpt.blend(palette.surface, palette.canvas, if (expanded) 0.10f else 0.02f),
            Sculpt.withAlpha(accent, if (expanded) 0.55f else 0.22f),
            18f,
            1f,
            0.06f,
            if (expanded) accent else null,
        )
    }

    private fun dp(value: Int): Int = (value * density).roundToInt()
}

/** A chevron drawn with two strokes; rotates 180 degrees when expanded. */
private class ChevronMark(context: Context, private val color: Int) : View(context) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val density = resources.displayMetrics.density

    override fun onDraw(canvas: Canvas) {
        paint.color = color
        paint.strokeWidth = 1.7f * density
        val cx = width / 2f
        val cy = height / 2f
        val arm = 3.1f * density
        canvas.drawLine(cx - arm, cy + arm * 0.7f, cx, cy - arm * 0.7f, paint)
        canvas.drawLine(cx, cy - arm * 0.7f, cx + arm, cy + arm * 0.7f, paint)
    }
}
