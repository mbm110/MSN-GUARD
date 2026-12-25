package com.msnguard.vpn

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.provider.Settings
import android.text.TextPaint
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.Choreographer
import android.view.animation.OvershootInterpolator
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * The home screen's instruments, all drawn in code:
 *
 *  - [WorldMapData]: the world parsed once at app init, so the map is on
 *    screen the moment the console opens.
 *  - [WorldMapView]: a full-screen layer of real cartography. The user's
 *    country is lit brighter than its neighbours, distant countries sink to
 *    near-black, and the camera pans between countries as the exit IP moves.
 *  - [CircuitConnectView]: the connect disc. State is communicated ONLY by
 *    colour and motion - gray at rest, amber while negotiating with circuit
 *    traces lighting segment by segment, circuit-green with a lock-in flash
 *    and a heartbeat while up, red with a flicker and a dissolving ring when
 *    it fails. No text, no logo swaps inside the disc.
 *  - [LockIconView]: the padlock above the status text. Open shackle, soft
 *    pink glow while exposed; closed, green glow while protected.
 */

/** ISO-3166 alpha-2 to alpha-3, one bridge per lookup the app can hit. */
object IsoCountries {

    private val TABLE: Map<String, String> = buildMap {
        val pairs = ("AD:AND AE:ARE AF:AFG AG:ATG AI:AIA AL:ALB AM:ARM AO:AGO AQ:ATA " +
            "AR:ARG AS:ASM AT:AUT AU:AUS AW:ABW AX:ALA AZ:AZB BA:BIH BB:BRB BD:BGD " +
            "BE:BEL BF:BFA BG:BGR BH:BHR BI:BDI BJ:BEN BL:BLM BM:BMU BN:BRN BO:BOL " +
            "BR:BRA BS:BHS BT:BTN BV:BVT BW:BWA BY:BLR BZ:BLZ CA:CAN CC:CCK CD:COD " +
            "CF:CAF CG:COG CH:CHE CI:CIV CK:COK CL:CHL CM:CMR CN:CHN CO:COL CR:CRI " +
            "CU:CUB CV:CPV CW:CUW CX:CXR CY:CYP CZ:CZE DE:DEU DJ:DJI DK:DNK DM:DMA " +
            "DO:DOM DZ:DZA EC:ECU EE:EST EG:EGY EH:ESH ER:ERI ES:ESP ET:ETH FI:FIN " +
            "FJ:FJI FK:FLK FM:FSM FO:FRO FR:FRA GA:GAB GB:GBR GD:GRD GE:GEO GF:GUF " +
            "GG:GGY GH:GHA GI:GIB GL:GRL GM:GMB GN:GIN GP:GLP GQ:GNQ GR:GRC GS:SGS " +
            "GT:GTM GU:GUM GW:GNB GY:GUY HK:HKG HM:HMD HN:HND HR:HRV HT:HTI HU:HUN " +
            "ID:IDN IE:IRL IL:ISR IM:IMN IN:IND IO:IOT IQ:IRQ IR:IRN IS:ISL IT:ITA " +
            "JE:JEY JM:JAM JO:JOR JP:JPN KE:KEN KG:KGZ KH:KHM KI:KIR KM:COM KN:KNA " +
            "KP:PRK KR:KOR KW:KWT KY:CYM KZ:KAZ LA:LAO LB:LBN LC:LCA LI:LIE LK:LKA " +
            "LR:LBR LS:LSO LT:LTU LU:LUX LV:LVA LY:LBY MA:MAR MC:MCO MD:MDA ME:MNE " +
            "MF:MAF MG:MDG MH:MHL MK:MKD ML:MLI MM:MMR MN:MNG MO:MAC MQ:MTQ MR:MRT " +
            "MS:MSR MT:MLT MU:MUS MV:MDV MW:MWI MX:MEX MY:MYS MZ:MOZ NA:NAM NC:NCL " +
            "NE:NER NF:NFK NG:NGA NI:NIC NL:NLD NO:NOR NP:NPL NR:NRU NU:NIU NZ:NZL " +
            "OM:OMN PA:PAN PE:PER PF:PYF PG:PNG PH:PHL PK:PAK PL:POL PM:SPN PN:PCN " +
            "PR:PRI PS:PSE PT:PRT PW:PLW PY:PRY QA:QAT RE:REU RO:ROU RS:SRB RU:RUS " +
            "RW:RWA SA:SAU SB:SLB SC:SYC SD:SDN SE:SWE SG:SGP SH:SHN SI:SVN SJ:SJM " +
            "SK:SVK SL:SLE SM:SMR SN:SEN SO:SOM SR:SUR SS:SSD ST:STP SV:SLV SX:SXM " +
            "SY:SYR SZ:SWZ TC:TCA TD:TCD TF:ATF TG:TGO TH:THA TJ:TJK TK:TKL TL:TLS " +
            "TM:TKM TN:TUN TO:TON TR:TUR TT:TTO TV:TUV TW:TWN TZ:TZA UA:UKR UG:UGA " +
            "UM:UMI US:USA UY:URY UZ:UZB VA:VAT VC:VCT VE:VEN VG:VGB VI:VIR VN:VNM " +
            "VU:VUT WF:WLF WS:WSM XK:KOS YE:YEM YT:MYT ZA:ZAF ZM:ZMB ZW:ZWE").split(" ")
        for (pair in pairs) {
            val parts = pair.split(":")
            if (parts.size == 2) put(parts[0], parts[1])
        }
    }

    fun iso3(iso2: String?): String? {
        val code = iso2?.trim()?.uppercase() ?: return null
        return TABLE[code]
    }

    /** English display name ("IR" -> "Iran"), null for unknown codes. */
    fun displayName(iso2: String?): String? {
        val code = iso2?.trim()?.uppercase() ?: return null
        if (code.length != 2 || !code.all { it in 'A'..'Z' }) return null
        return runCatching {
            java.util.Locale("en", code).getDisplayCountry(java.util.Locale.ENGLISH)
                .takeIf { it.isNotBlank() && it != code }
        }.getOrNull()
    }
}

/** One country's normalized outline (lon/lat folded into a 1x1 box). */
class WorldCountry(
    val iso3: String,
    val path: Path,
    val bounds: RectF,
    val cx: Float,
    val cy: Float,
) {
    /** 0 = focused, 1 = adjacent, 2 = distant. Recomputed on focus change. */
    var tier: Int = 2
}

/** Parses and holds the world; started during onCreate so the map is ready. */
object WorldMapData {
    @Volatile
    var countries: List<WorldCountry> = emptyList()
        private set

    @Volatile
    private var started = false

    private val hooks = mutableListOf<() -> Unit>()

    /** Called from [MainActivity].onCreate - parse runs on a worker thread. */
    fun start(context: Context) {
        synchronized(this) {
            if (started) return
            started = true
        }
        Thread {
            val parsed = parse(context)
            // Everything downstream (camera setup, animators) belongs on the
            // main thread - ValueAnimator.start() from a worker thread is a
            // hard crash ("Animators may only be run on Looper threads").
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                synchronized(hooks) {
                    countries = parsed
                    hooks.forEach { it() }
                    hooks.clear()
                }
            }
        }.start()
    }

    /** Runs [hook] immediately if ready, otherwise right after the parse. */
    fun onReady(hook: () -> Unit) {
        val ready = synchronized(this) {
            val ok = countries.isNotEmpty()
            if (!ok) hooks.add(hook)
            ok
        }
        if (ready) hook()
    }

    private fun parse(context: Context): List<WorldCountry> {
        return try {
            val raw = context.assets.open("world-countries.json").bufferedReader().use { it.readText() }
            val root = org.json.JSONObject(raw)
            val features = root.getJSONArray("features")
            val out = ArrayList<WorldCountry>(features.length())
            for (f in 0 until features.length()) {
                val feature = features.getJSONObject(f)
                val iso3 = feature.optString("id", "").uppercase()
                if (iso3.isBlank()) continue
                val geometry = feature.getJSONObject("geometry")
                val path = Path()
                val polys = when (geometry.optString("type")) {
                    "Polygon" -> arrayOf(geometry.getJSONArray("coordinates"))
                    "MultiPolygon" -> {
                        val arr = geometry.getJSONArray("coordinates")
                        Array(arr.length()) { arr.getJSONArray(it) }
                    }
                    else -> null
                } ?: continue
                var any = false
                var lastPoint: FloatArray? = null
                for (poly in polys) {
                    for (r in 0 until poly.length()) {
                        val ring = poly.getJSONArray(r)
                        for (p in 0 until ring.length()) {
                            val point = ring.getJSONArray(p)
                            val lon = point.getDouble(0)
                            val lat = point.getDouble(1)
                            val x = ((lon + 180.0) / 360.0).toFloat()
                            // Latitude folds into HALF the world's span:
                            // the planet is 2:1, and mapping 1 deg of
                            // latitude onto the same unit as 1 deg of
                            // longitude stretched every country tall -
                            // Iran drew as a vertical slab instead of
                            // the wide rectangle it really is.
                            val y = ((90.0 - lat) / 360.0).toFloat()
                            // Antimeridian guard: a ring crossing +/-180deg
                            // (Russia, Fiji) would draw a straight line across
                            // the whole map. A jump wider than half the world
                            // starts a fresh sub-path instead.
                            val last = lastPoint
                            if (!any || last == null || abs(x - last[0]) > 0.5f) {
                                path.moveTo(x, y); any = true
                            } else {
                                path.lineTo(x, y)
                            }
                            lastPoint = floatArrayOf(x, y)
                        }
                        lastPoint = null
                        path.close()
                    }
                }
                path.fillType = Path.FillType.EVEN_ODD
                val rect = RectF()
                path.computeBounds(rect, true)
                if (!any || rect.width() <= 0f || rect.height() <= 0f) continue
                out.add(WorldCountry(iso3, path, rect, rect.centerX(), rect.centerY()))
            }
            out
        } catch (t: Throwable) {
            android.util.Log.e("WorldMapView", "parse failed", t)
            emptyList()
        }
    }
}

/**
 * Full-screen real cartography.
 *
 * Paths stay in normalized space; the camera (scale + translation) lives in a
 * Matrix applied at draw time, so panning between countries is a cheap
 * per-frame canvas transform, never a per-country path rebuild. The camera
 * glides between countries over 600ms with an ease-in-out curve.
 *
 * Fill tiers: the focused country is clearly the brightest thing on the map,
 * its neighbours sit one step down, everything else sinks near-black.
 */
class WorldMapView(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    private val landFill = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val landStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeJoin = Paint.Join.ROUND
    }
    private val pulse = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val dot = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
    private val ring = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val oceanPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val vignettePaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var oceanShader: Shader? = null
    private var vignetteShader: Shader? = null

    private var focus: WorldCountry? = null
    private var connected = false
    private var pulseFraction = 0f
    private var animator: ValueAnimator? = null

    // The camera: px per normalized unit + offset. Pan animations move these.
    private var camScale = 1f
    private var camX = 0f
    private var camY = 0f
    private var panAnimator: ValueAnimator? = null

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        buildBackdropShaders(width, height)
        invalidate()
    }

    /**
     * Ocean and vignette shaders, rebuilt on size or palette change.
     *
     * The ocean used to be a flat `drawColor(0xFF0A0C10)`, which read as a dead
     * black rectangle before the countries arrived. A shallow-to-deep gradient
     * keeps the map feeling like a surface even while it is empty, and the
     * vignette pulls the eye toward the lit country instead of the screen edges.
     */
    private fun buildBackdropShaders(w: Int, h: Int) {
        if (w <= 0 || h <= 0) return
        oceanShader = LinearGradient(
            0f, 0f, 0f, h.toFloat(),
            intArrayOf(
                Sculpt.blend(palette.canvas, 0xFF1B2431.toInt(), 0.62f),
                Sculpt.blend(palette.canvas, 0xFF0A0C10.toInt(), 0.88f),
                Sculpt.darken(palette.canvas, 0.30f),
            ),
            floatArrayOf(0f, 0.58f, 1f),
            Shader.TileMode.CLAMP,
        )
        vignetteShader = RadialGradient(
            w / 2f, h * 0.42f, max(w, h) * 0.78f,
            intArrayOf(
                Sculpt.withAlpha(Color.BLACK, 0f),
                Sculpt.withAlpha(Color.BLACK, 0f),
                Sculpt.withAlpha(Color.BLACK, 0.42f),
            ),
            floatArrayOf(0f, 0.62f, 1f),
            Shader.TileMode.CLAMP,
        )
    }

    /**
     * Points the camera at a country (alpha-2, may be null for the whole
     * world) and sets the protection tint. The camera GLIDES to the new
     * country over 600ms.
     */
    fun setStatus(countryIso2: String?, tunnelled: Boolean) {
        connected = tunnelled
        // A null country means "measuring / unknown". That must NOT clear the
        // focus - the measuring renders arrive between every real lookup and
        // would flicker the map to the world view on each one. The camera
        // holds the last known country until a new one is named.
        if (countryIso2 != null) {
            val fromScale = camScale
            val fromX = camX
            val fromY = camY
            pendingIso2 = countryIso2
            val iso3 = IsoCountries.iso3(countryIso2)
            focus = WorldMapData.countries.firstOrNull { it.iso3 == iso3 }
            assignTiers()
            val target = targetCamera()
            animateCamera(fromScale, fromX, fromY, target[0], target[1], target[2])
        }
        invalidate()
    }

    /** Tier fill: focused bright, adjacent muted, distant near-black. */
    private fun assignTiers() {
        val target = focus ?: run {
            WorldMapData.countries.forEach { it.tier = 1 }
            return
        }
        WorldMapData.countries.forEach { c ->
            c.tier = if (c === target) {
                0
            } else {
                val dist = Math.sqrt(
                    ((c.cx - target.cx) * (c.cx - target.cx) +
                        (c.cy - target.cy) * (c.cy - target.cy)).toDouble(),
                ).toFloat()
                // Neighbours sit within one country-span of the focus.
                val span = max(target.bounds.width(), 0.06f)
                if (dist < span * 1.35f) 1 else 2
            }
        }
    }

    /** Camera for the current focus: country fills ~62% of the map width. */
    private fun targetCamera(): FloatArray {
        val w = width.toFloat()
        val h = height.toFloat()
        val target = focus
        if (w <= 0f || h <= 0f) return floatArrayOf(camScale, camX, camY)
        if (target == null) {
            val s = min(w, h * 2.0f)
            return floatArrayOf(s, (w - s) / 2f, (h - s * 0.5f) / 2f)
        }
        val bw = max(target.bounds.width(), 0.02f)
        val bh = max(target.bounds.height(), 0.02f)
        // ~42% of the map width: the country reads clearly but keeps its
        // neighbours in frame - the reference look, not a full-bleed zoom.
        val s = (min(w * 0.34f / bw, h * 0.34f / bh)).coerceIn(2f, 9_000f)
        return floatArrayOf(s, w / 2f - target.cx * s, h * 0.38f - target.cy * s)
    }

    /** 600ms ease-in-out glide from the current camera to [toS]/[toX]/[toY]. */
    private fun animateCamera(fromS: Float, fromX: Float, fromY: Float, toS: Float, toX: Float, toY: Float) {
        panAnimator?.cancel()
        if (isReducedMotion() || fromS == toS && fromX == toX && fromY == toY) {
            camScale = toS; camX = toX; camY = toY
            invalidate()
            return
        }
        panAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 600
            interpolator = android.view.animation.PathInterpolator(0.4f, 0f, 0.2f, 1f)
            addUpdateListener {
                val t = it.animatedValue as Float
                camScale = fromS + (toS - fromS) * t
                camX = fromX + (toX - fromX) * t
                camY = fromY + (toY - fromY) * t
                invalidate()
            }
            start()
        }
    }

    private fun isReducedMotion(): Boolean =
        Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE, 1f,
        ) == 0f

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        buildBackdropShaders(w, h)
        if (focus == null) {
            val target = targetCamera()
            camScale = target[0]; camX = target[1]; camY = target[2]
        }
        if (focus != null && animator == null) startLoop()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        WorldMapData.onReady {
            assignTiers()
            if (focus == null) {
                val iso3 = IsoCountries.iso3(pendingIso2)
                focus = WorldMapData.countries.firstOrNull { it.iso3 == iso3 }
                assignTiers()
            }
            val target = targetCamera()
            camScale = target[0]; camX = target[1]; camY = target[2]
            if (focus != null) startLoop()
            invalidate()
        }
        if (focus != null) startLoop()
    }

    override fun onDetachedFromWindow() {
        animator?.cancel()
        animator = null
        panAnimator?.cancel()
        panAnimator = null
        super.onDetachedFromWindow()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        // Screen off/on and task switches pause the frame clock; on the way
        // back the map must redraw and breathe again without waiting for a
        // data event. The field report: black map until the app was left and
        // re-entered.
        if (visibility == View.VISIBLE) {
            if (focus != null) startLoop()
            invalidate()
        }
    }

    /** The country the next lookup should focus, kept through early calls. */
    var pendingIso2: String? = null

    private fun startLoop() {
        if (animator != null || isReducedMotion()) return
        animator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 4_000
            repeatCount = ValueAnimator.INFINITE
            interpolator = null
            addUpdateListener {
                pulseFraction = it.animatedFraction
                invalidate()
            }
            start()
        }
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val d = resources.displayMetrics.density
        val countries = WorldMapData.countries
        if (countries.isEmpty()) return

        // Ocean: a shallow-to-deep slate gradient. The map is deliberately NOT
        // green - grays and blacks here, colour only in the state accents.
        val ocean = oceanShader
        if (ocean != null) {
            oceanPaint.shader = ocean
            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), oceanPaint)
            oceanPaint.shader = null
        } else {
            canvas.drawColor(0xFF0A0C10.toInt())
        }

        canvas.save()
        canvas.translate(camX, camY)
        canvas.scale(camScale, camScale)
        // Graticule: a faint lat/long mesh that gives the empty ocean scale and
        // makes the camera glide legible. Drawn in the same transformed space
        // as the land, so it zooms with it instead of sliding under it.
        gridPaint.strokeWidth = (0.7f * d) / camScale
        gridPaint.color = Sculpt.withAlpha(palette.ink, 0.055f)
        for (i in 1..23) {
            val x = i / 24f
            canvas.drawLine(x, 0f, x, 0.5f, gridPaint)
        }
        for (j in 1..11) {
            val y = j / 24f
            canvas.drawLine(0f, y, 1f, y, gridPaint)
        }
        landStroke.strokeWidth = (1.2f * d) / camScale
        val focusPath = focus
        for (c in countries) {
            // Tier fills in cool grays; the focused country is a lighter
            // slate that reads instantly against the near-black rest.
            landFill.color = when (c.tier) {
                0 -> 0xFF3C4354.toInt()
                1 -> 0xFF1B1F27.toInt()
                else -> 0xFF12141A.toInt()
            }
            canvas.drawPath(c.path, landFill)
            landStroke.color = Sculpt.withAlpha(
                if (c.tier == 0) palette.primary else 0xFF2A2F3A.toInt(),
                if (c.tier == 0) 0.9f else 0.9f,
            )
            canvas.drawPath(c.path, landStroke)
        }
        canvas.restore()

        // Vignette: darkens the edges so the lit country and the console above
        // it own the eye. Painted last, in view space.
        val vignette = vignetteShader
        if (vignette != null) {
            vignettePaint.shader = vignette
            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), vignettePaint)
            vignettePaint.shader = null
        }

        val target = focusPath ?: return
        val cx = target.cx * camScale + camX
        val cy = target.cy * camScale + camY
        val accent = if (connected) palette.connected else palette.danger
        // Slow protective breathing: one 4s cycle, two offset rings.
        for (offset in listOf(0f, 0.5f)) {
            val phase = (pulseFraction + offset) % 1f
            val radius = (16f + 34f * phase) * d
            pulse.shader = RadialGradient(
                cx, cy, radius,
                intArrayOf(
                    Sculpt.withAlpha(accent, 0.30f * (1f - phase)),
                    Sculpt.withAlpha(accent, 0f),
                ),
                floatArrayOf(0.15f, 1f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawCircle(cx, cy, radius, pulse)
            pulse.shader = null
        }
        dot.color = Sculpt.withAlpha(accent, 0.95f)
        canvas.drawCircle(cx, cy, 5f * d, dot)
        // A hairline halo around the exit dot: it separates the marker from the
        // lit country fill underneath without adding another colour.
        ring.strokeWidth = 1.2f * d
        ring.color = Sculpt.withAlpha(accent, 0.55f)
        canvas.drawCircle(cx, cy, 8.5f * d, ring)
        dot.color = Sculpt.withAlpha(palette.ink, 0.9f)
        canvas.drawCircle(cx, cy, 2.2f * d, dot)
    }
}

/**
 * The connect disc. Colour and motion ARE the state:
 *
 *  - idle: neutral dark disc, traces crawling faintly, one soft glow breath
 *    every ~3.2s
 *  - connecting: the disc blends to amber over 400ms; traces light segment by
 *    segment clockwise with node sparks and a wide scanning arc sweeping the
 *    rim
 *  - connected: every trace flashes at once (lock-in), the disc settles to
 *    circuit green, a slow heartbeat keeps it alive, and one spark burst
 *    celebrates the entry
 *  - failed: a flicker, a rose ring expanding past the rim and dissolving,
 *    and a three-oscillation shake
 *
 * No text, no logo, no progress ring that never closes. Transform and alpha
 * only; honours the system's animator-duration-scale of 0.
 */
class CircuitConnectView(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    enum class State { DISCONNECTED, CONNECTING, CONNECTED, DEGRADED, FAILED }

    var state: State = State.DISCONNECTED
        set(value) {
            val previous = field
            field = value
            contentDescription = when (value) {
                State.DISCONNECTED, State.FAILED -> "اتصال"
                State.CONNECTING -> "در حال اتصال"
                State.CONNECTED, State.DEGRADED -> "قطع اتصال"
            }
            if (previous == State.CONNECTING && (value == State.CONNECTED || value == State.DEGRADED)) {
                flash = 1f
                startFlashDecay()
                startBurst()
            }
            if (value == State.FAILED || value == State.DEGRADED) {
                startFlicker()
                startShake()
            }
            startColorBlend(targetColor())
            // One ticker drives every state - the connecting sweep, the idle
            // crawl, the failure flicker - so the disc is never frozen. The
            // per-frame duration is read from the live state, so a connect that
            // lands mid-negotiation simply changes cadence without a restart.
            startLoop()
            invalidate()
        }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val traceBounds = RectF()

    // The disc colour is animated, never snapped: gray → orange → green.
    private var discColor: Int = NEUTRAL_DISC
    private var glowColor: Int = palette.muted

    private var loopFraction = 0f
    private var flash = 0f
    private var flicker = 0f
    private var shakeOffset = 0f

    // --- Time-based animation engine -------------------------------------
    // Every motion on the disc is driven from one Choreographer ticker using
    // real elapsed time, NOT ValueAnimator. ValueAnimator honours the system
    // "animator_duration_scale" setting, and on a phone with animations turned
    // off (scale 0) it completes instantly - which is exactly why the disc used
    // to sit frozen while connecting and then snap to green. A frame ticker
    // keeps the connecting sweep, the comets and the colour glide smooth no
    // matter how the OS is configured.
    private val choreographer by lazy { Choreographer.getInstance() }
    private var tickerRunning = false
    private var lastFrameNanos = 0L
    private var loopPhase = 0f

    private var colorFrom = NEUTRAL_DISC
    private var colorTo = NEUTRAL_DISC
    private var glowFrom = palette.muted
    private var glowTo = palette.muted
    private var colorT = 1f

    private var flashActive = false
    private var flashP = 0f
    private var flickerActive = false
    private var flickerP = 0f
    private var burstActive = false
    private var burstP = 0f
    private var shakeActive = false
    private var shakeP = 0f

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!tickerRunning) return
            if (lastFrameNanos == 0L) lastFrameNanos = frameTimeNanos
            val dt = ((frameTimeNanos - lastFrameNanos) / 1_000_000f).coerceIn(0f, 100f)
            lastFrameNanos = frameTimeNanos

            val dur = loopDuration(state).toFloat()
            loopPhase += dt / dur
            if (loopPhase >= 1f) loopPhase -= 1f
            loopFraction = loopPhase

            if (colorT < 1f) {
                colorT = (colorT + dt / 400f).coerceAtMost(1f)
                discColor = Sculpt.mix(colorFrom, colorTo, colorT)
                glowColor = Sculpt.mix(glowFrom, glowTo, colorT)
            }
            if (flashActive) {
                flashP += dt / 450f
                flash = (1f - flashP).coerceIn(0f, 1f)
                if (flashP >= 1f) flashActive = false
            }
            if (flickerActive) {
                flickerP += dt / 900f
                flicker = (1f - flickerP).coerceIn(0f, 1f)
                if (flickerP >= 1f) flickerActive = false
            }
            if (burstActive) {
                burstP += dt / 520f
                burstFraction = burstP.coerceIn(0f, 1f)
                if (burstP >= 1f) burstActive = false
            }
            if (shakeActive) {
                shakeP += dt / 300f
                val t = shakeP.coerceIn(0f, 1f)
                shakeOffset = dpf(7f) * sin(t * Math.PI * 6.0).toFloat() * (1f - t)
                translationX = shakeOffset
                if (shakeP >= 1f) {
                    shakeActive = false
                    translationX = 0f
                    shakeOffset = 0f
                }
            }
            invalidate()
            choreographer.postFrameCallback(this)
        }
    }

    // One-shot spark burst on the connected entry.
    private class Spark(var angle: Float, var dist: Float, var speed: Float)

    private var sparks: List<Spark> = emptyList()
    private var burstFraction = 1f

    init {
        isClickable = true
        isFocusable = true
        contentDescription = "اتصال"
        // Hardware layer (the default). Every glow, shadow and sweep on this
        // disc is a gradient fill, so the GPU draws them in a single pass. The
        // old software layer rasterised the entire disc on the CPU on every
        // frame, which is what made the connecting sweep stall and then jump.
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        // The disc is always exactly BUTTON_DP square: the default View
        // measure would return the whole AT_MOST space and the disc would
        // fill the screen.
        val size = dpf(BUTTON_DP.toFloat()).roundToInt()
        setMeasuredDimension(size, size)
    }

    /** The disc sinks a hair under the finger: tactile without moving layout. */
    override fun setPressed(pressed: Boolean) {
        super.setPressed(pressed)
        animate().cancel()
        animate()
            .scaleX(if (pressed) 0.965f else 1f)
            .scaleY(if (pressed) 0.965f else 1f)
            .setDuration(if (pressed) 90L else 170L)
            .setInterpolator(android.view.animation.DecelerateInterpolator())
            .start()
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        discColor = targetColor()
        invalidate()
    }

    /**
     * Hard-reset the disc to the neutral state. The 400ms colour blend can
     * be left mid-flight by rapid state flips (connect - disconnect within
     * the blend window), and a cancelled animator leaves discColor stranded
     * at an intermediate colour - the field report: the disc stayed green
     * after disconnect. This snaps it home with no animation.
     */
    fun resetToNeutral() {
        colorFrom = NEUTRAL_DISC
        colorTo = NEUTRAL_DISC
        glowFrom = palette.muted
        glowTo = palette.muted
        colorT = 1f
        discColor = NEUTRAL_DISC
        glowColor = palette.muted
        flash = 0f
        flicker = 0f
        flashActive = false
        flickerActive = false
        invalidate()
    }

    private fun targetColor(): Int = when (state) {
        State.DISCONNECTED -> NEUTRAL_DISC
        State.CONNECTING -> palette.mint
        State.CONNECTED -> palette.connected
        State.DEGRADED -> palette.amber
        State.FAILED -> palette.danger
    }

    private fun targetGlow(): Int = when (state) {
        State.DISCONNECTED -> palette.muted
        State.CONNECTING -> palette.mint
        State.CONNECTED -> palette.connected
        State.DEGRADED -> palette.amber
        State.FAILED -> palette.danger
    }

    /** 400ms colour glide between state colours. */
    private fun startColorBlend(to: Int) {
        // Hand the glide to the ticker: it advances colorT over 400ms of real
        // time, so the transition is smooth even with system animations off.
        colorFrom = discColor
        colorTo = to
        glowFrom = glowColor
        glowTo = targetGlow()
        colorT = if (colorFrom == colorTo) 1f else 0f
        startLoop()
        invalidate()
    }

    private fun startBurst() {
        val rng = java.util.Random()
        sparks = (0 until 10).map {
            Spark(rng.nextFloat() * 360f, 0f, 0.6f + rng.nextFloat() * 0.8f)
        }
        burstFraction = 0f
        burstActive = true
        burstP = 0f
        startLoop()
        invalidate()
    }

    private fun startShake() {
        shakeActive = true
        shakeP = 0f
        startLoop()
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val cy = height / 2f
        val rim = width / 2f - dpf(14f)
        val connected = state == State.CONNECTED || state == State.DEGRADED
        val accent = glowColor
        val flickerGate = if (flicker > 0f && loopFraction % 0.2f < 0.1f) 0.25f else 1f

        // 1. Ambient glow breathing around the disc.
        val glowBase = when (state) {
            State.CONNECTED -> 0.10f + 0.04f * loopFraction
            State.DEGRADED -> 0.13f
            State.CONNECTING -> 0.12f + 0.05f * loopFraction
            State.FAILED -> 0.08f * flickerGate
            State.DISCONNECTED -> 0.05f + 0.05f * loopFraction
        }
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx, cy, rim + dpf(30f),
            intArrayOf(
                Sculpt.withAlpha(glowColor, 0f),
                Sculpt.withAlpha(glowColor, glowBase),
                Sculpt.withAlpha(glowColor, 0f),
            ),
            floatArrayOf(0.45f, 0.80f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, rim + dpf(30f), paint)
        paint.shader = null

        // A machined outer hairline: one more step in the bezel, and it keeps
        // the disc from bleeding into the map when the glow is at its dimmest.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(1f)
        paint.color = Sculpt.withAlpha(palette.ink, 0.07f)
        canvas.drawCircle(cx, cy, rim + dpf(8f), paint)

        // 2. Circuit traces: fourteen segments with node gaps. While connecting a
        //    continuous tapered band sweeps the rim. The old build lit the
        //    segments one at a time and then snapped them all dark at the end of
        //    every cycle, which read as "stalls, then jumps". A band that is a
        //    pure function of the head angle is seamless across the wrap.
        val spacingDeg = 360f / SEGMENT_COUNT
        val sweep = spacingDeg - SEGMENT_GAP_DEGREES
        val bandHead = loopFraction * 360f - 90f
        val bandTail = 136f
        val up = state == State.CONNECTED || state == State.DEGRADED
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = dpf(4f)
        traceBounds.set(cx - rim, cy - rim, cx + rim, cy + rim)
        for (i in 0 until SEGMENT_COUNT) {
            val start = i * spacingDeg - 90f + SEGMENT_GAP_DEGREES / 2f
            val mid = start + sweep / 2f
            var rel = bandHead - mid
            rel = ((rel % 360f) + 360f) % 360f
            val band = if (rel < bandTail) 1f - rel / bandTail else 0f
            val lit = when {
                up -> true
                state == State.CONNECTING -> band > 0.03f
                else -> false
            }
            // Idle crawl: a slow wave of brightness flowing around the rim.
            val crawl = 0.5f + 0.5f * sin((loopFraction * TWO_PI - i * 0.45f).toDouble()).toFloat()
            val alpha = (when {
                state == State.CONNECTING -> 0.10f + 0.88f * band
                up -> 0.85f
                state == State.DISCONNECTED -> 0.30f + 0.30f * crawl
                else -> 0.22f
            }) * flickerGate
            paint.color = if (lit) (if (connected) palette.connected else discColor) else palette.ink
            paint.alpha = (alpha * 255).roundToInt()
            canvas.drawArc(traceBounds, start, sweep, false, paint)

            val nodeAngle = Math.toRadians((start + sweep).toDouble())
            val nx = cx + rim * cos(nodeAngle).toFloat()
            val ny = cy + rim * sin(nodeAngle).toFloat()
            paint.style = Paint.Style.FILL
            paint.alpha = ((if (lit) 0.9f else 0.28f) * flickerGate * 255).roundToInt()
            canvas.drawCircle(nx, ny, dpf(if (lit) 2.2f else 1.6f), paint)
            paint.style = Paint.Style.STROKE
        }
        paint.strokeCap = Paint.Cap.BUTT
        paint.alpha = 255

        // 2.5. Rotating dashed ring between the traces and the disc: slow
        //      drift at rest, quick while negotiating, slow counter-rotation
        //      when up - the "live circuit" micro-motion.
        val dashR = rim - dpf(13f)
        paint.strokeWidth = dpf(1.6f)
        paint.color = Sculpt.withAlpha(palette.ink, if (connected) 0.22f else 0.30f)
        val dashSpin = when (state) {
            // Full turns in every state, so the ring never snaps back to its
            // start mid-rotation (the "moves halfway then resets" bug).
            State.CONNECTED, State.DEGRADED -> -loopFraction * 360f
            else -> loopFraction * 360f
        }
        val dashBounds = RectF(cx - dashR, cy - dashR, cx + dashR, cy + dashR)
        var dashAngle = dashSpin
        while (dashAngle < dashSpin + 360f) {
            canvas.drawArc(dashBounds, dashAngle, 6f, false, paint)
            dashAngle += 14f
        }

        // 2.7. Tick ring: sixty machined ticks just inside the traces, every
        //      fifth one longer. They brighten as the connecting band's scarf
        //      passes over them, so the whole disc reads as one instrument
        //      instead of a stack of unrelated rings.
        val tickOuter = rim - dpf(16f)
        val tickInner = rim - dpf(21f)
        paint.strokeWidth = dpf(1.3f)
        for (t in 0 until TICK_COUNT) {
            val tickAng = t * (360f / TICK_COUNT) - 90f
            val major = t % 5 == 0
            var rel = bandHead - tickAng
            rel = ((rel % 360f) + 360f) % 360f
            val near = if (state == State.CONNECTING && rel < 70f) 1f - rel / 70f else 0f
            val baseAlpha = when {
                state == State.CONNECTING -> 0.18f + 0.78f * near
                connected -> if (major) 0.55f else 0.30f
                else -> if (major) 0.24f else 0.13f
            }
            paint.color = when {
                near > 0.12f -> discColor
                connected -> palette.connected
                else -> palette.ink
            }
            paint.alpha = (baseAlpha * flickerGate * 255).roundToInt()
            val a = Math.toRadians(tickAng.toDouble())
            val cosA = cos(a).toFloat()
            val sinA = sin(a).toFloat()
            val rIn = if (major) tickInner else tickOuter - dpf(4f)
            canvas.drawLine(
                cx + rIn * cosA, cy + rIn * sinA,
                cx + tickOuter * cosA, cy + tickOuter * sinA,
                paint,
            )
        }
        paint.alpha = 255

        // 3. Connecting energy: THREE comet chasers orbit the rim at
        //    120deg offsets - each a bright head with a tapered trail,
    //    riding over the lit traces. Energy hunting for a route.
        if (state == State.CONNECTING) {
            paint.strokeCap = Paint.Cap.ROUND
            val head = loopFraction * 360f - 90f
            for (comet in 0 until 3) {
                val base = head + comet * 120f
                // A long, tapering tail: nine segments fading back from the head,
                // so the chaser reads as a comet streaking round the whole rim
                // rather than a dot that blinks at the start of each loop.
                paint.strokeWidth = dpf(2.4f)
                for (i in 9 downTo 1) {
                    val a0 = base - i * 13f
                    paint.color = Sculpt.withAlpha(
                        if (i > 4) palette.ink else palette.mint,
                        0.08f + (9 - i) * 0.085f,
                    )
                    canvas.drawArc(traceBounds, a0, 13f, false, paint)
                }
                paint.alpha = 255
                paint.color = palette.mint
                paint.strokeWidth = dpf(4.6f)
                canvas.drawArc(traceBounds, base - 12f, 12f, false, paint)
                val headAngle = Math.toRadians(base.toDouble())
                paint.style = Paint.Style.FILL
                paint.color = palette.ink
                canvas.drawCircle(
                    cx + rim * cos(headAngle).toFloat(),
                    cy + rim * sin(headAngle).toFloat(),
                    dpf(2.6f), paint,
                )
                paint.style = Paint.Style.STROKE
                paint.strokeWidth = dpf(4f)
            }
            paint.strokeCap = Paint.Cap.BUTT
            paint.alpha = 255
        }

        // 3.2. Radar wedge: while negotiating a soft fan of accent light sweeps
        //      the face of the disc, so the whole button reads as "searching"
        //      rather than merely lit.
        if (state == State.CONNECTING) {
            paint.style = Paint.Style.FILL
            paint.shader = RadialGradient(
                cx, cy, rim,
                intArrayOf(
                    Sculpt.withAlpha(discColor, 0f),
                    Sculpt.withAlpha(discColor, 0f),
                    Sculpt.withAlpha(discColor, 0.26f),
                    Sculpt.withAlpha(discColor, 0f),
                ),
                floatArrayOf(0f, 0.5f, 0.88f, 1f),
                Shader.TileMode.CLAMP,
            )
            canvas.drawArc(traceBounds, bandHead, 74f, true, paint)
            paint.shader = null
            paint.style = Paint.Style.STROKE
            paint.alpha = 255
        }

        // 3.3. Outer beacon: a bright bead riding a thin orbit just outside the
        //      rim, with a tapering comet tail. It makes a FULL turn every loop
        //      in every state, so it never snaps back to its start mid-orbit.
        val beaconR = rim + dpf(7f)
        val beaconSpin = loopFraction * 360f
        val beaconHue = if (connected) palette.connected else discColor
        paint.style = Paint.Style.FILL
        val trailCount = 8
        for (j in trailCount downTo 1) {
            val ta = Math.toRadians((beaconSpin - j * 5f - 90f).toDouble())
            val tx = cx + beaconR * cos(ta).toFloat()
            val ty = cy + beaconR * sin(ta).toFloat()
            val f = 1f - j / (trailCount + 1f)
            paint.color = Sculpt.withAlpha(beaconHue, 0.55f * f * flickerGate)
            canvas.drawCircle(tx, ty, dpf(0.5f) + dpf(1.7f) * f, paint)
        }
        val bAng = Math.toRadians((beaconSpin - 90f).toDouble())
        val bx = cx + beaconR * cos(bAng).toFloat()
        val by = cy + beaconR * sin(bAng).toFloat()
        paint.color = Sculpt.withAlpha(beaconHue, 0.22f * flickerGate)
        canvas.drawCircle(bx, by, dpf(5f), paint)
        paint.color = Sculpt.withAlpha(palette.ink, 0.90f * flickerGate)
        canvas.drawCircle(bx, by, dpf(1.9f), paint)
        paint.style = Paint.Style.STROKE
        paint.alpha = 255

        // 3.5. Inner hairline ring: a machined step between the traces and
        //      the mark, the detail that makes the disc read as hardware.
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(1f)
        paint.color = Sculpt.withAlpha(palette.ink, 0.10f)
        canvas.drawCircle(cx, cy, rim - dpf(22f), paint)

        // 4. The disc: a solid state colour lifted off the map by a real
        //    drop shadow, a top-left radial lift, and a bright state ring.
        val discR = rim - dpf(12f)
        // The breathing factor: the core swells gently - the disc's
        // "alive" heartbeat.
        val breathe = 1f + 0.025f * sin(loopFraction * 6.2831853f).toFloat()
        paint.style = Paint.Style.FILL
        paint.shader = null
        // Painted drop shadow: a soft black radial fading past the rim.
        // The setShadowLayer version rendered as a square patch on the
        // software canvas and read as a dark tile behind the disc.
        paint.shader = RadialGradient(
            cx, cy + dpf(4f), discR + dpf(14f),
            intArrayOf(
                Sculpt.withAlpha(Color.BLACK, 0.40f),
                Sculpt.withAlpha(Color.BLACK, 0f),
            ),
            floatArrayOf(0.55f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy + dpf(4f), discR + dpf(14f), paint)
        paint.shader = null
        // While connected the fill deepens toward the canvas: a full-blown
        // green wash blinded the mark inside the disc.
        val discFill = if (connected) {
            Sculpt.blend(discColor, palette.canvas, 0.40f)
        } else {
            discColor
        }
        paint.shader = RadialGradient(
            cx - discR * 0.35f, cy - discR * 0.45f, discR * 1.5f,
            intArrayOf(
                Sculpt.lighten(discFill, 0.10f),
                discFill,
                Sculpt.darken(discFill, 0.16f),
            ),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, discR, paint)
        paint.shader = null

        // 4.5. The inner core: a brighter concentric disc that breathes, so
        //      the button reads as a two-layer machined instrument.
        val coreR = discR * 0.62f * breathe
        paint.style = Paint.Style.FILL
        paint.shader = RadialGradient(
            cx - coreR * 0.3f, cy - coreR * 0.4f, coreR * 1.3f,
            intArrayOf(
                Sculpt.lighten(discFill, 0.14f),
                discFill,
                Sculpt.darken(discFill, 0.12f),
            ),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, coreR, paint)
        paint.shader = null
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(1f)
        paint.color = Sculpt.withAlpha(palette.ink, 0.14f)
        canvas.drawCircle(cx, cy, coreR, paint)

        // 4.55. Six bolts seated on the core ring: the last touch of hardware,
        //       and a fixed reference against the rings that keep turning.
        paint.style = Paint.Style.FILL
        for (b in 0 until 6) {
            val a = Math.toRadians((b * 60f - 90f).toDouble())
            paint.color = Sculpt.withAlpha(palette.ink, if (connected) 0.34f else 0.26f)
            canvas.drawCircle(
                cx + coreR * cos(a).toFloat(),
                cy + coreR * sin(a).toFloat(),
                dpf(1.5f), paint,
            )
        }

        // 4.56. Orbiting beads: three accent satellites circling the gap between
        //       the traces and the dashed ring. They quicken while negotiating
        //       and glide once up - the disc's own "live" signature.
        val satR = rim - dpf(7f)
        // A full revolution every loop in every state - the beads orbit all the
        // way round instead of travelling part of the ring and snapping back.
        val satSpin = loopFraction * 360f
        for (k in 0 until 3) {
            val twinkle = 0.5f + 0.5f * sin((loopFraction * TWO_PI + k * 2.094).toDouble()).toFloat()
            val bright = when (state) {
                State.CONNECTED, State.DEGRADED -> 0.85f
                State.CONNECTING -> 0.45f + 0.5f * twinkle
                else -> 0.32f
            }
            val hue = if (connected) palette.connected else discColor
            val baseDeg = satSpin + k * 120f - 90f
            // A short tapering tail behind each bead.
            for (j in 3 downTo 1) {
                val ta = Math.toRadians((baseDeg - j * 7f).toDouble())
                val f = 1f - j / 4f
                paint.color = Sculpt.withAlpha(hue, bright * 0.5f * f * flickerGate)
                canvas.drawCircle(
                    cx + satR * cos(ta).toFloat(),
                    cy + satR * sin(ta).toFloat(),
                    dpf(0.4f) + dpf(1.5f) * f, paint,
                )
            }
            val a = Math.toRadians(baseDeg.toDouble())
            val sx = cx + satR * cos(a).toFloat()
            val sy = cy + satR * sin(a).toFloat()
            paint.color = Sculpt.withAlpha(hue, bright * 0.18f * flickerGate)
            canvas.drawCircle(sx, sy, dpf(6.5f), paint)
            paint.color = Sculpt.withAlpha(hue, bright * flickerGate)
            canvas.drawCircle(sx, sy, dpf(2.8f), paint)
        }
        paint.style = Paint.Style.STROKE

        // 4.6. Counter-rotating dashed ring hugging the core edge: drifts
        //      against the outer dashes, quick while negotiating.
        paint.strokeWidth = dpf(1.4f)
        paint.color = Sculpt.withAlpha(palette.ink, 0.22f)
        val innerSpin = when (state) {
            State.CONNECTED, State.DEGRADED -> loopFraction * 360f
            else -> -loopFraction * 360f
        }
        val innerBounds = RectF(cx - coreR - dpf(3f), cy - coreR - dpf(3f), cx + coreR + dpf(3f), cy + coreR + dpf(3f))
        var innerAngle = innerSpin
        while (innerAngle < innerSpin + 360f) {
            canvas.drawArc(innerBounds, innerAngle, 9f, false, paint)
            innerAngle += 18f
        }

        // 4.7. Connected waves: soft rings rolling out of the disc every
        //      heartbeat - the circuit is live and radiating.
        if (connected) {
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = dpf(1.6f)
            for (offset in listOf(0f, 0.5f)) {
                val phase = (loopFraction + offset) % 1f
                val radius = discR + dpf(6f) + dpf(26f) * phase
                paint.color = Sculpt.withAlpha(palette.connected, 0.22f * (1f - phase))
                canvas.drawCircle(cx, cy, radius, paint)
            }
        }

        // 4.75. Negotiating sonar: rings roll out of the disc while the tunnel
        //       is being raised - the clearest cue that the button is working
        //       and not merely sitting there between taps.
        if (state == State.CONNECTING) {
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = dpf(1.5f)
            for (offset in listOf(0f, 0.34f, 0.67f)) {
                val phase = (loopFraction + offset) % 1f
                val radius = discR + dpf(4f) + dpf(30f) * phase
                paint.color = Sculpt.withAlpha(discColor, 0.30f * (1f - phase))
                canvas.drawCircle(cx, cy, radius, paint)
            }
        }
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(2.5f)
        paint.color = Sculpt.withAlpha(glowColor, if (state == State.DISCONNECTED) 0.42f else 0.75f)
        canvas.drawCircle(cx, cy, discR, paint)

        // 5. Lock-in flash.
        if (flash > 0f) {
            paint.style = Paint.Style.FILL
            paint.color = Sculpt.withAlpha(palette.connected, 0.5f * flash)
            canvas.drawCircle(cx, cy, discR, paint)
        }

        // 6. Failure ring: expands past the rim and dissolves.
        if (state == State.FAILED && flicker > 0f) {
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = dpf(2.4f)
            paint.color = Sculpt.withAlpha(palette.danger, 0.5f * flicker)
            canvas.drawCircle(cx, cy, rim + dpf(18f) * (1f - flicker), paint)
        }

        // The mark: the shield+M in the state colour, steady and unchanging.
        // The mark: near-white on the breathing core, steady in every
        // state - only the colour of the world around it changes.
        drawShieldMark(canvas, cx, cy, coreR * 0.72f, palette.ink, 0.92f)

        // 6. Spark burst on the connected entry.
        if (burstFraction < 1f) {
            paint.style = Paint.Style.FILL
            for (spark in sparks) {
                val dist = (rim + dpf(10f)) * spark.dist * burstFraction * spark.speed
                val angle = Math.toRadians(spark.angle.toDouble())
                val sx = cx + dist * cos(angle).toFloat()
                val sy = cy + dist * sin(angle).toFloat()
                paint.color = Sculpt.withAlpha(palette.connected, (1f - burstFraction) * 0.9f)
                canvas.drawCircle(sx, sy, dpf(2f) * (1f - burstFraction * 0.5f), paint)
            }
            paint.style = Paint.Style.STROKE
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean = when (event.actionMasked) {
        MotionEvent.ACTION_DOWN -> {
            animate().scaleX(0.96f).scaleY(0.96f).setDuration(80).start()
            true
        }
        MotionEvent.ACTION_UP -> {
            animate().scaleX(1f).scaleY(1f).setDuration(180)
                .setInterpolator(OvershootInterpolator(0.8f))
                .start()
            performHapticFeedback(HapticFeedbackConstants.CONTEXT_CLICK)
            performClick()
            true
        }
        MotionEvent.ACTION_CANCEL -> {
            animate().scaleX(1f).scaleY(1f).setDuration(180).start()
            true
        }
        else -> super.onTouchEvent(event)
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == View.VISIBLE) {
            startLoop()
            invalidate()
        } else {
            // Off screen: park the clock so a backgrounded session is not
            // repainting a disc nobody can see.
            stopLoop()
        }
    }

    private fun loopDuration(target: State): Long = when (target) {
        State.CONNECTING -> 1_700L
        State.CONNECTED, State.DEGRADED -> 2_000L
        else -> 3_200L
    }

    private fun startLoop() {
        if (tickerRunning) return
        tickerRunning = true
        lastFrameNanos = 0L
        choreographer.removeFrameCallback(frameCallback)
        choreographer.postFrameCallback(frameCallback)
    }

    private fun stopLoop() {
        tickerRunning = false
        choreographer.removeFrameCallback(frameCallback)
        invalidate()
    }

    private fun startFlashDecay() {
        flash = 1f
        flashActive = true
        flashP = 0f
        startLoop()
        invalidate()
    }

    private fun startFlicker() {
        flicker = 1f
        flickerActive = true
        flickerP = 0f
        startLoop()
        invalidate()
    }

    private fun dpf(value: Float): Float = value * resources.displayMetrics.density

    /**
     * The woven M-shield, sized relative to the disc and always drawn the
     * same way: one closed shell, one ribbon M. Steady by design - the state
     * lives in the colour around it, never in a logo swap.
     */
    private fun drawShieldMark(canvas: Canvas, cx: Float, cy: Float, radius: Float, tint: Int, alpha: Float) {
        val w = radius * 0.62f
        val h = radius * 0.70f
        val top = cy - h / 2f
        val bot = top + h
        val wl = cx - w / 2f
        val wr = cx + w / 2f
        paint.style = Paint.Style.STROKE
        paint.strokeJoin = Paint.Join.ROUND
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = radius * 0.055f
        paint.color = Sculpt.withAlpha(Sculpt.blend(tint, Color.WHITE, 0.62f), alpha)
        val shell = Path().apply {
            moveTo(cx, bot - h * 0.04f)
            cubicTo(cx - w * 0.30f, bot - h * 0.12f, wl, bot - h * 0.34f, wl, bot - h * 0.56f)
            lineTo(wl, top + h * 0.26f)
            cubicTo(wl, top + h * 0.10f, cx - w * 0.32f, top, cx - w * 0.16f, top)
            quadTo(cx - w * 0.02f, top + h * 0.04f, cx, top + h * 0.14f)
            quadTo(cx + w * 0.02f, top + h * 0.04f, cx + w * 0.16f, top)
            cubicTo(cx + w * 0.32f, top, wr, top + h * 0.10f, wr, top + h * 0.26f)
            lineTo(wr, bot - h * 0.56f)
            cubicTo(wr, bot - h * 0.34f, cx + w * 0.30f, bot - h * 0.12f, cx, bot - h * 0.04f)
            close()
        }
        canvas.drawPath(shell, paint)
        paint.strokeWidth = radius * 0.075f
        paint.color = Sculpt.withAlpha(Sculpt.blend(tint, Color.WHITE, 0.62f), alpha)
        val ribbon = Path().apply {
            moveTo(cx - w * 0.24f, bot - h * 0.30f)
            lineTo(cx - w * 0.24f, top + h * 0.34f)
            lineTo(cx, top + h * 0.60f)
            lineTo(cx + w * 0.24f, top + h * 0.34f)
            lineTo(cx + w * 0.24f, bot - h * 0.30f)
        }
        canvas.drawPath(ribbon, paint)
        paint.strokeJoin = Paint.Join.MITER
        paint.strokeCap = Paint.Cap.BUTT
    }

    companion object {
        const val BUTTON_DP = 164
        const val SEGMENT_COUNT = 14
        const val SEGMENT_GAP_DEGREES = 5f
        /** Machined ticks on the ring just inside the traces. */
        const val TICK_COUNT = 60
        /** Neutral resting disc: a gray with the page's green whisper. */
        val NEUTRAL_DISC = 0xFF2B2E36.toInt()
        private const val TWO_PI = 6.2831855
    }
}

/**
 * The padlock above the status text. Open shackle + soft pink glow while
 * exposed; closed shackle + green glow while protected. The shackle swings
 * open/closed with a 120ms spring and the colour cross-fades together.
 */
class LockIconView(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    private var connected = false
    private var connecting = false
    private var openAmount = 1f // 1 = open, 0 = closed
    private var targetOpen = 1f
    private var connectingPhase = 0f
    private var entryGlow = 0f
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val glow = Paint(Paint.ANTI_ALIAS_FLAG)

    // Frame ticker, not ValueAnimator: the shackle must swing smoothly even on a
    // phone with system animations disabled (where ValueAnimator snaps).
    private val choreographer by lazy { Choreographer.getInstance() }
    private var tickerRunning = false
    private var lastNanos = 0L

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!tickerRunning) return
            if (lastNanos == 0L) lastNanos = frameTimeNanos
            val dt = ((frameTimeNanos - lastNanos) / 1_000_000f).coerceIn(0f, 100f)
            lastNanos = frameTimeNanos
            if (connecting) {
                connectingPhase += dt / 1_600f
                openAmount = 1f - 0.45f *
                    (0.5f + 0.5f * sin(connectingPhase * 6.2831853 * 2.0).toFloat())
            } else {
                val step = dt / 130f
                openAmount = if (openAmount < targetOpen) {
                    (openAmount + step).coerceAtMost(targetOpen)
                } else {
                    (openAmount - step).coerceAtLeast(targetOpen)
                }
            }
            if (entryGlow > 0f) entryGlow = (entryGlow - dt / 700f).coerceAtLeast(0f)
            invalidate()
            // Settled and nothing left to animate: park the ticker until the
            // next state change wakes it. Keeps an idle lock off the GPU.
            if (!connecting && openAmount == targetOpen && entryGlow <= 0f) {
                tickerRunning = false
                choreographer.removeFrameCallback(this)
                return
            }
            choreographer.postFrameCallback(this)
        }
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    /** While negotiating: the shackle swings, trying to close. */
    fun setConnecting(value: Boolean) {
        if (connecting == value) return
        connecting = value
        if (!value) targetOpen = if (connected) 0f else 1f
        startTicker()
        invalidate()
    }

    fun setConnected(value: Boolean) {
        if (connected == value && !connecting) return
        connected = value
        targetOpen = if (value) 0f else 1f
        // Entry glow: bright for a beat, then settles to resting.
        entryGlow = 1f
        startTicker()
        invalidate()
    }

    private fun startTicker() {
        if (tickerRunning) return
        tickerRunning = true
        lastNanos = 0L
        choreographer.removeFrameCallback(frameCallback)
        choreographer.postFrameCallback(frameCallback)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startTicker()
    }

    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        tickerRunning = false
        choreographer.removeFrameCallback(frameCallback)
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == View.VISIBLE) startTicker() else {
            tickerRunning = false
            choreographer.removeFrameCallback(frameCallback)
        }
    }

    // Exposed is not an alarm: the lock reads as a quiet, unlit brass while the
    // tunnel is down and only turns mint when it is actually protecting. The
    // old pink was the loudest colour on the whole screen, on the state the
    // user sees most often.
    private fun lockColor(): Int =
        if (connected) palette.connected else Sculpt.blend(palette.muted, palette.ink, 0.18f)

    private fun dpf(value: Float): Float = value * resources.displayMetrics.density

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val cx = width / 2f
        val color = lockColor()

        // Glow: downward while exposed (danger below), upward while
        // protected (safety above); brighter for a beat on state entry.
        val glowAlpha = 0.22f + 0.30f * entryGlow
        val dir = if (connected) -1f else 1f
        glow.shader = RadialGradient(
            cx, height / 2f + dir * dpf(6f), dpf(19f),
            intArrayOf(
                Sculpt.withAlpha(color, glowAlpha),
                Sculpt.withAlpha(color, 0f),
            ),
            floatArrayOf(0f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, height / 2f + dir * dpf(6f), dpf(19f), glow)
        glow.shader = null

        val bodyW = dpf(21f)
        val bodyH = dpf(15f)
        val bodyL = cx - bodyW / 2f
        val bodyT = height * 0.46f
        val bodyR = cx + bodyW / 2f
        val bodyB = bodyT + bodyH

        // Body: solid rounded rect in the lock colour.
        paint.style = Paint.Style.FILL
        paint.color = color
        canvas.drawRoundRect(bodyL, bodyT, bodyR, bodyB, dpf(4f), dpf(4f), paint)
        // Keyhole notch, punched in the canvas colour.
        paint.color = Sculpt.darken(palette.canvas, 0.34f)
        canvas.drawCircle(cx, bodyT + bodyH * 0.36f, dpf(2.3f), paint)
        canvas.drawRect(cx - dpf(1.1f), bodyT + bodyH * 0.36f, cx + dpf(1.1f), bodyT + bodyH * 0.70f, paint)

        // Shackle: one clean U. Closed it plants both legs on the body top;
        // open it lifts and swings around the left leg. Both legs are equal
        // length, so the closed lock reads as a real padlock rather than a
        // lopsided hook - the bug where the green lock looked wrong.
        val r = dpf(7f)
        val legLen = dpf(4.5f)
        val arcCenterY = bodyT - legLen
        val leftX = cx - r
        val rightX = cx + r
        val lift = openAmount * dpf(4f)
        val rot = openAmount * -30f

        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(3f)
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeJoin = Paint.Join.ROUND
        paint.color = color

        val shackle = Path().apply {
            moveTo(leftX, bodyT - lift)
            lineTo(leftX, arcCenterY - lift)
            arcTo(leftX, arcCenterY - r - lift, rightX, arcCenterY + r - lift, 180f, 180f, false)
            lineTo(rightX, bodyT - lift)
        }
        canvas.save()
        canvas.rotate(rot, leftX, bodyT)
        canvas.drawPath(shackle, paint)
        canvas.restore()
        paint.strokeCap = Paint.Cap.BUTT
        paint.strokeJoin = Paint.Join.MITER
    }
}

/** Letter-spacing scatters Persian's joined letters - clamp for Persian. */
private fun spacing(v: Float): Float = if (AppLanguage.current() != "en") 0f else v

/**
 * One crisp glyph per tunnel, drawn at one stroke weight. No letter circles
 * anywhere on the cards - the shape IS the identifier.
 */
class ProtocolGlyphView(
    context: Context,
    private var palette: AppAppearance.Palette,
    private val protocolName: String,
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

    private fun dpf(value: Float): Float = value * resources.displayMetrics.density

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val d = resources.displayMetrics.density
        val w = width.toFloat()
        val h = height.toFloat()
        paint.strokeWidth = 1.7f * d
        paint.color = palette.primary
        when (protocolName) {
            "MASQUE" -> {
                val r = dpf(3f)
                canvas.drawRoundRect(d, d, w - d, h - d, r, r, paint)
                canvas.drawLine(w * 0.3f, h * 0.62f, w * 0.5f, h * 0.4f, paint)
                canvas.drawLine(w * 0.5f, h * 0.4f, w * 0.7f, h * 0.62f, paint)
            }
            "WIREGUARD" -> {
                for (i in 0..2) {
                    val y = h * (0.28f + i * 0.22f)
                    canvas.drawLine(w * 0.12f, y, w * 0.88f, y, paint)
                }
            }
            "WARP_IN_WARP" -> {
                canvas.drawCircle(w * 0.5f, h * 0.5f, h * 0.38f, paint)
                canvas.drawCircle(w * 0.5f, h * 0.5f, h * 0.16f, paint)
            }
            "LANTERN" -> {
                canvas.drawLine(w * 0.5f, h * 0.08f, w * 0.5f, h * 0.24f, paint)
                canvas.drawRoundRect(w * 0.28f, h * 0.24f, w * 0.72f, h * 0.78f, dpf(2f), dpf(2f), paint)
                paint.style = Paint.Style.FILL
                canvas.drawCircle(w * 0.5f, h * 0.51f, dpf(1.8f), paint)
                paint.style = Paint.Style.STROKE
            }
            "PSIPHON" -> {
                canvas.drawArc(d, h * 0.16f, w - d, h * 0.84f, 160f, 220f, false, paint)
                paint.style = Paint.Style.FILL
                canvas.drawCircle(w * 0.5f, h * 0.5f, dpf(2.2f), paint)
                paint.style = Paint.Style.STROKE
            }
            "TOR" -> {
                canvas.drawArc(d, d, w - d, h - d, -90f, 140f, false, paint)
                canvas.drawArc(w * 0.2f, h * 0.2f, w * 0.8f, h * 0.8f, -50f, 140f, false, paint)
                paint.style = Paint.Style.FILL
                canvas.drawCircle(w * 0.5f, h * 0.5f, dpf(2f), paint)
                paint.style = Paint.Style.STROKE
            }
            "FOXY" -> {
                val bolt = Path().apply {
                    moveTo(w * 0.58f, h * 0.08f)
                    lineTo(w * 0.3f, h * 0.55f)
                    lineTo(w * 0.48f, h * 0.55f)
                    lineTo(w * 0.42f, h * 0.92f)
                    lineTo(w * 0.72f, h * 0.42f)
                    lineTo(w * 0.52f, h * 0.42f)
                    close()
                }
                canvas.drawPath(bolt, paint)
            }
            "SHARD" -> {
                for (i in 0..2) {
                    val x = w * (0.2f + i * 0.3f)
                    val top = h * (if (i == 1) 0.1f else 0.3f)
                    val bot = h * (if (i == 1) 0.75f else 0.62f)
                    canvas.drawLine(x, bot, x, top, paint)
                }
            }
        }
    }
}

/**
 * The living wash behind the console: two or three soft, slow-drifting blobs of
 * the current state's hue, plus a gentle top gradient. It replaces the old flat
 * tint strip. The colour tween between states, so a connect reads as the whole
 * screen warming from rose to mint rather than a hard swap.
 *
 * Everything is a couple of radial gradients on the GPU - one invalidate per
 * frame while attached, none when the window is hidden.
 */
class AuroraBackdrop(
    context: Context,
    private var palette: AppAppearance.Palette,
) : View(context) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

    private var hueFrom = palette.primary
    private var hueTo = hueFrom
    private var hueT = 1f

    private var t = 0f
    private val choreographer by lazy { Choreographer.getInstance() }
    private var clockRunning = false
    private var lastNanos = 0L

    private val frameCallback = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            if (!clockRunning) return
            if (lastNanos == 0L) lastNanos = frameTimeNanos
            val dt = ((frameTimeNanos - lastNanos) / 1_000_000f).coerceIn(0f, 100f)
            lastNanos = frameTimeNanos
            t += dt / 9_000f
            if (t >= 1f) t -= 1f
            if (hueT < 1f) hueT = (hueT + dt / 650f).coerceAtMost(1f)
            invalidate()
            choreographer.postFrameCallback(this)
        }
    }

    fun applyPalette(next: AppAppearance.Palette) {
        palette = next
        invalidate()
    }

    /** Tween the wash toward the state's hue. */
    fun setState(color: Int) {
        if (color == hueTo) return
        hueFrom = Sculpt.mix(hueFrom, hueTo, hueT)
        hueTo = color
        hueT = 0f
        startClock()
        invalidate()
    }

    private fun currentHue(): Int = Sculpt.mix(hueFrom, hueTo, hueT)

    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 0f || h <= 0f) return
        val hue = currentHue()

        // A soft top gradient, so the header sits on light rather than on the map.
        paint.style = Paint.Style.FILL
        paint.shader = LinearGradient(
            0f, 0f, 0f, h * 0.9f,
            intArrayOf(
                Sculpt.withAlpha(hue, 0.20f),
                Sculpt.withAlpha(hue, 0.06f),
                Sculpt.withAlpha(hue, 0f),
            ),
            floatArrayOf(0f, 0.45f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawRect(0f, 0f, w, h, paint)
        paint.shader = null

        // Two drifting blobs. Each is a pure function of the clock, so the motion
        // loops seamlessly and never snaps.
        drawBlob(
            canvas,
            cx = w * (0.28f + 0.06f * sin(t * TWO_PI).toFloat()),
            cy = h * (0.16f + 0.04f * cos(t * TWO_PI).toFloat()),
            radius = w * 0.55f,
            hue = hue,
            alpha = 0.16f,
        )
        drawBlob(
            canvas,
            cx = w * (0.78f + 0.05f * cos((t + 0.4f) * TWO_PI).toFloat()),
            cy = h * (0.10f + 0.05f * sin((t + 0.4f) * TWO_PI).toFloat()),
            radius = w * 0.48f,
            hue = Sculpt.lighten(hue, 0.12f),
            alpha = 0.13f,
        )
    }

    private fun drawBlob(canvas: Canvas, cx: Float, cy: Float, radius: Float, hue: Int, alpha: Float) {
        paint.shader = RadialGradient(
            cx, cy, radius,
            intArrayOf(
                Sculpt.withAlpha(hue, alpha),
                Sculpt.withAlpha(hue, alpha * 0.4f),
                Sculpt.withAlpha(hue, 0f),
            ),
            floatArrayOf(0f, 0.5f, 1f),
            Shader.TileMode.CLAMP,
        )
        canvas.drawCircle(cx, cy, radius, paint)
        paint.shader = null
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startClock()
    }

    override fun onDetachedFromWindow() {
        super.onDetachedFromWindow()
        stopClock()
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility == View.VISIBLE) startClock() else stopClock()
    }

    private fun startClock() {
        if (clockRunning) return
        clockRunning = true
        lastNanos = 0L
        choreographer.removeFrameCallback(frameCallback)
        choreographer.postFrameCallback(frameCallback)
    }

    private fun stopClock() {
        clockRunning = false
        choreographer.removeFrameCallback(frameCallback)
    }

    private companion object {
        const val TWO_PI = 6.2831855f
    }
}
