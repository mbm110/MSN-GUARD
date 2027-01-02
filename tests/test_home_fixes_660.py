"""3.5.58 / 660 — three home-screen fixes, pinned where they are wired.

1. The two pager arrows take the palette's blue: same radial halo, same
   linear-gradient face, same lift on press, same two Pictogrammers vectors, no
   new library and nothing rasterized.
2. Page two of the methods pager is the same eight-cell frame as page one — the
   same TransportRail class, the same two rows of four, the same cell sizes and
   gaps — with the dedicated method in the first cell and the other seven empty.
   Page two starts with nothing selected; a pick lights the cell through the
   rail's own select() path and starts nothing (its pick handler is empty).
3. The two empty spaces beside the page dots carry an orange data flow:
   small points, born at each arrow and travelling inward to the dots, lit by
   the one status hook in CONNECTED only, and painted only while on screen.

Gaps closed along the way: the pager's resting offset is the geometry object
the layout pass already uses (so nothing of the neighbour can stay in the
viewport), the connect lock reaches page two's cells, and the flow has exactly
one owner.

Source contracts only: no SDK, no device. Every assertion names the real call
site, and the mutation test proves that deleting a real invocation turns the
contract red.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def load():
    return {
        "main": (APP / "MainActivity.kt").read_text(encoding="utf-8"),
        "pager": (APP / "MethodPager.kt").read_text(encoding="utf-8"),
        "views": (APP / "OrbitViews.kt").read_text(encoding="utf-8"),
        "palette": (APP / "AppAppearance.kt").read_text(encoding="utf-8"),
    }


def fn(src, signature):
    """A function body from its signature to the matching class-level brace."""
    at = src.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = src.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return src[at:stop + len("\n    }\n")]


def block(src, start, end=None):
    """The text from [start] to [end], or to the matching close brace."""
    at = src.find(start)
    assert at >= 0, f"missing marker: {start!r}"
    if end is not None:
        stop = src.find(end, at + len(start))
        assert stop >= 0, f"missing end marker {end!r} after {start!r}"
        return src[at:stop]
    paren = src.find(")", at)
    open_at = src.find("{", paren if paren >= 0 else at)
    assert open_at >= 0, f"no block body for {start!r}"
    depth = 0
    for i in range(open_at, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[at:i + 1]
    raise AssertionError(f"unterminated block: {start!r}")


def contract(f):
    main, pager, views = f["main"], f["pager"], f["views"]

    # ---- the palette's own blue for arrows and amber (closest to orange) for flow
    palette_src = f["palette"]
    def palette_hex(name):
        m = re.search(rf"\b{name}\s*=\s*0x([0-9A-Fa-f]{{8}})", palette_src)
        assert m, f"palette.{name} missing"
        return int(m.group(1), 16)
    for name in ("neonBlue", "amber"):
        assert palette_hex(name), name
    for blue in re.findall(r"neonBlue\s*=\s*0x([0-9A-Fa-f]{8})", palette_src):
        colour = int(blue, 16)
        r, g, b = (colour >> 16) & 0xFF, (colour >> 8) & 0xFF, colour & 0xFF
        assert b > r and b > g, f"palette.neonBlue is not blue: #{colour:08X}"
    for orange in re.findall(r"\bamber\s*=\s*0x([0-9A-Fa-f]{8})", palette_src):
        colour = int(orange, 16)
        r, g, b = (colour >> 16) & 0xFF, (colour >> 8) & 0xFF, colour & 0xFF
        assert r > g > b and r - b >= 0x40, f"palette.amber is not orange: #{colour:08X}"

    # ---- fix 1: the arrows take the palette blue, everything else about them stays
    arrow = block(pager, "class GlowArrowButton(", "class PageDots(")
    assert "private val glow: Int" in arrow, "the arrow takes its colour as a parameter"
    assert "palette.connected" not in arrow, "the green the arrows took is gone"
    assert "private val palette" not in arrow, "the arrow reads no palette colour itself"
    assert "FLOW_TURQUOISE" not in pager, "the turquoise constant is gone"
    assert "R.drawable.ic_transfer_left,\n        Strings.t(\"Previous methods page\"), palette.neonBlue" in pager, \
        "the previous arrow is blue"
    assert "R.drawable.ic_transfer_right,\n        Strings.t(\"Next methods page\"), palette.neonBlue" in pager, \
        "the next arrow is blue"
    assert "RadialGradient(" in arrow, "same halo"
    assert "LinearGradient(" in arrow, "same face gradient"
    assert "isPressed" in arrow, "press still lifts the button"
    assert "context.getDrawable(iconRes)" in arrow
    assert "setTint(" in arrow
    assert "R.drawable.ic_transfer_left" in pager
    assert "R.drawable.ic_transfer_right" in pager
    rest = float(re.search(r"HALO_REST\s*=\s*([0-9.]+)f", arrow).group(1))
    pressed = float(re.search(r"HALO_PRESSED\s*=\s*([0-9.]+)f", arrow).group(1))
    assert pressed > rest, "pressing must bring MORE glow"
    for heavy in ("Bitmap", "BlurMaskFilter", "RenderEffect"):
        assert heavy not in arrow, f"{heavy} is not lightweight vector drawing"

    # ---- fix 2: page two is the same eight-cell frame, and its Proton cell is real
    assert "internal const val METHOD_PAGE_CELLS = 8" in pager
    assert 'listOf("Proton") + List(METHOD_PAGE_CELLS - 1) { "" }' in pager, \
        "page two: the dedicated method in the first cell, seven empty cells"
    at = main.find("protonRail = TransportRail(")
    assert at >= 0, "page two is one TransportRail"
    handler = main[at:main.find("        }", at)]
    assert "protonRail = TransportRail(this, palette, protonPageLabels(), perRow = 4, " \
        "initialSelection = -1) { index ->" in handler, \
        "page two: same rail, four per row, nothing selected yet, indexed pick handler"
    assert "if (index == 0) onProtonCellSelected()" in handler, \
        "the first cell only selects; the connect press runs the Proton connect path"
    for forbidden in ("setOnClickListener", "toggleTunnel", "updateConnectionMode",
                      "startService", "MsnGuardVpnService", "putString("):
        assert forbidden not in handler, f"page two must not wire {forbidden}"
    assert "methodPager = MethodPager(this, listOf(transportRail, protonRail))" in main, \
        "page two is the pager's second page"
    assert "addView(protonRail" not in main, \
        "page two lives inside the pager; a second grid on the console would grow " \
        "the screen and shrink the dial"
    assert "protonRail.select(-1, animate = false)" in main, \
        "a page-one pick clears page two's highlight"
    assert "protonRail.select(0" not in main, "nothing preselects page two's cell"

    rail = block(views, "class TransportRail(")
    assert "private val initialSelection: Int = 0" in rail, \
        "the default keeps page one's behaviour: its first cell is selected"
    assert "private var selectedIndex = initialSelection" in rail
    assert "thumb.visibility = if (selectedIndex in labels.indices) View.VISIBLE else View.GONE" in rail, \
        "a page with nothing selected shows no thumb"
    assert "if (selectedIndex !in labels.indices) return" in rail, \
        "no thumb placement while nothing is selected"
    assert "thumb.visibility = View.VISIBLE" in rail, \
        "a pick brings the thumb back before it slides"
    assert "val appeared = thumb.visibility != View.VISIBLE" in rail, \
        "the first pick appears on its cell instead of sliding in from an edge"
    assert "if (!animate || appeared) {" in rail
    assert rail.index("select(index, animate = true)") < rail.index("onPick(index)"), \
        "a tap lights the cell through the same select() page one uses, then reports it"
    assert "val interactive = labels[index].isNotEmpty()" in rail
    assert "isClickable = interactive" in rail and "isFocusable = interactive" in rail, \
        "the empty cells are inert"

    # ---- the connect lock reaches page two's cells too
    mode = fn(main, "private fun setModeEnabled(enabled: Boolean)")
    assert ("if (modeControlsEnabled == enabled && transportRail.isEnabled == enabled &&\n"
            "            methodPager.isEnabled == enabled && protonRail.isEnabled == enabled) return") in mode, \
        "the idempotence guard must ask page two as well, or the lock could skip it for good"
    assert "protonRail.isEnabled = enabled" in mode

    # ---- fix 3: the flow in the two empty spaces beside the dots
    trail = block(pager, "class MethodFlowTrail(", "class MethodPageBar(")
    assert "canvas.drawCircle(" in trail, "points, not a line"
    assert "private val flowColor: Int" in trail, "the flow takes its colour as a parameter"
    assert "Sculpt.withAlpha(flowColor" in trail, \
        "the flow uses the colour handed to it"
    for banned in ("Path(", "drawPath", "drawLine", "Bitmap", "BlurMaskFilter",
                   "RenderEffect", "LinearGradient", "RadialGradient"):
        assert banned not in trail, f"{banned} is not the light point flow"
    assert "private var lit = false" in trail, "dark before a session exists"
    assert "val shouldRun = lit && isShown" in trail, \
        "the ticker runs only while a session is up AND the bar is on screen"
    assert "SystemClock.uptimeMillis()" in trail
    assert "private fun drawGap(canvas: Canvas, from: Float, to: Float, phase: Float)" in trail
    assert trail.count("drawGap(canvas,") == 2, "one call per side"
    assert "fun setGaps(" in trail and "fun setLit(value: Boolean)" in trail
    assert "isClickable = false" in trail, "the flow never takes a touch"

    bar = block(pager, "class MethodPageBar(")
    assert "private val trail = MethodFlowTrail(context, palette.amber)" in bar, \
        "the connected flow is orange (palette.amber)"
    dots = block(pager, "class PageDots(", "class MethodFlowTrail(")
    assert "palette.connected" in dots and "palette.faint" in dots, \
        "the page dots keep their own colours"
    assert bar.index("addView(trail, FrameLayout.LayoutParams(") < bar.index("addView(previous,"), \
        "the flow is painted behind the arrows and the dots"
    on_layout = fn(bar, "override fun onLayout(")
    assert "trail.setGaps(" in on_layout, "the gaps are measured from the laid-out children"
    assert "previous.right.toFloat()" in on_layout and "dots.left.toFloat()" in on_layout, \
        "the left gap runs from the previous arrow to the dots"
    assert "next.left.toFloat()" in on_layout and "dots.right.toFloat()" in on_layout, \
        "the right gap runs from the next arrow to the dots"
    assert on_layout.index("previous.right.toFloat()") < on_layout.index("next.left.toFloat()")
    assert "fun setFlowLit(lit: Boolean)" in bar
    assert "trail.setLit(lit)" in bar

    # the one status hook owns the flow: CONNECTED only, and nowhere else
    assert main.count("setFlowLit(") == 1, "exactly one caller lights the flow"
    led = fn(main, "private fun renderStatusLed()")
    assert "methodPageBar.setFlowLit(visualState == OrbitDialView.State.CONNECTED)" in led, \
        "lit only while connected — connecting, degraded, failure and idle stay dark"
    for name in ("private fun showConnectionProgress(", "private fun showConnected(",
                 "private fun showDegraded(", "private fun showFailure(",
                 "private fun showDisconnected("):
        assert "renderStatusLed()" in fn(main, name), \
            f"{name} must reach the one status hook or the flow goes stale"

    # ---- gap: at rest on page two no piece of page one's frame is in the viewport
    geom = block(pager, "internal object MethodPageGeometry")
    assert "fun left(page: Int, viewport: Int): Int = page * viewport" in geom
    assert "fun restPeek(" in geom, "the invariant is a function the JVM test can call"
    page_layout = fn(pager, "override fun onLayout(")
    assert "val pageLeft = MethodPageGeometry.left(index, w)" in page_layout
    assert "child.layout(pageLeft, 0, pageLeft + w, h)" in page_layout
    settle = fn(pager, "fun showPage(index: Int, animate: Boolean)")
    assert "val target = MethodPageGeometry.left(index, width)" in settle, \
        "the settle target and the layout offset must be the same arithmetic"
    assert "MethodPageGeometry.maxScroll(pageCount, width)" in pager

    # ---- gap: a rotation or window resize re-seats the resting scroll
    # MainActivity handles orientation and screenSize itself (configChanges), so
    # the pager is laid out at a NEW width while scrollX still holds the OLD page
    # offset: the viewport would show a strip of the other page's frame on one
    # side. Only a real width change may re-seat, never a plain relayout — that
    # would cut the 260ms settle.
    assert "private var laidOutWidth = 0" in pager
    assert "if (w != laidOutWidth) {" in page_layout, \
        "the re-seat must be gated on the width actually having moved"
    assert "laidOutWidth = w" in page_layout
    assert "scrollTo(MethodPageGeometry.left(page, w), 0)" in page_layout, \
        "after a resize the pager rests on the page it was showing, not on the old offset"


class HomeFixesContract(unittest.TestCase):
    def test_contract(self):
        contract(load())

    def test_deleting_each_real_invocation_reddens_the_contract(self):
        base = load()
        mutations = [
            ("arrow blue", "pager",
             "Strings.t(\"Previous methods page\"), palette.neonBlue",
             "Strings.t(\"Previous methods page\"), palette.connected"),
            ("flow orange", "pager",
             "MethodFlowTrail(context, palette.amber)",
             "MethodFlowTrail(context, palette.neonBlue)"),
            ("arrow halo", "pager", "haloPaint.shader = RadialGradient(",
             "haloPaint.shader = SweepGradient("),
            ("page two rail", "main",
             "protonRail = TransportRail(this, palette, protonPageLabels(), perRow = 4, "
             "initialSelection = -1) { index ->",
             "protonRail = TransportRail(this, palette, protonPageLabels(), perRow = 4, "
             "initialSelection = 0) { index ->"),
            ("page two cell handler", "main", "if (index == 0) onProtonCellSelected()",
             "if (index == 0) onProtonCellTapped()"),
            ("page two in the pager", "main",
             "methodPager = MethodPager(this, listOf(transportRail, protonRail))",
             "methodPager = MethodPager(this, listOf(transportRail))"),
            ("proton labels", "pager",
             'listOf("Proton") + List(METHOD_PAGE_CELLS - 1) { "" }',
             'listOf("Proton")'),
            ("rail resting selection", "views", "private var selectedIndex = initialSelection",
             "private var selectedIndex = 0"),
            ("thumb hidden", "views",
             "thumb.visibility = if (selectedIndex in labels.indices) View.VISIBLE else View.GONE",
             "thumb.visibility = View.VISIBLE"),
            ("empty cells inert", "views", "isClickable = interactive", "isClickable = true"),
            ("lock page two", "main", "protonRail.isEnabled = enabled",
             "modeControlsEnabled = enabled"),
            ("flow gaps", "pager", "trail.setGaps(", "trail.setGapsX("),
            ("flow lit", "main",
             "methodPageBar.setFlowLit(visualState == OrbitDialView.State.CONNECTED)", ""),
            ("flow on screen only", "pager", "val shouldRun = lit && isShown",
             "val shouldRun = lit"),
            ("flow dark by default", "pager", "private var lit = false", "private var lit = true"),
            ("flow is points", "pager", "canvas.drawCircle(", "canvas.drawPath("),
            ("settle uses geometry", "pager",
             "val target = MethodPageGeometry.left(index, width)", "val target = index * width"),
            ("layout uses geometry", "pager", "val pageLeft = MethodPageGeometry.left(index, w)",
             "val pageLeft = index * w"),
            ("swipe clamp uses geometry", "pager",
             "MethodPageGeometry.maxScroll(pageCount, width)", "oldMaxScroll()"),
            ("resize re-seats the page", "pager",
             "scrollTo(MethodPageGeometry.left(page, w), 0)", "scrollTo(0, 0)"),
            ("resize gate", "pager", "if (w != laidOutWidth) {", "if (false) {"),
            ("first pick snaps", "views", "if (!animate || appeared) {", "if (!animate) {"),
        ]
        for name, key, old, new in mutations:
            with self.subTest(mutation=name):
                self.assertTrue(old in base[key], name)
                changed = dict(base)
                changed[key] = base[key].replace(old, new)
                with self.assertRaises(AssertionError):
                    contract(changed)


if __name__ == "__main__":
    unittest.main()
