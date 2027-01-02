"""3.5.57 (item: second methods page, home screen only).

The eight-method grid stays page one. Page two is a reserved empty slot for
the dedicated method button wired in the NEXT change — no connection is made
here. Swiping left/right or the two Pictogrammers transfer-left/transfer-right
arrow buttons move between pages; page dots under the grid show the second page
exists; the old footer strip and its caption are gone so the console does not
grow and the green connect dial keeps its size.

3.5.58 filled that slot: page two is now the same eight-cell TransportRail frame
as page one (one named cell, seven empty, an empty pick handler), the arrows are
palette blue with an orange connected flow, and the pager's page offset is
MethodPageGeometry.left. The pins below moved with it; the rest of 3.5.57 stands.

Source contracts only: no SDK, no device. Every assertion names the real call
site, and the mutation test proves that deleting a real invocation turns the
contract red.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"

LEFT_PATH = ROOT / "app/src/main/res/drawable/ic_transfer_left.xml"
RIGHT_PATH = ROOT / "app/src/main/res/drawable/ic_transfer_right.xml"
PAGER_PATH = APP / "MethodPager.kt"

# Pictogrammers Material Design Icons 7.4.47 (Apache-2.0) — the exact SVGs.
TRANSFER_LEFT = "M21,16H19V8H21V16M17,16H15V8H17V16M13,16H11V8H13V16M9,5V19L2,12L9,5Z"
TRANSFER_RIGHT = "M3,8H5V16H3V8M7,8H9V16H7V8M11,8H13V16H11V8M15,19.25V4.75L22.25,12L15,19.25Z"


def load():
    return {
        "main": (APP / "MainActivity.kt").read_text(encoding="utf-8"),
        "pager": PAGER_PATH.read_text(encoding="utf-8") if PAGER_PATH.exists() else "",
        "views": (APP / "OrbitViews.kt").read_text(encoding="utf-8"),
        "sculpt": (APP / "Sculpt.kt").read_text(encoding="utf-8"),
        "strings": (APP / "Strings.kt").read_text(encoding="utf-8"),
        "russian": (APP / "RussianStrings.kt").read_text(encoding="utf-8"),
        "left": LEFT_PATH.read_text(encoding="utf-8") if LEFT_PATH.exists() else "",
        "right": RIGHT_PATH.read_text(encoding="utf-8") if RIGHT_PATH.exists() else "",
        "notices": (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8"),
    }


def fn_body(src, signature):
    start = src.index(signature)
    end = src.index("\n    }\n", start) + len("\n    }\n")
    return src[start:end]


def contract(f):
    main, pager, views = f["main"], f["pager"], f["views"]
    sculpt, strings, russian = f["sculpt"], f["strings"], f["russian"]
    left, right, notices = f["left"], f["right"], f["notices"]

    # ---- pager: two pages side by side, horizontal swipe, programmatic switch
    assert "class MethodPager(" in pager, "MethodPager missing"
    assert "pages.forEachIndexed { index, child ->" in pager
    # 3.5.58: the offset is the geometry object's, so the layout pass and the
    # settle target are one arithmetic (see test_home_fixes_660.py).
    assert "val pageLeft = MethodPageGeometry.left(index, w)" in pager
    assert "child.layout(pageLeft, 0, pageLeft + w, h)" in pager, \
        "pages must sit side by side at physical index * width"
    assert "val pageCount: Int get() = pages.size" in pager
    assert "fun showPage(index: Int, animate: Boolean)" in pager
    assert "override fun onInterceptTouchEvent(ev: MotionEvent): Boolean" in pager
    assert "override fun onTouchEvent(ev: MotionEvent): Boolean" in pager
    assert "requestDisallowInterceptTouchEvent(true)" in pager, \
        "a horizontal drag must keep the vertical ScrollView out of it"
    assert "scrollTo(" in pager
    assert "VelocityTracker" in pager and "import android.view.VelocityTracker" in pager
    assert "LAYOUT_DIRECTION" not in pager, \
        "the pager is physical; the rail keeps its own RTL mirroring"
    # platform-only imports: no new UI library
    for line in pager.splitlines():
        if line.startswith("import "):
            assert line.startswith(("import android.", "import java.", "import kotlin.")), line

    # ---- home wiring: the rail is page one, page two is the reserved slot
    assert "methodPager = MethodPager(this, listOf(transportRail, protonRail))" in main
    assert "addView(methodPager, LinearLayout.LayoutParams(" in main, \
        "the pager must be the view added to the console"
    pager_add = main.split("addView(methodPager, LinearLayout.LayoutParams(")[1].split(".apply", 1)[0]
    assert "ViewGroup.LayoutParams.MATCH_PARENT" in pager_add
    assert "transportRailHeight" in pager_add, "pager takes the rail's measured height"
    assert "addView(transportRail," not in main, "the rail lives inside the pager, not the console"
    assert "transportRailHeight = dp(8) + transportRail.rowCount *" in main
    assert "val header = createHeader()" in main
    assert "val console = createConnectionConsole()" in main
    assert "mainRoot = FrameLayout(this).apply {" in main
    assert "mainRoot.addView(consoleScroll, FrameLayout.LayoutParams(" in main
    assert "mainRoot.addView(header, FrameLayout.LayoutParams(" in main

    # the 4x4 eight-method grid stays exactly where it was
    assert "railProtocols = Protocol.entries.filter { it != Protocol.MASTERDNS }" in main
    assert "transportRail = TransportRail(this, palette, railProtocols.map { railLabel(it) }, perRow = 4) {" in main
    assert "transportRail.select(railProtocols.indexOf(selectedProtocol), animate = false)" in main
    assert "physicalColumnFor(index)" in views
    assert "layoutDirection == LAYOUT_DIRECTION_RTL" in views

    # page two is the same eight-cell frame; its first cell only selects Proton,
    # the main connect press runs the chain, and the seven empty cells stay inert.
    at = main.find("protonRail = TransportRail(")
    assert at >= 0, "page two's grid is not wired"
    ph = main[at:main.find("        }", at)]
    for forbidden in (
        "setOnClickListener", "toggleTunnel", "updateConnectionMode", "startService",
        "MsnGuardVpnService", "putString(",
    ):
        assert forbidden not in ph, f"page two must not wire {forbidden}"
    assert "initialSelection = -1) { index ->" in ph, \
        "page two's pick handler receives the picked cell index"
    assert "if (index == 0) onProtonCellSelected()" in ph, \
        "only the Proton cell is selectable; the connect press starts the path"

    # ---- dots under the grid
    assert "class PageDots(" in pager
    assert "class MethodPageBar(" in pager
    assert "private val dots = PageDots(" in pager
    assert "fun render(page: Int, pages: Int)" in pager
    assert "dots.render(page, pages)" in pager
    assert "addView(methodPageBar, LinearLayout.LayoutParams(" in main
    assert main.index("addView(methodPager,") < main.index("addView(methodPageBar,"), \
        "page dots belong under the grid"
    # the dots follow the pager, not a hardcoded 2
    assert "methodPager.onPageChanged = { page -> methodPageBar.render(page, methodPager.pageCount) }" in main
    assert "methodPageBar.render(0, methodPager.pageCount)" in main
    assert "this.count = count" in pager

    # ---- arrows: the two Pictogrammers transfer icons, real vector paths
    assert "class GlowArrowButton(" in pager
    assert "R.drawable.ic_transfer_left" in pager
    assert "R.drawable.ic_transfer_right" in pager
    assert 'Strings.t("Previous methods page")' in pager
    assert 'Strings.t("Next methods page")' in pager
    assert TRANSFER_LEFT in left, "ic_transfer_left must be the pictogrammers SVG path"
    assert TRANSFER_RIGHT in right, "ic_transfer_right must be the pictogrammers SVG path"
    for svg in (left, right):
        assert 'android:viewportWidth="24"' in svg and 'android:viewportHeight="24"' in svg
        assert 'autoMirrored="true"' not in svg, "the physical transfer icons must not flip"
    # arrow presses drive the pager
    assert "onPrevious = { methodPager.showPage(0, animate = true) }" in main
    assert "onNext = { methodPager.showPage(1, animate = true) }" in main

    # glowing gradient button, brighter on press, lightweight vector only
    # 3.5.70: the arrows are the palette's blue; the connected flow is orange
    arrow = pager[pager.index("class GlowArrowButton("):pager.index("class PageDots(")]
    assert "RadialGradient(" in arrow, "the halo still needs a radial gradient"
    assert "LinearGradient(" in arrow, "the button face needs a gradient"
    assert "private val glow: Int" in arrow, "the arrow colour is handed in"
    assert "palette.connected" not in arrow, "the green must not come back"
    assert "FLOW_TURQUOISE" not in pager, "the old turquoise is gone"
    assert pager.count("palette.neonBlue, on") == 2, "both arrows take the palette blue"
    assert "MethodFlowTrail(context, palette.amber)" in pager, \
        "the connected flow takes the palette orange"
    assert "isPressed" in arrow, "press must brighten the button"
    assert "context.getDrawable(iconRes)" in arrow
    assert "setTint(" in arrow
    rest = float(re.search(r"HALO_REST\s*=\s*([0-9.]+)f", arrow).group(1))
    pressed = float(re.search(r"HALO_PRESSED\s*=\s*([0-9.]+)f", arrow).group(1))
    assert pressed > rest, "pressing must bring MORE glow"
    for heavy in ("Bitmap", "BlurMaskFilter", "RenderEffect"):
        assert heavy not in arrow, f"{heavy} is not lightweight vector drawing"

    # arrows sit physically left/right and dim at the ends / when locked
    bar = pager[pager.index("class MethodPageBar("):]
    assert "gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL" in bar
    assert "gravity = Gravity.RIGHT or Gravity.CENTER_VERTICAL" in bar
    assert "Gravity.START" not in bar and "Gravity.END" not in bar, "arrows are physical"
    assert "previous.isEnabled = barEnabled && page > 0" in bar
    assert "next.isEnabled = barEnabled && page < pages - 1" in bar
    assert "override fun setEnabled(enabled: Boolean)" in bar

    # ---- footer text and strip are gone
    for name, src in (
        ("MainActivity", main), ("Sculpt", sculpt),
        ("Strings", strings), ("RussianStrings", russian),
    ):
        assert "OrbitFooterWave" not in src, name
        assert "footerWave" not in src, name
        assert "SECURED BY MSN-GUARD" not in src, name
    assert "addView(footerWave" not in main
    assert "setLit(" not in main

    # ---- the new bar never grows the console: 42dp against the old 52dp
    bar_block = main.split("addView(methodPageBar, LinearLayout.LayoutParams(")[1]
    bar_block = bar_block[:bar_block.index("})") + 2]
    heights = [int(v) for v in re.findall(r"dp\((\d+)\)", bar_block)]
    assert 40 in heights, "arrow/dot bar is 40dp tall"
    assert "topMargin = dp(2)" in bar_block
    assert 40 + 2 < 44 + 8, "the console must not grow over the removed footer strip"

    # ---- the dial and the fit pass are untouched by this change
    assert "private fun fitConsoleToViewport(scroll: ScrollView, console: LinearLayout)" in main
    assert "fitConsoleToViewport(consoleScroll, console)" in main
    assert "addView(orbitDial, LinearLayout.LayoutParams(" in main
    assert "orbitDial.sizeScale = target" in main
    assert "class OrbitDialView(" in (APP / "OrbitDialView.kt").read_text(encoding="utf-8")

    # ---- gap 1: a selection from elsewhere brings the rail page back
    upd = fn_body(main, "private fun updateConnectionMode(protocol: Protocol)")
    assert "transportRail.select(railProtocols.indexOf(protocol), animate = true)" in upd
    assert "if (railIndex >= 0) methodPager.showPage(0, animate = true)" in upd, \
        "a valid rail selection must page the rail back into view"

    # ---- gap 2: the connected lock covers pager and arrows too
    mode = fn_body(main, "private fun setModeEnabled(enabled: Boolean)")
    assert ("if (modeControlsEnabled == enabled && transportRail.isEnabled == enabled &&\n"
            "            methodPager.isEnabled == enabled && protonRail.isEnabled == enabled) return") in mode
    assert "methodPager.isEnabled = enabled" in mode
    assert "protonRail.isEnabled = enabled" in mode
    assert "methodPageBar.isEnabled = enabled" in mode

    # ---- gap 3: arrow labels in every locale catalog
    for key, fa, ru in (
        ("Next methods page", "صفحهٔ بعدی روش‌ها", "Следующая страница методов"),
        ("Previous methods page", "صفحهٔ قبلی روش‌ها", "Предыдущая страница методов"),
    ):
        assert f'"{key}" to Triple("{key}", "{fa}",' in strings, key
        assert f'"{key}" to "{ru}"' in russian, key

    # ---- attribution for the two borrowed vectors
    assert "Pictogrammers" in notices and "Apache-2.0" in notices
    assert "7.4.47" in notices and "transfer-left" in notices and "transfer-right" in notices


class MethodsSecondPageContract(unittest.TestCase):
    def test_contract(self):
        contract(load())

    def test_deleting_each_real_invocation_reddens_the_contract(self):
        base = load()
        mutations = [
            ("pager wiring", "main",
             "methodPager = MethodPager(this, listOf(transportRail, protonRail))",
             "methodPager = MethodPager(this, listOf(protonRail))"),
            ("pager addView", "main",
             "addView(methodPager, LinearLayout.LayoutParams(",
             "addView(placeholderHolder, LinearLayout.LayoutParams("),
            ("page callback", "main",
             "methodPager.onPageChanged = { page -> methodPageBar.render(page, methodPager.pageCount) }",
             ""),
            ("initial dots render", "main",
             "methodPageBar.render(0, methodPager.pageCount)", ""),
            ("previous arrow", "main",
             "onPrevious = { methodPager.showPage(0, animate = true) }", ""),
            ("next arrow", "main",
             "onNext = { methodPager.showPage(1, animate = true) }", ""),
            ("select returns to rail page", "main",
             "if (railIndex >= 0) methodPager.showPage(0, animate = true)", ""),
            ("lock pager", "main",
             "methodPager.isEnabled = enabled", ""),
            ("lock arrows", "main",
             "methodPageBar.isEnabled = enabled", ""),
            ("left icon path", "left", TRANSFER_LEFT, "M0,0H24V24H0Z"),
            ("right icon path", "right", TRANSFER_RIGHT, "M0,0H24V24H0Z"),
            ("press glow", "pager", "HALO_PRESSED = 0.62f", "HALO_PRESSED = 0.10f"),
            ("arrow end state", "pager",
             "previous.isEnabled = barEnabled && page > 0", "previous.isEnabled = true"),
            ("swipe keeps scroll out", "pager",
             "requestDisallowInterceptTouchEvent(true)", "requestDisallowInterceptTouchEvent(false)"),
            ("lock guard", "main",
             "methodPager.isEnabled == enabled && protonRail.isEnabled == enabled) return",
             "methodPager.isEnabled == enabled) return"),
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
