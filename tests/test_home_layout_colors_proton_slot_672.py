"""3.5.70 / 672 — home-screen section order, arrow/flow colours, Proton slot off.

Three UI-only contracts, each pinned at the real call site and each mutation
tested so deleting the behaviour turns the contract red:

1. Element order in the connection console: methodPager, then the chain-card
   slot (all five mutually exclusive occupants), then methodPageBar as the
   lowest element of that section. Every height and margin is unchanged, so the
   section's total height is unchanged and the dial keeps its size.
2. The two pager arrows take the palette's blue (neonBlue); the connected
   data-flow animation between them takes the palette's orange-closest amber.
   The page dots keep their own colours.
3. Selecting Proton disables the whole chain-card slot and paints it off
   (isEnabled=false, dimmed, no toggle path); picking any other method restores
   the slot's normal per-transport behaviour.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
PAGER = APP / "MethodPager.kt"
PALETTE = APP / "AppAppearance.kt"
ORBIT_CARDS = APP / "OrbitCards.kt"
SMART_SPLIT = APP / "SmartSplitCard.kt"
MIM = APP / "MimCard.kt"
WOW = APP / "WowModeCard.kt"
GOOL = APP / "GoolCard.kt"

SLOTS = "bindSlotHeight(chainCard, smartSplitCard, mimCard, goolCard, wgOverMasqueCard)"
CARDS = ("chainCard", "smartSplitCard", "mimCard", "goolCard", "wgOverMasqueCard")


def read(path):
    return path.read_text(encoding="utf-8")


def load():
    return {
        "main": read(MAIN),
        "pager": read(PAGER),
        "palette": read(PALETTE),
        "orbit": read(ORBIT_CARDS),
        "split": read(SMART_SPLIT),
        "mim": read(MIM),
        "wow": read(WOW),
        "gool": read(GOOL),
    }


def member(src, signature):
    """Body of one Kotlin member from its signature through its matching brace."""
    start = src.index(signature)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unterminated member: {signature!r}")


def block(src, start, end=None):
    at = src.index(start)
    if end is not None:
        stop = src.index(end, at + len(start))
        return src[at:stop]
    brace = src.index("{", at)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[at:i + 1]
    raise AssertionError(f"unterminated block: {start!r}")


def add_block(console, name):
    at = console.index(f"addView({name}, LinearLayout.LayoutParams(")
    end = console.index("})", at) + 2
    return console[at:end]


def console_contract(f):
    main = f["main"]
    console = member(main, "private fun createConnectionConsole()")
    pager_at = console.index("addView(methodPager, LinearLayout.LayoutParams(")
    card_ats = [
        console.index(f"addView({card}, LinearLayout.LayoutParams(")
        for card in CARDS
    ]
    bar_at = console.index("addView(methodPageBar, LinearLayout.LayoutParams(")
    bound_at = console.index(SLOTS)

    # 1. Order: pager -> chain-card slot -> page bar, page bar last.
    assert pager_at < min(card_ats), "the chain-card slot must sit under the pager"
    assert max(card_ats) < bar_at, "the page bar must sit below the chain-card slot"
    assert max(card_ats) < bound_at < bar_at, \
        "bindSlotHeight runs after the five occupants are added and before the page bar"
    assert console.rfind("addView(") == bar_at, \
        "methodPageBar is the lowest added element of this section"
    assert console.count("addView(methodPageBar,") == 1

    # 2. Every height and margin is exactly what it was.
    pager_block = add_block(console, "methodPager")
    assert "transportRailHeight" in pager_block
    assert "topMargin = dp(12)" in pager_block
    bar_block = add_block(console, "methodPageBar")
    assert "dp(40)" in bar_block
    assert "topMargin = dp(2)" in bar_block
    for card in CARDS:
        card_block = add_block(console, card)
        assert "dp(56)" in card_block, card
        assert "topMargin = dp(10)" in card_block, card

    # Total section height is the same set of heights and margins, just ordered:
    # pager (12 + transportRailHeight) + 5 cards (10 + 56) + bar (2 + 40).
    assert re.search(r"topMargin = dp\(12\)", pager_block)
    for card in CARDS:
        card_block = add_block(console, card)
        assert len(re.findall(r"dp\(56\)", card_block)) == 1, card
        assert len(re.findall(r"topMargin = dp\(10\)", card_block)) == 1, card
    assert len(re.findall(r"dp\(40\)", bar_block)) == 1
    assert len(re.findall(r"topMargin = dp\(2\)", bar_block)) == 1
    assert SLOTS in console


def color_contract(f):
    pager = f["pager"]
    palette = f["palette"]

    # The palette already carries blue and an orange-family amber; no new
    # colour system was invented.
    for blue in re.findall(r"neonBlue\s*=\s*0x([0-9A-Fa-f]{8})", palette):
        colour = int(blue, 16)
        r, g, b = (colour >> 16) & 0xFF, (colour >> 8) & 0xFF, colour & 0xFF
        assert b > r and b > g, f"palette.neonBlue is not blue: #{colour:08X}"
    for orange in re.findall(r"\bamber\s*=\s*0x([0-9A-Fa-f]{8})", palette):
        colour = int(orange, 16)
        r, g, b = (colour >> 16) & 0xFF, (colour >> 8) & 0xFF, colour & 0xFF
        assert r > g > b and r - b >= 0x40, f"palette.amber is not orange: #{colour:08X}"
    assert "FLOW_TURQUOISE" not in pager, "the old fixed turquoise is gone"

    # Every arrow construction site takes the palette blue.
    assert pager.count("GlowArrowButton(") == 3, "class plus exactly two arrows"
    arrow = block(pager, "class GlowArrowButton(", "class PageDots(")
    assert "private val glow: Int" in arrow, "the arrow takes its colour as a parameter"
    assert "Sculpt.lighten(glow" in arrow and "Sculpt.darken(glow" in arrow
    assert "palette.connected" not in arrow, "the old green is not on the arrow"
    assert "palette.neonBlue" not in arrow, "the arrow does not hardcode its colour"
    assert "R.drawable.ic_transfer_left,\n        Strings.t(\"Previous methods page\"), palette.neonBlue" in pager
    assert "R.drawable.ic_transfer_right,\n        Strings.t(\"Next methods page\"), palette.neonBlue" in pager

    # The connected animation between the arrows takes the palette amber.
    trail = block(pager, "class MethodFlowTrail(", "class MethodPageBar(")
    assert "private val flowColor: Int" in trail, "the flow takes its colour as a parameter"
    assert "Sculpt.withAlpha(flowColor" in trail
    assert "canvas.drawCircle(" in trail
    bar = block(pager, "class MethodPageBar(")
    assert "private val trail = MethodFlowTrail(context, palette.amber)" in bar, \
        "the connected flow is orange"
    assert "GlowArrowButton(" in bar
    assert "palette.neonBlue" in bar

    # Dots are not part of the animation and keep their own colours.
    dots = block(pager, "class PageDots(", "class MethodFlowTrail(")
    assert "palette.connected" in dots and "palette.faint" in dots
    assert "flowColor" not in dots and "neonBlue" not in dots and "amber" not in dots


def proton_contract(f):
    main = f["main"]

    # renderChainCard treats Proton as an off/disabled slot.
    rc = member(main, "private fun renderChainCard()")
    assert "val protonSelected = protonSelectedForDial" in rc
    assert "val applies = !protonSelected && chainApplies()" in rc
    assert 'protonSelected -> Strings.t("only for the PSIPHON and TOR transports")' in rc
    assert "chainCard.setUnavailable(reason, applicable = applies)" in rc
    assert "chainCard.setUnavailable(reason, applicable = true)" not in rc

    # Every other occupant is also unavailable while Proton is selected, and
    # each one's normal selectedProtocol rule is restored otherwise.
    for signature, protocol in (
        ("private fun renderSmartSplitCard()", "SHARD"),
        ("private fun renderMimCard()", "MASQUE"),
        ("private fun renderGoolCard()", "WARP_IN_WARP"),
        ("private fun renderWgOverCard()", "WIREGUARD"),
    ):
        body = member(main, signature)
        assert f"val applies = !protonSelectedForDial && selectedProtocol == Protocol.{protocol}" in body, \
            f"{signature} must disable its card for Proton and enable it for {protocol}"

    # Selecting Proton paints the slot; picking any other method restores it.
    select = member(main, "private fun onProtonCellSelected()")
    assert "renderChainCard()" in select, "selecting Proton must repaint the slot"
    assert select.index("renderChainCard()") > select.index("protonSelectedForDial = true")

    update = member(main, "private fun updateConnectionMode(protocol: Protocol)")
    assert "protonSelectedForDial = false" in update
    early_at = update.index("if (selectedProtocol == protocol) {")
    early = update[early_at:update.index("return", early_at)]
    assert "if (protonWasSelected)" in early
    assert "renderChainCard()" in early, \
        "re-picking the remembered method after Proton must re-enable the slot"
    assert update.index("protonSelectedForDial = false") < update.index("renderChainCard()")

    # All five occupants set isEnabled=false and dim when unavailable, and every
    # click path refuses to toggle while disabled (no touch, no change).
    chain = block(f["orbit"], "class ChainModeCard(")
    split = block(f["split"], "class SmartSplitCard(")
    mim = block(f["mim"], "class MimCard(")
    gool = block(f["gool"], "class GoolCard(")
    wow = block(f["wow"], "class WowModeCard(")
    for name, src in (("ChainModeCard", chain), ("SmartSplitCard", split),
                      ("MimCard", mim), ("GoolCard", gool)):
        assert "isEnabled = reason == null" in src, name
        assert "alpha = if (enabled) 1f else 0.45f" in src, name
    assert "if (!isEnabled) return@setOnClickListener" in chain
    assert "if (!isEnabled) return@setOnClickListener" in split
    assert "if (!isEnabled) return@setOnClickListener" in gool
    assert "if (!isEnabled) return" in mim
    assert "cell.isEnabled = reason == null" in wow
    assert "if (!isEnabled || isSelected) return@setOnClickListener" in wow
    assert "alpha = if (reason == null) 1f else 0.45f" in wow


class HomeLayoutColorsProtonSlot(unittest.TestCase):
    def test_element_order_and_unchanged_sizes(self):
        console_contract(load())

    def test_arrow_blue_flow_orange_dots_unchanged(self):
        color_contract(load())

    def test_proton_selected_disables_slot_and_other_method_restores_it(self):
        proton_contract(load())

    def test_removing_each_behaviour_reddens_its_contract(self):
        base = load()

        # --- order mutations
        console = member(base["main"], "private fun createConnectionConsole()")
        bar_block = add_block(console, "methodPageBar")
        moved = console.replace(bar_block, "", 1)
        moved = moved.replace(
            "addView(chainCard, LinearLayout.LayoutParams(",
            bar_block + "\n        addView(chainCard, LinearLayout.LayoutParams(",
            1,
        )
        bound_after = base["main"].replace("        " + SLOTS + "\n", "", 1)
        bound_after = bound_after.replace(
            "        addView(methodPageBar, LinearLayout.LayoutParams(",
            "        addView(methodPageBar, LinearLayout.LayoutParams(",
            1,
        )
        # Insert the bind call after the page bar's closing block.
        bar_end = bound_after.index("addView(methodPageBar, LinearLayout.LayoutParams(")
        bar_end = bound_after.index("})", bar_end) + 2
        bound_after = bound_after[:bar_end] + "\n        " + SLOTS + bound_after[bar_end:]
        order_cases = [
            ("page bar before chain slot", base["main"].replace(console, moved, 1)),
            ("page bar height changed",
             base["main"].replace("dp(40)", "dp(38)", 1)),
            ("bindSlotHeight after page bar", bound_after),
        ]
        for name, mutated in order_cases:
            with self.subTest(mutation=name):
                self.assertNotEqual(mutated, base["main"], name)
                with self.assertRaises(AssertionError):
                    console_contract({**base, "main": mutated})

        # --- colour mutations
        colour_cases = [
            ("arrow blue removed",
             base["pager"].replace(
                 "Strings.t(\"Previous methods page\"), palette.neonBlue",
                 "Strings.t(\"Previous methods page\"), palette.connected", 1)),
            ("flow orange removed",
             base["pager"].replace(
                 "MethodFlowTrail(context, palette.amber)",
                 "MethodFlowTrail(context, palette.neonBlue)", 1)),
            ("dots recoloured",
             base["pager"].replace(
                 "Sculpt.lighten(palette.connected, 0.45f)",
                 "Sculpt.lighten(palette.amber, 0.45f)", 1)),
        ]
        for name, mutated in colour_cases:
            with self.subTest(mutation=name):
                self.assertNotEqual(mutated, base["pager"], name)
                with self.assertRaises(AssertionError):
                    color_contract({**base, "pager": mutated})

        # --- Proton slot mutations
        proton_cases = [
            ("Proton does not disable mim",
             "main", "val applies = !protonSelectedForDial && selectedProtocol == Protocol.MASQUE",
             "val applies = selectedProtocol == Protocol.MASQUE"),
            ("Proton does not disable chain",
             "main", "val applies = !protonSelected && chainApplies()",
             "val applies = chainApplies()"),
            ("Proton selection does not repaint slot",
             "main", "        // Proton does not use the chain-card slot: paint it disabled and off so\n"
                     "        // the previous method's card cannot be toggled while Proton is selected.\n"
                     "        renderChainCard()\n", ""),
            ("re-pick does not restore slot",
             "main", "                // Re-picking the remembered page-one method must re-enable the\n"
                     "                // slot that the Proton selection disabled.\n"
                     "                renderChainCard()\n", ""),
            ("card no longer blocks disabled clicks",
             "orbit", "            if (!isEnabled) return@setOnClickListener\n", ""),
            ("card no longer dims when disabled",
             "orbit", "alpha = if (enabled) 1f else 0.45f", "alpha = 1f"),
        ]
        for name, key, old, new in proton_cases:
            with self.subTest(mutation=name):
                self.assertIn(old, base[key], name)
                mutated = base[key].replace(old, new, 1)
                with self.assertRaises(AssertionError):
                    proton_contract({**base, key: mutated})


if __name__ == "__main__":
    unittest.main()
