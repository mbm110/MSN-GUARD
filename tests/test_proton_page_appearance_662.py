"""3.5.60 / 662 — the Proton page dressed in the Foxy page's own pieces.

The page already carried the Foxy card and the Foxy-plated button fills. Three
pieces of the Foxy page were still missing and are pinned here:

1. the official mark beside the page title, at 22dp — the same size the
   PSIPHON section icon uses in Settings;
2. the action buttons as the Foxy big button: full width, 44dp tall;
3. the rows as the Foxy framed rows: 16 radius, 52dp minimum height, the
   surface fill and a hairline stroke — in both palettes.

Deleting any of these real call sites turns the matching check red (the
mutation tests at the end), so the pins cannot go quiet by themselves.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
MAIN = APP / "MainActivity.kt"
GRADLE = ROOT / "app/build.gradle.kts"


def src(path):
    return path.read_text(encoding="utf-8")


def fn(text, signature):
    """A function body from its signature to the matching class-level brace."""
    at = text.find(signature)
    assert at >= 0, f"missing signature: {signature!r}"
    stop = text.find("\n    }\n", at)
    assert stop >= 0, f"no end brace for {signature!r}"
    return text[at:stop + len("\n    }\n")]


def branches(text):
    """Every `"name" -> ...` branch of the page's when(option) block."""
    at = text.find("for (option in ProtonPage.options(state))")
    assert at >= 0, "the page's option loop is missing"
    stop = text.find("content.addView(card", at)
    assert stop >= 0, "the page's option loop has no end"
    body = text[at:stop]
    parts = re.split(r'\n\s+"(\w+)" -> ', body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


OPEN_SIG = "    private fun openProtonSettingScreen() {"
RENDER_SIG = "    private fun protonRenderPage(content: LinearLayout) {"
ACCOUNT_ROW_SIG = "    private fun protonAccountRow(account: ProtonPage.Account): View {"
NODE_ROW_SIG = "    private fun protonNodeRow(node: ProtonPage.Node): View {"
PICK_ROW_SIG = "    private fun protonPickRow("
SERVER_SECTION_SIG = "    private fun protonServerSection(account: ProtonPage.Account): View {"

# The Foxy big button: full width, 44dp tall (the Foxy page's sendCodeBtn).
FOXY_BUTTON_HEIGHT = "ViewGroup.LayoutParams.MATCH_PARENT, dp(44)"

# The Foxy framed row: fill = surface, radius 16, 52dp minimum, 14/12 padding.
FOXY_ROW_FILL = "foxyC(SURFACE.toLong(), 0xFFFFFFFF)"
FOXY_ROW_STROKE = "foxyC(DIVIDER.toLong(), 0xFFD7DFE5)"


def title_icon_ok(text):
    opener = fn(text, OPEN_SIG)
    if "R.drawable.ic_proton" not in opener:
        return False
    if "LinearLayout.LayoutParams(dp(22), dp(22))" not in opener:
        return False
    back = opener.index("createHeaderBackButton")
    icon = opener.index("R.drawable.ic_proton")
    title = opener.index("Strings.t(ProtonPage.TITLE)")
    return back < icon < title


def action_sizes_ok(text):
    render = fn(text, RENDER_SIG)
    if "fun addAction" not in render:
        return False
    adder = render[render.index("fun addAction"):]
    adder = adder[:adder.index("\n        }")]
    if FOXY_BUTTON_HEIGHT not in adder:
        return False
    by_branch = branches(text)
    for option in ("guest", "login", "add_account", "refresh_status", "cancel_job", "verify"):
        if "addAction(protonButton(" not in by_branch.get(option, ""):
            return False
    # The authenticator row's submit keeps the same 44dp beside its field.
    if "dp(44)" not in by_branch.get("totp", ""):
        return False
    # The server section's refresh button is the same 44dp tall.
    section = fn(text, SERVER_SECTION_SIG)
    return "ViewGroup.LayoutParams.WRAP_CONTENT, dp(44)" in section


def rows_are_foxy(text):
    for signature in (ACCOUNT_ROW_SIG, NODE_ROW_SIG):
        body = fn(text, signature)
        if "Sculpt.sculptedBackground" not in body:
            return False
        if FOXY_ROW_FILL not in body:
            return False
        if "minimumHeight = dp(52)" not in body:
            return False
        if "setPadding(dp(14), dp(12), dp(14), dp(12))" not in body:
            return False
        if not re.search(r"\n\s+16,\n\s+stroke = ", body):
            return False
        # The selected account row keeps the violet stroke; everything else
        # carries the Foxy hairline.
        if FOXY_ROW_STROKE not in body:
            return False
        if signature == ACCOUNT_ROW_SIG and "foxyViolet()" not in body:
            return False
    pick = fn(text, PICK_ROW_SIG)
    if "Sculpt.sculptedBackground" not in pick:
        return False
    if FOXY_ROW_FILL not in pick:
        return False
    if "minimumHeight = dp(52)" not in pick:
        return False
    if "setPadding(dp(14), dp(8), dp(14), dp(8))" not in pick:
        return False
    if not re.search(r"\n\s+16,\n\s+stroke = ", pick) or "foxyViolet()" not in pick:
        return False
    # Non-selected rows carry the same hairline stroke as the Foxy rows.
    return FOXY_ROW_STROKE in pick


class Version(unittest.TestCase):

    def test_version_is_3_5_60_and_code_662(self):
        g = src(GRADLE)
        self.assertIn('versionName = "3.5.60"', g)
        self.assertIn("versionCode = 662", g)


class ProtonPageAppearance(unittest.TestCase):

    def test_title_icon_is_the_official_mark_at_the_psiphon_size(self):
        m = src(MAIN)
        self.assertTrue(title_icon_ok(m), "the official mark must sit beside the title at 22dp")
        # the same 22dp the PSIPHON section icon uses in Settings
        psiphon = m[m.index('expandableSection(Strings.t("PSIPHON")'):]
        self.assertIn("iconSizeDp = 22", psiphon[:psiphon.index("{ body ->")])
        # and the Proton section keeps that same 22dp
        proton = m[m.index('expandableSection(Strings.t(ProtonPage.TITLE), id = "PROTON"'):]
        self.assertIn("iconSizeDp = 22", proton[:proton.index("{ body ->")])

    def test_card_is_the_foxy_account_card(self):
        render = fn(src(MAIN), RENDER_SIG)
        self.assertIn("foxyC(SURFACE_VARIANT.toLong(), 0xFFFFFFFF), 18, stroke = foxyC(DIVIDER.toLong(), 0xFFD7DFE5)", render)
        self.assertIn("setPadding(dp(16), dp(14), dp(16), dp(16))", render)
        self.assertIn("foxySectionHead(Strings.t(ProtonPage.ACCOUNTS))", render)

    def test_action_buttons_are_the_foxy_big_button(self):
        self.assertTrue(action_sizes_ok(src(MAIN)), "every action button must be the full-width 44dp Foxy button")

    def test_rows_are_the_foxy_framed_rows(self):
        self.assertTrue(rows_are_foxy(src(MAIN)), "rows must use the Foxy framed-row geometry and fill")

    # ── mutations: deleting the real call sites turns the checks red ───────

    def test_deleting_the_title_icon_turns_the_pin_red(self):
        m = src(MAIN)
        mutated = m.replace("setImageResource(R.drawable.ic_proton)", "")
        self.assertNotIn("R.drawable.ic_proton", fn(mutated, OPEN_SIG))
        self.assertFalse(title_icon_ok(mutated))

    def test_deleting_the_button_adder_geometry_turns_the_pin_red(self):
        m = src(MAIN)
        mutated = m.replace(FOXY_BUTTON_HEIGHT, "ViewGroup.LayoutParams.MATCH_PARENT, dp(36)")
        self.assertFalse(action_sizes_ok(mutated))

    def test_deleting_a_row_frame_turns_the_pin_red(self):
        m = src(MAIN)
        mutated = m.replace("minimumHeight = dp(52)", "")
        self.assertFalse(rows_are_foxy(mutated))


if __name__ == "__main__":
    unittest.main()
