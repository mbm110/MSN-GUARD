"""3.4.60: the DNS introduction popup, the silenced coffee popup, the toast.

Three independent one-shot decisions, each pinned separately so a future edit
cannot quietly resurrect the coffee nag, translate the DNS copy, or restore the
wrong toast text:

* the coffee popup is off — but every part of it (the dialog, the arm/dismiss
  helpers, both state keys, the strings, the settings row) is still here, so
  deleting one return brings it back;
* the DNS popup appears once per install on the first visit to the DNS page,
  is Persian and RTL in every app language, and is acknowledged only by
  «خواندم و متوجه شدم»;
* the import toast no longer claims a MasterDNS share link when the link simply
  contained none.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"

MAIN = (SRC / "MainActivity.kt").read_text(encoding="utf-8")
STRINGS = (SRC / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (SRC / "RussianStrings.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")

TITLE = "📡 اتصال با DNS"
BODY = """دوستان،
روش‌های اتصال مبتنی بر DNS که در این بخش فراهم شده‌اند، تنها برای زمانی هستند که اینترنت ملی می‌شود و دسترسی به اینترنت بین‌الملل قطع می‌گردد.🌐⛔

در آن شرایط، از آنجا که همهٔ اتصالات بین‌الملل قطع است، اتصال تنها با کمک DNS امکان‌پذیر است؛ بنابراین سرعت آن‌ها قطعاً پایین است و نباید انتظار سرعت بالا داشته باشید. 🐢
برای اتصال به یک کانفیگ نیاز دارید؛ یک کانفیگ اختصاصی MSN-GUARD در این بخش قرار داده شده است. ✅
توجه داشته باشید که برای برقراری اتصال، ابتدا باید اسکن ریزالور انجام شود که زمان‌بر است؛ لطفاً چند دقیقه صبر کنید. ⏳
برای سرعت بهتر، به‌جای VPN از قابلیت SOCKS استفاده کنید؛ کافی است در تنظیمات، نوع تونل را روی SOCKS بگذارید. ⚡"""
OK_TEXT = "خواندم و متوجه شدم"
LATER_TEXT = "بعدا می‌خوانم"


def function_body(text, name):
    at = text.index("fun " + name + "(")
    opened = text.index("{", at)
    depth, cursor = 0, opened
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[at:cursor + 1]
        cursor += 1
    raise AssertionError(f"{name} has no closing brace")


class CoffeeIsSilencedNotDeleted(unittest.TestCase):
    """(الف) the popup never shows, and nothing else was stripped."""

    def body(self):
        return function_body(MAIN, "maybeShowCoffeePopup")

    def test_it_returns_before_any_work(self):
        body = self.body()
        first = [l.strip() for l in body.splitlines() if l.strip()][1:]
        # Skip the comment lines; the first statement must be the return.
        statements = [l for l in first if not l.strip().startswith("//")]
        self.assertEqual(statements[0], "return", statements[:3])
        self.assertIn("2026-12-06", body, "the dated off-switch comment is missing")

    def test_the_dialog_and_its_helpers_are_still_here(self):
        for name in ("showCoffeePopup", "dismissCoffeeAsLater", "armCoffeePopupLater"):
            self.assertIn("private fun " + name + "(", MAIN, name)
        self.assertIn("COFFEE_POPUP_STATE", MAIN)
        self.assertIn("COFFEE_POPUP_DUE_AT", MAIN)
        self.assertIn("COFFEE_POPUP_NEVER", MAIN)
        self.assertIn("COFFEE_POPUP_LATER", MAIN)
        self.assertIn("COFFEE_POPUP_UNDECIDED", MAIN)

    def test_the_copy_and_the_settings_row_are_untouched(self):
        for fragment in [
            "درود دوستان، بنده MSN-GUARD رو تنهایی ساختم",
            "☕ یه قهوه مهمونم کن",
            "مرسی که هستید.",
            "یک فنجان قهوه ☕",
        ]:
            self.assertIn(fragment, MAIN, fragment)
        self.assertIn("openLink(\"https://daramet.com/MSN.GUARD\")", MAIN)

    def test_the_three_ring_buttons_are_still_wired(self):
        for text in ("یه قهوه مهمونم کن ☕", "بعداً", "دیگه نشون نده"):
            self.assertIn('foxyActionButton("' + text + '", true)', MAIN)


class DnsPopupOneShot(unittest.TestCase):
    """(ب) a NEW key, set only by the acknowledgment."""

    def test_the_flag_is_a_new_key_of_its_own(self):
        self.assertIn('const val DNS_INTRO_POPUP_SEEN = "dns_intro_popup_seen"', MAIN)
        self.assertNotIn('DNS_INTRO_POPUP_SEEN = "coffee', MAIN)

    def test_absent_means_not_seen(self):
        self.assertIn("if (preferences().getBoolean(DNS_INTRO_POPUP_SEEN, false)) return",
                      function_body(MAIN, "maybeShowDnsIntroPopup"))

    def test_only_the_acknowledgment_sets_it(self):
        writes = re.findall(r"putBoolean\(DNS_INTRO_POPUP_SEEN,\s*true\)", MAIN)
        self.assertEqual(len(writes), 1, writes)
        body = function_body(MAIN, "showDnsIntroPopup")
        ok = body.index('foxyActionButton("' + OK_TEXT + '", true)')
        later = body.index('foxyActionButton("' + LATER_TEXT + '", true)')
        write_at = body.index("putBoolean(DNS_INTRO_POPUP_SEEN, true)")
        self.assertGreater(write_at, ok, "the flag must be set by the acknowledgment")
        self.assertLess(write_at, later, "the flag belongs to the FIRST button only")
        # «بعدا می‌خوانم» and the ✕ dismiss without writing anything.
        self.assertEqual(body.count("putBoolean(DNS_INTRO_POPUP_SEEN"), 1)
        self.assertIn('laterBtn.setOnClickListener { dialog.dismiss() }', body)
        self.assertIn('closeX.setOnClickListener { dialog.dismiss() }', body)


class DnsPopupCopyIsExact(unittest.TestCase):
    """(ج) the Persian text, character for character, emojis included."""

    def test_title(self):
        self.assertIn('label("' + TITLE + '", 22f, INK, TypefaceStyle.MEDIUM)', MAIN)

    def test_body_is_one_literal_expression_with_the_exact_lines(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        at = body.index("val body =")
        expr = body[at:body.index("val message =", at)]
        # Every line of the author's copy, in order, and the blank line between
        # the paragraphs is part of the copy rather than layout spacing.
        cursor = 0
        for line in BODY.splitlines(keepends=True):
            k = line.rstrip("\n")
            if k == "":
                nxt = expr.find('"\\n"', cursor)
            else:
                nxt = expr.find('"' + k + '\\n"', cursor)
            self.assertGreaterEqual(nxt, 0, f"missing line: {k!r}")
            cursor = nxt
        self.assertNotIn("Strings.t(", expr)

    def test_buttons(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        self.assertIn('foxyActionButton("' + OK_TEXT + '", true)', body)
        self.assertIn('foxyActionButton("' + LATER_TEXT + '", true)', body)


class DnsPopupIsPersianOnly(unittest.TestCase):
    """(د) no translation rows, no Strings.t — Persian in every language."""

    def test_no_table_entry_anywhere(self):
        for line in (TITLE, OK_TEXT, LATER_TEXT):
            self.assertNotIn('"' + line + '" to', STRINGS)
            self.assertNotIn('"' + line + '"', RUSSIAN)
        first = BODY.splitlines()[1]
        self.assertNotIn(first, STRINGS)
        self.assertNotIn(first, RUSSIAN)

    def test_the_dialog_never_asks_the_language(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        self.assertNotIn("AppLanguage.current()", body)
        self.assertNotIn("Strings.t(", body)

    def test_the_strings_live_in_exactly_one_file(self):
        self.assertIn(BODY.splitlines()[1], MAIN)


class DnsPopupIsAlwaysRtl(unittest.TestCase):
    """(ه) RTL out loud, in every view that carries text."""

    def setUp(self):
        self.body = function_body(MAIN, "showDnsIntroPopup")

    def test_the_card_is_pinned_rtl(self):
        card = self.body[self.body.index("val card = LinearLayout(this)"):]
        self.assertIn("layoutDirection = View.LAYOUT_DIRECTION_RTL", card[:600])
        self.assertIn("roundedBackground(SURFACE, 28, SURFACE)", card[:600])
        self.assertIn("setPadding(dp(24), dp(10), dp(24), dp(24))", card[:600])

    def test_title_and_body_say_rtl(self):
        title_at = self.body.index('label("' + TITLE + '"')
        self.assertIn("textDirection = View.TEXT_DIRECTION_RTL", self.body[title_at:title_at + 300])
        self.assertIn("gravity = Gravity.CENTER_HORIZONTAL", self.body[title_at:title_at + 300])
        body_at = self.body.index("val message = label(")
        message = self.body[body_at:body_at + 400]
        self.assertIn("textDirection = View.TEXT_DIRECTION_RTL", message)
        self.assertIn("gravity = Gravity.RIGHT", message)
        self.assertIn('faceFor("fa")', message)

    def test_the_window_is_rtl_even_when_mirror_dialog_would_say_ltr(self):
        window = self.body[self.body.index("dialog.window?.apply"):]
        self.assertIn("mirrorDialog(dialog)", window)
        self.assertIn("decorView.layoutDirection = View.LAYOUT_DIRECTION_RTL", window)
        self.assertIn("setDimAmount(0.62f)", window)
        self.assertIn("setGravity(Gravity.BOTTOM)", window)


class DnsPopupWiring(unittest.TestCase):
    """(و) hooked on the DNS page, and (ز) the coffee palette."""

    def test_it_is_hooked_when_the_dns_tab_is_shown(self):
        tab = function_body(MAIN, "showHomeTab")
        self.assertIn("masterDnsPage?.post { maybeShowDnsIntroPopup() }", tab)
        at = tab.index("masterDnsPage?.post")
        self.assertLess(tab.index("if (dns) {"), at)

    def test_dialog_shell_matches_the_coffee_family(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        for line in ("dialog.setCancelable(true)", "dialog.setCanceledOnTouchOutside(false)",
                     "requestWindowFeature(Window.FEATURE_NO_TITLE)",
                     "val scroll = ScrollView(this)", "setGravity(Gravity.BOTTOM)",
                     "setLayout(WindowManager.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)"):
            self.assertIn(line, body, line)

    def test_green_ring_and_text_are_the_coffee_green(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        at = body.index('foxyActionButton("' + OK_TEXT + '", true)')
        block = body[at:at + 400]
        self.assertIn("setTextColor(foxyC(0xFF27C93F, 0xFF0A7340))", block)
        self.assertIn("roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFF27C93F, 0xFF17A05E), 2)", block)

    def test_red_ring_and_text_are_the_never_red(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        at = body.index('foxyActionButton("' + LATER_TEXT + '", true)')
        block = body[at:at + 400]
        self.assertIn("setTextColor(foxyC(0xFFFF5F56, 0xFFDC2626))", block)
        self.assertIn("roundedBackground(Color.TRANSPARENT, 10, foxyC(0xFFFF5F56, 0xFFDC2626), 2)", block)

    def test_buttons_are_44dp_in_a_rtl_row(self):
        body = function_body(MAIN, "showDnsIntroPopup")
        self.assertIn("0, dp(44)", body)
        row = body[body.index("val buttonsRow = LinearLayout(this)"):]
        self.assertIn("layoutDirection = View.LAYOUT_DIRECTION_RTL", row[:300])


class ImportToast(unittest.TestCase):
    """(ح) the old claim is gone; the new key exists in all four languages."""

    OLD_KEY = "Not a " + "MasterDNS share link"

    def test_the_old_key_survives_nowhere(self):
        for path in SRC.glob("*.kt"):
            self.assertNotIn(self.OLD_KEY, path.read_text(encoding="utf-8"), path.name)
        for path in (ROOT / "tests").glob("*.py"):
            if path.name == pathlib.Path(__file__).name:
                continue
            self.assertNotIn(self.OLD_KEY, path.read_text(encoding="utf-8"), path.name)
        for path in (ROOT / "app" / "src" / "test").rglob("*.kt"):
            self.assertNotIn(self.OLD_KEY, path.read_text(encoding="utf-8"), path.name)

    def test_the_new_key_has_all_four_values(self):
        self.assertIn(
            '"No share link found" to Triple("No share link found", "لینک اشتراکی پیدا نشد", "未找到分享链接"),',
            STRINGS)
        self.assertIn('"No share link found" to "Ссылка не найдена",', RUSSIAN)

    def test_the_import_failure_toast_uses_it(self):
        finish = function_body(MAIN, "finishMasterDnsImport")
        self.assertIn('toastShort(Strings.t("No share link found"))', finish)
        self.assertEqual(finish.count("No share link found"), 1)


class Version(unittest.TestCase):
    """(ط)"""

    def test_version(self):
        self.assertIn("versionCode = 593", GRADLE)
        self.assertIn('versionName = "3.4.85"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
