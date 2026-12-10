"""3.4.91: "Healthy resolvers before connect" on the Locked Profile page too.

3.4.90 put the row on the ordinary editor page only. A locked profile shows the
rows it is allowed to change — Parallel MTU tests and Fast mode are already
there — and the early-start target belongs with them, because it is the same
kind of thing: a connect-time number the sender of the profile may want
different.

The whole point of this request is that the row must not be decoration:

  * it is the SAME view the ordinary page uses, re-parented into the locked
    body (a second copy would be a second control writing one state),
  * `saveLockedProfileEdits` writes it — that is the line whose absence would
    leave the number on screen and out of the config,
  * the saved value is what the TOML key renders and what the SOCKS-proxy gate
    reads, so both modes get it,
  * and at the default 8 nothing behaves differently from 3.4.90.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
V = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (V / name).read_text(encoding="utf-8")


UI = read("MainActivity.kt")
CONFIGS = read("MasterDnsConfigs.kt")
ENGINE = read("MasterDnsEngine.kt")
SERVICE = read("MsnGuardVpnService.kt")
STRINGS = read("Strings.kt")
RU = read("RussianStrings.kt")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")

LABEL = "Healthy resolvers before connect"


def block(source, start_marker, end_marker=None, braces=False):
    at = source.index(start_marker)
    if braces:
        depth, started = 0, False
        for i in range(at, len(source)):
            if source[i] == "{":
                depth += 1
                started = True
            elif source[i] == "}":
                depth -= 1
                if started and depth == 0:
                    return source[at:i + 1]
        raise AssertionError(f"{start_marker} body not closed")
    end = source.index(end_marker, at)
    return source[at:end]


LOCKED_ROWS = block(UI, "val applyLockedRows: () -> Unit = {", braces=True)
LOCKED_SAVE = block(UI, "private fun saveLockedProfileEdits(", braces=True)
ORDINARY_SAVE = block(UI, "private fun saveMasterDnsConfig(", braces=True)
PROXY = block(SERVICE, "private fun startMasterDnsProxy(", braces=True)


class TheRowIsOnTheLockedPage(unittest.TestCase):
    def test_the_locked_body_carries_it(self):
        self.assertIn("reparent(basicBody, healthyResolversRow)", LOCKED_ROWS)

    def test_it_sits_after_fast_and_before_the_resolvers(self):
        self.assertLess(
            LOCKED_ROWS.index("reparent(basicBody, fastRow)"),
            LOCKED_ROWS.index("reparent(basicBody, healthyResolversRow)"),
        )
        self.assertLess(
            LOCKED_ROWS.index("reparent(basicBody, healthyResolversRow)"),
            LOCKED_ROWS.index("if (resolverHost.parent == null)"),
        )

    def test_it_is_the_shared_dropdown_and_not_a_second_control(self):
        at = UI.index("val healthyResolversRow = run {")
        row = UI[at:UI.index("legacyHost.addView(healthyResolversRow)", at)]
        self.assertIn("masterDnsDropdown(", row)
        self.assertNotIn("MaterialSwitch(", row)
        self.assertNotIn("AutoCompleteTextView(", row)
        self.assertIn(LABEL, row)

    def test_one_view_two_pages(self):
        # The locked body re-parents the view the ordinary page put in its own
        # container: one construction, one control, one state.
        self.assertEqual(UI.count("val healthyResolversRow"), 1)
        self.assertIn("legacyHost.addView(healthyResolversRow)", UI)
        self.assertNotIn("healthyResolversRow = run", LOCKED_ROWS)

    def test_the_initial_value_is_the_profiles_own(self):
        self.assertIn(
            "existing?.healthyResolvers ?: MasterDnsConfigs.HEALTHY_RESOLVERS_DEFAULT",
            UI,
        )
        at = UI.index("val healthyResolversRow = run {")
        row = UI[at:UI.index("legacyHost.addView(healthyResolversRow)", at)]
        self.assertIn("options.indexOf(masterDnsHealthyResolvers)", row)
        self.assertIn("HEALTHY_RESOLVERS_DEFAULT", row)


class TheHintUnderTheDropdown(unittest.TestCase):
    HINT = ("A higher number means a later first connection, but better "
            "connection quality and speed.")

    def row_slice(self):
        at = UI.index("val healthyResolversRow = run {")
        return UI[at:UI.index("legacyHost.addView(healthyResolversRow)", at)]

    def test_the_hint_is_inside_the_row(self):
        # Inside the row's own view means the locked page inherits it with the
        # row itself — there is no second place to forget.
        row = self.row_slice()
        self.assertIn(f'Strings.t("{self.HINT}")', row)
        self.assertIn("block.addView(label(", row)

    def test_it_is_built_like_the_mtu_caption(self):
        row = self.row_slice()
        self.assertIn("12.5f, MUTED", row)
        self.assertIn("topMargin = dp(6)", row)
        # The MTU caption this copies, for the grammar of the claim.
        mtu = UI[UI.index("val mtuCaptionRow = label("):]
        mtu = mtu[:mtu.index("\n        }\n")]
        self.assertIn("12.5f, MUTED", mtu)
        self.assertIn("topMargin = dp(6)", mtu)

    def test_the_hint_exists_in_all_three_languages(self):
        rows = [l for l in STRINGS.splitlines() if f'"{self.HINT}" to Triple(' in l]
        self.assertEqual(len(rows), 1)
        en, fa, zh = re.search(r'to Triple\("(.*?)", "(.*?)", "(.*?)"\)', rows[0]).groups()
        self.assertEqual(en, self.HINT)
        self.assertEqual(fa, "عدد بیشتر یعنی اتصال اول دیرتر\u060c ولی کیفیت و سرعت اتصال بهتر می\u200cشود.")
        self.assertEqual(zh, "数值越大，首次连接越慢，但连接质量和速度更好。")
        ru = [l for l in RU.splitlines() if f'"{self.HINT}" to "' in l]
        self.assertEqual(len(ru), 1)
        self.assertIn("Чем больше число, тем позже первое подключение", ru[0])


class TheLockedSaveIsReal(unittest.TestCase):
    def test_the_locked_save_writes_the_number(self):
        self.assertIn("healthyResolvers = masterDnsHealthyResolvers", LOCKED_SAVE)

    def test_the_ordinary_save_still_writes_it(self):
        self.assertIn("healthyResolvers = masterDnsHealthyResolvers", ORDINARY_SAVE)

    def test_the_lock_terms_are_untouched(self):
        # The request names them: lock, password, expiry and device id stay as
        # they are, copied through untouched.
        for term in ("isLocked", "lockPasswordHash", "expirationDate", "boundDeviceId", "allowSharing"):
            self.assertNotIn(f"{term} = masterDns", LOCKED_SAVE)
        self.assertIn("existing.copy(", LOCKED_SAVE)

    def test_the_locked_save_is_the_one_the_locked_page_calls(self):
        self.assertIn("if (lockedView) saveLockedProfileEdits(existing)", UI)


class TheSavedValueReachesBothModes(unittest.TestCase):
    def test_the_toml_key_renders_from_the_config(self):
        self.assertIn('"MTU_EARLY_START_TARGET = ${config.healthyResolvers}"', ENGINE)

    def test_the_proxy_gate_reads_the_config(self):
        self.assertIn("awaitDnsEarlyStart(config.healthyResolvers)", PROXY)

    def test_the_field_is_the_one_both_saves_write(self):
        # One property, read by the renderer and the gate, written by both save
        # paths — no per-page copy of the value.
        self.assertEqual(UI.count("private var masterDnsHealthyResolvers"), 1)
        self.assertIn("healthyResolvers = masterDnsHealthyResolvers", UI)


class TheTranslationsAreThere(unittest.TestCase):
    def test_all_three_languages_carry_the_label(self):
        rows = [l for l in STRINGS.splitlines() if f'"{LABEL}" to Triple(' in l]
        self.assertEqual(len(rows), 1, "the label must have exactly one row")
        row = rows[0]
        match = re.search(r'to Triple\("(.*?)", "(.*?)", "(.*?)"\)', row)
        self.assertIsNotNone(match)
        en, fa, zh = match.groups()
        self.assertEqual(en, LABEL)
        self.assertEqual(fa, "ریزالور سالم پیش از اتصال")
        self.assertEqual(zh, "连接前的健康解析器")

    def test_russian_carries_it(self):
        rows = [l for l in RU.splitlines() if f'"{LABEL}" to "' in l]
        self.assertEqual(len(rows), 1)
        self.assertIn("Рабочих резолверов до подключения", rows[0])

    def test_none_of_them_is_left_in_english(self):
        for table in (STRINGS, RU):
            row = next(l for l in table.splitlines() if f'"{LABEL}"' in l)
            self.assertNotEqual(row.strip(), f'"{LABEL}" to "{LABEL}",')

    def test_the_row_asks_the_catalogue_not_a_literal(self):
        at = UI.index("val healthyResolversRow = run {")
        row = UI[at:UI.index("legacyHost.addView(healthyResolversRow)", at)]
        self.assertIn('Strings.t("Healthy resolvers before connect")', row)

    def test_the_persian_value_starts_in_arabic_script(self):
        # No U+200F is needed: the first strong character is RTL already, and
        # t() would skip a doubled mark.
        zh_row = next(l for l in STRINGS.splitlines() if f'"{LABEL}" to Triple(' in l)
        match = re.search(r'to Triple\(".*?", "(.*?)",', zh_row)
        self.assertIsNotNone(match)
        fa = match.group(1)
        self.assertFalse(fa.startswith("\u200f"))
        self.assertTrue(fa[0].isalpha() and "\u0600" <= fa[0] <= "\u06ff")


class EightStillBehavesLikeThreeFourNinety(unittest.TestCase):
    def test_the_default_did_not_move(self):
        self.assertIn("const val HEALTHY_RESOLVERS_DEFAULT = 8", CONFIGS)
        self.assertIn("val HEALTHY_RESOLVERS_OPTIONS: List<Int> = listOf(8, 32, 40)", CONFIGS)

    def test_the_config_field_still_defaults_to_it(self):
        self.assertIn("val healthyResolvers: Int = HEALTHY_RESOLVERS_DEFAULT", CONFIGS)

    def test_an_old_entry_still_reads_as_eight(self):
        lines = [l for l in CONFIGS.splitlines() if 'optInt("healthy"' in l]
        self.assertTrue(lines)
        self.assertTrue(all("HEALTHY_RESOLVERS_DEFAULT" in l for l in lines))

    def test_nothing_else_in_the_locked_page_changed(self):
        # The rows the locked page already owned are still added, in order.
        order = [
            "basicBody.addView(lockedHeaderHost)",
            "basicBody.addView(lockedIdentityRow)",
            'reparent(basicBody, rowViews["mtuParallel"])',
            "reparent(basicBody, mtuCaptionRow)",
            "reparent(basicBody, fastRow)",
            "reparent(basicBody, healthyResolversRow)",
        ]
        positions = [LOCKED_ROWS.index(x) for x in order]
        self.assertEqual(positions, sorted(positions))


class VersionAndShape(unittest.TestCase):
    def test_version_moved_one_step(self):
        self.assertIn("versionCode = 599", GRADLE)
        self.assertIn('versionName = "3.4.91"', GRADLE)


if __name__ == "__main__":
    unittest.main()
