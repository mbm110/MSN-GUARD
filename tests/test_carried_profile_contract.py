"""3.4.58: the carried profile, the internet import, and the scanner gap.

The carried link itself must never appear in this file — or in any other — as
a literal, so the scheme is assembled from pieces here the same way the app
does it, and the payload is only ever handled as bytes.
"""

import base64
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
UI = (SRC / "MainActivity.kt").read_text(encoding="utf-8")
CONFIGS = (SRC / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
STRINGS = (SRC / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (SRC / "RussianStrings.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")

SCHEME = "".join(["ms", "n-", "enc", "://"])
HOSTS = ("Sculpt.kt", "RemotePolicy.kt")


def slice_between(text, start, end):
    at = text.index(start)
    return text[at:text.index(end, at)]


def declared(text, pattern):
    return re.findall(pattern, text)


def enclosing(path, needle):
    """Name of the object/class that physically contains `needle` in `path`."""
    text = path.read_text(encoding="utf-8")
    at = text.index(needle)
    name = None
    for match in re.finditer(r"^(?:internal |private |public )?(object|class) (\w+)[^{]*\{", text, re.M):
        opened = text.index("{", match.start())
        depth, cursor = 0, opened
        while cursor < len(text):
            if text[cursor] == "{":
                depth += 1
            elif text[cursor] == "}":
                depth -= 1
                if depth == 0:
                    break
            cursor += 1
        if opened < at < cursor:
            name = match.group(2)
    return name


def stitch():
    """Rebuilds the link exactly the way MainActivity.revealCarriedProfile does."""
    sculpt = (SRC / "Sculpt.kt").read_text(encoding="utf-8")
    remote = (SRC / "RemotePolicy.kt").read_text(encoding="utf-8")
    a = re.findall(r'"([^"]*)"', slice_between(sculpt, "WEAVE_A = arrayOf(", ")"))
    b = re.findall(r'"([^"]*)"', slice_between(remote, "WEAVE_B = arrayOf(", ")"))
    order_match = re.search(r"WEAVE_ORDER = intArrayOf\(([^)]+)\)", sculpt)
    order = [int(n.strip()) for n in order_match.group(1).split(",") if n.strip()]
    pool = a + b
    return "".join(pool[order[p]][::-1] for p in range(len(order))), pool, order


class CarriedProfile(unittest.TestCase):

    def test_no_file_in_the_seed_path_spells_the_link_out(self):
        for path in (SRC / "MainActivity.kt", SRC / "Sculpt.kt", SRC / "RemotePolicy.kt"):
            self.assertNotIn(SCHEME, path.read_text(encoding="utf-8"), path.name)

    def test_the_pieces_are_many_and_live_in_two_existing_files(self):
        _, pool, order = stitch()
        self.assertGreaterEqual(len(pool), 8)
        self.assertEqual(len(pool), len(order))
        for name in HOSTS:
            self.assertTrue((SRC / name).exists(), name)

    def test_the_stitched_string_is_a_real_frame(self):
        packed, _, _ = stitch()
        link = base64.b64decode(packed).decode()
        self.assertTrue(link.startswith(SCHEME))
        payload = link.split(SCHEME, 1)[1]
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4))
        self.assertEqual(1, raw[0], "version byte of a locked profile")

    def test_pieces_live_inside_their_objects(self):
        # The first attempt appended them before the file's last brace, which is
        # inside the last class in Sculpt.kt, not inside `object Sculpt`. Every
        # string test still passed; the compiler said "Unresolved reference".
        self.assertEqual("Sculpt", enclosing(SRC / "Sculpt.kt", "WEAVE_A"))
        self.assertEqual("Sculpt", enclosing(SRC / "Sculpt.kt", "WEAVE_ORDER"))
        self.assertEqual("RemotePolicy", enclosing(SRC / "RemotePolicy.kt", "WEAVE_B"))

    def test_order_is_a_permutation(self):
        _, pool, order = stitch()
        self.assertEqual(sorted(range(len(pool))), sorted(order))

    def test_pieces_are_stored_out_of_order(self):
        packed, pool, order = stitch()
        naive = [c[::-1] for c in pool]
        self.assertNotEqual("".join(naive), packed, "order array must do work")

    def test_files_and_constant_names_are_neutral(self):
        banned = ("config", "link", "seed", "bundle", "default", "msn", "enc")
        for name in HOSTS:
            lowered = name.lower()
            for word in banned:
                self.assertNotIn(word, lowered, name)
        for name in HOSTS:
            body = (SRC / name).read_text(encoding="utf-8")
            for const in declared(body, r"internal val (\w+)"):
                for word in banned:
                    self.assertNotIn(word, const.lower(), "%s declares %s" % (name, const))


class Seed(unittest.TestCase):

    def seed(self):
        return slice_between(UI, "private fun seedCarriedProfile()", "private fun importMasterDnsConfigsFromInternet()")

    def test_it_runs_once_and_the_flag_is_written_before_the_attempt(self):
        body = self.seed()
        self.assertLess(body.index("getBoolean(CARRY_FLAG, false)"), body.index("putBoolean(CARRY_FLAG, true)"))
        self.assertLess(body.index("putBoolean(CARRY_FLAG, true)"), body.index("importShareLinks"))

    def test_the_flag_key_is_new_and_clean(self):
        key = re.search(r'CARRY_FLAG = "([^"]+)"', UI).group(1)
        self.assertEqual("profile_carrier_seeded", key)
        for old in ("masterdns_selection_v2", "first_run", "install_id"):
            self.assertNotEqual(old, key)

    def test_it_goes_through_the_ordinary_import_without_a_dialog(self):
        body = self.seed()
        self.assertIn("importShareLinks(this, text, askPassword = null)", body)
        self.assertNotIn("askPasswordDialog", body)

    def test_a_same_server_profile_is_not_duplicated(self):
        self.assertIn("MasterDnsConfigs.holdsSameServer(this, text)", self.seed())
        holds = slice_between(CONFIGS, "fun holdsSameServer(", "Outcome of one paste")
        self.assertIn("it.engine == incoming.engine", holds)
        self.assertIn("it.domain.equals(incoming.domain, ignoreCase = true)", holds)

    def test_it_never_blocks_the_page(self):
        body = self.seed()
        self.assertIn("Thread({", body)
        self.assertIn("runOnUiThread { rebuildMasterDnsCards() }", body)
        self.assertNotIn("runBlocking", body)

    def test_the_page_seeds_before_the_first_card_list(self):
        page = slice_between(UI, "private fun buildMasterDnsPage()", "scroll.addView(content)")
        self.assertLess(page.index("seedCarriedProfile()"), page.index("rebuildMasterDnsCards()"))


class InternetImport(unittest.TestCase):

    def test_the_address_is_one_constant(self):
        self.assertIn(
            'const val WEB_SHEET_URL = "https://mbm110.github.io/hello/configs.txt"', UI
        )
        self.assertEqual(
            1, UI.count("https://mbm110.github.io/hello/configs.txt")
        )

    def test_the_fetch_matches_the_house_pattern(self):
        body = slice_between(UI, "private fun fetchWebSheet()", "private fun buildMasterDnsPage()")
        self.assertIn("HttpURLConnection", body)
        self.assertIn("connectTimeout = 12_000", body)
        self.assertIn("readTimeout = 20_000", body)
        self.assertIn('setRequestProperty("Connection", "close")', body)
        self.assertIn("HTTP_OK", body)

    def test_the_text_goes_to_the_existing_import_path(self):
        body = slice_between(UI, "private fun importMasterDnsConfigsFromInternet()", "private fun fetchWebSheet()")
        self.assertIn("importMasterDnsLinks(text, openPage = false)", body)
        self.assertIn("Thread({", body)
        self.assertNotIn("extractShareLinks", UI[UI.index("private fun importMasterDnsConfigsFromInternet()"):UI.index("private fun fetchWebSheet()")])

    def test_a_failure_is_one_short_toast(self):
        body = slice_between(UI, "private fun importMasterDnsConfigsFromInternet()", "private fun fetchWebSheet()")
        self.assertIn('toastShort(Strings.t("No configs found"))', body)
        self.assertIn("isNullOrBlank", body)

    def test_the_third_entry_is_the_internet_import(self):
        menu = slice_between(UI, "private fun showMasterDnsAddSheet(", "private fun buildMasterDnsAddPopup(")
        self.assertIn("val labels = listOf(", menu)
        self.assertIn('Strings.t("Import Configs From Internet")', menu)
        self.assertIn("importMasterDnsConfigsFromInternet()", menu)
        self.assertNotIn("importMasterDnsResolvers()", menu[menu.index("masterDnsAddActions"):])

    def test_the_old_strings_survive(self):
        self.assertIn('"Import resolvers from a TXT file" to Triple(', STRINGS)
        self.assertIn('"Import resolvers from a TXT file" to "', RUSSIAN)
        self.assertIn("private fun importMasterDnsResolvers()", UI)

    def test_the_new_label_speaks_four_languages(self):
        entry = slice_between(STRINGS, '"Import Configs From Internet" to Triple(', "),")
        for text in ("Import Configs From Internet", "وارد کردن کانفیگ‌ها از اینترنت", "从互联网导入配置"):
            self.assertIn(text, entry)
        self.assertIn('"Import Configs From Internet" to "Импорт конфигураций из интернета"', RUSSIAN)


class Scanner(unittest.TestCase):

    def test_the_scanner_lists_the_locked_scheme(self):
        schemes = slice_between(CONFIGS, "private val importSchemes = listOf(", ")")
        self.assertIn("MsnLockLink.SCHEME,", schemes)
        for kept in ("SCHEME_STORM", "SCHEME_COTTEN", "SlipNetCrypto.SCHEME_ENC", "SlipNetCrypto.SCHEME_BUNDLE"):
            self.assertIn(kept, schemes)

    def test_the_extractor_itself_is_unchanged(self):
        body = slice_between(CONFIGS, "fun extractShareLinks(", "fun holdsSameServer(")
        self.assertIn("for (candidate in importSchemes)", body)
        self.assertIn("return out.distinct()", body)


class Version(unittest.TestCase):

    def test_gradle_carries_this_build(self):
        self.assertIn("versionCode = 566", GRADLE)
        self.assertIn('versionName = "3.4.58"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=0)
