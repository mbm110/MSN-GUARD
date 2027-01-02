"""3.5.70: no built-in default DNS profile, and one upgrade step that removes
the one earlier builds handed out.

3.4.58 put a default DNS profile into the app and seeded it on the first open
of the DNS page. That profile is gone: nothing is seeded any more and none of
its material is left in the app. What stays is ONE upgrade step that removes
that one profile from installs which received it, and it decides by a
fingerprint of the profile — never by a looser test that could catch a config
the user added, imported or edited.

The other 3.4.58 contracts this file inherits — the internet import and the
scanner's scheme list — are still locked here, so deleting the older file that
held them takes nothing away.
"""

import base64
import hashlib
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "app" / "src" / "main" / "java" / "com" / "msnguard" / "vpn"
MAIN = ROOT / "app" / "src" / "main"
UI = (SRC / "MainActivity.kt").read_text(encoding="utf-8")
CONFIGS = (SRC / "MasterDnsConfigs.kt").read_text(encoding="utf-8")
STRINGS = (SRC / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (SRC / "RussianStrings.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app" / "build.gradle.kts").read_text(encoding="utf-8")
JVM_TEST = (ROOT / "app" / "src" / "test" / "java" / "com" / "msnguard" / "vpn"
            / "BuiltInProfileIdentityTest.kt")

# The sealed-profile scheme the removed material was written in. The scheme is
# still a supported import format; the material is not.
SEALED_SCHEME = "msn-enc://"
# Every share-link scheme the app itself defines, read from its sources rather
# than listed here, so an asset carrying a profile in ANY of them is caught.
SCHEME_DECLARATION = re.compile(r'(?:const val|val)\s+SCHEME\w*\s*=\s*"([a-z0-9+.-]+://)"')
# Identifiers of the seeding path and of the material it assembled. None of
# them may survive anywhere in the app.
SEEDING_NAMES = (
    "seedCarriedProfile", "revealCarriedProfile", "CARRY_FLAG",
    "profile_carrier_seeded", "carried-profile",
    "WEAVE_A", "WEAVE_B", "WEAVE_ORDER",
)
# The files the pieces were split between.
FORMER_HOSTS = ("MainActivity.kt", "Sculpt.kt", "RemotePolicy.kt")
# The fingerprint's fields, in the order the app joins them.
IDENTITY_FIELDS = (
    "engine", "domain", "method", "remark", "resolvers", "resolverSource",
    "fastMode", "healthyResolvers", "advanced", "isLocked", "lockPasswordHash",
    "expirationDate", "allowSharing", "boundDeviceId", "resolversHidden",
)
# Where the key sits in the join: right after the method, before the remark.
IDENTITY_ORDER = ("engine", "domain", "method", "@key") + IDENTITY_FIELDS[3:]
# The exact join list the helper must build, in order — no more, no fewer.
DIGEST_ITEMS = (
    "config.engine", "config.domain", "config.method.toString()", "key",
    "config.remark", "config.resolvers", "config.resolverSource",
    "config.fastMode.toString()", "config.healthyResolvers.toString()",
    "config.advanced", "config.isLocked.toString()", "config.lockPasswordHash",
    "config.expirationDate.toString()", "config.allowSharing.toString()",
    "config.boundDeviceId", "config.resolversHidden.toString()",
)
ENGINE_DECLARATION = re.compile(r"const val (ENGINE_\w+) = ")


def slice_between(text, start, end):
    at = text.index(start)
    return text[at:text.index(end, at)]


def app_sources():
    for path in sorted(MAIN.rglob("*")):
        if path.is_file() and path.suffix in (".kt", ".java", ".xml"):
            yield path, path.read_text(encoding="utf-8", errors="replace")


def removal_step():
    return slice_between(
        UI,
        "    private fun removeBuiltInDnsProfileOnce() {",
        "    /**\n     * 3.4.58: the third entry of this page's + menu.",
    )


class NoSeeding(unittest.TestCase):

    def test_no_seeding_identifier_is_left_in_the_app(self):
        found = []
        for path, text in app_sources():
            for name in SEEDING_NAMES:
                if name in text:
                    found.append("%s: %s" % (path.relative_to(MAIN), name))
        self.assertEqual([], found)

    def test_the_dns_page_builds_its_card_list_and_nothing_else(self):
        page = slice_between(UI, "private fun buildMasterDnsPage(): View", "scroll.addView(content)")
        assignment = "masterDnsCardBody = content"
        between = page[page.index(assignment) + len(assignment):page.index("rebuildMasterDnsCards()")]
        self.assertEqual("", between.strip(), "nothing may run between the page body and its first card list")
        self.assertEqual(1, page.count("rebuildMasterDnsCards()"))
        for forbidden in ("Thread(", "importShareLinks", "Base64", "importMasterDns"):
            self.assertNotIn(forbidden, page)

    def test_every_import_call_is_reached_from_the_user_driven_import(self):
        call = "MasterDnsConfigs.importShareLinks("
        self.assertEqual(2, UI.count(call))
        for at in [m.start() for m in re.finditer(re.escape(call), UI)]:
            before = UI[:at]
            enclosing = re.findall(r"private fun (\w+)\(", before)[-1]
            self.assertEqual("importMasterDnsLinks", enclosing)

    def test_the_old_step_is_not_consulted_through_its_pref_key(self):
        for _path, text in app_sources():
            self.assertNotIn('"profile_carrier_seeded"', text)


class NoMaterial(unittest.TestCase):

    def test_the_files_that_held_it_carry_no_sealed_link(self):
        for name in FORMER_HOSTS:
            text = (SRC / name).read_text(encoding="utf-8")
            self.assertNotIn(SEALED_SCHEME, text, name)
            self.assertEqual([], re.findall(r'["\']([A-Za-z0-9+/=_-]{96,})["\']', text), name)

    def test_no_asset_or_resource_carries_a_dns_share_link(self):
        declared = set(SCHEME_DECLARATION.findall("\n".join(text for _path, text in app_sources())))
        self.assertIn(SEALED_SCHEME, declared)
        self.assertGreaterEqual(len(declared), 6, "the app's own scheme list was not read")
        schemes = sorted(s.encode() for s in declared)
        scanned = 0
        for folder in (MAIN / "assets", MAIN / "res"):
            for path in sorted(folder.rglob("*")):
                if not path.is_file():
                    continue
                scanned += 1
                blob = path.read_bytes().lower()
                for scheme in schemes:
                    self.assertNotIn(scheme, blob, "%s carries %s" % (path.relative_to(MAIN), scheme.decode()))
        self.assertGreater(scanned, 20, "the asset and resource folders must really have been scanned")


class UpgradeRemoval(unittest.TestCase):

    def test_the_step_runs_at_startup(self):
        start = slice_between(UI, "override fun onCreate(savedInstanceState: Bundle?) {", "ConnectionLog.bind(")
        self.assertEqual(1, start.count("removeBuiltInDnsProfileOnce()"))
        self.assertLess(
            start.index("Profiles.migrateIfNeeded(this)"),
            start.index("removeBuiltInDnsProfileOnce()"),
        )

    def test_it_never_runs_twice(self):
        step = removal_step()
        guard = "if (prefs.getBoolean(BUILT_IN_REMOVED_FLAG, false)) return"
        self.assertIn(guard, step)
        self.assertLess(step.index(guard), step.index("MasterDnsConfigs.list(this)"))
        self.assertEqual(1, step.count("putBoolean(BUILT_IN_REMOVED_FLAG, true)"))
        self.assertLess(step.index("MasterDnsConfigs.delete("), step.index("putBoolean(BUILT_IN_REMOVED_FLAG, true)"))

    def test_only_the_fingerprint_decides_what_is_removed(self):
        step = removal_step()
        self.assertEqual(1, step.count("firstOrNull {"))
        predicate = step[step.index("firstOrNull {"):step.index("}", step.index("firstOrNull {"))]
        self.assertIn(
            "MasterDnsConfigs.identityDigest(it, MasterDnsConfigs.getKey(this, it.id)) == expected",
            predicate,
        )
        self.assertIn("it.isLocked", predicate)
        # `expected` is the fingerprint constant and nothing else, decoded once.
        self.assertEqual(1, step.count("val expected = "))
        self.assertRegex(
            step,
            r"val expected = String\(\s*android\.util\.Base64\.decode\(BUILT_IN_IDENTITY_DIGEST, "
            r"android\.util\.Base64\.DEFAULT\),\s*Charsets\.US_ASCII,\s*\)",
        )
        self.assertNotIn("BUILT_IN_IDENTITY_DIGEST", predicate)
        # A looser or positional test could catch a config the user added.
        for forbidden in ("holdsSameServer", ".first()", "indexOf", "remark ==", "domain ==",
                          "startsWith", "endsWith", "contains(", "take("):
            self.assertNotIn(forbidden, step)

    def test_the_fingerprint_has_one_reader_and_one_constant(self):
        self.assertEqual(1, UI.count("const val BUILT_IN_IDENTITY_DIGEST = "))
        self.assertEqual(1, UI.count("Base64.decode(BUILT_IN_IDENTITY_DIGEST"))
        others = [str(path.relative_to(MAIN)) for path, text in app_sources()
                  if "BUILT_IN_IDENTITY_DIGEST" in text and path.name != "MainActivity.kt"]
        self.assertEqual([], others)
        self.assertEqual(1, CONFIGS.count("fun identityDigest("))
        self.assertEqual(1, UI.count("identityDigest("), "the fingerprint has exactly one reader")

    def test_the_fingerprint_covers_every_field_a_locked_page_can_save(self):
        digest = slice_between(
            CONFIGS,
            "    fun identityDigest(config: Config, key: String): String {",
            "    /** Outcome of one paste/deep-link import. */",
        )
        opener = "val canonical = listOf("
        at = digest.index(opener)
        joined = digest[at + len(opener):digest.index("        ).joinToString(", at)]
        items = [line.strip().rstrip(",") for line in joined.splitlines() if line.strip()]
        self.assertEqual(list(DIGEST_ITEMS), items)
        self.assertEqual(len(IDENTITY_ORDER), len(DIGEST_ITEMS))
        self.assertIn('joinToString("\\u001F")', digest)
        self.assertIn('java.security.MessageDigest.getInstance("SHA-256")', digest)
        self.assertIn('"%02x".format(it)', digest)

    def test_the_constant_is_a_fingerprint_and_not_a_profile(self):
        # 32 bytes of Base64: a SHA-256 fingerprint. A profile would be a link,
        # and a pasted key would be 64 hex characters — which this must not be,
        # because the tree is scanned for exactly that shape.
        value = re.search(r'BUILT_IN_IDENTITY_DIGEST = "([^"]+)"', UI).group(1)
        self.assertNotRegex(value, r"[0-9a-fA-F]{64}")
        self.assertEqual(32, len(base64.b64decode(value, validate=True)))

    def test_no_source_file_holds_a_key_shaped_literal(self):
        for path, text in app_sources():
            self.assertIsNone(re.search(r'"[0-9a-fA-F]{64}"', text), str(path.relative_to(MAIN)))

    def test_a_match_is_deleted_by_the_ordinary_path_and_its_selection_cleared(self):
        step = removal_step()
        self.assertIn("MasterDnsConfigs.delete(this, match.id)", step)
        inside = step[step.index("if (match != null) {"):step.index("editor.putBoolean(BUILT_IN_REMOVED_FLAG, true)")]
        self.assertIn(
            'if ((prefs.getString(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG, "") ?: "") == match.id) {',
            inside,
        )
        self.assertIn("editor.remove(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG)", inside)

    def test_the_flag_key_is_new(self):
        key = re.search(r'BUILT_IN_REMOVED_FLAG = "([^"]+)"', UI).group(1)
        self.assertEqual("builtin_dns_profile_removed", key)
        for old in ("profile_carrier_seeded", "masterdns_selection_v2", "masterdns_active_config"):
            self.assertNotEqual(old, key)

    def test_the_jvm_pin_and_the_mirror_that_made_the_constant_agree(self):
        # The constant in the app was computed with the mirror below. The JVM
        # test pins the same function on dummy values; if the two ever disagree,
        # the constant no longer describes what the app computes.
        text = JVM_TEST.read_text(encoding="utf-8")
        signature = slice_between(text, "    private fun config(", ") = MasterDnsConfigs.Config(")
        defaults = dict(re.findall(r"(\w+): \w+ = (.+?),\n", signature))
        self.assertEqual(set(IDENTITY_FIELDS), set(defaults))
        key = re.search(r'private val key = "([^"]*)"', text).group(1)
        golden = base64.b64decode(
            re.search(r'decode\("([^"]+)"\)', text).group(1), validate=True
        ).hex()
        self.assertRegex(golden, r"^[0-9a-f]{64}$")

        def value(name):
            raw = defaults[name]
            if raw in ("true", "false"):
                return raw
            if re.fullmatch(r"-?\d+L?", raw):
                return str(int(raw.rstrip("L")))
            return raw.strip('"')

        canonical = "\x1f".join(
            key if field == "@key" else value(field) for field in IDENTITY_ORDER
        )
        self.assertEqual(golden, hashlib.sha256(canonical.encode("utf-8")).hexdigest())
        self.assertNotEqual(golden, re.search(r'BUILT_IN_IDENTITY_DIGEST = "([^"]+)"', UI).group(1))


class Capabilities(unittest.TestCase):

    def test_the_add_menu_still_offers_every_way_in(self):
        menu = slice_between(UI, "private fun showMasterDnsAddSheet(", "private fun buildMasterDnsAddPopup(")
        self.assertEqual(1, UI.count("masterDnsAddActions = listOf("))
        for action in ("{ editMasterDnsConfig(null) }", "{ pasteMasterDnsLink() }",
                       "{ importMasterDnsConfigsFromInternet() }"):
            self.assertIn(action, menu)
        for label in ("Add manually", "Paste a share link", "Import Configs From Internet"):
            self.assertIn('Strings.t("%s")' % label, menu)

    def test_the_clipboard_and_shared_link_paths_still_import(self):
        paste = slice_between(UI, "private fun pasteMasterDnsLink()", "    /**\n     * 3.4.47: the one import path")
        self.assertIn("importMasterDnsLinks(text, openPage = false)", paste)
        shared = slice_between(UI, "private fun handleShareLinkIntent(", "/** SAF picker for a resolver-list TXT")
        self.assertIn("importMasterDnsLinks(shared, openPage = true)", shared)
        importer = slice_between(UI, "private fun importMasterDnsLinks(", "private fun finishMasterDnsImport(")
        self.assertIn("MasterDnsConfigs.importShareLinks(this, text)", importer)
        self.assertIn("MasterDnsConfigs.importShareLinks(this, text) { attempt ->", importer)

    def test_the_file_import_path_still_exists(self):
        picker = slice_between(UI, "private fun importMasterDnsResolvers()", "private fun importMasterDnsPrivateKey()")
        self.assertIn("Intent(Intent.ACTION_OPEN_DOCUMENT)", picker)
        self.assertIn("startActivityForResult(intent, MASTERDNS_IMPORT_REQUEST)", picker)
        result = slice_between(UI, "if (requestCode == MASTERDNS_IMPORT_REQUEST) {", "if (requestCode == MASTERDNS_KEY_IMPORT_REQUEST)")
        self.assertIn("readMasterDnsResolvers", result)

    def test_a_card_still_selects_shares_edits_and_deletes(self):
        card = slice_between(UI, "private fun masterDnsCard(", "private fun masterDnsIconAction(")
        for action in ("selectMasterDnsConfig(config.id)", "shareMasterDnsConfig(config)",
                       "editMasterDnsConfig(config)", "confirmDeleteMasterDnsConfig(config)"):
            self.assertIn(action, card)
        delete = slice_between(UI, "private fun deleteMasterDnsConfig(", "private val SETTINGS_LINK_SELECTED")
        self.assertIn("MasterDnsConfigs.delete(this, config.id)", delete)
        self.assertIn("remove(MsnGuardVpnService.MASTERDNS_ACTIVE_CONFIG)", delete)

    def test_the_connect_bar_still_dials_the_selected_config(self):
        dial = slice_between(UI, "private fun onMasterDnsDialTapped()", "private fun onMasterDnsBarInfoTapped()")
        self.assertIn('Strings.t("Select a MasterDNS config first")', dial)
        self.assertIn("private fun buildMasterDnsBottomBar()", UI)

    def test_the_empty_state_still_guides_the_user(self):
        empty = slice_between(UI, "        if (configs.isEmpty()) {", "            return\n")
        sentence = 'Strings.t("No MasterDNS configs yet — add your server\'s domain and key")'
        button = 'createSettingsButton(Strings.t("Add config")) {\n                editMasterDnsConfig(null)\n            }'
        self.assertIn(sentence, empty)
        self.assertIn(button, empty)
        # Both are unconditional: nothing may stand between the branch and them.
        self.assertLess(empty.index(sentence), empty.index(button))
        body = empty[empty.index("{") + 1:]
        self.assertNotIn("if (", body[:body.index(sentence)])
        self.assertNotIn("if (", body[body.index(sentence):body.index(button)])
        self.assertIn('"No MasterDNS configs yet — add your server\'s domain and key" to Triple(', STRINGS)
        self.assertIn('"No MasterDNS configs yet — add your server\'s domain and key" to "', RUSSIAN)

    def test_a_manual_add_still_saves_a_new_config(self):
        save = slice_between(UI, "private fun saveMasterDnsConfig(", "rebuildMasterDnsCards()")
        self.assertIn("MasterDnsConfigs.upsert(this, config)", save)
        self.assertIn("MasterDnsConfigs.putKey(this, config.id, key)", save)

    def test_every_engine_and_mode_is_still_offered(self):
        # Every engine the app declares is offered by the editor, and every
        # mode the tunnel layer can run is among them. The names are read from
        # the source, so a dropped or renamed engine cannot slip past.
        declared = ENGINE_DECLARATION.findall(CONFIGS)
        self.assertGreaterEqual(len(declared), 11)
        self.assertEqual(len(declared), len(set(declared)))
        engines = re.findall(r"ENGINE_\w+", slice_between(CONFIGS, "    val engines = listOf(", "    )"))
        self.assertEqual(sorted(declared), sorted(engines))
        self.assertEqual(len(declared), len(engines), "an engine is offered twice")
        # The tunnel modes are the second list: the eight engines that run as
        # sidecars. Each of them must also be offered by the editor.
        modes = re.search(r"val \w+Engines = listOf\((.*?)\n    \)", CONFIGS, re.S)
        self.assertIsNotNone(modes)
        mode_ids = re.findall(r"ENGINE_\w+", modes.group(1))
        self.assertEqual(8, len(mode_ids))
        self.assertEqual(len(mode_ids), len(set(mode_ids)))
        for mode in mode_ids:
            self.assertIn(mode, engines)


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
        opener = "private val importSchemes = listOf("
        at = CONFIGS.index(opener)
        schemes = CONFIGS[at + len(opener):CONFIGS.index("\n    )", at)]
        self.assertIn("MsnLockLink.SCHEME,", schemes)
        # Every entry names one scheme — a constant of the app or a literal —
        # and the list is the ten it has always been: one less and a link
        # family is invisible to the clipboard and to every import.
        entries = [line.strip().rstrip(",") for line in schemes.splitlines()
                   if line.strip() and not line.strip().startswith("//")]
        self.assertEqual(10, len(entries))
        for entry in entries:
            self.assertRegex(entry, r'^(?:(?:\w+\.)?SCHEME\w*|"[a-z0-9+.-]+://")$')

    def test_the_extractor_itself_is_unchanged(self):
        body = slice_between(CONFIGS, "fun extractShareLinks(", "fun holdsSameServer(")
        self.assertIn("for (candidate in importSchemes)", body)
        self.assertIn("return out.distinct()", body)


class Version(unittest.TestCase):

    def test_gradle_carries_this_build(self):
        self.assertIn("versionCode = 672", GRADLE)
        self.assertIn('versionName = "3.5.70"', GRADLE)


if __name__ == "__main__":
    unittest.main(verbosity=0)
