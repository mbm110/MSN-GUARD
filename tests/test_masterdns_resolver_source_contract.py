#!/usr/bin/env python3
"""Contract: the MasterDNS editor's Resolver source dropdown (3.4.45).

Pins:
  1. Both built-in lists ship in assets, one line per resolver, named for their
     own line counts — and nothing of their size is inlined in Kotlin.
  2. The dropdown is the same component as every other editor field (chevron
     delegate), sits above the resolver box, and reads 7629 / 4785 / Custom in
     that order, defaulting to 7629.
  3. Exactly one source is authoritative: a built-in sends its asset to the
     engine and leaves the box empty; any typed, pasted or imported text turns
     the dropdown into Custom and only the box reaches the engine; picking a
     built-in clears the box.
  4. The choice is stored per config, and entries written before this feature
     migrate: a filled box stays Custom with its content, an empty one takes the
     default list.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (APP / "MainActivity.kt").read_text()
ENGINE = (APP / "MasterDnsEngine.kt").read_text()
CONFIGS = (APP / "MasterDnsConfigs.kt").read_text()
RESOLVERS = (APP / "MasterDnsResolvers.kt").read_text()
STRINGS = (APP / "Strings.kt").read_text()
RUSSIAN = (APP / "RussianStrings.kt").read_text()

ASSET_7629 = ROOT / "app/src/main/assets/resolvers_7629.txt"
ASSET_4785 = ROOT / "app/src/main/assets/resolvers_4785.txt"
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

LITERAL = r'"((?:[^"\\]|\\.)*)"'


def code_only(region: str) -> str:
    """The region without comments: prose must not satisfy or trip a pin."""
    region = re.sub(r"/\*.*?\*/", "", region, flags=re.S)
    return re.sub(r"//[^\n]*", "", region)


def editor_basic() -> str:
    """The Basic tab block: from its header to the Advance tab comment."""
    start = UI.index("// ---- Basic tab ----")
    return UI[start:UI.index("// ---- Advance tab", start)]


class BuiltInLists(unittest.TestCase):
    def test_assets_match_their_names(self):
        for path, expected in ((ASSET_7629, 7629), (ASSET_4785, 4785)):
            with self.subTest(asset=path.name):
                self.assertTrue(path.is_file(), path.name)
                lines = path.read_text().splitlines()
                self.assertEqual(len(lines), expected)
                # No blank or comment padding: the count IS the resolver count.
                self.assertTrue(all(line.strip() for line in lines))
                for line in lines:
                    self.assertTrue(
                        IPV4.match(line) or ":" in line, f"{path.name}: {line!r}")

    def test_kotlin_holds_no_list_of_its_own(self):
        # The loopback address the engine listens on is not a resolver; every
        # other quoted IPv4 literal in these two files would be a list creeping
        # back into the code.
        literal = re.compile(r'"\d{1,3}(?:\.\d{1,3}){3}"')
        self.assertEqual(literal.findall(code_only(RESOLVERS)), [])
        # Two loopback/wildcard constants, no resolvers: 127.0.0.1 is the bind
        # address, and 0.0.0.0 is the wildcard probeHost() compares against
        # (3.4.75 made the listen address a parameter, so the wildcard test had
        # to exist). Neither is a roster entry.
        self.assertEqual(
            sorted(set(literal.findall(code_only(ENGINE)))), ['"0.0.0.0"', '"127.0.0.1"'])

    def test_source_to_asset_mapping(self):
        self.assertIn('SOURCE_7629 -> "resolvers_7629.txt"', RESOLVERS)
        self.assertIn('SOURCE_4785 -> "resolvers_4785.txt"', RESOLVERS)
        self.assertIn("const val DEFAULT_SOURCE = SOURCE_7629", RESOLVERS)
        # The engine asks for the selected list, and never for a fixed file.
        self.assertIn("MasterDnsResolvers.read(context, config.resolverSource)", ENGINE)
        self.assertNotIn("masterdns_client_resolvers.txt", ENGINE)


class DropdownShape(unittest.TestCase):
    def test_order_default_and_component(self):
        self.assertIn(
            # 3.4.64: the three that need nothing stored are `builtInSources`;
            # the saved lists follow them through sources(saved).
            "val builtInSources: List<String> = listOf(SOURCE_7629, SOURCE_4785, SOURCE_CUSTOM)",
            RESOLVERS)
        basic = editor_basic()
        # Same helper as Method: the chevron rotation and open/close come with it.
        self.assertIn("masterDnsDropdown(", basic)
        self.assertIn(
            "MasterDnsResolvers.sources().map { Strings.t(MasterDnsResolvers.labelKey(it)) }", basic)
        # Above the resolver box in the view order.
        self.assertLess(basic.index('group(Strings.t("Resolver source")'),
                        basic.index('field("resolvers"'))
        # Grouped like every other field: caption above, control below. Since
        # 3.4.51 the row is created once and its POSITION is owned by the
        # engine (SlipNet reads it mid-form, Storm/Cotten at the bottom), so
        # what is pinned here is the pairing, not a addView call site.
        self.assertIn(
            'val resolverSourceRow = group(Strings.t("Resolver source"), resolverSourceDropdown)', basic)
        self.assertLess(basic.index('reparent(resolverHost, resolverSourceRow)'),
                        basic.index('reparent(resolverHost, rowViews["resolvers"])'))
        # A new config opens on 7629, and the rail of sources is index 0.
        self.assertEqual(RESOLVERS.count("const val SOURCE_7629"), 1)
        self.assertIn('"7629 resolvers"', RESOLVERS)
        self.assertIn('"4785 resolvers"', RESOLVERS)
        self.assertIn('SOURCE_CUSTOM -> "Custom"', RESOLVERS)

    def test_hints_name_the_built_in(self):
        self.assertIn('SOURCE_7629 -> "7629 built-in resolvers"', RESOLVERS)
        self.assertIn('SOURCE_4785 -> "4785 built-in resolvers"', RESOLVERS)
        basic = editor_basic()
        self.assertIn("MasterDnsResolvers.hintKey(masterDnsResolverSource)", basic)
        self.assertIn("edit.hint =", basic)
        # A built-in stands for an empty box, so the box opens empty for one.
        self.assertIn("else -> \"\"", basic)


class OneSourceAtATime(unittest.TestCase):
    def test_picking_a_built_in_clears_the_box(self):
        basic = editor_basic()
        pick = basic.split("val resolverSourceDropdown = masterDnsDropdown(", 1)[1]
        pick = pick.split("basicBody.addView(group(", 1)[0]
        self.assertIn("if (MasterDnsResolvers.isBuiltIn(masterDnsResolverSource))", pick)
        self.assertIn('resolverEdit?.setText("")', pick)
        # The clear must not read as the user typing, or it would bounce to Custom.
        self.assertIn("resolverGuard = true", pick)
        self.assertIn("resolverGuard = false", pick)
        self.assertIn("applyResolverHint()", pick)

    def test_typing_paste_or_import_switches_to_custom(self):
        basic = editor_basic()
        watcher = basic.split("resolverField.addTextChangedListener", 1)[1]
        self.assertIn("if (resolverGuard) return", watcher)
        self.assertIn("masterDnsResolverSource = MasterDnsResolvers.SOURCE_CUSTOM", watcher)
        self.assertIn("syncResolverLabel()", watcher)
        # The label follows the state even when the state was moved by text.
        self.assertIn("setText(resolverSourceLabels.getOrElse(index) { \"\" }, false)", basic)
        # An import opens a Custom editor: its content must not be labelled
        # as one of the built-ins.
        self.assertIn(
            "masterDnsResolverSource = if (!prefillResolvers.isNullOrBlank()) {\n"
            "            MasterDnsResolvers.SOURCE_CUSTOM", UI)

    def test_save_sends_one_list(self):
        body = UI.split("private fun saveMasterDnsConfig(", 1)[1].split("private fun", 1)[0]
        self.assertIn("val source = masterDnsResolverSource", body)
        self.assertIn("val customResolvers = source == MasterDnsResolvers.SOURCE_CUSTOM", body)
        # A built-in saves no text at all: the engine reads the asset.
        # 3.4.51: a profile whose resolvers are hidden keeps its stored list
        # when the (deliberately empty) box is saved untouched.
        self.assertIn("existing?.resolversHidden == true && boxResolvers.isBlank() -> existing.resolvers", body)
        self.assertIn("customResolvers -> boxResolvers", body)
        self.assertIn("else -> \"\"", body)
        self.assertIn("resolverSource = source,", body)
        # The empty-box refusal only applies to Custom; a built-in has no box
        # to validate.
        self.assertIn("if (customResolvers &&", body)
        guard = body.split("if (customResolvers &&", 1)[1][:220]
        self.assertIn('Strings.t("Enter at least one resolver")', guard)


class PerConfigAndMigration(unittest.TestCase):
    def test_choice_is_stored_per_config(self):
        self.assertIn("val resolverSource: String = MasterDnsResolvers.DEFAULT_SOURCE", CONFIGS)
        self.assertIn('put("source", c.resolverSource)', CONFIGS)
        # Both directions use the same normalizer, so a stored value round-trips.
        self.assertIn("resolverSource = MasterDnsResolvers.normalize(", CONFIGS)
        self.assertIn("MasterDnsResolvers.normalize(existing?.resolverSource, existing?.resolvers.orEmpty())", UI)

    def test_choice_travels_with_a_share_link(self):
        # A built-in config has no text to send, so the source has to travel too.
        share = CONFIGS.split("fun encodeShareLink", 1)[1].split("private fun decodePlain", 1)[0]
        self.assertIn('put("source", config.resolverSource)', share)
        plain = CONFIGS.split("private fun decodePlain", 1)[1].split("private fun decodePingNg", 1)[0]
        self.assertIn("MasterDnsResolvers.normalize(", plain)

    def test_pre_feature_entries_migrate_by_their_box(self):
        start = RESOLVERS.index("fun normalize(")
        body = code_only(RESOLVERS[start:])
        # A known source wins; a filled box is Custom (content kept); an empty
        # box has nothing of its own and takes the default list.
        # 3.4.64: a saved list is a known source while it still exists.
        self.assertIn("!source.isNullOrBlank() && isKnown(source, saved) -> source", body)
        self.assertIn("!resolvers.isBlank() -> SOURCE_CUSTOM", body)
        self.assertIn("else -> DEFAULT_SOURCE", body)
        self.assertLess(body.index("isKnown(source, saved) -> source"), body.index("!resolvers.isBlank()"))


class StringsPresent(unittest.TestCase):
    def test_new_keys_in_every_locale(self):
        for key in ("Resolver source", "7629 resolvers", "4785 resolvers",
                    "7629 built-in resolvers", "4785 built-in resolvers", "Custom"):
            with self.subTest(key=key):
                self.assertIn(f'"{key}" to Triple', STRINGS)
                self.assertIn(f'"{key}" to "', RUSSIAN)


if __name__ == "__main__":
    unittest.main()
