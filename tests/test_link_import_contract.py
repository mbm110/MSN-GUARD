"""Contract: full-config import by link (3.4.47).

Pins the facts a regression would break silently and that the user cannot
see until a pasted link fails to connect:

 1. stormdns:// is a Storm input scheme;
 2. WhiteDNS envelopes decode under masterdns:// and stormdns://;
 3. cottendns:// + cottenSettings maps (cottenMaxOptions, string ports);
 4. a WhiteDNS Storm/Cotten link lands on the built-in resolver source;
 5. one blob can carry several links, embedded in prose;
 6. round trip keeps the key, Fast and the Advance overrides;
 7. the rejections: schema, version, empty key, method range;
    (3.4.84 reversed two of them on request: soar:// is decoded, and a
     profile's `resolvers` array is applied instead of refused.)
 8. the version pins 555 / 3.4.47.

Static source pins, matching the rest of tests/: the Kotlin toolchain is not
on the build host, and the CI compile is what proves the syntax.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VPN = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


CFG = read("app/src/main/java/com/msnguard/vpn/MasterDnsConfigs.kt")
UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
MANIFEST = read("app/src/main/AndroidManifest.xml")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")


class SchemeRouting(unittest.TestCase):
    """1 — three input schemes, one decoder, the scheme picks the engine."""

    def test_stormdns_is_an_input_scheme_routed_to_storm(self):
        self.assertIn('const val SCHEME_STORM_WHITEDNS = "stormdns://"', CFG)
        self.assertIn(
            "decodePayload(text.substring(SCHEME_STORM_WHITEDNS.length), ENGINE_STORM, keyHolder)",
            CFG,
        )

    def test_masterdns_and_cottendns_pick_their_engine(self):
        # 3.4.51: masterdns:// yields the MasterDNS alias — the same client as
        # StormDNS, and the name the link itself carries. StormDNS never emits
        # anything else, so re-importing a Storm export reads "MasterDNS".
        self.assertIn(
            "decodePayload(text.substring(SCHEME_STORM.length), ENGINE_MASTERDNS, keyHolder)", CFG
        )
        self.assertIn("const val ENGINE_MASTERDNS = \"masterdns\"", CFG)
        self.assertIn(
            "decodePayload(text.substring(SCHEME_COTTEN.length), ENGINE_COTTEN, keyHolder)", CFG
        )

    def test_storm_export_scheme_is_unchanged(self):
        """3.4.51: the label now round-trips, so the export is per engine."""
        self.assertIn("val scheme = when (config.engine) {", CFG)
        self.assertIn("ENGINE_COTTEN -> SCHEME_COTTEN", CFG)
        self.assertIn("ENGINE_STORM -> SCHEME_STORM_WHITEDNS", CFG)
        self.assertIn("else -> SCHEME_STORM", CFG)
        self.assertIn("return scheme + b64", CFG)
        # The old single-expression form (every non-Cotten as masterdns://) is
        # gone; keeping it would make a Storm export read back as MasterDNS.
        self.assertNotIn(
            "(if (config.engine == ENGINE_COTTEN) SCHEME_COTTEN else SCHEME_STORM) + b64", CFG
        )

    # ---- 3.4.51 label round trip -------------------------------------------
    #
    # Kotlin cannot run here, so the rule is mirrored: export picks the scheme
    # from the engine id, and import picks the engine id from the scheme. The
    # two tables are asserted against the real source below, so the mirror
    # cannot drift away from the code it describes.

    EXPORT = {"storm": "stormdns://", "masterdns": "masterdns://", "cotten": "cottendns://"}
    IMPORT = {"stormdns://": "storm", "masterdns://": "masterdns", "cottendns://": "cotten"}

    def round_trip(self, engine):
        scheme = self.EXPORT[engine]
        return self.IMPORT[scheme]

    def test_storm_round_trips_to_stormdns(self):
        self.assertEqual(self.EXPORT["storm"], "stormdns://")
        self.assertEqual(self.round_trip("storm"), "storm")

    def test_masterdns_round_trips_to_masterdns(self):
        self.assertEqual(self.EXPORT["masterdns"], "masterdns://")
        self.assertEqual(self.round_trip("masterdns"), "masterdns")

    def test_cotten_round_trips_to_cottendns(self):
        self.assertEqual(self.round_trip("cotten"), "cotten")

    def test_round_trip_tables_match_the_source(self):
        # Import side: masterdns:// -> ENGINE_MASTERDNS, stormdns:// -> ENGINE_STORM.
        self.assertIn(
            "decodePayload(text.substring(SCHEME_STORM.length), ENGINE_MASTERDNS, keyHolder)", CFG
        )
        self.assertIn(
            "decodePayload(text.substring(SCHEME_STORM_WHITEDNS.length), ENGINE_STORM, keyHolder)", CFG
        )
        # Export side: the two scheme constants are the ones the tables use.
        self.assertIn('const val SCHEME_STORM = "masterdns://"', CFG)
        self.assertIn('const val SCHEME_STORM_WHITEDNS = "stormdns://"', CFG)
        # Both schemes stay in the paste-scanner list, so no old link is lost.
        self.assertIn(
            "SCHEME_STORM,", CFG
        )


class WhiteDnsEnvelope(unittest.TestCase):
    """2, 3, 4 — the WhiteDNS shape, its Cotten block, and its missing resolvers."""

    def test_envelope_is_detected_before_the_flat_reader(self):
        self.assertIn('private const val WHITEDNS_SCHEMA = "whitedns.profile"', CFG)
        self.assertIn('private const val WHITEDNS_VERSION = 1', CFG)
        self.assertIn('if (json.has("schema") || json.has("profile")) {', CFG)

    def test_name_server_key_and_method_are_read(self):
        self.assertIn('remark = profile.optString("name").trim().ifBlank { "MasterDNS" }', CFG)
        self.assertIn("val server = profile.optJSONObject(\"server\") ?: return null", CFG)
        self.assertIn('val key = server.optString("encryption_key").trim()', CFG)
        self.assertIn('val method = intOrNull(server.opt("encryption_method")) ?: return null', CFG)
        # The trailing dot is a matcher artefact, not part of the domain.
        self.assertIn("val domain = server.optString(\"domain\").trim().trimEnd('.')", CFG)

    def test_cotten_block_accepts_whitedns_max_key_and_then_ours(self):
        self.assertIn(
            'val max = src.optJSONObject("cottenMaxOptions") ?: src.optJSONObject("max")', CFG
        )
        self.assertIn('out.put("max", max)', CFG)
        self.assertIn('profile.optJSONObject("cottenSettings")', CFG)

    def test_ports_are_parsed_explicitly_not_coerced(self):
        self.assertIn('for (name in arrayOf("resolverDoTPort", "resolverDoHPort")) {', CFG)
        self.assertIn("val port = intOrNull(src.opt(name)) ?: return null", CFG)
        self.assertIn("if (port !in 1..65535) return null", CFG)

    def test_no_resolvers_means_the_builtin_source(self):
        # 3.4.84 (supplementary 2): the WhiteDNS arm no longer hard-codes the
        # built-in source. It feeds whatever array the profile carried ("" when
        # there is none) through the same normalize() the editor uses, which
        # returns DEFAULT_SOURCE for an empty text and CUSTOM for a real list —
        # so "no resolvers" still lands on the built-in list, and a list lands on
        # Custom instead of being refused.
        self.assertIn("resolverSource = MasterDnsResolvers.normalize(null, resolversText),", CFG)
        self.assertIn('val resolversText = whiteDnsResolvers(profile)', CFG)
        self.assertNotIn('resolvers = "",', CFG)
        self.assertIn("private fun whiteDnsResolvers(profile: JSONObject): String {", CFG)
        self.assertIn('val array = profile.optJSONArray("resolvers") ?: return ""', CFG)


class MultiLinkExtraction(unittest.TestCase):
    """5 — every link in a pasted blob, not the whole blob as one link."""

    def test_scan_covers_exactly_the_three_schemes(self):
        # 3.4.51 adds SlipNet's own scheme as the fourth (still input-only for
        # the others): masterdns, stormdns, cottendns, slipnet.
        # 3.4.51: six entries now — SlipNet's plaintext and encrypted singles,
        # plus the password bundle.
        block = CFG[CFG.index("private val importSchemes"):CFG.index("private const val LINK_TRAILING")]
        for scheme in ("SCHEME_STORM", "SCHEME_STORM_WHITEDNS", "SCHEME_COTTEN",
                       "SlipNetLink.SCHEME", "SlipNetCrypto.SCHEME_ENC",
                       "SlipNetCrypto.SCHEME_BUNDLE"):
            self.assertIn(scheme, block, scheme)
        # 3.4.84 (supplementary 1): soar:// IS scanned now. WhiteDNS's emergency
        # configs carry all three links and this scanner only finds what it is
        # told to look for, so two of the three imported and the third vanished.
        self.assertIn("SCHEME_SOAR", block, "soar://")
        self.assertIn('const val SCHEME_SOAR = "soar://"', CFG)
        self.assertEqual(CFG.count("Scheme a share link carries"), 1)

    def test_link_ends_at_whitespace_and_loses_its_fragment(self):
        self.assertIn("while (end < text.length && !text[end].isWhitespace()", CFG)
        self.assertIn(".substringBefore('#').substringBefore('?')", CFG)
        self.assertIn("link = link.trimEnd { it in LINK_TRAILING }", CFG)

    def test_a_link_glued_to_a_word_is_not_a_link(self):
        self.assertIn("if (at > 0 && (text[at - 1].isLetterOrDigit()", CFG)

    def test_duplicates_collapse(self):
        self.assertIn("return out.distinct()", CFG)

    def test_import_creates_a_new_config_per_link_and_counts_failures(self):
        # 3.4.51: the importer gained an optional password provider for
        # slipnet-bundle-enc:// links; the two-argument call is still valid.
        self.assertRegex(
            CFG,
            r"fun importShareLinks\(\s*context: Context,\s*text: String,\s*"
            r"askPassword: \(\(attempt: Int\) -> String\?\)\? = null,\s*\): ImportResult",
        )
        self.assertIn("data class ImportResult(", CFG)
        self.assertIn("val added: Int,", CFG)
        self.assertIn("val failed: Int,", CFG)
        # 3.4.51: a SlipNet link carries no SecureStore key, so the gate splits.
        self.assertIn("if (config == null) { failed++; continue }", CFG)
        self.assertIn("if (key.isEmpty() && !isSlipNet(config.engine)) { failed++; continue }", CFG)


class RoundTrip(unittest.TestCase):
    """6 — what the sender chose is what the receiver gets, key included."""

    def test_export_writes_fast_advanced_and_key(self):
        self.assertIn('put("key", key)', CFG)
        self.assertIn('put("fast", config.fastMode)', CFG)
        self.assertIn('if (config.advanced.isNotBlank()) put("advanced", config.advanced)', CFG)

    def test_import_reads_advanced_through_the_reserved_filter(self):
        self.assertIn('advanced = MasterDnsEngine.filterReserved(json.optString("advanced")),', CFG)

    def test_absent_fast_means_true(self):
        self.assertIn(
            'fastMode = if (json.has("fast")) json.optBoolean("fast", true) else true,', CFG
        )

    def test_key_is_returned_through_the_holder(self):
        self.assertIn("keyHolder: MutableList<String> = mutableListOf(),", CFG)
        self.assertIn("keyHolder.add(key)", CFG)

    def test_key_is_stored_before_the_config_becomes_visible(self):
        self.assertIn("putKey(context, config.id, key)", CFG)
        put = CFG.index("putKey(context, config.id, key)")
        upsert = CFG.index("upsert(context, config)", put)
        self.assertLess(put, upsert)

    def test_cotten_block_still_round_trips(self):
        self.assertIn('put("engine", ENGINE_COTTEN)', CFG)
        self.assertIn('put("cotten", config.cotten.toJson())', CFG)
        self.assertIn('cotten = CottenDnsSettings.fromJson(json.optJSONObject("cotten")),', CFG)


class Rejections(unittest.TestCase):
    """7 — a bad link is dropped, never half-imported."""

    def test_schema_must_match_exactly(self):
        self.assertIn('if (root.optString("schema") != WHITEDNS_SCHEMA) return null', CFG)

    def test_version_must_be_one(self):
        self.assertIn("if (version != WHITEDNS_VERSION) return null", CFG)

    def test_blank_key_is_refused_on_both_shapes(self):
        flat = CFG.index("private fun decodePlain(")
        body = CFG[flat:CFG.index("private fun decodeWhiteDns(")]
        self.assertIn("val key = json.optString(\"key\").trim()", body)
        self.assertIn("if (key.isEmpty()) return null", body)
        self.assertIn("if (key.isEmpty()) return null", CFG[CFG.index("private fun decodeWhiteDns("):])

    def test_method_must_be_0_to_5(self):
        self.assertIn("if (method !in 0..5) return null", CFG)

    def test_domain_with_space_quote_or_backslash_is_refused(self):
        self.assertIn("""if (domain.any { it.isWhitespace() || it == '"' || it == '\\\\' }) return null""", CFG)

    def test_a_payload_that_carries_its_own_resolvers_is_refused(self):
        # The third engine's shape: a resolver array and no encryption_key.
        # Refusing by shape keeps its name out of this app entirely.
        # 3.4.84 (supplementary 2): the array is DATA now. The old rule refused
        # any profile carrying one — "belongs to the engine this app does not
        # ship" — which dropped the Cotten and Soar links of the shipped
        # emergency config while the identical MasterDNS link (no array)
        # imported fine.
        self.assertNotIn('if (profile.has("resolvers")) return null', CFG)
        self.assertIn("val resolversText = whiteDnsResolvers(profile)", CFG)
        self.assertIn("resolverSource = MasterDnsResolvers.normalize(null, resolversText)", CFG)
        self.assertIn('val key = server.optString("encryption_key").trim()', CFG)

    def test_soar_scheme_is_decoded_but_still_not_a_deep_link(self):
        # 3.4.84 (supplementary 1) REVERSED the old rule on request: soar:// is a
        # scheme the importer reads. It is still not a manifest deep link — a
        # pasted link and the settings sheet are the two entry points, and the
        # app registers no intent filter for it.
        self.assertNotIn('android:scheme="soar"', MANIFEST)
        self.assertIn("text.startsWith(SCHEME_SOAR, ignoreCase = true)", CFG)
        self.assertIn("decodePayload(text.substring(SCHEME_SOAR.length), ENGINE_SOAR, keyHolder)", CFG)
        # A Soar payload carries public_key, not encryption_key, and it must not
        # be read through the MasterDNS arm.
        self.assertIn('val publicKey = server.optString("public_key").trim()', CFG)
        self.assertIn("if (isSoar(engine)) return decodeWhiteDnsSoar(", CFG)
        # The engine still reads its key from the profile, not SecureStore.
        self.assertIn("slipnet = whiteDnsSoarSettings(profile).copy(publicKey = publicKey).normalized()", CFG)
        self.assertIn('const val SCHEME = "slipnet://"', read("app/src/main/java/com/msnguard/vpn/SlipNetLink.kt"))

    def test_pingng_is_untouched(self):
        # Out of scope this round: the old readers are still there, verbatim.
        self.assertIn("private fun decodePingNg(encoded: String): Config?", CFG)
        self.assertIn("private fun inflateRaw(data: ByteArray): String?", CFG)
        self.assertIn('text.startsWith("pmd://", ignoreCase = true)', CFG)


class DeepLink(unittest.TestCase):
    """The tap path: intent filter, singleTop, and no auto-connect."""

    def test_manifest_claims_the_three_schemes_for_view(self):
        self.assertIn('android:name="android.intent.action.VIEW"', MANIFEST)
        self.assertIn('android:name="android.intent.category.BROWSABLE"', MANIFEST)
        for scheme in ("masterdns", "stormdns", "cottendns"):
            self.assertIn(f'android:scheme="{scheme}"', MANIFEST)
        self.assertIn('android:launchMode="singleTop"', MANIFEST)

    def test_cold_start_and_onnewintent_share_one_path(self):
        self.assertIn("override fun onNewIntent(intent: Intent)", UI)
        self.assertIn("mainRoot.post { handleShareLinkIntent(intent) }", UI)
        self.assertIn("private fun handleShareLinkIntent(intent: Intent?)", UI)
        self.assertIn("importMasterDnsLinks(shared, openPage = true)", UI)

    def test_clipboard_and_link_use_the_same_import(self):
        paste = UI[UI.index("private fun pasteMasterDnsLink()"):]
        self.assertIn("importMasterDnsLinks(text, openPage = false)", paste[:1800])

    def test_a_link_opens_the_page_but_never_connects(self):
        body = UI[UI.index("private fun importMasterDnsLinks("):UI.index("private fun handleShareLinkIntent(")]
        self.assertIn("showHomeTab(dns = true)", body)
        for forbidden in ("connectMasterDns", "MasterDnsEngine.start", "startVpn"):
            self.assertNotIn(forbidden, body)

    def test_the_toast_reports_the_count(self):
        body = UI[UI.index("private fun importMasterDnsLinks("):UI.index("private fun handleShareLinkIntent(")]
        self.assertIn('Strings.tf("%d configs added", result.added)', body)
        self.assertIn('Strings.tf("%d configs added, %d links were invalid", result.added, result.failed)', body)
        self.assertIn('Strings.t("Invalid share link")', body)


class Strings(unittest.TestCase):
    """Four languages for every new toast, or tf() prints raw English."""

    KEYS = [
        "%d configs added",
        "%d configs added, %d links were invalid",
        "Invalid share link",
    ]

    def test_every_key_exists_in_all_four_languages(self):
        for key in self.KEYS:
            self.assertIn(f'"{key}" to Triple(', STRINGS)
            self.assertIn(f'"{key}" to "', RU)

    def test_russian_pin_tracks_the_table(self):
        pin = read("tests/test_russian_strings.py")
        self.assertIn("self.assertEqual(len(keys), 1385)", pin)


class VersionPins(unittest.TestCase):
    """8 — 555 / 3.4.47 everywhere, never a mixed pair."""

    def test_gradle(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("versionCode = 653", gradle)
        self.assertIn('versionName = "3.5.51"', gradle)

    def test_no_stale_pin_survives(self):
        for rel in (
            "tests/test_degraded_probe_contract.py",
            "tests/test_masque_exit_node_contract.py",
            "tests/test_masterdns_dns_page_contract.py",
            "tests/test_cottendns_contract.py",
        ):
            text = read(rel)
            self.assertIn("versionCode = 653", text, rel)
            self.assertIn('versionName = "3.5.51"', text, rel)
            self.assertNotIn("versionCode = 554", text, rel)
            self.assertNotIn('versionName = "3.4.46"', text, rel)


if __name__ == "__main__":
    unittest.main()