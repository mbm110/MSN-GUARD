"""Contract: the three CottenDNS editor gaps closed in 3.4.50.

Each check is bound to the exact place in the editor, not to "some field
exists": the padding field must sit in the Max block between Discovery pace and
Label count jitter, the resolver ports must be gated by the encrypted transport
and follow TLS pin, and the four discovery fields must keep their WhiteDNS order.
Also pins that nothing leaked into the TOML writer or the settings model.

The one request that was NOT implementable as written: 3.4.50 was specified to
add 7 string keys and move the Russian pin 1019 → 1026, but 5 of those 7 keys
already existed in every table (DoH port, DoH path, Discovery country,
Discovery cache, Discovery candidates — the latter three with older Persian
wording). Renaming two unused keys (DoT / DoQ port → DoT port, Discovery network
ID → Network ID) and correcting the three Persian values keeps the catalogue at
1019 real keys. Inventing five dummy keys to reach 1026 would be padding the
count, not shipping copy.
"""
import re
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


UI = read("app/src/main/java/com/msnguard/vpn/MainActivity.kt")
SETTINGS = read("app/src/main/java/com/msnguard/vpn/CottenDnsSettings.kt")
STRINGS = read("app/src/main/java/com/msnguard/vpn/Strings.kt")
RU = read("app/src/main/java/com/msnguard/vpn/RussianStrings.kt")


def body_of(source, start, end):
    i = source.index(start)
    return source[i:source.index(end, i)]


# The whole Cotten editor, from its builder to the next top-level section.
EDITOR = body_of(UI, "private fun buildCottenSection(", "// --- Gate hint: CottenMax cannot run")
# The always-visible part: everything before the CottenMax block opens.
BASIC = EDITOR[: EDITOR.index("if (c.showsMaxOptions) {")]
# The CottenMax block: from that gate to its closing brace at the editor's end.
MAX = EDITOR[EDITOR.index("if (c.showsMaxOptions) {"):]

LITERAL = r'"((?:[^"\\]|\\.)*)"'


class PaddingMovedToMax(unittest.TestCase):
    """1 — DNS padding block size is a CottenMax knob now."""

    def test_padding_is_not_in_the_always_visible_section(self):
        self.assertNotIn('numberInput("dnsPaddingBlockSize"', BASIC)

    def test_padding_is_inside_the_max_block(self):
        self.assertIn('numberInput("dnsPaddingBlockSize"', MAX)

    def test_padding_sits_between_discovery_pace_and_label_count_jitter(self):
        pace = MAX.index('numberInput("discoveryPaceMs"')
        padding = MAX.index('numberInput("dnsPaddingBlockSize"')
        jitter = MAX.index('toggle(Strings.t("Label count jitter")')
        self.assertLess(pace, padding, "padding must come after Discovery pace")
        self.assertLess(padding, jitter, "padding must come before Label count jitter")

    def test_key_and_wiring_are_unchanged(self):
        # Same key string, same helper, same settings field — a move, not a rename.
        self.assertIn(
            'numberInput("dnsPaddingBlockSize", Strings.t("DNS padding block size"), c.max.dnsPaddingBlockSize)',
            MAX,
        )
        self.assertIn('"dnsPaddingBlockSize" -> m.copy(dnsPaddingBlockSize = value)', UI)
        self.assertIn('"dnsPaddingBlockSize" to 0..4096', UI)

    def test_the_saved_value_still_reaches_the_toml(self):
        self.assertIn("DNS_PADDING_BLOCK_SIZE", SETTINGS)
        # Only for encrypted transports and only when non-zero — unchanged rule.
        padding_line = next(l for l in SETTINGS.splitlines() if "DNS_PADDING_BLOCK_SIZE" in l)
        self.assertIn("dnsPaddingBlockSize", padding_line)


class EncryptedResolverKnobs(unittest.TestCase):
    """2 — DoT port, DoH port and DoH path, only for encrypted transports."""

    def gate(self):
        return body_of(
            EDITOR, "if (c.usesEncryptedTransport()) {", "// --- CottenMax block:"
        )

    def test_all_three_exist(self):
        gate = self.gate()
        self.assertIn('numberInput("resolverDoTPort", Strings.t("DoT port"), c.resolverDoTPort)', gate)
        self.assertIn('numberInput("resolverDoHPort", Strings.t("DoH port"), c.resolverDoHPort)', gate)
        self.assertIn('group(Strings.t("DoH path")', gate)

    def test_gated_by_the_encrypted_transport_helper(self):
        self.assertIn("if (c.usesEncryptedTransport()) {", EDITOR)
        # The helper resolves the preset through effectiveTransport() — pinned
        # here so a future edit cannot quietly drop that resolution.
        self.assertIn("fun usesEncryptedTransport(): Boolean", SETTINGS)
        self.assertIn("effectiveTransport()", SETTINGS)

    def test_they_follow_tls_pin(self):
        pin = BASIC.index('group(Strings.t("TLS pin")')
        gate = EDITOR.index("if (c.usesEncryptedTransport()) {")
        self.assertLess(pin, gate, "the encrypted knobs come after TLS pin")
        self.assertGreater(gate, BASIC.index('group(Strings.t("TLS server name")'))

    def test_model_defaults(self):
        self.assertIn("val resolverDoTPort: Int = 853,", SETTINGS)
        self.assertIn("val resolverDoHPort: Int = 443,", SETTINGS)
        self.assertIn('val resolverDoHPath: String = "/dns-query",', SETTINGS)

    def test_ports_go_through_the_number_helper(self):
        self.assertIn('if (key == "resolverDoTPort") return settings.copy(resolverDoTPort = value)', UI)
        self.assertIn('if (key == "resolverDoHPort") return settings.copy(resolverDoHPort = value)', UI)
        self.assertIn('"resolverDoTPort" to 1..65535', UI)
        self.assertIn('"resolverDoHPort" to 1..65535', UI)

    def test_doh_path_is_text_not_a_number(self):
        gate = self.gate()
        path = gate[gate.index('group(Strings.t("DoH path")'):]
        path = path[: path.index("}))") + 3]
        self.assertIn("TextInputEditText", path)
        self.assertIn('masterDnsCotten.copy(resolverDoHPath = s?.toString().orEmpty())', path)
        self.assertNotIn("withCottenNumber", path)
        self.assertNotIn('"resolverDoHPath" to', UI.split("private fun withCottenNumber")[1][:4000])

    def test_hiding_the_knobs_does_not_clear_the_saved_values(self):
        gate = self.gate()
        for clearing in ("resolverDoTPort = 853", "resolverDoHPort = 443", 'resolverDoHPath = ""'):
            self.assertNotIn(clearing, gate)
        # The values live on the settings object, so hiding the controls is inert.
        self.assertIn("masterDnsCotten.copy(resolverDoHPath", gate)

    def test_toml_emission_is_untouched(self):
        self.assertIn("RESOLVER_DOT_PORT", SETTINGS)
        self.assertIn("RESOLVER_DOH_PORT", SETTINGS)
        self.assertIn("RESOLVER_DOH_PATH", SETTINGS)
        self.assertIn('"doq", "dot" -> appendLine("RESOLVER_DOT_PORT', SETTINGS)


class DiscoveryFields(unittest.TestCase):
    """3 — four discovery fields, in the order WhiteDNS uses."""

    def test_all_four_are_inside_the_max_block(self):
        for label in ("Discovery country", "Discovery cache", "Network ID", "Discovery candidates"):
            self.assertIn('Strings.t("%s")' % label, MAX, label)
            self.assertNotIn('Strings.t("%s")' % label, BASIC, label)

    def test_order_after_resolver_discovery(self):
        order = [
            MAX.index('toggle(Strings.t("Resolver discovery")'),
            MAX.index('group(Strings.t("Discovery country")'),
            MAX.index('numberInput("discoverySampleRanges"'),
            MAX.index('toggle(Strings.t("Discovery cache")'),
            MAX.index('group(Strings.t("Network ID")'),
            MAX.index('group(Strings.t("Discovery candidates")'),
            MAX.index('numberInput("discoveryWant"'),
        ]
        self.assertEqual(order, sorted(order), "discovery fields are out of order")

    def test_cache_is_a_toggle_and_the_rest_are_text(self):
        self.assertIn(
            'toggle(Strings.t("Discovery cache"), c.max.discoveryCacheEnabled)', MAX
        )
        for label, field in (
            ("Discovery country", "discoveryCountry"),
            ("Network ID", "discoveryNetworkId"),
            ("Discovery candidates", "discoveryCandidates"),
        ):
            start = MAX.index('Strings.t("%s")' % label)
            rest = MAX[start:]
            block = rest[: rest.index("}))") + 3]
            self.assertIn("TextInputEditText", block, label)
            self.assertIn("max.copy(%s = s?.toString().orEmpty())" % field, block, label)

    def test_candidates_are_comma_separated_like_standby_domains(self):
        start = MAX.index('Strings.t("Discovery candidates")')
        rest = MAX[start:]
        block = rest[: rest.index("}))") + 3]
        self.assertIn("setSingleLine(true)", block)

    def test_toml_emission_is_untouched(self):
        for key in (
            "RESOLVER_DISCOVERY_COUNTRY", "RESOLVER_DISCOVERY_SAMPLE_RANGES",
            "RESOLVER_DISCOVERY_WANT", "RESOLVER_DISCOVERY_CONCURRENCY",
            "RESOLVER_DISCOVERY_PACE_MILLISECONDS", "RESOLVER_DISCOVERY_CANDIDATES",
            "RESOLVER_DISCOVERY_CACHE_FILE", "RESOLVER_DISCOVERY_NETWORK_ID",
        ):
            self.assertIn(key, SETTINGS, key)


class SevenStringKeys(unittest.TestCase):
    """The 7 labels, in all four languages that ship."""

    LABELS = {
        "DoT port": "پورت DoT",
        "DoH port": "پورت DoH",
        "DoH path": "مسیر DoH",
        "Discovery country": "کشور دیسکاوری",
        "Discovery cache": "کش دیسکاوری",
        "Network ID": "شناسه شبکه",
        "Discovery candidates": "کاندیدهای دیسکاوری",
    }

    def triple(self, key):
        m = re.search(re.escape('"%s" to Triple(' % key) + "([^)]*)\\)", STRINGS)
        self.assertIsNotNone(m, key)
        return [p.strip() for p in re.findall(LITERAL, m.group(1))]

    def test_english_persian_chinese_for_each_label(self):
        for key, fa in self.LABELS.items():
            values = self.triple(key)
            self.assertEqual(len(values), 3, key)
            self.assertEqual(values[0], key, key)
            self.assertEqual(values[1], fa, key)
            self.assertTrue(values[2].strip(), key)
            # Chinese column must actually be Chinese for these labels.
            self.assertTrue(re.search(r"[\u4e00-\u9fff]", values[2]), key)

    def test_russian_for_each_label(self):
        for key in self.LABELS:
            m = re.search('"' + re.escape(key) + '" to "([^"]*)"', RU)
            self.assertIsNotNone(m, key)
            value = m.group(1) if m else ""
            self.assertTrue(re.search(r"[А-Яа-яЁё]", value), key)

    def test_no_key_is_used_twice_with_a_different_spelling(self):
        # The two renamed keys must not survive under their old labels.
        for old in ('"DoT / DoQ port"', '"Discovery network ID"'):
            self.assertNotIn(old, STRINGS)
            self.assertNotIn(old, RU)

    def test_russian_pin_matches_the_real_table(self):
        keys = re.findall(LITERAL + r"\s+to\s+Triple\(", STRINGS)
        self.assertEqual(len(keys), 1387)
        self.assertEqual(len(set(keys)), 1387, "duplicate string key")
        self.assertIn("len(keys), 1387", read("tests/test_russian_strings.py"))


class Scope(unittest.TestCase):
    def test_version(self):
        gradle = read("app/build.gradle.kts")
        self.assertIn("versionCode = 653", gradle)
        self.assertIn('versionName = "3.5.51"', gradle)

    def test_no_new_dependency(self):
        gradle = read("app/build.gradle.kts")
        deps = re.findall(
            r"^\s*(?:implementation|api|ksp|testImplementation|androidTestImplementation)\(",
            gradle, re.M,
        )
        # 3.4.51 adds exactly two pinned dependencies: the SSH client and the
        # BouncyCastle provider that parses its key formats. 3.5.36 adds one
        # test-only org.json (not shipped).
        self.assertEqual(len(deps), 19)

    def test_model_and_engine_were_not_edited_for_this(self):
        # The TOML writer and the settings model already knew these fields; the
        # only change here is UI. A pin on the pieces this task must NOT redo.
        self.assertIn("StringBuilder.appendCottenOptionsToml", SETTINGS)
        self.assertIn("StringBuilder.appendEncryptedResolverToml", SETTINGS)
        # No "final values" summary box was added: strip comments, and the
        # editor must still contain exactly one caption — the CottenMax header.
        code = "\n".join(
            line for line in EDITOR.splitlines() if not line.strip().startswith("//")
        )
        self.assertEqual(code.count("caption(Strings.t("), 1)
        for banned in ("Summary", "Final values", "WhiteDNS profile"):
            self.assertNotIn(banned, code)


if __name__ == "__main__":
    unittest.main()