import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V = ROOT / "app/src/main/java/com/msnguard/vpn"
UI = (V / "MainActivity.kt").read_text()
STRINGS = (V / "Strings.kt").read_text()
RUSSIAN = (V / "RussianStrings.kt").read_text()
RESOLVERS = (V / "MasterDnsResolvers.kt").read_text()

# The DNS page's own strings. Pinned verbatim: the point of this test is that
# these exact English keys exist in all three catalogs, so a translation can
# never silently fall back to English again.
DNS_KEYS = [
    "%d bytes per query",
    "0 means unlimited.",
    "0 uses the engine default of %s.",
    "64 hex characters (the server's Noise public key).",
    "Aggressive query rate — only for your own server.",
    "App list",
    "As seen from the DNS server; 127.0.0.1 means the same box.",
    "Authoritative mode",
    "Auto-tune sizes",
    "Blank means %s",
    "Bytes. 0 uses the engine default of 2.",
    "Client ID size",
    "Custom candidates",
    "DNS Resolver",
    "DNS transport",
    "DNSTT compatibility",
    "Discovery list",
    "DoH URL",
    "IP or IP:port, one per line. Hostnames are refused.",
    "IP or domain (host:port)",
    "Idle timeout (s)",
    "Keepalive (s)",
    "Key auth",
    "Key passphrase",
    "Let Soar probe resolver candidates itself.",
    "Max data labels",
    "Only",
    "Password auth",
    "Per-query response timeout. 0 uses the engine default.",
    "Private key (PEM)",
    "Probe the resolvers first and adopt the largest name that answers.",
    "Public key",
    "Queries per second",
    "Record type",
    "Reliable",
    "Resolver mode",
    "Round-robin spread",
    "SOCKS password",
    "SOCKS username",
    "SSH authentication",
    "SSH host",
    "SSH password",
    "SSH port",
    "SSH username",
    "Soar lists",
    "Soar: Ed25519 public key from `soar-server pubkey` (base64 or hex).",
    "Stealth mode",
    "TCP/53 mode",
    "Trades speed for DPI resistance: jitter, slow polling, cover traffic.",
    "Tunnel MTU",
    "UDP timeout (ms)",
    "smux keepalive interval. 0 uses the engine default.",
    "smux session idle timeout. 0 uses the engine default.",
]

# Separators that used to be built with string concatenation.
FORMAT_KEYS = ["%s: %s", "%s–%s"]

PLACEHOLDERS = re.compile(r"%(?:\d+\$)?[sdf]")


def kotlin_rows(src):
    """(key, en, fa, zh) for every Triple row in Strings.table."""
    pat = (r'"((?:[^"\\]|\\.)+)"\s+to\s+Triple\(\s*'
           r'"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"')
    return re.findall(pat, src)


def russian_rows(src):
    pat = r'"((?:[^"\\]|\\.)+)"\s+to\s+"((?:[^"\\]|\\.)*)"'
    return dict(re.findall(pat, src))


def dns_section(src):
    """The DNS page: editMasterDnsConfig through buildSlipNetSection.

    Both are top-level members, so the slice runs from the first to the end of
    the second — stopping at the next `    private fun` at member indent.
    """
    start = src.index("private fun editMasterDnsConfig(")
    build = src.index("private fun buildSlipNetSection(")
    nxt = re.search(r"\n    (?:private |internal )?fun ", src[build:])
    assert nxt is not None, "buildSlipNetSection is the last member in the file"
    return src[start:build + nxt.start()]


def calls(src):
    """Every literal key the DNS section hands to t()/tf()."""
    return set(re.findall(r'Strings\.tf?\(\s*"((?:[^"\\]|\\.)*)"', src))


class DnsSectionStringsContract(unittest.TestCase):
    """3.4.52 — the DNS page spoke English in fa/zh/ru.

    `Strings.t()` falls back to the English text when a key is absent, so a
    missing row is invisible in review and obvious only on a Persian phone.
    Roughly fifty controls were in that state.
    """

    ROWS = {k: (en, fa, zh) for k, en, fa, zh in kotlin_rows(STRINGS)}
    RU = russian_rows(RUSSIAN)

    def test_every_dns_key_is_in_the_english_persian_chinese_table(self):
        for key in DNS_KEYS + FORMAT_KEYS:
            with self.subTest(key=key):
                self.assertIn(key, self.ROWS, f"missing from Strings.table: {key}")

    def test_every_dns_key_is_in_the_russian_table(self):
        for key in DNS_KEYS + FORMAT_KEYS:
            with self.subTest(key=key):
                self.assertIn(key, self.RU, f"missing from RussianStrings.table: {key}")

    def test_no_translation_is_blank_or_just_the_english_text(self):
        for key in DNS_KEYS:
            with self.subTest(key=key):
                en, fa, zh = self.ROWS[key]
                ru = self.RU[key]
                for label, value in (("fa", fa), ("zh", zh), ("ru", ru)):
                    self.assertTrue(value.strip(), f"{label} is blank for: {key}")
                    self.assertNotEqual(value, en, f"{label} was left in English: {key}")

    def test_translations_keep_the_placeholders(self):
        for key in DNS_KEYS + FORMAT_KEYS:
            with self.subTest(key=key):
                en, fa, zh = self.ROWS[key]
                want = sorted(PLACEHOLDERS.findall(key))
                self.assertEqual(sorted(PLACEHOLDERS.findall(fa)), want, f"fa placeholders: {key}")
                self.assertEqual(sorted(PLACEHOLDERS.findall(zh)), want, f"zh placeholders: {key}")
                self.assertEqual(sorted(PLACEHOLDERS.findall(self.RU[key])), want,
                                 f"ru placeholders: {key}")

    def test_no_dns_client_string_falls_back_to_english(self):
        # The whole page, plus the resolver labels/hints that reach t() through
        # MasterDnsResolvers.labelKey/hintKey.
        section = dns_section(UI)
        keys = calls(section)
        self.assertGreater(len(keys), 150, "the slice missed the DNS section")
        missing = sorted(keys - set(self.ROWS))
        self.assertEqual(missing, [], f"untranslated DNS strings: {missing}")

        # Only the two functions that hand a key to t(): labelKey and hintKey.
        # assetFor returns an asset filename, which is not a string key.
        for fn in ("fun labelKey(", "fun hintKey("):
            body = RESOLVERS[RESOLVERS.index(fn):]
            body = body[:body.index("\n    }")]
            for dynamic in re.findall(r'->\s*"([^"]+)"', body):
                with self.subTest(key=dynamic):
                    self.assertIn(dynamic, self.ROWS,
                                  f"resolver label/hint key not in the table: {dynamic}")

    def test_the_username_and_hint_separators_are_not_literals(self):
        section = dns_section(UI)
        self.assertNotIn('Strings.t("Username") + ": "', section)
        self.assertIn('Strings.tf("%s: %s", Strings.t("Username"), username)', section)
        self.assertNotIn('"${range.first}–${range.last}"', section)
        self.assertIn('Strings.tf("%s–%s", range.first, range.last)', section)

    def test_chinese_colon_is_not_the_english_colon(self):
        # zh types a full-width colon; sharing the English key's text would
        # have rendered "用户名: ali" with a Latin colon.
        self.assertEqual(self.ROWS["%s: %s"][2], "%s：%s")


class DnsSectionRtlContract(unittest.TestCase):
    """3.4.52 RTL — LTR values must not be right-aligned, and the sheet must
    take the app's direction even when the phone's locale is not Persian."""

    SECTION = dns_section(UI)

    def test_number_fields_pin_ltr_and_the_left_edge(self):
        block = self.SECTION[self.SECTION.find("fun number("):self.SECTION.find("fun choice(")]
        self.assertIn("TEXT_DIRECTION_LTR", block)
        self.assertIn("gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL", block)

    def test_text_fields_pin_ltr(self):
        block = self.SECTION[self.SECTION.find("fun text("):self.SECTION.find("fun number(")]
        self.assertIn("textDirection = android.view.View.TEXT_DIRECTION_LTR", block)
        self.assertIn("if (!multiline) gravity = Gravity.LEFT or Gravity.CENTER_VERTICAL", block)

    def test_ip_and_number_boxes_opt_into_ltr(self):
        # The resolver list and the MTU count are built by field(), not text(),
        # so they need their own opt-in — otherwise the IPs still hugged the
        # right edge on a Persian page.
        block = self.SECTION[self.SECTION.find("fun field("):self.SECTION.find("// DNS engine (")]
        self.assertIn("ltr: Boolean = false", block)
        self.assertIn("if (ltr)", block)
        self.assertIn('multiline = true,\n            // IPs and ports: LTR content, so they are not right-aligned in fa.\n            ltr = true)',
                      self.SECTION)
        self.assertIn("InputType.TYPE_CLASS_NUMBER, ltr = true)", self.SECTION)
        # Remark is written in Persian and must keep its own direction.
        self.assertIn('field("remark", Strings.t("Remark")', self.SECTION)
        remark = self.SECTION[self.SECTION.index('field("remark"'):]
        self.assertNotIn("ltr = true", remark[:120])

    def test_query_size_sheet_takes_the_app_direction(self):
        block = self.SECTION[self.SECTION.find("fun querySizePicker("):]
        block = block[:block.find("fieldView.setOnClickListener")]
        self.assertIn("mirrorDialog(dialog)", block)

    def test_back_arrow_is_auto_mirrored(self):
        xml = (ROOT / "app/src/main/res/drawable/ic_back.xml").read_text()
        self.assertIn('android:autoMirrored="true"', xml)

    def test_header_gaps_use_start_padding(self):
        self.assertIn("setPaddingRelative(dp(6), 0, 0, 0)", self.SECTION)
        self.assertIn("setPaddingRelative(dp(4), 0, 0, 0)", self.SECTION)
        self.assertNotIn("setPadding(dp(6), 0, 0, 0)", self.SECTION)
        self.assertNotIn("setPadding(dp(4), 0, 0, 0)", self.SECTION)


if __name__ == "__main__":
    unittest.main()
