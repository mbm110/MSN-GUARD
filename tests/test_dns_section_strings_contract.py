import re
import unicodedata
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
    "Healthy resolvers before connect",
    "A higher number means a later first connection, but better connection quality and speed.",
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
    """(key, en, fa, zh) for every Triple row in Strings.table.

    Multi-line rows end with a trailing comma before the closing paren, so the
    separator is optional; without it a dozen long captions are silently
    skipped and can hide an English fallback.
    """
    pat = (r'"((?:[^"\\]|\\.)+)"\s+to\s+Triple\(\s*'
           r'"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)')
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
        # "DoH URL" is two protected tokens and nothing else, so rule 2 keeps it
        # Latin everywhere on purpose — it is asserted separately below.
        for key in DNS_KEYS:
            if key == "DoH URL":
                continue
            with self.subTest(key=key):
                en, fa, zh = self.ROWS[key]
                ru = self.RU[key]
                for label, value in (("fa", fa), ("zh", zh), ("ru", ru)):
                    self.assertTrue(value.strip(), f"{label} is blank for: {key}")
                    self.assertNotEqual(value, en, f"{label} was left in English: {key}")

        # Rule 2: URL stays Latin; the four-character label is not translated.
        en, fa, zh = self.ROWS["DoH URL"]
        self.assertEqual((en, fa, zh), ("DoH URL", "DoH URL", "DoH URL"))
        self.assertIn("URL", self.RU["DoH URL"])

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


# --- 3.4.52 vocabulary pass -------------------------------------------------

# The four DNS-save toasts that still spoke English. They live in
# saveMasterDnsConfig, not in the DNS page slice.
TOAST_KEYS = [
    "Enter Soar's Ed25519 public key (base64 or hex)",
    "Enter the server's 64-character hex public key",
    "SSH username is required",
    '"%s" is not an IP address',
]

# Rule 1 — protocol abbreviations, engine/brand names and cipher names. A
# Persian reader types these in Latin; transliterating them is the bug.
LATIN_ALWAYS = [
    "DNS", "UDP", "TCP", "DoH", "DoT", "SSH", "SOCKS", "PEM", "MTU", "QNAME",
    "DPI", "TLS", "QUIC", "HTTP", "HTTPS", "SNI", "CIDR", "IP", "TXT", "CNAME",
    "AAAA", "CottenDNS", "Soar", "VayDNS", "NoizDNS", "MasterDNS", "StormDNS",
    "DNSTT", "SlipNet", "MASQUE", "WireGuard", "Psiphon", "Tor", "Foxy",
    "SHARD", "WARP", "smux", "Noise", "XOR", "ChaCha20", "Ed25519", "X25519",
    "ZLIB", "ZSTD", "LZ4", "Wi-Fi", "URL", "base64",
]

# Rule 3 — the approved Persian wording, pinned verbatim so a later edit cannot
# quietly drift back to the rejected phrasing.
RULE3_FA = {
    "DNS transport": "ترنسپورت DNS",
    "Reliable": "قابل‌اعتماد",
    "Authoritative mode": "حالت معتبر",
    "Hide DNS resolver": "مخفی‌کردن ریزالور DNS",
    "Trades speed for DPI resistance: jitter, slow polling, cover traffic.":
        "سرعت را فدای مقاومت در برابر DPI می‌کند: لرزش زمانی، پرس‌وجوی آهسته، ترافیک پوششی.",
    "Probe the resolvers first and adopt the largest name that answers.":
        "اول ریزالورها را بررسی کن و بزرگ‌ترین نامی که پاسخ می‌دهد را انتخاب کن.",
}

REJECTED_FA = ["حمل‌ونقل", "حمل و نقل", "مطمئن", "حالت مرجع", "نظرسنجی",
               "رزولور", "وای‌فای", "وای فای"]

ARABIC = re.compile(r"[\u0600-\u06FF]")

# The page-level list above, before the class redefines a shorter one.
ORIGINAL_DNS_KEYS = list(DNS_KEYS)


def unescape_key(key):
    return key.replace('\\"', '"').replace("\\\\", "\\")


def first_strong_char(text):
    """First strong character per UAX#9, after any leading RLM."""
    for ch in text:
        bidi = unicodedata.bidirectional(ch)
        if bidi == "L":
            return "L"
        if bidi in ("R", "AL"):
            return "R"
    return None


class DnsSectionVocabularyContract(unittest.TestCase):
    """3.4.52 — which words may be translated, and which must stay Latin.

    The DNS page is read by people who type DoH, MTU and Ed25519 into config
    fields; a Persian or Chinese spelling of those tokens is unusable, while an
    all-Latin caption is merely untranslated. Both are pinned here.
    """

    ROWS = {unescape_key(k): (en, fa, zh) for k, en, fa, zh in kotlin_rows(STRINGS)}
    RU = {unescape_key(k): v for k, v in russian_rows(RUSSIAN).items()}
    SECTION = dns_section(UI)
    KEYS = [unescape_key(k) for k in ORIGINAL_DNS_KEYS] + [
        "Custom URL…", "Import DNS resolvers from TXT"]

    def test_protected_tokens_are_never_translated(self):
        offenders = []
        for key in self.KEYS:
            if key not in self.ROWS:
                continue
            en, fa, zh = self.ROWS[key]
            for token in LATIN_ALWAYS:
                if not re.search(r"(?<![A-Za-z0-9-])" + re.escape(token) + r"(?![A-Za-z0-9-])", en):
                    continue
                for label, value in (("fa", fa), ("zh", zh), ("ru", self.RU.get(key, ""))):
                    if token not in value:
                        offenders.append(f"{label} lost {token!r} in {key!r}")
        self.assertEqual(offenders, [])

    def test_rule3_wording_is_exactly_the_approved_one(self):
        for key, want in RULE3_FA.items():
            with self.subTest(key=key):
                self.assertEqual(self.ROWS[key][1], want)

    def test_rejected_persian_words_are_gone_from_the_dns_section(self):
        for key in self.KEYS:
            if key not in self.ROWS:
                continue
            fa = self.ROWS[key][1]
            for word in REJECTED_FA:
                with self.subTest(key=key, word=word):
                    self.assertNotIn(word, fa, f"{word!r} survived in {key!r}")

    def test_probe_caption_is_imperative_like_its_neighbours(self):
        # The old line narrated: «اول ... می‌آزماید و ... برمی‌دارد». Every other
        # caption on the page addresses the user directly.
        fa = self.ROWS["Probe the resolvers first and adopt the largest name that answers."][1]
        self.assertNotIn("می‌آزماید", fa)
        self.assertNotIn("برمی‌دارد", fa)

    def test_persian_starting_with_a_latin_token_carries_one_rlm(self):
        # Rule 4: U+200F (RIGHT-TO-LEFT MARK) in front, so the paragraph resolves
        # RTL and a Persian reader does not see the segments reversed.
        for key in self.KEYS:
            if key not in self.ROWS:
                continue
            fa = self.ROWS[key][1]
            if first_strong_char(fa) != "L" or not ARABIC.search(fa):
                continue
            with self.subTest(key=key):
                self.assertTrue(fa.startswith("\u200f"),
                                f"missing U+200F before a Latin-initial fa string: {key!r}")
                self.assertFalse(fa.startswith("\u200f\u200f"),
                                 f"double U+200F renders as a stray gap: {key!r}")

    def test_save_toasts_exist_in_all_three_catalogs(self):
        for key in TOAST_KEYS:
            with self.subTest(key=key):
                self.assertIn(key, self.ROWS)
                self.assertIn(key, self.RU)
                en, fa, zh = self.ROWS[key]
                ru = self.RU[key]
                for label, value in (("fa", fa), ("zh", zh), ("ru", ru)):
                    self.assertTrue(value.strip(), f"{label} blank for toast: {key}")
                    self.assertNotEqual(value, en, f"{label} left in English: {key}")
                self.assertEqual(sorted(PLACEHOLDERS.findall(fa)),
                                 sorted(PLACEHOLDERS.findall(key)), f"fa placeholders: {key}")
                self.assertEqual(sorted(PLACEHOLDERS.findall(zh)),
                                 sorted(PLACEHOLDERS.findall(key)), f"zh placeholders: {key}")

    def test_save_toasts_are_still_routed_through_the_catalog(self):
        save = UI[UI.index("private fun saveMasterDnsConfig("):]
        save = save[:save.index("\n    private fun ", 10)]
        for key in TOAST_KEYS:
            literal = key.replace('"', '\\"')
            with self.subTest(key=key):
                self.assertRegex(save, r'Strings\.tf?\(' + re.escape(f'"{literal}"'))
                self.assertNotIn(f'toastShort("{literal}")', save)

    def test_both_catalogs_still_carry_the_same_keys(self):
        self.assertEqual(len(self.ROWS), len(self.RU))
        self.assertEqual(set(self.ROWS), set(self.RU))
        self.assertEqual(len(self.ROWS), 1167)


if __name__ == "__main__":
    unittest.main()