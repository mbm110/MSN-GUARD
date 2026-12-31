"""Static checks for the Russian catalog and language picker."""
import collections
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
SOURCE = (APP / "Strings.kt").read_text()
RUSSIAN = (APP / "RussianStrings.kt").read_text()
LANGUAGE = (APP / "AppLanguage.kt").read_text()

LITERAL = r'"((?:[^"\\]|\\.)*)"'
SOURCE_KEYS = re.findall(LITERAL + r"\s+to\s+Triple\(", SOURCE)
RUSSIAN_ROWS = re.findall(LITERAL + r"\s+to\s+" + LITERAL + r"\s*,", RUSSIAN)
PLACEHOLDERS = re.compile(r"%(?:\d+\$)?[sdf]|%%")


class RussianStringsContract(unittest.TestCase):
    def test_catalog_covers_source_without_duplicate_keys(self):
        keys = [key for key, _ in RUSSIAN_ROWS]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(set(keys), set(SOURCE_KEYS))
        # 899 since 3.4.39 (DNS UI redesign): 880 + the 19 Basic/Advance tab,
        # validation and connection-test keys. "DNS" predates the pill. The
        # count pins accidental deletions, not additions — new strings only
        # ever ADD.
        # 1020 since 3.4.51's MasterDNS alias: the dropdown label is a new key.
        # 1024 since the SlipNet editor parity: DoH server, Custom URL,
        # Import Key File and the Soar+SSH warning.
        # 1070 since fix 5: the DNS Query Size sheet's own title, its range
        # line and the four preset subtitles had never been in the catalog, so
        # the picker was English-only in every language.
        # 1170 since 3.5.13: the MASQUE card's third state and its two captions.
        # 1191 since 3.5.25: the TLS fingerprint, IP version and opener rows, the
        # notes under them, and the mode names those rows choose between.
        # 1216 since 3.5.28: the settings-link card, its refusals, the three saved
        # buttons and the nine field labels those rows read.
        # 1240 since 3.5.30: the shared clipboard-paste refusal.
        # 1481 since the Proton device fixes: the missing-session toast row (1); 1480 since the account-actions fix: "Waiting for rate limit" (1); 1479 since 3.5.61: the human-verification-unavailable row (1); 1478 since 3.5.59: the Proton settings page rows (91); 1387 since 3.5.59: "Back"; 1385 since 3.5.52: the seven mux labels (reference strings.xml:237-243); 1387 since 3.5.57: "Import refused".
        self.assertEqual(len(keys), 1481)

    def test_placeholders_and_russian_copy(self):
        for key, value in RUSSIAN_ROWS:
            with self.subTest(key=key):
                self.assertTrue(value.strip())
                self.assertEqual(collections.Counter(PLACEHOLDERS.findall(key)),
                                 collections.Counter(PLACEHOLDERS.findall(value)))
                if re.search(r"[A-Za-z]{3,}", key) and key != value:
                    self.assertTrue(re.search(r"[А-Яа-яЁё]", value), value)

    def test_picker_and_dispatch(self):
        self.assertIn('listOf("en", "fa", "zh", "ru")', LANGUAGE)
        self.assertIn('"ru" -> "Русский"', LANGUAGE)
        self.assertIn('if (l == "ru") return RussianStrings.t(english)', SOURCE)


if __name__ == "__main__":
    unittest.main()