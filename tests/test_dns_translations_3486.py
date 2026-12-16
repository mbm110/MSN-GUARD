"""3.4.86, item 1: the DNS translations, and the ten strings that had none.

Read out of the three catalogs, not eyeballed in the editor. The DNS surface —
the MasterDNS page and its bar, the editor with its Basic and Advance tabs, the
pool cards and resolver dropdowns, the SlipNet and Cotten sections, the
private-DNS screen, the import sheets, the engine labels — contributes 216 keys,
and every one of them has to resolve in fa, zh and ru.

The prompt's rules, pinned here:
  * a DNS key never falls back to English in any of the three languages;
  * the only keys whose fa/zh may equal the English are protocol tokens and
    format scaffolds (TECH below), because the prompt lists those names as
    staying Latin — DNS, UDP, TCP, DoH, DoT, SSH, SOCKS, PEM, MTU, XOR, ZLIB,
    ChaCha20, AES-GCM, Ed25519, CottenDNS, Soar, VayDNS, NoizDNS, MasterDNS,
    StormDNS, DNSTT, VPN, LAN, V2Ray, Warp, TUN, Exit-Node;
  * «ریزالور» is the Persian word for resolver, never «رزولور»;
  * the ten strings the prompt named each have fa/zh/ru that differ from the
    English, and `Warp exit saved — ` keeps its trailing `— ` so the exit name
    glues on after it;
  * a Persian sentence starts with a Persian word — a digit or a %s/%d
    placeholder may lead, a Latin word may not.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")

# Protocol names and format scaffolds: the prompt keeps these Latin on purpose,
# so their fa/zh legitimately equal the English. Anything else that still reads
# as English is a hole, and the tests below fail on it.
TECH = {
    "%s: %s",
    "CottenMax",
    "DNS",
    "DoH",
    # 3.4.52's rule 2: "DoH URL" is two protected tokens and nothing else, so it
    # stays Latin in all three languages on purpose (asserted by
    # tests/test_dns_section_strings_contract.py). Not a hole.
    "DoH URL",
    "DoH3",
    "DoQ",
    "DoT",
    "IPv4 + IPv6",
    "TCP",
    "TXT + AAAA",
    "TXT + CNAME",
    "TXT + HTTPS",
    "UDP",
}
# Russian keeps two more: a bare range separator and the placeholder address.
TECH_RU = TECH | {"%s–%s", "1.1.1.1, tls://1.1.1.1, https://1.1.1.1/dns-query"}

# The prompt's ten, verbatim.
TEN = [
    "Cancel requested — wait a few seconds…",
    "Cancelling…",
    "Direct · Exit-Node",
    "Lantern requires VPN mode — pick VPN to connect",
    "Lantern requires whole-device VPN mode; LAN proxy sharing is not available",
    "PROVISIONING — TAP TO CANCEL",
    "START — GET IDENTITY",
    "Through your V2Ray exit — per transport, others untouched.",
    "Warp exit saved — ",
    "Which tunnel engine carries VPN traffic · applies next connect",
]

# Every function that draws or feeds the DNS surface. Kept as signatures so a
# rename breaks this test loudly instead of silently shrinking the scan.
DNS_FUNCTIONS = [
    "private fun editMasterDnsConfig(",
    "private fun masterDnsAdvanceRow(",
    "private fun masterDnsDropdown(",
    "private fun masterDnsProfilePicker(",
    "private fun buildSlipNetSection(",
    "private fun buildCottenSection(",
    "private fun buildMasterDnsPage(",
    "private fun buildMasterDnsBottomBar(",
    "private fun masterDnsPoolCard(",
    "private fun masterDnsPoolCards(",
    "private fun masterDnsCard(",
    "private fun masterDnsPill(",
    "private fun masterDnsIconAction(",
    "private fun masterDnsStyleTab(",
    "private fun masterDnsTabButton(",
    "private fun refreshMasterDnsResolverCards(",
    "private fun renderMasterDnsBar(",
    "private fun activeDnsEngineLabel(",
    "private fun dnsScanLabel(",
    "private fun dnsScanLabelLine(",
    "private fun openDnsScreen(",
    "private fun showMasterDnsAddSheet(",
    "private fun pasteMasterDnsLink(",
    "private fun buildMasterDnsAddPopup(",
    "private fun showDnsIntroPopup(",
    "private fun addDnsField(",
]

_LITERAL = r'"(?:[^"\\]|\\.)*"'
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "$": "$"}


def _decode(literal):
    """Kotlin string literal (with its quotes) to the text the app compares."""
    text, out, i = literal[1:-1], [], 0
    while i < len(text):
        char = text[i]
        if char != "\\":
            out.append(char)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "u":
            out.append(chr(int(text[i + 2:i + 6], 16)))
            i += 6
            continue
        out.append(_ESCAPES.get(nxt, nxt))
        i += 2
    return "".join(out)


def _body(signature):
    at = UI.index(signature)
    opened = UI.index("{", UI.index(")", at))
    depth = 0
    for cursor in range(opened, len(UI)):
        if UI[cursor] == "{":
            depth += 1
        elif UI[cursor] == "}":
            depth -= 1
            if depth == 0:
                return UI[opened:cursor + 1]
    raise AssertionError(f"unbalanced body for {signature}")


def _table():
    """key -> (en, fa, zh) from Strings.kt, and key -> ru from RussianStrings.kt."""
    table, russian = {}, {}
    for match in re.finditer(
        r"^\s*(" + _LITERAL + r")\s+to\s+Triple\(\s*(" + _LITERAL + r")\s*,\s*"
        + r"(" + _LITERAL + r")\s*,\s*(" + _LITERAL + r")\s*,?\s*\)",
        STRINGS,
        re.M,
    ):
        key = _decode(match.group(1))
        assert key not in table, f"duplicate key in Strings.kt: {key!r}"
        table[key] = (_decode(match.group(2)), _decode(match.group(3)), _decode(match.group(4)))
    for match in re.finditer(r"^\s*(" + _LITERAL + r")\s+to\s+(" + _LITERAL + r")\s*,?\s*$", RUSSIAN, re.M):
        key = _decode(match.group(1))
        assert key not in russian, f"duplicate key in RussianStrings.kt: {key!r}"
        russian[key] = _decode(match.group(2))
    return table, russian


TABLE, RU = _table()


def _dns_keys():
    keys = {}
    for signature in DNS_FUNCTIONS:
        for match in re.finditer(r"Strings\.tf?\(\s*(" + _LITERAL + r")", _body(signature)):
            keys[_decode(match.group(1))] = signature
    return keys


DNS = _dns_keys()


class TheCatalogsAreWellFormed(unittest.TestCase):
    def test_they_parsed(self):
        self.assertGreater(len(TABLE), 1000, "Strings.kt table did not parse")
        self.assertGreater(len(RU), 1000, "RussianStrings.kt table did not parse")

    def test_the_dns_surface_was_found(self):
        # If a function is renamed or moved, this drops and the coverage test
        # below would pass on a smaller surface. Pin the size.
        # 3.5.30: pasteMasterDnsLink joins the scan — shared clipboard paste
        # carries its own "neither format" refusal string.
        self.assertEqual(len(DNS), 222)


class Item1DnsSurface(unittest.TestCase):
    def test_every_dns_key_resolves_in_all_three_languages(self):
        for key, where in sorted(DNS.items()):
            with self.subTest(key=key, where=where):
                self.assertIn(key, TABLE, "no fa/zh entry")
                self.assertTrue(TABLE[key][1].strip(), "fa is empty")
                self.assertTrue(TABLE[key][2].strip(), "zh is empty")
                self.assertIn(key, RU, "no ru entry")
                self.assertTrue(RU[key].strip(), "ru is empty")

    def test_nothing_on_the_dns_surface_falls_back_to_english(self):
        for key in sorted(DNS):
            en, fa, zh = TABLE[key]
            if fa == en or zh == en:
                self.assertIn(key, TECH, f"{key!r} reads as English in fa/zh")

    def test_russian_does_not_fall_back_to_english(self):
        for key in sorted(DNS):
            if RU[key] == key:
                self.assertIn(key, TECH_RU, f"{key!r} reads as English in ru")

    def test_persian_uses_rizalor_for_resolver(self):
        for key in sorted(DNS):
            fa = TABLE[key][1]
            self.assertNotIn("رزولور", fa, f"{key!r}")
        self.assertTrue(any("ریزالور" in TABLE[key][1] for key in DNS), "no ریزالور at all")

    def test_healthy_is_worded_the_same_in_every_scan_line(self):
        # Three scan lines carry the healthy count — the bar, the editor and the
        # progress line. They must agree: سالم in fa, 可用 in zh. One of them
        # said 健康 while its sibling said 可用, which reads like two different
        # numbers on two screens.
        for key in (
            "Scanning… %s · %s healthy",
            "Scanning… %s · %s alive · %s healthy",
            "Scanning resolvers %s / %s · %s healthy",
        ):
            with self.subTest(key=key):
                self.assertIn("سالم", TABLE[key][1])
                self.assertIn("可用", TABLE[key][2])

    def test_the_parallel_mtu_cases_read_as_persian_sentences(self):
        # The three strings the prompt named by hand in the DNS section.
        for key, persian in [
            ("Parallel MTU tests", "تست‌های MTU موازی"),
            ("Active Resolvers", "ریزالورهای فعال"),
            ("Valid Resolvers", "ریزالورهای معتبر"),
        ]:
            with self.subTest(key=key):
                self.assertIn(key, DNS)
                self.assertEqual(TABLE[key][1], persian)
                self.assertNotEqual(TABLE[key][2], key, "zh left English")


class Item1TheTenStrings(unittest.TestCase):
    def test_all_ten_are_present(self):
        for key in TEN:
            with self.subTest(key=key):
                self.assertIn(key, TABLE)
                self.assertIn(key, RU)

    def test_none_of_the_ten_falls_back_to_english(self):
        for key in TEN:
            with self.subTest(key=key):
                en, fa, zh = TABLE[key]
                self.assertTrue(fa.strip())
                self.assertTrue(zh.strip())
                self.assertTrue(RU[key].strip())
                self.assertNotEqual(fa, en)
                self.assertNotEqual(zh, en)
                self.assertNotEqual(RU[key], en)

    def test_the_warp_saved_line_keeps_its_dash(self):
        # The exit name is appended straight after this text, so the trailing
        # `— ` has to survive translation in all three languages.
        key = "Warp exit saved — "
        for value in (TABLE[key][1], TABLE[key][2], RU[key]):
            with self.subTest(value=value):
                self.assertTrue(value.endswith("— "), "the exit name would glue on wrong")

    def test_the_persian_ten_start_with_a_persian_word(self):
        # A Latin-first line renders on the wrong side; a digit or %s/%d is fine.
        leading_ok = lambda value: (  # noqa: E731
            "\u0600" <= value[0] <= "\u06ff" or value[0].isdigit() or value[0] in "%\u200f"
        )
        for key in TEN:
            with self.subTest(key=key):
                self.assertTrue(leading_ok(TABLE[key][1]), TABLE[key][1][:24])

    def test_the_lantern_warnings_are_wired_up(self):
        # A translated key nobody calls is still a button that reads English.
        for key in TEN[3:5]:
            with self.subTest(key=key):
                self.assertIn('Strings.t("%s")' % key, UI)

if __name__ == "__main__":
    unittest.main()
