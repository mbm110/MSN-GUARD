"""3.4.67: a floating MASQUE SNI — a stored, per-connect TLS name the user picks
in Warp Setting, tested against the filter before connecting.

Three pieces, each with its own owner:

  item 1 — CoreConfig: the pref, the 29-name preset list (default first), and a
            validator that mirrors the engine's `masque_sni_of` step for step, so
            the app never hands the core a name it would refuse at connect time;
            `env()` sends that name instead of the hardcoded www.cloudflare.com,
            only on the three MASQUE-shaped carries;
  item 2 — the Warp Setting box between Endpoint Scanner and Identity Vault:
            29 wrapping pills, one Test each, a Current line, and a custom field
            with Apply;
  item 3 — the probe: one TLS handshake with that name to the last MASQUE
            gateway, ALPN h2, 8s, no certificate verification (the edge answers
            with its own certificate), the verdict logged.

Structural checks only: they prove the code says this, not that a phone behaves
this way. Which name survives Iranian filtering is only decidable on the device.
"""

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "app/src/main/java/com/msnguard/vpn"
TEST = ROOT / "app/src/test/java/com/msnguard/vpn"
CORE = (APP / "CoreConfig.kt").read_text(encoding="utf-8")
UI = (APP / "MainActivity.kt").read_text(encoding="utf-8")
PROBE = (APP / "MasqueSniProbe.kt").read_text(encoding="utf-8")
WRAP = (APP / "WrapLayout.kt").read_text(encoding="utf-8")
STRINGS = (APP / "Strings.kt").read_text(encoding="utf-8")
RUSSIAN = (APP / "RussianStrings.kt").read_text(encoding="utf-8")
KTEST = (TEST / "MasqueSniTest.kt").read_text(encoding="utf-8")
GRADLE = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")

# The list the user drew up, in his order; 32 entries with 3 duplicates dropped.
PRESETS = [
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "chess.com",
    "cloudflareinsights.com",
    "grok.com",
    "elsevier.com",
    "qaraati.ir",
    "iranva.ir",
    "app.hubspot.com",
    "masterwow.ir",
    "ilovepdf.com",
    "tgju.org",
    "hcaptcha.com",
    "github.com",
    "sciencedirect.com",
    "researchgate.net",
    "hyundai.com",
    "verizon.com",
    "scopus.com",
    "sourceforge.net",
    "speedtest.net",
    "npmjs.com",
    "tandfonline.com",
    "speedtest.org",
    "yahoo.com",
]


def body_of(text, signature):
    """Brace-balanced body of the function starting at [signature]."""
    at = text.index(signature)
    cursor, depth = text.index("(", at), 0
    while True:
        char = text[cursor]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        cursor += 1
    opened = text.index("{", cursor)
    depth, cursor = 0, opened
    while cursor < len(text):
        if text[cursor] == "{":
            depth += 1
        elif text[cursor] == "}":
            depth -= 1
            if depth == 0:
                return text[at:cursor + 1]
        cursor += 1
    raise AssertionError(f"{signature} has no closing brace")


def code_only(text):
    """Source without comments, so a pin reads CODE, not prose."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))


ENV = body_of(CORE, "fun env(")
PRESET_BLOCK = CORE[CORE.index("val MASQUE_SNI_PRESETS"):]
PRESET_BLOCK = PRESET_BLOCK[:PRESET_BLOCK.index(")") + 1]
VALIDATOR = body_of(CORE, "fun masqueSniOf(")
SCREEN = body_of(UI, "private fun openWarpSettingScreen()")
PROBE_CORE = code_only(PROBE)


# ---- item 1: the stored name and its wiring --------------------------------

class Item1StoredName(unittest.TestCase):
    def test_the_pref_exists_with_the_order_he_gave(self):
        self.assertTrue('const val MASQUE_SNI_PREF = "masque_sni"' in CORE, "")
        self.assertTrue('const val MASQUE_SNI_DEFAULT = "chatgpt.com"' in CORE, "")

    def test_the_preset_list_is_exactly_his_29_in_his_order(self):
        listed = re.findall(r'^\s+"([^"]+)",\s*$', PRESET_BLOCK, re.M)
        self.assertEqual(PRESETS, listed)
        self.assertEqual(29, len(listed))
        self.assertEqual(len(listed), len(set(listed)), "a duplicate crept back in")

    def test_the_blocked_name_is_not_offered(self):
        self.assertTrue('"www.cloudflare.com",' not in PRESET_BLOCK, "")

    def test_the_validator_mirrors_the_engines_own_steps(self):
        self.assertTrue("val value = raw.trim()" in VALIDATOR, "")
        self.assertTrue("val name = value.removeSuffix(\".\")" in VALIDATOR, "")
        self.assertTrue("name.endsWith('.')" in VALIDATOR, "")
        self.assertTrue("isIpLiteral(name)" in VALIDATOR, "")
        self.assertTrue("!isDomainName(name)" in VALIDATOR, "")

    def test_an_address_is_rejected_as_the_engine_rejects_it(self):
        # Four numbers pass a label check, so the address test is its own step.
        ip = body_of(CORE, "private fun isIpLiteral(")
        self.assertTrue("parts.size == 4" in ip, "")
        self.assertTrue("it in '0'..'9'" in ip, "")

    def test_a_name_keeps_the_engines_character_set(self):
        domain = body_of(CORE, "private fun isDomainName(")
        self.assertTrue("value.length > 253" in domain, "")
        self.assertTrue("label.length <= 63" in domain, "")
        self.assertTrue("char in 'a'..'z'" in domain, "")
        self.assertTrue("char == '-'" in domain, "")
        self.assertTrue("char == '_'" in domain, "")

    def test_the_env_uses_the_stored_name_not_a_hardcode(self):
        self.assertTrue(
            'out["AETHER_MASQUE_SNI"] = masqueSniOf(text(MASQUE_SNI_PREF, MASQUE_SNI_DEFAULT)) ?: MASQUE_SNI_DEFAULT'
            in ENV, "")
        self.assertTrue('out["AETHER_MASQUE_SNI"] = "www.cloudflare.com"' not in CORE, "")

    def test_one_name_covers_the_three_masque_carries(self):
        # The write sits inside the existing isMasqueForEnv block: masque, mim
        # and gool-over-MASQUE all run this handshake, WireGuard and WoW do not.
        env_code = code_only(ENV)
        write = env_code.index('out["AETHER_MASQUE_SNI"]')
        guard = env_code.rindex("if (isMasqueForEnv) {", 0, write)
        between = env_code[guard + len("if (isMasqueForEnv) {"):write]
        self.assertTrue("}" not in between, between)
        self.assertTrue("effectiveProtocol == \"masque\" || effectiveProtocol == MIM_PROTOCOL" in ENV, "")

    def test_a_stale_key_cannot_survive_a_non_masque_connect(self):
        self.assertTrue('"AETHER_MASQUE_SNI",' in CORE, "")
        clear = CORE[CORE.index("clearIfAbsent = listOf("):]
        clear = clear[:clear.index("\n        )")]
        self.assertTrue("AETHER_MASQUE_SNI" in clear, "")

    def test_the_rule_is_pinned_by_unit_tests(self):
        self.assertTrue("fun the_preset_list_is_the_shipped_one_in_order()" in KTEST, "")
        self.assertTrue("fun an_unusable_stored_value_becomes_the_default_instead_of_failing()" in KTEST, "")


# ---- item 2: the box on the Warp Setting page ------------------------------

class Item2WarpSettingBox(unittest.TestCase):
    def test_the_box_sits_between_endpoint_scanner_and_identity_vault(self):
        scanner = SCREEN.index("addView(scannerBox")
        sni = SCREEN.index("addView(sniBox")
        vault = SCREEN.index("addView(vaultBox")
        self.assertTrue(scanner < sni < vault, (scanner, sni, vault))

    def test_the_box_only_exists_on_the_two_masque_rails(self):
        self.assertTrue('railSelected == "masque" || railSelected == "mim"' in SCREEN, "")
        self.assertTrue("masqueSniBox?.visibility" in SCREEN, "")

    def test_every_preset_is_a_pill_and_the_list_wraps(self):
        self.assertTrue("for (name in CoreConfig.MASQUE_SNI_PRESETS)" in SCREEN, "")
        self.assertTrue("WrapLayout(this)" in SCREEN, "")
        self.assertTrue("class WrapLayout" in WRAP, "")
        self.assertTrue("horizontalGap" in WRAP and "verticalGap" in WRAP, "")

    def test_each_pill_carries_its_own_test(self):
        self.assertTrue('label(Strings.t("Test")' in SCREEN, "")
        self.assertEqual(1, SCREEN.count("setOnClickListener { selectMasqueSni(nameOf()) }"))

    def test_a_pick_is_saved_at_once(self):
        self.assertTrue(
            "preferences().edit().putString(CoreConfig.MASQUE_SNI_PREF, name).commit()" in SCREEN, "")

    def test_the_current_line_says_which_name_is_live(self):
        self.assertTrue('masqueSniCurrentLine.text = Strings.t("Current") + ": " + masqueSniSelected' in SCREEN, "")

    def test_a_custom_name_that_is_not_in_the_list_gets_its_own_pill(self):
        self.assertTrue("val offList = masqueSniPills.none { it.first == masqueSniSelected }" in SCREEN, "")
        self.assertTrue("masqueSniCustomPill.visibility = if (offList) View.VISIBLE else View.GONE" in SCREEN, "")

    def test_apply_validates_like_the_engine_and_keeps_the_old_pick(self):
        apply = SCREEN[SCREEN.index("createSettingsButton(Strings.t(\"Apply\"))"):]
        apply = apply[:apply.index("},")]
        self.assertTrue("CoreConfig.masqueSniOf(typed)" in apply, "")
        self.assertTrue('toastShort(Strings.t("Invalid domain name"))' in apply, "")
        self.assertTrue("selectMasqueSni(valid)" in apply, "")
        # Nothing is stored on the invalid branch: the return comes first.
        self.assertTrue(apply.index("return@createSettingsButton") < apply.index("selectMasqueSni(valid)"), "")

    def test_no_test_runs_inside_a_live_tunnel(self):
        # A probe through the tunnel measures the tunnel, not the filter.
        self.assertTrue("if (TunnelStatus.isActive()) {" in SCREEN, "")
        self.assertTrue("if (masqueSniTesting) return@setOnClickListener" in SCREEN, "")


# ---- item 3: the health probe ---------------------------------------------

class Item3Probe(unittest.TestCase):
    def test_it_is_one_handshake_with_that_name(self):
        self.assertTrue("const val TIMEOUT_MS = 8_000" in PROBE, "")
        self.assertTrue('applicationProtocols = arrayOf("h2")' in PROBE, "")
        self.assertTrue("serverNames = listOf(SNIHostName(sni))" in PROBE, "")
        self.assertTrue("tls.startHandshake()" in PROBE, "")

    def test_the_certificate_is_not_verified_on_purpose(self):
        # The edge answers with Cloudflare's own certificate, never one for the
        # candidate name: a real check would fail every healthy name.
        self.assertTrue("override fun checkServerTrusted" in PROBE, "")
        self.assertTrue("getAcceptedIssuers(): Array<X509Certificate> = emptyArray()" in PROBE, "")

    def test_it_never_touches_a_running_session(self):
        self.assertTrue("socket?.close()" in PROBE, "")
        for forbidden in ("VpnService", "establish()", "NativeCore"):
            self.assertTrue(forbidden not in PROBE_CORE, forbidden)

    def test_it_dials_the_last_gateway_then_a_known_edge(self):
        self.assertTrue('const val LASTCONN_FILE = "aether-masque-lastconn.toml"' in PROBE, "")
        self.assertTrue("fun target(filesDir: File): Target" in PROBE, "")
        self.assertTrue("?: Target(FALLBACK_EDGE, FALLBACK_PORT)" in PROBE, "")
        self.assertTrue('const val FALLBACK_EDGE = "162.159.192.1"' in PROBE, "")
        # The fallback is inside the WARP edge range the app already scans.
        self.assertTrue("162.159.192.0/24" in CORE, "")

    def test_the_verdict_reaches_the_log(self):
        self.assertTrue('"MASQUE SNI: $name "' in SCREEN, "")
        self.assertTrue('(if (outcome.healthy) "healthy" else "blocked")' in SCREEN, "")
        self.assertTrue("ConnectionLog.record(" in SCREEN, "")

    def test_the_rule_is_pinned_by_unit_tests(self):
        self.assertTrue("fun the_last_gateway_comes_out_of_the_lastconn_toml()" in KTEST, "")
        self.assertTrue("fun a_nonsense_port_falls_back_to_the_tls_port()" in KTEST, "")


# ---- strings ---------------------------------------------------------------

class Strings(unittest.TestCase):
    KEYS = [
        "MASQUE SNI",
        "The TLS name MASQUE sends in its ClientHello. Filtering blocks some of them — test one before you connect.",
        "Current",
        "Custom SNI",
        "Healthy",
        "Blocked",
        "Invalid domain name",
    ]

    def test_every_new_key_has_all_four_columns(self):
        for key in self.KEYS:
            self.assertTrue(f'"{key}" to Triple(' in STRINGS, key)
            self.assertTrue(f'"{key}" to "' in RUSSIAN, key)

    def test_the_product_name_is_not_translated(self):
        self.assertTrue('"MASQUE SNI" to Triple("MASQUE SNI", "MASQUE SNI", "MASQUE SNI")' in STRINGS, "")
        self.assertTrue('"MASQUE SNI" to "MASQUE SNI"' in RUSSIAN, "")


class Version(unittest.TestCase):
    def test_version(self):
        self.assertTrue("versionCode = 575" in GRADLE, "")
        self.assertTrue('versionName = "3.4.67"' in GRADLE, "")


if __name__ == "__main__":
    unittest.main()
