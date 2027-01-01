"""3.4.67 → 3.4.69: a floating MASQUE SNI — a stored, per-connect TLS name the
user picks in Warp Setting, tested against the filter before connecting.

3.4.68 reshaped the picking: the box is one compact row on every rail (it used to
hide on WireGuard/WoW), the thirty names live in a radio sheet shaped like the
DNS Query Size sheet, and `www.cloudflare.com` is back on the list as the
thirtieth entry.

3.4.69 changes what the verdict means. The old probe was one TLS handshake and
called a name healthy when a ServerHello came back; on a real carrier it marked
`www.cloudflare.com` healthy while a MASQUE session with that name could not come
up, because this filter breaks the connection after the handshake, inside the
masque layer. The Test button now runs the engine's own check —
`api::verify_endpoint` with `Transport::Masque` → `quick_verify_masque_peer` →
`masque_h2::verify_h2`, a full H2 CONNECT-IP exchange, 5 s — and the guard that
refused a test inside a live tunnel is gone: the app is kept out of its own TUN
in every split-tunnel mode, so even that check leaves over the carrier's link,
and the name travels inside the job so a running session is neither used nor
disturbed.

Three pieces, each with its own owner:

  item 1 — CoreConfig: the pref, the 30-name preset list (default first), and a
            validator that mirrors the engine's `masque_sni_of` step for step, so
            the app never hands the core a name it would refuse at connect time;
            `env()` sends that name instead of the hardcoded www.cloudflare.com,
            only on the three MASQUE-shaped carries;
  item 2 — the Warp Setting box between Endpoint Scanner and Identity Vault,
            visible on every rail: one non-focusable row showing the live name and
            a sheet (radio rows, one Test each, Custom at the bottom) that writes
            nothing until OK; its Test runs connected or not;
  item 3 — the probe: the engine's masque-h2 check with that name at the last
            MASQUE gateway (else a known edge), the verdict logged as `masque-h2`.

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
# 3.4.68 put back the name every build before 3.4.67 sent back, as the thirtieth.
PRESETS = [
    "chatgpt.com",
    "www.chatgpt.com",
    "chat.openai.com",
    "ws.chatgpt.com",
    "android.chat.openai.com",
    "tcr9i.chat.openai.com",
    "chess.com",
    "www.chess.com",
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
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "imagedelivery.net",
    "static.cloudflareinsights.com",
    "developers.cloudflare.com",
    "blog.cloudflare.com",
    "speed.cloudflare.com",
    "dash.cloudflare.com",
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


def CoreConfig_default(text):
    """The shipped default name, read out of CoreConfig itself."""
    return re.search(r'const val MASQUE_SNI_DEFAULT = "([^"]+)"', text).group(1)


ENV = body_of(CORE, "fun env(")
PRESET_BLOCK = CORE[CORE.index("val MASQUE_SNI_PRESETS"):]
PRESET_BLOCK = PRESET_BLOCK[:PRESET_BLOCK.index(")") + 1]
VALIDATOR = body_of(CORE, "fun masqueSniOf(")
SCREEN = body_of(UI, "private fun openWarpSettingScreen()")
PROBE_CORE = code_only(PROBE)
NATIVE = (APP / "NativeCore.kt").read_text(encoding="utf-8")
CPP = (ROOT / "app/src/main/cpp/aether_jni.cpp").read_text(encoding="utf-8")
CPP_CODE = code_only(CPP)
FFI = (ROOT / "core/aether/src/ffi.rs").read_text(encoding="utf-8")
API = (ROOT / "core/aether/src/api.rs").read_text(encoding="utf-8")
LIB = (ROOT / "core/aether/src/lib.rs").read_text(encoding="utf-8")
MODE = (ROOT / "core/aether/src/modes/masque.rs").read_text(encoding="utf-8")


# ---- item 1: the stored name and its wiring --------------------------------

class Item1StoredName(unittest.TestCase):
    def test_the_pref_exists_with_the_order_he_gave(self):
        self.assertTrue('const val MASQUE_SNI_PREF = "masque_sni"' in CORE, "")
        self.assertTrue('const val MASQUE_SNI_DEFAULT = "chatgpt.com"' in CORE, "")

    def test_the_preset_list_is_exactly_his_38_in_his_order(self):
        listed = re.findall(r'^\s+"([^"]+)",\s*$', PRESET_BLOCK, re.M)
        self.assertEqual(PRESETS, listed)
        self.assertEqual(38, len(listed))
        self.assertEqual(len(listed), len(set(listed)), "a duplicate crept back in")

    def test_the_blocked_name_is_still_thirtieth(self):
        # 3.4.68: a block is a property of the moment, not of the name. www.chess.com
        # (3.5.25) sits inside the chatgpt family above it, so the blocked name moved
        # one place down but is still the same entry, and the default is unchanged.
        listed = re.findall(r'^\s+"([^"]+)",\s*$', PRESET_BLOCK, re.M)
        self.assertEqual("www.cloudflare.com", listed[30])
        self.assertEqual("chatgpt.com", listed[0])
        self.assertEqual("chatgpt.com", CoreConfig_default(CORE))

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
            'out["AETHER_MASQUE_SNI"] = selected'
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
    """3.4.68: one compact row on every rail, the list in a radio sheet.
    3.4.69: the row's Test runs the engine's check, connected or not."""

    def test_the_box_sits_between_endpoint_scanner_and_identity_vault(self):
        scanner = SCREEN.index("addView(scannerBox")
        sni = SCREEN.index("addView(sniBox")
        vault = SCREEN.index("addView(vaultBox")
        self.assertTrue(scanner < sni < vault, (scanner, sni, vault))

    def test_the_row_is_visible_on_every_rail(self):
        # The rail test is gone: the name only reaches the MASQUE carries, but
        # hiding the row on WireGuard/WoW made a stored setting look vanished.
        self.assertTrue("masqueSniBox?.visibility = View.VISIBLE" in SCREEN, "")
        self.assertTrue(re.search(r"masqueSniBox\?\.visibility = if", SCREEN) is None, "")
        self.assertTrue("sniBox.visibility = View.VISIBLE" in SCREEN, "")

    def test_it_is_one_non_focusable_row_with_a_chevron(self):
        field = body_of(SCREEN, "val masqueSniField = settingsField")
        self.assertTrue("isFocusable = false" in field, "")
        self.assertTrue("isCursorVisible = false" in field, "")
        # 3.5.32: the DNS section's outline box with the chevron INSIDE it
        # (END_ICON_CUSTOM), not a field with an arrow cell beside it.
        row = SCREEN[SCREEN.index("val masqueSniBoxed = com.google.android.material.textfield.TextInputLayout(this)"):
                     SCREEN.index("val sniBox = LinearLayout(this)")]
        self.assertIn("END_ICON_CUSTOM", row)
        self.assertIn("setEndIconDrawable(R.drawable.ic_chevron_right)", row)
        self.assertIn("setEndIconOnClickListener { showMasqueSniSheet() }", row)
        self.assertIn("masqueSniBoxed.addView(masqueSniField)", row)

    def test_tapping_the_row_opens_the_sheet(self):
        # The row and the field inside it both open it, so a tap anywhere lands.
        self.assertEqual(2, SCREEN.count("setOnClickListener { showMasqueSniSheet() }"))

    def test_the_sheet_is_the_query_size_shape(self):
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        self.assertTrue("com.google.android.material.dialog.MaterialAlertDialogBuilder(this)" in sheet, "")
        self.assertTrue('.setTitle(Strings.t("MASQUE SNI"))' in sheet, "")
        self.assertTrue('.setNegativeButton(Strings.t("Cancel"), null)' in sheet, "")
        self.assertTrue('.setPositiveButton(Strings.t("OK"), null)' in sheet, "")
        self.assertTrue("mirrorDialog(dialog)" in sheet, "")

    def test_every_preset_row_carries_a_radio_and_its_name_but_no_test(self):
        # 3.4.86: the last argument flipped to false, so no preset row enters the
        # withTest block that draws the Test button, its ✓/✗ verdict and the
        # "gateway did not answer" note. The radio, the name and the row itself
        # are untouched; the Custom row below was already false.
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        self.assertTrue("presets.forEachIndexed { i, preset -> addRow(i, preset, null, false) }" in sheet, "")
        self.assertNotIn("addRow(i, preset, null, true)", sheet)
        self.assertTrue("android.widget.RadioButton(this)" in sheet, "")

    def test_custom_is_the_last_row_of_the_same_list(self):
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        self.assertTrue('addRow(customIndex, Strings.t("Custom SNI"), customEdit, false)' in sheet, "")
        self.assertTrue('hint = "example.com"' in sheet, "")
        self.assertTrue("customEdit.isEnabled = chosen == customIndex" in sheet, "")

    def test_the_list_scrolls_so_all_thirty_are_reachable(self):
        self.assertTrue("val sniScroll = ScrollView(this).apply { addView(sniRows) }" in SCREEN, "")
        self.assertTrue(
            "sheet.addView(sniScroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(320)))"
            in SCREEN, "")

    def test_the_stored_name_opens_ticked(self):
        self.assertTrue(
            "var chosen = presets.indexOf(masqueSniSelected).let { if (it < 0) customIndex else it }" in SCREEN, "")
        self.assertTrue("radios.forEachIndexed { i, radio -> radio.isChecked = i == chosen }" in SCREEN, "")

    def test_nothing_is_written_until_ok(self):
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        self.assertEqual(1, sheet.count("storeMasqueSni("))
        ok = sheet[sheet.index("BUTTON_POSITIVE"):]
        self.assertTrue("storeMasqueSni(picked)" in ok, "")

    def test_ok_writes_the_pick_and_updates_the_row(self):
        store = body_of(SCREEN, "fun storeMasqueSni(name: String)")
        self.assertTrue("preferences().edit().putString(CoreConfig.MASQUE_SNI_PREF, name).commit()" in store, "")
        self.assertTrue("paintMasqueSniRow()" in store, "")

    def test_cancel_is_only_a_close(self):
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        tail = sheet[sheet.index("BUTTON_NEGATIVE"):]
        self.assertTrue("dialog.dismiss()" in tail, "")
        self.assertTrue("storeMasqueSni" not in tail, "")
        self.assertTrue("putString" not in tail, "")

    def test_an_invalid_custom_keeps_the_sheet_open_and_says_why(self):
        sheet = body_of(SCREEN, "fun showMasqueSniSheet()")
        self.assertTrue("CoreConfig.masqueSniOf(customEdit.text?.toString().orEmpty())" in sheet, "")
        self.assertTrue('customError.text = Strings.t("Invalid domain name")' in sheet, "")
        ok = sheet[sheet.index("BUTTON_POSITIVE"):sheet.index("BUTTON_NEGATIVE")]
        # The reason is put up before the only dismiss, and the dismiss only runs
        # when there is a value to store.
        self.assertTrue(ok.index("customError.visibility = View.VISIBLE") < ok.index("if (picked != null) {"), "")
        self.assertTrue(ok.index("if (picked != null) {") < ok.index("dialog.dismiss()"), "")

    def test_the_current_line_says_which_name_is_live(self):
        self.assertTrue('masqueSniCurrentLine.text = Strings.t("Current") + ": " + masqueSniSelected' in SCREEN, "")

    def test_the_test_runs_connected_or_not(self):
        # 3.4.69: the guard is gone. A check through the app's own link measures
        # the filter, not the tunnel (split tunneling keeps the app out of its
        # TUN in all three modes), so nothing in the sheet may refuse the tap.
        sheet = body_of(SCREEN, "fun showMasqueSniSheet(")
        self.assertTrue("TunnelStatus.isActive()" not in sheet, "the sheet must not refuse a test while connected")
        self.assertTrue('toastShort(Strings.t("Disconnect first to change"))' not in sheet, "")
        self.assertTrue("if (masqueSniTesting) return@setOnClickListener" in sheet, "one test at a time")
        self.assertTrue("masqueSniTesting = true" in sheet, "")
        self.assertTrue("// A check is allowed while connected" in sheet, "the reason is written down")

    def test_the_verdict_stays_on_its_own_row(self):
        # 3.4.70: three states, and each paints only its own row.
        self.assertTrue(r'verdict.text = "\u2713"' in SCREEN, "")
        self.assertTrue("verdict.setTextColor(connected)" in SCREEN, "")
        self.assertTrue(r'verdict.text = "\u2717"' in SCREEN, "")
        self.assertTrue("verdict.setTextColor(0xFFFF5F56.toInt())" in SCREEN, "")


# ---- item 3: the health probe ---------------------------------------------

class Item3Probe(unittest.TestCase):
    """3.4.69: the verdict is the engine's own masque-h2 check, not a handshake."""

    def test_the_probe_runs_the_engines_check(self):
        # MasqueSniProbe calls the engine; it owns no handshake of its own.
        self.assertTrue("fun probe(target: Target, sni: String, identityConfig: File): Outcome" in PROBE, "")
        self.assertTrue("NativeCore.verifyMasque(peerText(target), sni, identityConfig.absolutePath)" in PROBE, "")
        self.assertTrue('val healthy = reply.contains("\\"reachable\\":true")' in PROBE, "")

    def test_the_verdict_names_the_real_check(self):
        # A ✓ from the TLS-only test must never read as this one.
        self.assertTrue('const val DETAIL = "masque-h2"' in PROBE, "")
        self.assertTrue('if (healthy) DETAIL else DETAIL + ": " + reason(reply)' in PROBE, "")
        self.assertTrue('if (reply.contains("\\"reachable\\":false")) return' in PROBE, "")

    def test_the_old_handshake_is_gone(self):
        # Nothing left that opens its own socket with the name: the engine
        # answers after the handshake, which is where this filter breaks.
        for gone in ("startHandshake", "SNIHostName", "X509TrustManager", "SSLContext", "InetSocketAddress"):
            self.assertTrue(gone not in PROBE_CORE, gone + " is still in the probe")

    def test_the_native_entry_is_the_engine_verify(self):
        self.assertTrue("fun verifyMasque(peer: String, sni: String, identityConfig: String): String" in NATIVE, "")
        self.assertTrue("external fun nativeVerifyMasque(peer: String, sni: String, identityConfig: String): String" in NATIVE, "")
        self.assertTrue("Java_com_msnguard_vpn_NativeCore_nativeVerifyMasque" in CPP_CODE, "")
        # The identity the tunnel uses, then the check itself: the two FFI jobs
        # api::verify_endpoint needs.
        self.assertTrue("aether_identity_open(" in CPP_CODE, "")
        self.assertTrue("aether_verify_start(" in CPP_CODE, "")
        self.assertTrue('\\"transport\\":\\"masque\\"' in CPP_CODE, "")

    def test_the_name_travels_in_the_job_not_the_environment(self):
        # AETHER_MASQUE_SNI is read by the live session too; a check that rewrote
        # it could hand a running tunnel another name. The payload carries it.
        self.assertTrue('\\"sni\\":\\"' in CPP_CODE, "")
        self.assertTrue('setenv("AETHER_MASQUE_SNI"' not in CPP_CODE, "")
        self.assertTrue("aether_job_cancel(" in CPP_CODE, "a stuck check is cancelled, not waited on forever")

    def test_the_engine_takes_the_name_from_the_job(self):
        # A job names its own server name (the host's SNI row): the payload carries it, the
        # spec holds it, and the check sends it instead of the environment's name.
        self.assertIn("sni: Option<String>", FFI)
        self.assertIn("spec.masque_sni = Some(", FFI)
        self.assertIn("pub masque_sni: Option<String>", API)
        self.assertIn("spec.masque_sni.as_deref()", API)
        self.assertIn("over: Option<&str>", MODE)
        self.assertIn("Some(name) => vec![name.to_owned()]", MODE)
        self.assertIn("None => match crate::sni::candidates()", MODE)

    def test_the_live_session_keeps_the_environment_name(self):
        # The race takes its names from the environment (sni::candidates) and never
        # passes a job's override; the verify helper's remaining `None` callers are
        # the unit tests below, so no live session can hand a running tunnel another
        # name. (3.5.54: the scan loop is gone, every MASQUE shape races.)
        body = MODE.split("#[cfg(test)]")[0]
        self.assertEqual(0, body.count("noize_config(), None)"))
        self.assertIn("let names = crate::sni::candidates()", body)
        self.assertNotIn("noize_config(), Some(", MODE)

    def test_it_dials_the_ring_and_ends_at_a_known_edge(self):
        # 3.4.70: the record's ring, with the fallback edge appended last.
        self.assertTrue('const val LASTCONN_FILE = "aether-masque-lastconn.toml"' in PROBE, "")
        self.assertTrue("fun ring(filesDir: File): List<Target>" in PROBE, "")
        self.assertTrue("if (ring.none { it == fallback }) ring.add(fallback)" in PROBE, "")
        self.assertTrue('const val FALLBACK_EDGE = "162.159.192.1"' in PROBE, "")
        # The fallback is inside the WARP edge range the app already scans.
        self.assertTrue("162.159.192.0/24" in CORE, "")

    def test_the_peer_is_bracketed_for_the_engine(self):
        # The engine parses a SocketAddr; a bare IPv6 literal is not one.
        self.assertTrue("fun peerText(target: Target): String" in PROBE, "")
        self.assertTrue('"[" + target.host + "]:" + target.port' in PROBE, "")

    def test_the_verdict_reaches_the_log(self):
        self.assertTrue('"MASQUE SNI: $name " + words' in SCREEN, "")
        self.assertTrue("MasqueSniProbe.detail(report)" in SCREEN, "the log names the real check")
        self.assertTrue("ConnectionLog.record(" in SCREEN, "")

    def test_the_rule_is_pinned_by_unit_tests(self):
        self.assertTrue("fun the_last_gateway_comes_out_of_the_lastconn_toml()" in KTEST, "")
        self.assertTrue("fun a_nonsense_port_falls_back_to_the_tls_port()" in KTEST, "")
        self.assertTrue("fun an_ipv6_gateway_is_bracketed_for_the_engine()" in KTEST, "")
        self.assertTrue("fun the_verdict_names_the_engine_check()" in KTEST, "")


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
        self.assertTrue("versionCode = 669" in GRADLE, "")
        self.assertTrue('versionName = "3.5.67"' in GRADLE, "")


if __name__ == "__main__":
    unittest.main()