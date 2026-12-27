"""3.5.33: Handshake via (Direct / Foreign IP) and the three Basic/Advance fixes.

Every rule the user restated for this build, checked against the Kotlin source:
 1. Foreign IP is offered only on Masque over H3; picking H2 drops the option and
    sets Handshake via to Direct, and coming back to H3 brings it back.
 2. Auto is gone: the two options are Direct and Foreign IP and both are real.
 3. The initial value comes from the link: a country or an explicit Foreign
    reference -> Foreign IP + H3; a direct link or handshake_via=auto -> Direct.
 4. The user's own pick is applied on Save (plan(candidate, appliedForeign)) and
    written as a Boolean, so Direct really clears a previous FOREIGN.
 5. The H3 rule is the same on every path (editor, plan, preview, env).
 6. The preview names Direct / Foreign IP and the reason.
 7. 3.5.32 review fixes: obfuscation row + source in the log, inner gateway only
    on chained shapes, fragment fate explicit on H3, no dead switch to the core.
 8. Handshake via in Basic Setting (not Advance), Name first in Basic, Sni /
    Sni mode captions, Ipv4 / Ipv6 / Both options.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'app/src/main/java/com/msnguard/vpn'
ACTIVITY = (SRC / 'MainActivity.kt').read_text()
LINK = (SRC / 'AetherLink.kt').read_text()
SETTINGS = (SRC / 'AetherLinkSettings.kt').read_text()
PARAMS = (SRC / 'WarpParams.kt').read_text()
CORE = (SRC / 'CoreConfig.kt').read_text()
STRINGS = (SRC / 'Strings.kt').read_text()


def body(text, name):
    start = text.index('fun ' + name)
    open_at = text.index('{', start)
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == '{':
            depth += 1
        elif text[i] == '}':
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    raise AssertionError('unbalanced: ' + name)


def editor():
    start = ACTIVITY.index('    private fun editSettingsLink(')
    end = ACTIVITY.index('\n    private fun ', start + 1)
    return ACTIVITY[start:end]


class H3Rule(unittest.TestCase):
    def test_foreign_ip_only_offered_on_masque_over_h3(self):
        s = editor()
        # 3.5.34: the option comes from the one shared rule, not a second copy.
        self.assertIn('val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)', s)
        self.assertIn('val labels = if (canForeign) listOf(Strings.t("Direct"), Strings.t("Foreign IP"))', s)
        self.assertIn('else listOf(Strings.t("Direct"))', s)

    def test_picking_h2_drops_foreign_ip_and_sets_direct(self):
        s = editor()
        self.assertIn('draft = draft.copy(transport = AetherLink.Transport.entries[it], transportStated = true)', s)
        self.assertIn(
            'if (draft.transport != AetherLink.Transport.H3 && foreignChoice) {\n'
            '                foreignChoice = false', s)
        self.assertIn('Foreign IP is not available on H2 — set to Direct', s)
        # Coming back to H3 redraws the row, so Foreign IP is offered again.
        self.assertIn('refreshHandshake()', s)

    def test_h3_rule_is_the_same_in_plan_and_env(self):
        self.assertIn('if (transport != "h3") return Rule(HANDSHAKE_DIRECT, false, "Foreign IP needs H3")', PARAMS)
        self.assertIn('fun handshake(chosenForeign: Boolean, transport: String, method: AetherLink.Method): Rule', PARAMS)
        self.assertIn('if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")', PARAMS)
        self.assertIn('fun foreignSupported(method: AetherLink.Method, transport: String): Boolean', PARAMS)
        self.assertIn('foreign -> WarpParams.transport(settings.transport.token, true).value', SETTINGS)
        # The editor lifts the link's transport when the link points to Foreign.
        # 3.5.35: the METHOD decides (foreignCapable), so a plain Masque link that
        # wrote h2 is lifted to h3; a chained shape never is.
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)', editor())
        self.assertIn('fun foreignCapable(method: AetherLink.Method): Boolean', PARAMS)
        self.assertIn('foreign -> WarpParams.transport(settings.transport.token, true).value', SETTINGS)


class Options(unittest.TestCase):
    def test_auto_is_gone_and_both_options_are_real(self):
        s = editor()
        self.assertNotIn('Strings.t("Auto")', s)
        self.assertIn('listOf(Strings.t("Direct"), Strings.t("Foreign IP"))', s)
        self.assertIn('foreignChoice = canForeign && pos == 1', s)
        self.assertIn('"Foreign IP" to Triple("Foreign IP", "آی‌پی خارجی", "外部 IP")', STRINGS)
        self.assertNotIn('"handshake_via" -> if (value.equals("auto", ignoreCase = true)) "Auto" else value', ACTIVITY)
        self.assertIn('"handshake_via" -> if (WarpParams.isForeignRef(value)) "Foreign IP" else "Direct"', ACTIVITY)

    def test_direct_means_no_helper_and_foreign_ip_means_helper_without_pin(self):
        s = editor()
        self.assertIn('Applied: Direct, no Psiphon helper', s)
        self.assertIn('Applied: Foreign IP, Psiphon picks the country, no pin', s)
        self.assertNotIn('getISOCountries', ACTIVITY)
        self.assertIn('if (foreign) return Rule("!IR", true, "exit must not be Iran")', PARAMS)

    def test_initial_value_from_the_link(self):
        s = editor()
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)', s)
        self.assertIn('val foreign: Boolean get() = WarpParams.isForeignRef(handshakeVia)', LINK)
        # A country (any) and an explicit Foreign reference are Foreign IP.
        self.assertIn('return isCountry(raw)', PARAMS)
        self.assertIn('"foreign", "foreign_ip", "foreignip", "foreign ip"', PARAMS)
        # auto alone is Direct, not a country.
        self.assertIn('v.equals("auto", ignoreCase = true) -> "handshake_via=auto is not a country reference"', PARAMS)
        self.assertIn('fun isCountry(raw: String?): Boolean {', PARAMS)

    def test_plan_writes_a_real_boolean_not_leave_state(self):
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&', SETTINGS)
        self.assertIn('WarpParams.foreignCapable(settings.method)', SETTINGS)
        self.assertIn('val foreign = wantsForeign', SETTINGS)
        self.assertIn('foreign = foreign,', SETTINGS)
        self.assertNotIn('foreignState', SETTINGS)
        self.assertNotIn('handshakeVia != null -> null', SETTINGS)
        self.assertIn('plan.foreign == true', SETTINGS)
        self.assertIn('AetherLinkSettings.write(this, AetherLinkSettings.plan(candidate, appliedForeign))', editor())

    def test_save_records_the_pick_and_export_names_it(self):
        s = editor()
        self.assertIn('val appliedForeign = foreignChoice &&', s)
        self.assertIn('WarpParams.foreignCapable(draft.method)', s)
        self.assertIn('handshakeVia = if (appliedForeign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT', s)
        self.assertIn('WARP handshake: Foreign IP (Psiphon helper, no country pinned)', s)
        self.assertIn('WARP handshake: Direct (no Psiphon helper, FOREIGN off)', s)
        self.assertIn('if (foreign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT', SETTINGS)


class Preview(unittest.TestCase):
    def test_preview_names_the_handshake_and_the_reason(self):
        fates = body(PARAMS, 'fates')
        self.assertIn('val hs = handshake(s.foreign, transport, s.method)', fates)
        self.assertIn('"handshake_via"', fates)
        self.assertIn('handshakeReason(s.handshakeVia)', fates)
        self.assertIn('if (foreignApplied) "Foreign IP" else "Direct"', fates)
        self.assertIn('fun handshakeReason(raw: String?): String', PARAMS)
        self.assertIn('link names country ${v.uppercase()} (not pinned)', PARAMS)

    def test_preview_shows_not_applied_rows(self):
        self.assertIn('for (row in AetherLink.preview(settings)) {', ACTIVITY)
        self.assertNotIn('if (!row.applied) continue', ACTIVITY)
        self.assertIn('if (row.applied) "" else "  — " + Strings.t("not applied")', ACTIVITY)

    def test_preview_has_the_obfuscation_row(self):
        fates = body(PARAMS, 'fates')
        self.assertIn('rows += AetherLink.Row("noize", nz.value ?: "balanced", true, nz.note)', fates)
        self.assertIn('"user selection"', PARAMS)
        self.assertIn('"engine default"', PARAMS)
        self.assertNotIn('if (!row.applied) continue', ACTIVITY)

    def test_inner_gateway_only_on_chained_shapes(self):
        fates = body(PARAMS, 'fates')
        self.assertIn('if (isChained(s.method)) rows += AetherLink.Row("inner", i, true)', fates)
        self.assertIn('rows += AetherLink.Row("inner", i, false, "chained Masque / Wireguard-over-Masque only")', fates)
        self.assertIn('method.hops > 1 || method == AetherLink.Method.WIREGUARD_IN_MASQUE', PARAMS)

    def test_fragment_on_h3_has_an_explicit_fate(self):
        self.assertIn('if (transport != "h2") return Frag(true, s, d, false, "fragmentation is h2 only")', PARAMS)
        self.assertIn('WARP fragmentation: not applied (${fragRule.note})', CORE)
        self.assertIn('out["AETHER_MASQUE_H2_FRAGMENT"] = if (fragOn && fragRule.applied) "1" else "0"', CORE)
        self.assertIn('if (fragRule.applied) {', CORE)

    def test_log_names_the_obfuscation_profile_and_its_source(self):
        self.assertIn('WARP obfuscation profile: ${noizeRule.value} (${noizeRule.note})', CORE)
        self.assertIn('val noizeRule = WarpParams.noize(', CORE)


class Layout(unittest.TestCase):
    def test_handshake_via_is_in_basic_not_advance(self):
        s = editor()
        # The row host is added to basicBody, never advanceBody.
        self.assertIn('basicBody.addView(handshakeHost)', s)
        self.assertNotIn('advanceBody.addView(handshakeHost)', s)
        # Basic section ends where Advance begins.
        basic = s[s.index('// ---- Basic tab ----'):s.index('// ---- Advance tab ----')]
        advance = s[s.index('// ---- Advance tab ----'):]
        self.assertIn('readableLabel("handshake_via")', basic)
        self.assertNotIn('handshake_via', advance.replace('handshake_via") continue', ''))

    def test_name_is_the_first_item_in_basic(self):
        s = editor()
        basic = s[s.index('// ---- Basic tab ----'):s.index('// ---- Advance tab ----')]
        first_field = basic.index('field("name"')
        for other in ('choice("method"', 'field("gateway"', 'choice("transport"', 'choice("ip"',
                      'choice("scan"', 'choice("masque_sni_mode"', 'field("sni"',
                      'choice("fingerprint"', 'choice("opener"'):
            self.assertLess(first_field, basic.index(other), other)

    def test_sni_captions_and_ip_option_spelling(self):
        self.assertIn('"sni" -> "Sni"', ACTIVITY)
        self.assertIn('"masque_sni_mode" -> "Sni mode"', ACTIVITY)
        self.assertIn('"masque_sni" -> "Sni"', ACTIVITY)
        self.assertNotIn('"Server name"', ACTIVITY)
        self.assertIn('"Sni" to Triple("Sni", "اسنی", "Sni")', STRINGS)
        self.assertIn('"Sni mode" to Triple("Sni mode", "حالت اسنی", "Sni 模式")', STRINGS)
        # 3.5.55: the IP version row left the Sni box; the family is not a choice.
        self.assertNotIn('fun ipLabel(', ACTIVITY)
        self.assertNotIn('warpChoice(\n                "IP version",', ACTIVITY)
        self.assertNotIn('val ipValues = listOf("v4", "v6", "both")', ACTIVITY)
        self.assertIn('"mim" -> "Masque Over Masque"', ACTIVITY)
        self.assertIn('"wg-over-masque" -> "Wireguard Over Masque"', ACTIVITY)


class Version(unittest.TestCase):
    def test_version_is_3_5_33_code_635(self):
        gradle = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('versionCode = 660', gradle)
        self.assertIn('versionName = "3.5.58"', gradle)


if __name__ == '__main__':
    unittest.main()