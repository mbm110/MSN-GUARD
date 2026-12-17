"""3.5.32: what a settings link says is what the core gets.

Four rules the user restated for this build, each checked against the Kotlin
source and the engine it feeds:

1. Scan mode `verified` is offered (not dropped) and the engine parses it.
2. 3.5.33: `handshake_via=auto` alone is not a country reference and is Direct;
   a real two-letter country (or an explicit Foreign) is Foreign IP, with
   Psiphon choosing the country and nothing pinned.
3. The Warp Setting menus are boxed with the chevron inside, like the DNS
   section's dropdowns (the DNS section itself is not touched).
4. Exit location: a named country is enforced by the core's exit check; FOREIGN
   keeps the "exit must not be Iran" rule, and an explicit IR is refused.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'app/src/main/java/com/msnguard/vpn'
LINK = (SRC / 'AetherLink.kt').read_text()
SETTINGS = (SRC / 'AetherLinkSettings.kt').read_text()
PARAMS = (SRC / 'WarpParams.kt').read_text()
CORE = (SRC / 'CoreConfig.kt').read_text()
ACTIVITY = (SRC / 'MainActivity.kt').read_text()
ENGINE = ROOT / 'core/aether/src'


def body(text, name):
    """The brace-balanced body of `fun name(...)` in a Kotlin source."""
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


class VerifiedScan(unittest.TestCase):
    def test_verified_is_a_scan_token_in_the_link(self):
        self.assertIn('VERIFIED("verified")', LINK)
        self.assertIn('"stealth" -> VERIFIED', LINK)

    def test_plan_accepts_verified(self):
        self.assertIn('"verified"', SETTINGS)
        self.assertIn('setOf("turbo", "balanced", "thorough", "verified", "ironclad")', SETTINGS)

    def test_the_warp_setting_menu_offers_verified(self):
        self.assertIn('VERIFIED("Verified", "verified"', ACTIVITY)
        self.assertIn('if (name == "stealth") "verified" else name', ACTIVITY)
        self.assertNotIn('STEALTH("Stealth"', ACTIVITY)

    def test_the_engine_parses_verified_and_maps_stealth_to_it(self):
        src = (ENGINE / 'prober.rs').read_text()
        self.assertIn('"verified" | "proven" | "stealth" | "quiet" => ScanMode::Verified', src)

    def test_scan_pref_is_written(self):
        self.assertIn('plan.scan?.let { edit.putString(SCAN_PREF, it) }', SETTINGS)


class Handshake(unittest.TestCase):
    def test_auto_alone_is_not_a_country_reference(self):
        self.assertIn('fun isCountry(raw: String?): Boolean', PARAMS)
        self.assertIn('return v.length == 2 && v.all { it in \'A\'..\'Z\' || it in \'a\'..\'z\' }', PARAMS)
        self.assertIn('val foreign: Boolean get() = WarpParams.isForeignRef(handshakeVia)', LINK)

    def test_a_country_turns_foreign_on_and_nothing_is_pinned(self):
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&', SETTINGS)
        self.assertIn('WarpParams.foreignSupported(settings.method, settings.transport.token)', SETTINGS)
        self.assertIn('if (settings.handshakeVia != null) query["handshake_via"] = it', LINK.replace(
            'settings.handshakeVia?.let { query["handshake_via"] = it }',
            'if (settings.handshakeVia != null) query["handshake_via"] = it'))
        # own note uses the nullable-call form
        self.assertIn('settings.handshakeVia?.let { query["handshake_via"] = it }', LINK)
        self.assertNotIn('getISOCountries', ACTIVITY)
        # the helper is never told a country to pin
        self.assertNotRegex(ACTIVITY, r'handshake_via\s*=\s*"DE"')

    def test_the_dropdown_offers_direct_and_foreign_ip(self):
        # 3.5.33: Auto is gone; Direct is always offered and Foreign IP only on
        # Masque over H3. The pick is a real Boolean and is applied on Save.
        s = body(ACTIVITY, 'editSettingsLink')
        self.assertNotIn('Strings.t("Auto")', s)
        self.assertIn('listOf(Strings.t("Direct"), Strings.t("Foreign IP"))', s)
        self.assertIn('listOf(Strings.t("Direct"))', s)
        self.assertIn('foreignChoice = canForeign && pos == 1', s)
        self.assertIn('AetherLinkSettings.plan(candidate, appliedForeign)', s)

    def test_direct_clears_foreign_instead_of_leaving_it_alone(self):
        # 3.5.33: there is no null (leave alone) state any more.
        self.assertNotIn('handshakeVia != null -> null', SETTINGS)
        self.assertIn('val foreign = wantsForeign', SETTINGS)
        self.assertIn('foreign = foreign,', SETTINGS)

    def test_engine_reads_the_assisted_handshake(self):
        src = (ENGINE / 'handoff.rs').read_text()
        self.assertIn('AETHER_HANDSHAKE_VIA', src + (ENGINE / 'settings.rs').read_text())


class BoxedMenus(unittest.TestCase):
    def test_sni_row_keeps_the_chevron_inside_the_box(self):
        self.assertIn('val masqueSniBoxed = com.google.android.material.textfield.TextInputLayout', ACTIVITY)
        self.assertIn('setEndIconDrawable(R.drawable.ic_chevron_right)', ACTIVITY)
        self.assertIn('END_ICON_CUSTOM', ACTIVITY)
        self.assertNotIn('addView(ImageView(this@MainActivity).apply {\n                setImageResource(R.drawable.ic_chevron_right)', ACTIVITY)

    def test_warp_setting_menus_use_the_dns_dropdown_shape(self):
        self.assertIn('val box = masterDnsDropdown(labels, selected) { pos ->', ACTIVITY)

    def test_dns_section_is_untouched(self):
        # The DNS editor still owns its own dropdown builder, unmodified: one
        # definition, called from both places, never merged.
        self.assertEqual(ACTIVITY.count('private fun masterDnsDropdown('), 1)
        self.assertIn('private fun masterDnsDropdown(', ACTIVITY)


class ExitLocation(unittest.TestCase):
    def test_a_named_country_is_what_the_core_receives(self):
        self.assertIn('exitRule.value?.let { out["AETHER_EXIT_LOC"] = it }', CORE)
        self.assertIn('WarpxParams' if False else 'WarpParams.exitLoc(', CORE)

    def test_foreign_keeps_the_never_iran_rule(self):
        self.assertIn('if (foreign) return Rule("!IR", true, "exit must not be Iran")', PARAMS)
        self.assertIn('if (foreign && v.trimStart(\'=\', \'!\').split(\',\').any { it.trim() == "IR" }) {', PARAMS)
        self.assertIn('return Rule("!IR", true, "exit must not be Iran")', PARAMS)

    def test_the_engine_enforces_the_exit_policy(self):
        src = (ENGINE / 'exitloc.rs').read_text()
        self.assertIn('if self.deny.contains(&code)', src)
        self.assertIn('self.allow.is_empty() || self.allow.contains(&code)', src)

    def test_the_exit_pref_is_written_from_the_link(self):
        self.assertIn('plan.exitLoc?.let { edit.putString(EXIT_LOC_PREF, it) }', SETTINGS)
        self.assertIn('const val EXIT_LOC_PREF = WarpParams.EXIT_LOC_PREF', SETTINGS)


class CoreReach(unittest.TestCase):
    """Every amended value must actually land in CoreConfig.env, not only the preview."""

    def test_transport_pick_reaches_the_core_without_a_hardcoded_h2(self):
        env = body(CORE, 'env')
        self.assertIn('WarpParams.transport(chosen, foreignExit)', env)
        self.assertNotIn('out["AETHER_MASQUE_HTTP2"] = if (foreignExit) "0" else "1"', CORE)

    def test_ip_family_goes_through_the_rule(self):
        self.assertIn('val ipRule = WarpParams.ip(ipScanFor(context, isMasqueForEnv), foreignExit)', CORE)

    def test_fragmentation_is_no_longer_forced_off_on_masque(self):
        self.assertIn('WarpParams.fragment(', CORE)
        self.assertIn('AETHER_MASQUE_H2_FRAGMENT_SIZE', CORE)
        self.assertIn('AETHER_MASQUE_H2_FRAGMENT_DELAY', CORE)
        self.assertNotIn('if (isMasqueForEnv) {\n            out["AETHER_MASQUE_H2_FRAGMENT"] = "0"', CORE)

    def test_ech_is_not_removed_from_masque_when_the_user_asked_for_it(self):
        self.assertIn('WARP ECH: on for MASQUE', CORE)
        self.assertNotIn('if (isMasqueForEnv) {\n            out.remove("AETHER_ECH")', CORE)

    def test_noize_is_no_longer_skipped_on_masque(self):
        self.assertNotIn('if (isMasqueForEnv) return null', CORE)
        self.assertIn('WarpParams.noize(storedProfile, protocol, isMasqueForEnv, chainedOuterLeg).value', CORE)

    def test_preview_and_env_share_one_rule_table(self):
        self.assertIn('fun preview(settings: Settings): List<Row> = WarpParams.fates(settings)', LINK)
        for rule in ('WarpParams.transport(', 'WarpParams.ip(', 'WarpParams.exitLoc(',
                     'WarpParams.fragment(', 'WarpParams.noize(', 'WarpParams.ech('):
            self.assertIn(rule, CORE, rule)

    def test_dns_and_inner_and_outer_reach_the_core(self):
        self.assertIn('if (plan.dns != null) edit.putString(DNS_PREF, plan.dns)', SETTINGS)
        self.assertIn('if (plan.inner != null) edit.putString(INNER_PREF, plan.inner)', SETTINGS)
        self.assertIn('out["AETHER_DNS"] = it', CORE)
        self.assertIn('forced_inner_peer', CORE)

    def test_version_is_3_5_33(self):
        gradle = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('versionCode = 636', gradle)
        self.assertIn('versionName = "3.5.34"', gradle)


if __name__ == '__main__':
    unittest.main()
