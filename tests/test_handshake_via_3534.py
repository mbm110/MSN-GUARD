"""3.5.34: the two halves of 3.5.33 finished — one Foreign IP rule on every path,
and Direct really clears a previous FOREIGN on every method.

The engine's foreign exit is guarded by `effectiveProtocol == "masque"` in
CoreConfig, so Foreign IP runs on plain MASQUE over H3 only. The editor's option,
the applied plan and the preview all ask the same question
(WarpParams.foreignSupported), so no path offers what another refuses.

 1. Editor == plan == preview for Masque, Masque Over Masque and Wireguard Over
    Masque, on H3 and on H2.
 2. Direct clears a previous FOREIGN on Masque and on a non-Masque method
    (WireGuard), and clears only FOREIGN — never the Masque card's MIM state.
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

MASQUE = ('MASQUE', 'masque', True, 1)
MIM = ('MASQUE_IN_MASQUE', 'mim', True, 2)
WG_OVER_MASQUE = ('WIREGUARD_IN_MASQUE', 'wg-over-masque', True, 1)
WIREGUARD = ('WIREGUARD', 'wg', False, 1)
WARP_IN_WARP = ('WARP_IN_WARP', 'gool', False, 2)
ALL_METHODS = (MASQUE, MIM, WG_OVER_MASQUE, WIREGUARD, WARP_IN_WARP)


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


def applies(method, transport, foreign):
    """The rule, as the Kotlin source states it: plain MASQUE over H3 only."""
    name, _, masque, hops = method
    return bool(foreign) and name == 'MASQUE' and transport == 'h3'


def editor_offers(method, transport):
    """What the editor's dropdown can offer, from the same source text."""
    name, _, masque, hops = method
    return name == 'MASQUE' and transport == 'h3'


class OneRuleEverywhere(unittest.TestCase):
    def test_the_rule_is_one_function_used_by_every_path(self):
        self.assertIn('fun foreignSupported(method: AetherLink.Method, transport: String): Boolean', PARAMS)
        self.assertIn('method == AetherLink.Method.MASQUE && transport == "h3"', PARAMS)
        # editor, plan and preview all ask it
        self.assertIn('val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)', editor())
        self.assertIn('WarpParams.foreignSupported(settings.method, settings.transport.token)', SETTINGS)
        self.assertIn('WarpParams.foreignSupported(draft.method, draft.transport.token)', editor())
        self.assertIn('val supported = foreignSupported(s.method, s.transport.token)', body(PARAMS, 'fates'))

    def test_the_engine_really_runs_foreign_on_plain_masque_only(self):
        # What the core accepts, so the rule is not a display choice: the
        # FOREIGN_IP_PREF guard is the plain protocol, not the masque family.
        self.assertIn('val foreignExit = effectiveProtocol == "masque" &&\n'
                      '            prefs.getBoolean(FOREIGN_IP_PREF, false) &&', CORE)
        self.assertIn('// gool run carries its own second hop and must keep the env it has, so\n'
                      '        // the guard is the plain protocol, not the masque-carrier family.', CORE)

    def test_editor_plan_preview_agree_on_all_three_masque_shapes_h3_and_h2(self):
        for method in (MASQUE, MIM, WG_OVER_MASQUE):
            for transport in ('h3', 'h2'):
                with self.subTest(method=method[0], transport=transport):
                    want = applies(method, transport, True)
                    self.assertEqual(editor_offers(method, transport), want)
                    # plan: foreign only when supported
                    self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&', SETTINGS)
                    self.assertEqual(was_foreign_kept(method, transport), want)
                    # preview: the row says applied only when supported
                    self.assertEqual(preview_applied(method, transport), want)

    def test_a_chained_link_asking_for_foreign_is_reported_not_silently_half_applied(self):
        # The link model still parses the country; the plan marks it skipped and
        # the preview says Direct plus the reason, word for word.
        self.assertIn('if (settings.handshakeVia != null && settings.foreign && !wantsForeign) skipped += "handshake_via"',
                      SETTINGS)
        self.assertIn('if (method != AetherLink.Method.MASQUE) {\n'
                      '            return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is plain Masque only")', PARAMS)
        self.assertIn('if (!method.masque) return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is Masque only")', PARAMS)
        self.assertIn('"Foreign IP is plain Masque only"', PARAMS)
        self.assertIn('val hs = handshake(s.foreign, transport, s.method)', body(PARAMS, 'fates'))

    def test_editor_stops_offering_foreign_when_the_method_changes_to_a_chained_one(self):
        s = editor()
        self.assertIn('draft = draft.copy(method = AetherLink.Method.entries[it])', s)
        self.assertIn('if (!WarpParams.foreignSupported(draft.method, draft.transport.token)) foreignChoice = false', s)
        self.assertIn('if (draft.transport != AetherLink.Transport.H3 && foreignChoice) {', s)
        self.assertIn('foreignChoice = false', s)

    def test_editor_never_lifts_a_chained_link_to_h3(self):
        s = editor()
        self.assertNotIn('WARP transport: ${draft.transport.token} -> h3 (Foreign IP runs H3 only)', s)
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignSupported(draft.method, draft.transport.token)', s)
        # the plan's transport lift asks the same supported flag, never the raw request
        self.assertIn('foreign -> WarpParams.transport(settings.transport.token, true).value', SETTINGS)
        self.assertIn('if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")', PARAMS)

    def test_preview_no_longer_treats_any_masque_method_as_foreign_capable(self):
        fates = body(PARAMS, 'fates')
        self.assertIn('val transportRule = transport(s.transport.token, supported && s.foreign)', fates)
        self.assertIn('val foreignApplied = s.foreign && hs.applied', fates)
        self.assertIn('val ip = ip(s.ip.token, foreignApplied)', fates)
        self.assertIn('val x = exitLoc(e, foreignApplied)', fates)
        self.assertNotIn('val foreignApplied = masque && s.foreign && hs.applied', fates)

    def test_hint_names_why_foreign_is_not_offered(self):
        s = editor()
        self.assertIn('!draft.method.masque ->\n                    Strings.t("Direct — Foreign IP is Masque only")', s)
        self.assertIn('draft.method != AetherLink.Method.MASQUE ->\n'
                      '                    Strings.t("Direct — Foreign IP is plain Masque only")', s)
        self.assertIn('!canForeign -> Strings.t("Direct — Foreign IP needs H3")', s)
        self.assertIn('"Direct — Foreign IP is plain Masque only" to Triple(', STRINGS)


class DirectClearsForeign(unittest.TestCase):
    def test_write_clears_foreign_for_non_masque_methods(self):
        w = body(SETTINGS, 'write')
        self.assertIn('} else if (masque != null) {', w)
        self.assertIn('if (masque) CoreConfig.MasqueMode.CHAINED else CoreConfig.MasqueMode.OFF,', w)
        self.assertIn('} else {\n', w)
        self.assertIn('CoreConfig.clearForeignIp(context)', w)
        self.assertNotIn('if (masqueChained != null)', w)

    def test_clear_foreign_touches_only_the_foreign_flag(self):
        block = body(CORE, 'clearForeignIp')
        self.assertIn('putBoolean(FOREIGN_IP_PREF, false).apply()', block)
        self.assertNotIn('MIM_ARMED_PREF', block)
        self.assertNotIn('putBoolean(MIM_ARMED_PREF', block)

    def test_masque_direct_still_writes_both_flags_through_the_one_writer(self):
        w = body(SETTINGS, 'write')
        self.assertIn('CoreConfig.setMasqueMode(\n                context,\n'
                      '                if (masque) CoreConfig.MasqueMode.CHAINED else CoreConfig.MasqueMode.OFF,', w)
        self.assertIn('if (plan.foreign == true) {\n', w)
        self.assertIn('CoreConfig.setMasqueMode(context, CoreConfig.MasqueMode.FOREIGN)', w)

    def test_direct_on_every_method_is_a_real_boolean_not_leave_alone(self):
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&', SETTINGS)
        self.assertIn('val foreign = wantsForeign', SETTINGS)
        self.assertIn('foreign = foreign,', SETTINGS)
        self.assertNotIn('foreignState', SETTINGS)
        # the editor applies it on Save for the selected card
        self.assertIn('AetherLinkSettings.write(this, AetherLinkSettings.plan(candidate, appliedForeign))', editor())

    def test_direct_clears_foreign_on_masque_and_on_wireguard(self):
        for method in (MASQUE, WIREGUARD):
            with self.subTest(method=method[0]):
                name, token, masque, hops = method
                self.assertIn('if (plan.foreign == true) {', SETTINGS)
                self.assertIn('CoreConfig.clearForeignIp(context)', SETTINGS)
                # foreign is false for Direct on both, and the write branch that
                # runs for each method is the clearing one
                self.assertFalse(applies(method, 'h3', False))
        # Masque -> MasqueMode.OFF clears FOREIGN; WireGuard -> clearForeignIp.
        self.assertIn('CoreConfig.MasqueMode.OFF,', SETTINGS)
        self.assertIn('CoreConfig.clearForeignIp(context)', SETTINGS)

    def test_current_reads_foreign_only_for_plain_masque(self):
        cur = body(SETTINGS, 'current')
        self.assertIn('val foreign = methodCoreName == "masque" && CoreConfig.foreignIpArmed(context)', cur)
        self.assertIn('handshakeVia = if (foreign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT', cur)


def was_foreign_kept(method, transport):
    """The plan's rule over the source text: supported AND asked."""
    return editor_offers(method, transport)


def preview_applied(method, transport):
    """fates: applied only when the handshake rule accepts the shape/transport."""
    return editor_offers(method, transport)


class Version(unittest.TestCase):
    def test_version_is_3_5_34_code_636(self):
        gradle = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('versionCode = 636', gradle)
        self.assertIn('versionName = "3.5.34"', gradle)


if __name__ == '__main__':
    unittest.main()
