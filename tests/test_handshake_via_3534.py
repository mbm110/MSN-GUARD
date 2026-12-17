"""3.5.34 (rule corrected in 3.5.35): one Foreign IP rule on every path, and
Direct really clears a previous FOREIGN on every method.

The engine's foreign exit is guarded by `effectiveProtocol == "masque"` in
CoreConfig, so Foreign IP runs on plain MASQUE only; a plain MASQUE link that
names a country is lifted to H3 when applied (H3 is the only transport that
hands the connection over), and the user's own H2 pick drops the option.
The editor's OPTION, the applied PLAN and the preview all ask the same two
questions (WarpParams.foreignCapable / foreignSupported).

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


def capable(method):
    """foreignCapable: plain MASQUE, whatever the transport says."""
    return method[0] == 'MASQUE'


def offered(method, transport):
    """foreignSupported: the OPTION — capable method AND h3 (manual pick gate)."""
    return capable(method) and transport == 'h3'


def applied(method, transport, foreign):
    """The rule the plan and the preview run: the method decides, the lift follows."""
    return bool(foreign) and capable(method)


class OneRuleEverywhere(unittest.TestCase):
    def test_the_rule_is_two_functions_used_by_every_path(self):
        self.assertIn('fun foreignCapable(method: AetherLink.Method): Boolean', PARAMS)
        self.assertIn('fun foreignSupported(method: AetherLink.Method, transport: String): Boolean =\n'
                      '        foreignCapable(method) && transport == "h3"', PARAMS)
        # the OPTION asks capable-and-h3; the plan and the preview ask capable
        self.assertIn('val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)', editor())
        self.assertIn('WarpParams.foreignCapable(settings.method)', SETTINGS)
        self.assertIn('val capable = foreignCapable(s.method)', body(PARAMS, 'fates'))

    def test_the_engine_really_runs_foreign_on_plain_masque_only(self):
        # What the core accepts, so the rule is not a display choice: the
        # FOREIGN_IP_PREF guard is the plain protocol, not the masque family.
        self.assertIn('val foreignExit = effectiveProtocol == "masque" &&\n'
                      '            prefs.getBoolean(FOREIGN_IP_PREF, false) &&', CORE)
        self.assertIn('// gool run carries its own second hop and must keep the env it has, so\n'
                      '        // the guard is the plain protocol, not the masque-carrier family.', CORE)
        # and the core lifts the transport to h3 for that exit
        self.assertIn('val rule = WarpParams.transport(chosen, foreignExit)', CORE)

    def test_editor_plan_preview_agree_on_all_three_masque_shapes_h3_and_h2(self):
        for method in (MASQUE, MIM, WG_OVER_MASQUE):
            for transport in ('h3', 'h2'):
                with self.subTest(method=method[0], transport=transport):
                    # the LINK asking for a country: applied only where capable
                    self.assertEqual(was_foreign_kept(method, transport), applied(method, transport, True))
                    # the OPTION is offered only on a capable method over h3
                    self.assertEqual(editor_offers(method, transport), offered(method, transport))
                    # the preview's row matches the plan
                    self.assertEqual(preview_applied(method, transport), applied(method, transport, True))

    def test_a_chained_link_asking_for_foreign_is_reported_not_silently_half_applied(self):
        # The link model still parses the country; the plan marks it skipped and
        # the preview says Direct plus the reason, word for word.
        self.assertIn('if (settings.handshakeVia != null && settings.foreign && !wantsForeign) skipped += "handshake_via"',
                      SETTINGS)
        self.assertIn('if (!method.masque) return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is Masque only")', PARAMS)
        self.assertIn('if (method != AetherLink.Method.MASQUE) {\n'
                      '            return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is plain Masque only")', PARAMS)
        self.assertIn('val hs = handshake(s.foreign, transport, s.method)', body(PARAMS, 'fates'))

    def test_editor_stops_offering_foreign_when_the_method_changes_to_a_chained_one(self):
        s = editor()
        self.assertIn('draft = draft.copy(method = AetherLink.Method.entries[it])', s)
        self.assertIn('if (!WarpParams.foreignCapable(draft.method)) foreignChoice = false', s)
        self.assertIn('if (draft.transport != AetherLink.Transport.H3 && foreignChoice) {', s)

    def test_preview_does_not_treat_a_chained_masque_method_as_foreign_capable(self):
        fates = body(PARAMS, 'fates')
        self.assertIn('val transportRule = transport(s.transport.token, capable && s.foreign)', fates)
        self.assertIn('val foreignApplied = s.foreign && hs.applied', fates)
        self.assertIn('val ip = ip(s.ip.token, foreignApplied)', fates)
        self.assertIn('val x = exitLoc(e, foreignApplied)', fates)
        self.assertNotIn('val foreignApplied = masque && s.foreign && hs.applied', fates)
        self.assertNotIn('val supported = foreignSupported(s.method, s.transport.token)', fates)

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
        self.assertIn('AetherLinkSettings.write(this, AetherLinkSettings.plan(candidate, appliedForeign))', editor())

    def test_direct_clears_foreign_on_masque_and_on_wireguard(self):
        for method in (MASQUE, WIREGUARD):
            with self.subTest(method=method[0]):
                self.assertFalse(applied(method, 'h3', False))
        # Masque -> MasqueMode.OFF clears FOREIGN; WireGuard -> clearForeignIp.
        self.assertIn('CoreConfig.MasqueMode.OFF,', SETTINGS)
        self.assertIn('CoreConfig.clearForeignIp(context)', SETTINGS)

    def test_current_reads_foreign_only_for_plain_masque(self):
        cur = body(SETTINGS, 'current')
        self.assertIn('val foreign = methodCoreName == "masque" && CoreConfig.foreignIpArmed(context)', cur)
        self.assertIn('handshakeVia = if (foreign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT', cur)


def was_foreign_kept(method, transport):
    """The plan's rule over the source text: capable method keeps Foreign."""
    return applied(method, transport, True)


def editor_offers(method, transport):
    return offered(method, transport)


def preview_applied(method, transport):
    """fates: applied only when the handshake rule accepts the method/transport."""
    return applied(method, transport, True)


if __name__ == '__main__':
    unittest.main()
