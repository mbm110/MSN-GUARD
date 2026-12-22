"""3.5.35: the 3.5.34 regression reversed — a plain MASQUE link that names a
country (or Foreign) starts on Foreign IP and is lifted to H3 even when the link
wrote h2.

The 3.5.34 rule (`foreignSupported` = Masque AND h3) made the link's own h2
demote a country link to Direct, which contradicts the 3.5.33 rule. The fix is
two questions:

  `foreignCapable(method)`  — plain MASQUE only. Decides APPLYING (plan, preview,
                              env): a capable method's country link is lifted to
                              h3 and FOREIGN is armed. Chained Masque Over Masque /
                              Wireguard Over Masque stay Direct, no lift.
  `foreignSupported(method, transport)` — capable AND h3. Decides the OPTION (the
                              dropdown): the user's own H2 pick drops it and sets
                              Direct; switching back to H3 brings it back. That
                              manual pick never touches a link's initial value.

Every path agrees: import/preview, editor page, Save, share (current), and the
connect env (the card button and the main button both come from CoreConfig).
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'app/src/main/java/com/msnguard/vpn'
ACTIVITY = (SRC / 'MainActivity.kt').read_text()
SETTINGS = (SRC / 'AetherLinkSettings.kt').read_text()
PARAMS = (SRC / 'WarpParams.kt').read_text()
CORE = (SRC / 'CoreConfig.kt').read_text()
LINK = (SRC / 'AetherLink.kt').read_text()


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


class PlainMasqueCountryLinkOnH2(unittest.TestCase):
    def test_preview_shows_foreign_ip_and_h3_for_a_country_link_written_on_h2(self):
        fates = body(PARAMS, 'fates')
        # the lift is driven by the method + the link's country, not by the
        # transport the link wrote
        self.assertIn('val capable = foreignCapable(s.method)', fates)
        self.assertIn('val transportRule = transport(s.transport.token, capable && s.foreign)', fates)
        self.assertIn('val hs = handshake(s.foreign, transport, s.method)', fates)
        self.assertIn('if (foreignApplied) "Foreign IP" else "Direct"', fates)
        self.assertIn('if (!masque) !s.foreign else hs.applied,', fates)
        # transport() lifts a country request to h3 and states the reason
        self.assertIn('if (foreign && want != "h3") return Rule("h3", true, "Foreign IP runs H3 only")', PARAMS)
        self.assertIn('fun foreignCapable(method: AetherLink.Method): Boolean =\n'
                      '        method == AetherLink.Method.MASQUE', PARAMS)

    def test_plan_arms_foreign_and_lifts_the_transport_for_that_link(self):
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&\n'
                      '            WarpParams.foreignCapable(settings.method)', SETTINGS)
        self.assertIn('foreign -> WarpParams.transport(settings.transport.token, true).value', SETTINGS)
        self.assertIn('val foreign = wantsForeign', SETTINGS)
        self.assertIn('transport = transport,', SETTINGS)
        self.assertIn('foreign = foreign,', SETTINGS)
        # the country link is NOT reported as skipped for a plain Masque shape
        self.assertIn('if (settings.handshakeVia != null && settings.foreign && !wantsForeign) skipped += "handshake_via"',
                      SETTINGS)

    def test_editor_opens_on_foreign_ip_and_h3_and_states_the_lift(self):
        s = editor()
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)', s)
        self.assertIn('if (draft.transport != AetherLink.Transport.H3) {\n'
                      '                ConnectionLog.record("WARP transport: ${draft.transport.token} -> h3 '
                      '(Foreign IP runs H3 only)")\n            }', s)
        self.assertIn('draft = draft.copy(transport = AetherLink.Transport.H3, transportStated = true)', s)
        # the dropdown then offers both values (canForeign is true on h3)
        self.assertIn('val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)', s)
        self.assertIn('val pick = if (canForeign && foreignChoice) 1 else 0', s)

    def test_save_writes_foreign_and_h3_through_the_same_plan(self):
        s = editor()
        self.assertIn('val appliedForeign = foreignChoice && WarpParams.foreignCapable(draft.method)', s)
        self.assertIn('AetherLinkSettings.write(this, AetherLinkSettings.plan(candidate, appliedForeign))', s)
        self.assertIn('CoreConfig.setMasqueMode(context, CoreConfig.MasqueMode.FOREIGN)', SETTINGS)
        self.assertIn('plan.transport?.let { edit.putString(TRANSPORT_PREF, it) }', SETTINGS)

    def test_sharing_exports_h3_when_foreign_is_armed(self):
        cur = body(SETTINGS, 'current')
        self.assertIn('transport = if (foreign) AetherLink.Transport.H3', cur)
        self.assertIn('transportStated = if (foreign) true else prefs.getString(TRANSPORT_PREF, null) != null', cur)
        self.assertIn('handshakeVia = if (foreign) WarpParams.HANDSHAKE_FOREIGN else WarpParams.HANDSHAKE_DIRECT', cur)

    def test_connect_env_for_both_buttons_lifts_to_h3(self):
        # the card button and the main button both end in CoreConfig.json()
        self.assertIn('val foreignExit = effectiveProtocol == "masque" &&\n'
                      '            prefs.getBoolean(FOREIGN_IP_PREF, false) &&', CORE)
        self.assertIn('val rule = WarpParams.transport(chosen, foreignExit)', CORE)
        self.assertIn('out["AETHER_MASQUE_HTTP2"] = if (rule.value == "h3") "0" else "1"', CORE)
        self.assertIn('if (foreignExit) {\n            val helperPort = foreignHelperPort(context)', CORE)


class ChainedKeepsTheThreeFiveThreeFourDecision(unittest.TestCase):
    def test_no_foreign_option_and_no_h3_lift_for_chained_methods(self):
        self.assertIn('fun foreignCapable(method: AetherLink.Method): Boolean =\n'
                      '        method == AetherLink.Method.MASQUE', PARAMS)
        self.assertIn('if (method != AetherLink.Method.MASQUE) {\n'
                      '            return Rule(HANDSHAKE_DIRECT, false, "Foreign IP is plain Masque only")', PARAMS)
        fates = body(PARAMS, 'fates')
        self.assertIn('val capable = foreignCapable(s.method)', fates)
        self.assertIn('val transportRule = transport(s.transport.token, capable && s.foreign)', fates)

    def test_a_country_link_on_a_chained_method_stays_direct_without_h3(self):
        # capable is false -> transport(s.token, false) keeps the link's own value
        self.assertIn('val transport: String? = when {\n'
                      '            foreign -> WarpParams.transport(settings.transport.token, true).value', SETTINGS)
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&\n'
                      '            WarpParams.foreignCapable(settings.method)', SETTINGS)
        self.assertIn('if (settings.handshakeVia != null && settings.foreign && !wantsForeign) skipped += "handshake_via"',
                      SETTINGS)
        s = editor()
        self.assertIn('if (!WarpParams.foreignCapable(draft.method)) foreignChoice = false', s)
        # the editor's own lift only runs when foreignChoice is true, which a
        # chained link never sets
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)', s)


class ManualH3ToH2StillDropsForeign(unittest.TestCase):
    def test_picking_h2_drops_the_option_and_sets_direct_in_the_log(self):
        s = editor()
        self.assertIn('draft = draft.copy(transport = AetherLink.Transport.entries[it], transportStated = true)', s)
        self.assertIn('if (draft.transport != AetherLink.Transport.H3 && foreignChoice) {\n'
                      '                foreignChoice = false', s)
        self.assertIn('Foreign IP is not available on H2 — set to Direct', s)
        self.assertIn('!canForeign -> Strings.t("Direct — Foreign IP needs H3")', s)
        self.assertIn('if (transport != "h3") return Rule(HANDSHAKE_DIRECT, false, "Foreign IP needs H3")', PARAMS)

    def test_coming_back_to_h3_brings_the_option_back(self):
        s = editor()
        # the dropdown's list is rebuilt on every change and asks foreignSupported
        self.assertIn('refreshHandshake()', s)
        self.assertIn('val labels = if (canForeign) listOf(Strings.t("Direct"), Strings.t("Foreign IP"))\n'
                      '                else listOf(Strings.t("Direct"))', s)
        self.assertIn('fun foreignSupported(method: AetherLink.Method, transport: String): Boolean =\n'
                      '        foreignCapable(method) && transport == "h3"', PARAMS)

    def test_the_manual_h2_flip_is_not_the_link_initial_value(self):
        # the INITIAL value asks capable (a country link on h2 stays Foreign);
        # the OPTION asks supported (a manual flip drops it) — two different
        # questions, so a manual pick and a link's h2 can never be confused.
        s = editor()
        self.assertIn('var foreignChoice = draft.foreign && WarpParams.foreignCapable(draft.method)', s)
        self.assertIn('val canForeign = WarpParams.foreignSupported(draft.method, draft.transport.token)', s)
        self.assertIn('foreignChoice = canForeign && pos == 1', s)
        self.assertNotIn('var foreignChoice = draft.foreign && WarpParams.foreignSupported', s)


class DirectClearsForeignEverywhere(unittest.TestCase):
    def test_clear_foreign_is_the_only_flag_touched(self):
        block = body(CORE, 'clearForeignIp')
        self.assertIn('putBoolean(FOREIGN_IP_PREF, false).apply()', block)
        self.assertNotIn('MIM_ARMED_PREF', block)
        w = body(SETTINGS, 'write')
        self.assertIn('} else {\n', w)
        self.assertIn('CoreConfig.clearForeignIp(context)', w)

    def test_foreign_still_h3_only_and_the_strings_are_real(self):
        self.assertIn('"Direct" to Triple("Direct", "مستقیم", "直连")', (SRC / 'Strings.kt').read_text())
        self.assertIn('"Foreign IP" to Triple("Foreign IP", "آی‌پی خارجی", "外部 IP")',
                      (SRC / 'Strings.kt').read_text())


class Version(unittest.TestCase):
    def test_version_is_3_5_36_code_638(self):
        gradle = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('versionCode = 651', gradle)
        self.assertIn('versionName = "3.5.49"', gradle)


if __name__ == '__main__':
    unittest.main()
