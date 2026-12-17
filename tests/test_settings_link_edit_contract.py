"""Structural guards; Android compilation and device interaction remain separate gates."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / 'app/src/main/java/com/msnguard/vpn/MainActivity.kt').read_text()
LINK = (ROOT / 'app/src/main/java/com/msnguard/vpn/AetherLink.kt').read_text()
SETTINGS = (ROOT / 'app/src/main/java/com/msnguard/vpn/AetherLinkSettings.kt').read_text()


def body(name):
    start = SRC.find('    private fun ' + name + '(')
    if start < 0:
        return ''
    end = SRC.find('\n    private fun ', start + 1)
    return SRC[start:end if end >= 0 else None]


class SavedSettings(unittest.TestCase):
    def test_editor_is_the_dns_page_shape(self):
        s = body('editSettingsLink')
        # 3.5.32: a page in pageHost, never a floating dialog.
        self.assertNotIn('MaterialAlertDialogBuilder', s)
        self.assertNotIn('setNegativeButton', s)
        self.assertNotIn('setPositiveButton', s)
        self.assertNotIn('AlertDialog', s)
        self.assertIn('FrameLayout(this)', s)
        self.assertIn('setBackgroundColor(CANVAS)', s)
        self.assertIn('ScrollView(this)', s)
        self.assertIn('setPadding(dp(16), dp(12), dp(16), dp(24))', s)
        self.assertIn('createHeaderBackButton { closeSettingsLinkEditor() }', s)
        # The DNS page's own tab pair, in the same order and spacing.
        self.assertIn('masterDnsTabButton(Strings.t("Basic Setting"))', s)
        self.assertIn('masterDnsTabButton(Strings.t("Advance Setting"))', s)
        self.assertIn('masterDnsStyleTab(basicTab, basic)', s)
        self.assertIn('masterDnsStyleTab(advanceTab, !basic)', s)
        self.assertIn('.apply { topMargin = dp(14) }', s)
        self.assertIn('setBackgroundColor(DIVIDER)', s)
        # The DNS page's own box, dropdown, chevron and Save button.
        self.assertIn('BOX_BACKGROUND_OUTLINE', s)
        self.assertIn(
            'setBoxCornerRadii(dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat(), dp(8).toFloat())', s)
        self.assertIn('boxStrokeColor = dnsBoxStroke(DIVIDER)', s)
        self.assertIn('masterDnsDropdown(', s)
        self.assertIn('TextInputEditText', s)
        self.assertIn('createSettingsButton(Strings.t("Save"))', s)
        self.assertIn('dp(52)', s)
        self.assertIn('animatePageOpen(page)', s)
        self.assertIn('pageHost.addView(page)', s)
        self.assertIn('insets.systemWindowInsetTop + dp(12)', s)
        # Only Save writes; the back button is Cancel and never writes.
        save = s[s.index('createSettingsButton(Strings.t("Save"))'):]
        self.assertLess(save.index('AetherLinkStore.update('), save.index('closeSettingsLinkEditor()'))
        # 3.5.32: the only write is the one after Save for the selected card, so
        # the main button connects with the fresh settings.
        self.assertLess(save.index('AetherLinkStore.update('), save.index('AetherLinkSettings.write('))
        self.assertEqual(s.count('AetherLinkSettings.write('), 1)

    def test_card_uses_the_dns_three_icons(self):
        row = body('settingsLinkRow')
        for icon in ('ic_share_24dp', 'ic_edit_24dp', 'ic_delete_24dp'):
            self.assertIn('masterDnsIconAction(R.drawable.' + icon, row)
        self.assertIn('shareSettingsLink(entry)', row)
        self.assertIn('editSettingsLink(entry)', row)
        self.assertIn('confirmDeleteSettingsLink(entry)', row)
        self.assertIn('selectSettingsLink(entry.id)', row)
        # The text row and the old button are gone for good.
        self.assertNotIn('linkAction', SRC)
        self.assertNotIn('Share current settings', SRC)

    def test_handshake_dropdown_is_direct_and_foreign_ip_and_real(self):
        s = body('editSettingsLink')
        # 3.5.33: the row is never hidden; Direct is always offered and
        # Foreign IP only on Masque over H3.
        self.assertNotIn('Strings.t("Auto")', s)
        self.assertIn('listOf(Strings.t("Direct"), Strings.t("Foreign IP"))', s)
        self.assertIn('foreignChoice = canForeign && pos == 1', s)
        self.assertIn('AetherLinkSettings.plan(candidate, appliedForeign)', s)
        self.assertIn('if (key == "handshake_via") continue', s)
        self.assertNotIn('getISOCountries', s)
        # A country or an explicit Foreign reference turns FOREIGN on.
        self.assertIn('val foreign: Boolean get() = WarpParams.isForeignRef(handshakeVia)', LINK)
        self.assertIn('settings.handshakeVia?.let { query["handshake_via"] = it }', LINK)
        self.assertIn('val handshakeVia = extras.remove("handshake_via")?.trim()?.ifEmpty { null }', LINK)
        self.assertIn('CoreConfig.MasqueMode.FOREIGN', SETTINGS)
        self.assertIn('val wantsForeign = (foreignOverride ?: settings.foreign) &&', SETTINGS)
        self.assertIn('WarpParams.foreignSupported(settings.method, settings.transport.token)', SETTINGS)
        self.assertIn('val foreign = wantsForeign', SETTINGS)
        self.assertIn('skipped += settings.extras.keys', SETTINGS)

    def test_selection_reuses_existing_bar(self):
        self.assertIn('selectSettingsLink(entry.id)', body('settingsLinkRow'))
        self.assertIn('onSettingsLinkDialTapped()', body('onMasterDnsDialTapped'))
        self.assertIn('renderSettingsLinkBar(', body('renderMasterDnsBar'))

    def test_review_regressions(self):
        dial = body('onSettingsLinkDialTapped')
        self.assertIn('MasterDnsEngine.isRunning', dial)
        self.assertIn('SlipNetEngine.isRunning', dial)
        self.assertLess(dial.index('if (settingsLinkSwitchId != null)'), dial.index('TunnelStatus.isActive()'))
        self.assertIn('settingsLinkSwitchGeneration', dial)
        self.assertNotIn('checked.settings != candidate', body('editSettingsLink'))
        self.assertIn('IP unavailable', body('renderSettingsLinkBar'))
        self.assertIn('MsnGuardVpnService.savedSettingsSession', SRC)
        self.assertIn('settingsLinkSwitchGeneration == pendingGeneration', SRC)

    def test_share_resolves_fresh_entry(self):
        self.assertIn('AetherLinkStore.all(this).firstOrNull', body('shareSettingsLink'))


if __name__ == '__main__':
    unittest.main()
