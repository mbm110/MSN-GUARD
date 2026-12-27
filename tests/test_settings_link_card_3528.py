"""The settings-link card and what it is allowed to do (3.5.28).

The format is covered by `test_settings_link_3528.py`; this file is about the
wiring, and it exists for one reason: a link can switch the app's active method,
which is the widest thing an import has ever touched here. So the rules are pinned
where they can break:

* the confirm card comes first, and nothing is written before its Apply,
* the card says the current method and the new one in words,
* a refusal is a refusal (no new Tor-only or Psiphon-only path was invented),
* the saved entries live in the DNS page's list with share, edit and delete,
* a duplicate is refused instead of stored twice,
* a tapped link only ever opens the card.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'
MAIN = (APP / 'MainActivity.kt').read_text()
MANIFEST = (ROOT / 'app/src/main/AndroidManifest.xml').read_text()

LINK = (APP / 'AetherLink.kt').read_text()
SETTINGS = (APP / 'AetherLinkSettings.kt').read_text()
STORE = (APP / 'AetherLinkStore.kt').read_text()


def block(name: str) -> str:
    """The body of a MainActivity function, by its signature."""
    start = MAIN.index(name)
    depth = 0
    at = MAIN.index('{', start)
    for i in range(at, len(MAIN)):
        if MAIN[i] == '{':
            depth += 1
        elif MAIN[i] == '}':
            depth -= 1
            if depth == 0:
                return MAIN[at:i + 1]
    raise AssertionError('unbalanced braces after ' + name)


class TheConfirmCard(unittest.TestCase):

    def test_nothing_is_written_before_the_card_is_accepted(self):
        card = block('private fun openSettingsLinkCard(')
        apply_at = card.index('applySettingsLink(')
        # The write sits inside the positive button's click, and nowhere earlier.
        self.assertIn('setPositiveButton(Strings.t("Apply"), null)', card)
        self.assertIn('dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE)', card)
        self.assertLess(card.index('setOnShowListener'), apply_at)
        self.assertNotIn('AetherLinkSettings.write(', card)
        # And nothing in the store is touched either: the card only reads.
        self.assertNotIn('AetherLinkStore.add(', card)
        self.assertNotIn('AetherLinkStore.update(', card)
        self.assertNotIn('AetherLinkStore.remove(', card)
        # Cancel is bound to nothing: no listener, no write.
        self.assertIn('setNegativeButton(Strings.t("Cancel"), null)', card)

    def test_the_card_names_the_current_and_the_new_method(self):
        card = block('private fun openSettingsLinkCard(')
        self.assertIn('selectedProtocol.label + " → " + target.label', card)
        self.assertIn('Strings.tf("Method stays %s", target.label)', card)

    def test_the_card_lists_what_this_app_cannot_apply(self):
        card = block('private fun openSettingsLinkCard(')
        self.assertIn('plan.skipped', card)
        self.assertIn('Not applied in this app', card)

    def test_applying_writes_settings_then_switches_the_method(self):
        body = block('private fun applySettingsLink(')
        self.assertIn('AetherLinkSettings.write(this, plan)', body)
        self.assertIn('updateConnectionMode(target)', body)
        # Through the same path a rail tap uses, never by writing a pref directly.
        self.assertNotIn('DEFAULT_PROTOCOL', body)
        self.assertNotIn('putString(', body)


class TheRefusals(unittest.TestCase):

    def test_psiphon_only_and_tor_only_are_refused_with_words(self):
        refusal = block('private fun settingsLinkRefusal(')
        self.assertIn('AetherLink.Reason.PSIPHON_ONLY', refusal)
        self.assertIn('AetherLink.Reason.TOR_ONLY', refusal)
        self.assertIn('carries no WARP tunnel', refusal)

    def test_no_new_transport_was_invented_for_them(self):
        # The refusals must not have grown a Psiphon-only or Tor-only path.
        self.assertNotIn('Protocol.PSIPHON', refusal := block('private fun settingsLinkRefusal('))
        self.assertNotIn('Protocol.TOR', refusal)
        # And the codec still refuses both before any mapping runs.
        self.assertIn('"only" -> return Outcome.No(Reason.PSIPHON_ONLY)', LINK)
        self.assertIn('"only" -> return Outcome.No(Reason.TOR_ONLY)', LINK)


class TheEntryPoints(unittest.TestCase):

    def test_the_dns_sheet_carries_the_entry_and_warp_settings_does_not(self):
        sheet = block('private fun showMasterDnsAddSheet(')
        # Shared clipboard import replaces the separate menu entry.
        self.assertNotIn('{ importSettingsLink() }', sheet)
        self.assertIn('{ pasteMasterDnsLink() }', sheet)
        # The instruction was explicit: no new button on the Warp Setting screen.
        warp = block('private fun openWarpSettingScreen(')
        self.assertNotIn('importSettingsLink', warp)

    def test_a_picked_file_only_opens_the_card(self):
        # 3.5.54: the file picker was dead (importSettingsLink had no caller since
        # shared clipboard paste replaced it) and is gone; the dead path's
        # absence is pinned in tests/test_settings_dead_path_removed_3536.py.
        self.assertNotIn('private fun readSettingsLink(', MAIN)
        self.assertNotIn('private fun importSettingsLink(', MAIN)

    def test_a_tapped_link_only_opens_the_card(self):
        handler = block('private fun handleShareLinkIntent(')
        self.assertIn('if (AetherLink.isLink(shared))', handler)
        self.assertIn('showSettingsLinkCard(shared, editing = null)', handler)
        self.assertIn('return', handler)
        self.assertIn('<data android:scheme="aether" />', MANIFEST)

    def test_the_request_code_does_not_collide(self):
        codes = re.findall(r'const val (\w+_REQUEST) = (\d+)', MAIN)
        values = [value for _, value in codes]
        self.assertEqual(len(values), len(set(values)), 'two pickers share a request code')
        # 3.5.54: the settings-link picker (106) was dead and is removed.
        self.assertNotIn(('SETTINGS_LINK_IMPORT_REQUEST', '106'), codes)


class TheSavedList(unittest.TestCase):

    def test_the_entries_are_drawn_in_the_dns_list_with_three_actions(self):
        rebuild = block('private fun rebuildMasterDnsCards(')
        self.assertIn('AetherLinkStore.all(this)', rebuild)
        self.assertIn('settingsLinkRow(entry)', rebuild)
        row = block('private fun settingsLinkRow(')
        self.assertIn('Strings.t("Share")', row)
        self.assertIn('Strings.t("Edit")', row)
        self.assertIn('Strings.t("Delete")', row)

    def test_a_duplicate_is_refused_not_stored(self):
        store = STORE
        self.assertIn('fun find(context: Context, link: String): Entry?', store)
        self.assertIn('if (find(context, link) != null) return null', store)
        card = block('private fun openSettingsLinkCard(')
        self.assertIn('AetherLinkStore.find(this, link)', card)
        self.assertIn('Already saved as %s', card)

    def test_an_edit_cannot_create_a_second_entry_with_the_same_settings(self):
        self.assertIn('val clash = entries.firstOrNull { it.id != id && same(it.link) == same(link) }', STORE)
        self.assertIn('if (clash != null) return false', STORE)

    def test_a_delete_asks_once(self):
        body = block('private fun confirmDeleteSettingsLink(')
        self.assertIn('setPositiveButton(Strings.t("Delete"))', body)
        self.assertIn('AetherLinkStore.remove(this, entry.id)', body)

    def test_share_sends_the_stored_text(self):
        body = block('private fun shareSettingsLink(')
        self.assertIn('putExtra(Intent.EXTRA_TEXT, AetherLinkStore.share(fresh))', body)
        self.assertIn('firstOrNull { it.id == entry.id }', body)
        self.assertIn('fun share(entry: Entry): String = entry.link', STORE)


class TheMapping(unittest.TestCase):

    def test_the_method_tokens_map_to_this_app_rail(self):
        for core in ('"masque"', '"wireguard"', '"gool"'):
            self.assertIn('method = ' + core, SETTINGS)
        # MiM and WireGuard-over-MASQUE are states of a rail entry, not rail entries.
        self.assertIn('CoreConfig.MasqueMode.CHAINED', SETTINGS)
        self.assertIn('CoreConfig.WowMode.MASQUE', SETTINGS)
        self.assertIn('CoreConfig.WowMode.NAT64', SETTINGS)

    def test_only_settings_this_app_owns_are_written(self):
        write = SETTINGS.split('fun write(context: Context, plan: Plan)')[1]
        for key in ('IP_PREF', 'OPENER_PREF', 'SNI_PREF', 'TRANSPORT_PREF', 'SCAN_PREF',
                    'FINGERPRINT_PREF', 'FRAGMENT_PREF', 'ENDPOINT_PREF', 'DNS_PREF',
                    'EXIT_LOC_PREF', 'NOIZE_PREF', 'INNER_PREF', 'ECH_PREF'):
            self.assertIn('plan.', write)
            self.assertIn(key, SETTINGS)
        # The keys are the app's own, not new ones invented here.
        # 3.5.55: the link no longer writes the removed family key, so it is
        # not one of the settings this app owns any more.
        for key, owner in (('warp_opener', 'CoreConfig'),
                           ('masque_sni', 'CoreConfig'),
                           ('default_masque_transport', 'MainActivity'),
                           ('default_scan_mode', 'MainActivity'),
                           ('tls_curve_preset', 'MainActivity'),
                           ('manual_endpoint', 'MainActivity')):
            # 3.5.32: the names moved to one rule table; accept either owner.
            self.assertIn('"%s"' % key, SETTINGS + (APP / 'WarpParams.kt').read_text(), key)
            self.assertIn('"%s"' % key, (APP / 'CoreConfig.kt').read_text()
                          + (APP / 'MainActivity.kt').read_text(), owner + ' no longer owns ' + key)

    def test_a_value_this_app_lacks_is_reported_not_approximated(self):
        self.assertIn('"semi-python", "go",', SETTINGS)
        self.assertIn('private val PRINTS = setOf(', SETTINGS)
        self.assertIn('SCANS = setOf("turbo", "balanced", "thorough", "verified", "ironclad")', SETTINGS)
        plan = SETTINGS.split('fun plan(settings: AetherLink.Settings, foreignOverride: Boolean? = null): Plan')[1]
        self.assertIn('skipped += "fingerprint"', plan)
        self.assertIn('skipped += "scan"', plan)

    def test_the_export_reads_the_live_settings(self):
        body = block('private fun exportSettingsLink(')
        self.assertIn('AetherLinkSettings.current(this, selectedProtocol.coreName)', body)
        self.assertIn('AetherLink.build(settings)', body)
        current = SETTINGS.split('fun current(context: Context, methodCoreName: String)')[1]
        for read in ('OPENER_PREF', 'SNI_PREF', 'TRANSPORT_PREF', 'SCAN_PREF',
                     'FINGERPRINT_PREF', 'ENDPOINT_PREF'):
            self.assertIn(read, current)
        # 3.5.55: the removed family key is not read for export either; the
        # family is always both.
        self.assertNotIn('IP_PREF', current)
        self.assertIn('ip = AetherLink.IpMode.BOTH', current)


if __name__ == '__main__':
    unittest.main(verbosity=2)
