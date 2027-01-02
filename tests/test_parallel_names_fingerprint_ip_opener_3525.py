"""The names race in parallel, and three new controls are real or not shipped.

Four promises this build has to keep, each tied to the code that keeps it:

* A MASQUE name is proved on a gateway that was found once, and the names are
  raced against it in batches instead of one after another.
* A name is only "ready" once a keepalive came back with traffic behind it — the
  probe waits for that keepalive, it does not call a handshake a success.
* The highest priority name that passed wins, never the fastest one.
* TLS fingerprint, IP version and opener each write environment the engine reads,
  and none of them writes anything until the user picks and confirms.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'core/aether/src'
APP = ROOT / 'app/src/main/java/com/msnguard/vpn'

FILES = {key: (CORE / (key + '.rs')).read_text() for key in
         ('prober', 'masque_h2', 'sni', 'cli', 'opener', 'tls')}
MASQUE = (CORE / 'modes/masque.rs').read_text()
CONFIG = (APP / 'CoreConfig.kt').read_text()
PRINT = (APP / 'TlsFingerprint.kt').read_text()
MAIN = (APP / 'MainActivity.kt').read_text()
TILE = (APP / 'MsnGuardTileService.kt').read_text()
SERVICE = (APP / 'MsnGuardVpnService.kt').read_text()
GRADLE = (ROOT / 'app/build.gradle.kts').read_text()

FINGERPRINT_KEYS = (
    'AETHER_TLS_GROUPS', 'AETHER_TLS_KEY_SHARES', 'AETHER_DISABLE_GREASE',
    'AETHER_DISABLE_EXTENSION_PERMUTATION', 'AETHER_DISABLE_SESSION_TICKET',
    'AETHER_TLS_ALPS', 'AETHER_TLS_CERT_COMPRESSION',
)


def race(files=None):
    src = (files or FILES)['prober']
    return src.split('async fn race_names(')[1].split('\nasync fn ')[0]


def trusted(files=None):
    src = (files or FILES)['prober']
    block = src.split('crate::masque_h2::enabled() && crate::masque::data_check_enabled()')[1]
    return block.split('match race_names')[0]


def enums(text):
    block = text.split('enum class TlsCurvePreset(')[1].split(';')[0]
    return re.findall(r'\(\s*"[^"]*"\s*,\s*"([^"]+)"', block)


class ParallelNamesAndControls(unittest.TestCase):
    def contract(self, files):
        prober, h2, sni, cli, opener, tls = (files[k] for k in
                                             ('prober', 'masque_h2', 'sni', 'cli', 'opener', 'tls'))
        names = race(files)

        # One gateway, then the names against it: the race runs on the ip and port
        # that were already found, so a name that fails costs a tunnel and not
        # another round of port scanning.
        self.assertIn('let groups: Vec<&[Guise]> = probe.guises.chunk_by(', names)
        self.assertIn('crate::masque_h2::prove_h2(&cfg, budget).await', names)
        self.assertIn('let budget = crate::masque_h2::prove_timeout(st.per_probe_timeout);', names)
        # 3.5.27: the pass stopped at the first batch that had an answer, which is
        # why names 17..38 were never tried. It now runs every batch and keeps the
        # highest name that answered.
        self.assertNotIn('if let Some(found) = results.into_iter().flatten().next() {', names)
        self.assertIn('testing all {} names', names)
        self.assertIn('if winner.is_none() {', names)
        # Highest priority, not the fastest: the batch is joined in the order the
        # names are owed, and the first passer is taken.
        self.assertNotIn('min_by', names)
        self.assertNotIn('sort_by', names)
        self.assertIn('base += chunk.len();', names)
        # Batched by the strategy's concurrency, never one at a time.
        self.assertIn('let batch = st.concurrency.max(1);', names)
        self.assertIn('for chunk in groups.chunks(batch) {', names)
        self.assertIn('let results = futures::future::join_all(runs).await;', names)

        # 3.5.27: the saved name no longer ends the round by itself. It leads the
        # list it is tested in, and every other name is still proven, because a
        # saved name that answers here and then goes silent on the live tunnel is
        # exactly the failure the field report describes.
        first = trusted(files)
        self.assertIn('if let Some(name) = crate::sni::trusted_cached() {', first)
        self.assertIn('all names still get tested', first)
        self.assertIn('match race_names(probe, pr.ip, pr.port, &st).await {', prober)
        self.assertIn('crate::masque_h2::prove_h2(&cfg, budget).await', prober)
        self.assertIn('return Ok(pr);', prober)
        # The old shortcut is gone: no early return on the saved name, and no
        # helper left behind for it.
        self.assertNotIn('name_index', prober)
        self.assertNotIn('proved again on {}:{} and stays', prober)

        # A keepalive is the proof, and the probe waits for it.
        self.assertIn('pub fn prove_timeout(per_probe: Duration) -> Duration {', h2)
        self.assertIn('per_probe + h2_keepalive_interval() + h2_keepalive_timeout()', h2)
        self.assertIn('pub async fn prove_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {', h2)
        self.assertIn('verify_h2_inner(cfg, timeout, true).await', h2)
        self.assertIn('verify_h2_inner(cfg, timeout, false).await', h2)
        inner = h2.split('async fn verify_h2_inner(')[1].split('\n}')[0]
        self.assertIn('if !prove {', inner)
        self.assertLess(inner.index('if !prove {'), inner.index('survive_a_keepalive('),
                        'the keepalive runs only when the caller asked for proof')
        survive = h2.split('async fn survive_a_keepalive(')[1].split('\n}')[0]
        self.assertIn('send_ping(h2::Ping::opaque())', survive)
        self.assertIn('tokio::time::sleep_until(tokio::time::Instant::from_std(Instant::now() + period)).await', survive)
        self.assertIn('"no traffic back after the answer"', survive)
        # The engine's own numbers, not a second set invented here.
        self.assertIn('fn h2_keepalive_interval() -> Duration {', h2)
        self.assertIn('fn h2_keepalive_timeout() -> Duration {', h2)
        self.assertEqual(h2.count('.unwrap_or(15)'), 1, 'one keepalive interval for the whole engine')
        self.assertEqual(h2.count('.unwrap_or(20)'), 1, 'one keepalive timeout for the whole engine')

        # Ready starts the keepalive clock. A `None` that only a ping can fill would
        # mean no ping ever — and the stall this proof exists for would never be seen.
        self.assertNotIn('let mut keepalive_due: Option<Instant> = None;', h2)
        # A tunnel already up when the loop starts is stamped at declaration...
        self.assertIn('let mut keepalive_due: Option<Instant> = if ready_fired {', h2)
        # ...and a tunnel that becomes ready inside the loop is stamped there.
        tail = h2.split('let keepalive_period')[1]
        stamped = 0
        at = 0
        while True:
            at = tail.find('ready_fired = true;', at)
            if at < 0:
                break
            self.assertIn('keepalive_due = Some(Instant::now() + keepalive_period);',
                          tail[at:at + 400],
                          'becoming ready inside the loop starts the keepalive clock')
            stamped += 1
            at += 1
        self.assertEqual(stamped, 1, 'one in-loop way to become ready')

        gateway = prober.split('match race_names(probe, pr.ip, pr.port, &st).await {')[1]
        gateway = gateway.split('None => log::warn!')[0]
        self.assertIn('crate::sni::proven_choice(&proved);', gateway)
        self.assertLess(gateway.index('pr.guise = guise;'),
                        gateway.index('crate::sni::proven_choice(&proved);'))

        # The name is bound to the handshake it proved on: the same name under a
        # different fingerprint, family or opener is a name to test again.
        self.assertIn('const SHAPED_BY: &[&str] = &[', sni)
        shaped = sni.split('const SHAPED_BY: &[&str] = &[')[1].split('];')[0]
        for key in FINGERPRINT_KEYS + ('AETHER_IP', 'AETHER_OPENER'):
            self.assertIn('"%s",' % key, shaped, key)
        self.assertIn('fn shape() -> String {', sni)
        self.assertIn('pub(crate) fn trusted_cached() -> Option<String> {', sni)
        self.assertIn('fn read_saved(path: &Path) -> Option<Saved> {', sni)
        self.assertIn('lines.next().unwrap_or_default().trim().to_owned(),', sni)
        save = sni.split('fn save_proven()')[1].split('pub(crate) fn forget')[0]
        self.assertIn('active.shape == now', save)
        self.assertIn('persist(&path, &name, &now)', save)
        persist = sni.split('fn persist(')[1].split('\n}')[0]
        self.assertIn('format!("{name}\\n{shape}\\n")', persist)

        # Every fingerprint key the app writes is read by the engine, under the
        # same name, so no mode is decoration.
        for key in FINGERPRINT_KEYS:
            self.assertIn(key, files['cli'] + tls, key)
        self.assertIn('groups: listed("AETHER_TLS_GROUPS").unwrap_or_else(|| CHROME_GROUPS.to_string()),', tls)
        self.assertIn('grease: !on("AETHER_DISABLE_GREASE"),', tls)
        self.assertIn('permute_extensions: !on("AETHER_DISABLE_EXTENSION_PERMUTATION"),', tls)
        self.assertIn('session_ticket: !on("AETHER_DISABLE_SESSION_TICKET"),', tls)

        # The opener is the engine's, on the path that has one.
        self.assertIn('AETHER_OPENER', cli)
        self.assertIn('--opener takes auto, stun, quic-v2 or off', opener)
        self.assertIn('vec![Opener::NONE]', prober)
        self.assertIn('crate::opener::candidates()?', prober)

    def test_contract(self):
        self.contract(FILES)

    def test_the_six_modes_are_the_labels_the_engine_takes(self):
        found = re.search(r'val MODES = listOf\((.*?)\)\n', PRINT)
        self.assertIsNotNone(found, 'the modes are one list')
        modes = found.group(1)
        self.assertEqual([m.strip() for m in modes.split(',')],
                         ['DEFAULT', 'CHROME', 'FIREFOX', 'SAFARI', 'ANDROID', 'RANDOM',
                          'SEMI_PYTHON', 'GO'])
        self.assertEqual(PRINT.count('val MODES'), 1, 'one list of modes, not a second copy')
        for side in (MAIN, TILE):
            self.assertEqual(enums(side),
                             ['default', 'chrome', 'firefox', 'safari', 'android', 'random',
                              'semi-python', 'go', 'compatibility'], side[:40])

    def test_default_writes_nothing_and_random_draws_once_per_connect(self):
        apply = PRINT.split('fun apply(')[1].split('\n    }')[0]
        self.assertIn('DEFAULT -> Unit', apply)
        # 3.5.26: Chrome is a shape of its own, not a second name for the default:
        # the engine's default sends neither ALPS nor certificate compression.
        self.assertIn('CHROME -> {', apply)
        self.assertIn('out[ALPS] = "new"', apply)
        self.assertIn('out[CERT_COMPRESSION] = "brotli"', apply)
        self.assertIn('val pick = drawn ?: RANDOM_CHOICES.random().also { drawn = it }', apply)
        self.assertIn('val RANDOM_CHOICES = listOf(CHROME, FIREFOX, SAFARI, ANDROID)', PRINT)
        self.assertIn('drawn = null', PRINT, 'a new round drops the draw')
        self.assertIn('TlsFingerprint.beginRound()', SERVICE)
        self.assertEqual(SERVICE.count('TlsFingerprint.beginRound()'), 1,
                         'one round per connect, not per engine')

    def test_three_controls_are_the_dns_dropdown_pattern(self):
        # 3.5.26, the field report: these three rows had the caption above the box
        # and the chevron in a cell of its own OUTSIDE it, while the DNS section's
        # dropdowns keep the chevron inside the outline. They are now built by the
        # section's own two pieces, and the picker is the dropdown itself — no
        # separate OK sheet, so nothing is written before the user picks.
        self.assertIn('fun warpChoice(', MAIN)
        helper = MAIN.split('fun warpChoice(')[1].split('var fingerprintStored')[0]
        self.assertIn('masterDnsDropdown(labels, selected) { pos ->', helper)
        self.assertIn('label(title, 12f, warpCaptionColor, TypefaceStyle.REGULAR)', helper)
        self.assertIn('topMargin = dp(4)', helper)
        # The section's own lifted muted colour and its caption size.
        self.assertIn('val warpCaptionColor = Sculpt.lighten(MUTED, 0.22f)', MAIN)
        # The one control that puts the chevron inside the box, used unchanged.
        dropdown = MAIN.split('private fun masterDnsDropdown(')[1].split('\n    }')[0]
        self.assertIn('END_ICON_DROPDOWN_MENU', dropdown)
        self.assertIn('setEndIconTintList', dropdown)
        self.assertIn('BOX_BACKGROUND_OUTLINE', dropdown)
        # 3.5.55: the IP version row left this box, so two controls remain.
        for caption, writer in (
            ('TLS fingerprint', 'putString(TlsFingerprint.PREF, picked)'),
            ('Opener (h3)', 'putString(CoreConfig.WARP_OPENER_PREF, picked)'),
        ):
            self.assertIn('warpChoice(\n                "%s",' % caption, MAIN, caption)
            self.assertIn(writer, MAIN, caption)
        # The old pair is gone from both rows: no cell-outside chevron and no
        # OK sheet behind them.
        self.assertNotIn('dropdownRow("TLS fingerprint"', MAIN)
        self.assertNotIn('dropdownRow("Opener (h3)"', MAIN)
        self.assertEqual(MAIN.count('settingsField(value = ipLabel('), 0)
        self.assertEqual(MAIN.count('settingsField(value = openerLabel('), 0)
        # 3.5.55: the family row is gone from the Sni box for good.
        self.assertNotIn('warpChoice(\n                "IP version",', MAIN)
        self.assertNotIn('val ipValues = listOf("v4", "v6", "both")', MAIN)

    def test_the_three_controls_reach_the_engine(self):
        self.assertIn('TlsFingerprint.apply(', CONFIG)
        self.assertIn(') + TlsFingerprint.KEYS', CONFIG)
        self.assertIn('WarpParams.ip(ipScanFor(context, isMasqueForEnv), foreignExit)', CONFIG)
        self.assertIn('out["AETHER_OPENER"] = opener', CONFIG)
        for pref in ('WARP_IP_VERSION_PREF = "warp_ip_version"',
                     'WARP_OPENER_PREF = "warp_opener"'):
            self.assertIn(pref, CONFIG)

    def test_ip_version_keeps_the_old_behaviour_when_unset(self):
        # 3.5.55: the removed row's key is never read as a choice. ipScanFor keeps
        # the v4 pin for the masque carriers and the app-wide scan target for the
        # rest; the engine races both families whatever it says.
        fn = CONFIG.split('fun ipScanFor(')[1].split('\n    }')[0]
        self.assertNotIn('warpIpVersion', fn)
        self.assertNotIn('WARP_IP_VERSION_PREF', fn)
        self.assertIn('if (isMasqueForEnv) {', fn)
        self.assertIn('"v4"', fn)
        # Only the three values a removed row could write are recognised, and
        # only to be reported as ignored.
        self.assertIn('return if (raw == "v4" || raw == "v6" || raw == "both") raw else ""', CONFIG)
        self.assertIn('fun ignoredIpVersion(context: Context): String', CONFIG)
        self.assertIn('stored IP version', CONFIG)
        self.assertIn('val openerValues = listOf("auto", "stun", "quic-v2", "off")', MAIN)
        # And the opener is whitelisted on the way out, for the same reason.
        self.assertIn(
            'if (opener == "auto" || opener == "stun" || opener == "quic-v2" || opener == "off") {',
            CONFIG)

    def test_the_kotlin_pins_are_the_shipped_list(self):
        """The unit test in the module keeps its own copy of the list. It drifted
        once — the name was added here and the pinned size stayed behind — so the
        pins are checked against the list itself, not against a number."""
        block = CONFIG.split('val MASQUE_SNI_PRESETS: List<String> = listOf(')[1].split('\n    )')[0]
        names = re.findall(r'"([^"]+)"', re.sub(r'//[^\n]*', '', block))
        self.assertEqual(len(names), len(set(names)), 'no name twice')
        pins = (ROOT / 'app/src/test/java/com/msnguard/vpn/MasqueSniTest.kt').read_text()
        self.assertIn('assertEquals(%d, CoreConfig.MASQUE_SNI_PRESETS.size)' % len(names), pins)
        self.assertIn('assertEquals(%d, CoreConfig.MASQUE_SNI_PRESETS.toSet().size)' % len(names), pins)
        self.assertIn('assertEquals("%s", CoreConfig.MASQUE_SNI_PRESETS.first())' % names[0], pins)
        self.assertIn('assertEquals("%s", CoreConfig.MASQUE_SNI_PRESETS.last())' % names[-1], pins)
        for name, index in re.findall(
                r'assertEquals\("([^"]+)", CoreConfig\.MASQUE_SNI_PRESETS\[(\d+)\]\)', pins):
            self.assertEqual(names[int(index)], name,
                             'pin %s at %s, the list has %s' % (name, index, names[int(index)]))

    def test_version(self):
        self.assertIn('versionCode = 672', GRADLE)
        self.assertIn('versionName = "3.5.70"', GRADLE)

    def test_mutations(self):
        for key, before, after in [
            ('prober', 'let results = futures::future::join_all(runs).await;',
             'let results = futures::future::join_all(runs.iter()).await;'),
            ('prober', 'if winner.is_none() {',
             'if let Some(found) = results.into_iter().flatten().min_by_key(|f| f.1) {'),
            ('prober', 'let batch = st.concurrency.max(1);', 'let batch = 1;'),
            ('prober', 'if let Some(name) = crate::sni::trusted_cached() {',
             'if let Some(name) = crate::sni::candidates().ok().and_then(|n| n.into_iter().next()) {'),
            ('masque_h2', 'verify_h2_inner(cfg, timeout, true).await',
             'verify_h2_inner(cfg, timeout, false).await'),
            ('masque_h2', 'tokio::time::sleep_until(tokio::time::Instant::from_std(Instant::now() + period)).await', ''),
            ('masque_h2', 'per_probe + h2_keepalive_interval() + h2_keepalive_timeout()', 'per_probe'),
            ('sni', 'active.shape == now', 'true'),
            ('sni', '"AETHER_TLS_GROUPS",\n', ''),
            ('sni', 'format!("{name}\\n{shape}\\n")', 'format!("{name}")'),
            ('tls', 'session_ticket: !on("AETHER_DISABLE_SESSION_TICKET"),', 'session_ticket: true,'),
            ('opener', '--opener takes auto, stun, quic-v2 or off', '--opener takes anything'),
        ]:
            with self.subTest(mutation=before[:48]):
                self.assertIn(before, FILES[key])
                with self.assertRaises(AssertionError):
                    self.contract({**FILES, key: FILES[key].replace(before, after)})


if __name__ == '__main__':
    unittest.main()
