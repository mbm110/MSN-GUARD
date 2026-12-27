"""A MASQUE name is only saved once a keepalive has answered with traffic back.

The device log for 3.5.23 shows the failure this guards: the first two names of
the automatic order passed connect-ip and the data-plane probe, were written to
the profile at "ready", and then died on an unanswered keepalive twenty seconds
later with `up=20301 down=0`. Manual selection on the same gateway worked, so the
gateway was healthy and the name was not.
"""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'core/aether/src'

FILES = {key: (SRC / (key + '.rs')).read_text() for key in
         ('sni', 'sni_order', 'sni_proof', 'masque_h2', 'quic', 'modes/masque')}
CONFIG = (ROOT / 'app/src/main/java/com/msnguard/vpn/CoreConfig.kt').read_text()


def presets():
    block = CONFIG.split('val MASQUE_SNI_PRESETS: List<String> = listOf(')[1].split(')')[0]
    return re.findall(r'"([^"]+)"', block)


def pool():
    block = FILES['sni'].split('pub const POOL: &[&str] = &[')[1].split('];')[0]
    names = re.findall(r'"([^"]+)"', block)
    default = re.search(r'pub const DEFAULT_MASQUE_SNI: &str = "([^"]+)"',
                        (SRC / 'consts.rs').read_text())
    assert default, 'the engine names its default MASQUE SNI'
    return [default.group(1)] + names


def known_good():
    block = FILES['sni_order'].split('pub(crate) const KNOWN_GOOD: &[&str] = &[')[1].split('];')[0]
    return re.findall(r'"([^"]+)"', block)


def scan_order(names, official, known):
    """The module's `scan_order`, mirrored so the list is proven locally too."""
    out = []
    for lead in list(official) + list(known):
        for name in names:
            if name.lower() != lead.lower() or name in out:
                continue
            out.append(name)
    for name in names:
        if name not in out:
            out.append(name)
    return out


class AutoProof(unittest.TestCase):
    def contract(self, files):
        sni, order_mod, proof, h2, h3, masque = (files[k] for k in
                                                  ('sni', 'sni_order', 'sni_proof',
                                                   'masque_h2', 'quic', 'modes/masque'))
        # The order: the engine's own pool, then the two names with a record.
        self.assertIn('pub(crate) fn scan_order(names: &[String], official: &[&str]) -> Vec<String>', order_mod)
        self.assertIn('official.iter().copied().chain(KNOWN_GOOD.iter().copied())', order_mod)
        self.assertEqual(order_mod.count('for name in names {'), 2, 'both passes walk every name')
        self.assertEqual(known_good(), ['grok.com', 'chatgpt.com', 'www.chess.com'])
        self.assertIn('Setting::Names(names) if names.len() > 1 => '
                      'crate::sni_order::scan_order(names, POOL),', sni)

        # Ready is not proof: the profile is written only from save_proven, and
        # only after traffic came back and a keepalive was answered.
        in_use = sni.split('pub(crate) fn in_use')[1].split('/// Bytes came back')[0]
        self.assertNotIn('persist(', in_use)
        self.assertNotIn('fs::write', in_use)
        self.assertIn('proof.begin()', in_use)
        answered = sni.split('pub(crate) fn keepalive_answered')[1].split('/// The keepalive went')[0]
        self.assertIn('proof.answered()', answered)
        self.assertIn('save_proven();', answered)
        save = sni.split('fn save_proven()')[1].split('pub(crate) fn forget')[0]
        self.assertIn('persist(&path, &name, &now)', save)
        lost = sni.split('pub(crate) fn keepalive_lost')[1].split('/// Whether the tunnel')[0]
        for token in ('proof.stalled()', 'STALLED.store(true', '.defer(&path, active.name.clone())'):
            self.assertIn(token, lost)
        self.assertIn('pub(crate) fn take_stalled() -> bool', sni)

        # Both facts are required, in either order.
        self.assertIn('self.in_use && self.returned && self.answered', proof)

        # Nothing adopts a name as proven at handshake time.
        self.assertNotIn('sni::validated', ''.join(files.values()))
        for part in ('async fn quick_verify_masque_peer', 'async fn establish_masque('):
            block = masque.split(part)[1].split('async fn establish_name')[0]
            self.assertIn('crate::sni::in_use(&name)', block)
            self.assertNotIn('persist(', block)

        # The carrier reports the three facts.
        # 3.5.26 renamed the line so the log dates the answer instead of hiding it
        # at debug level; the record call still sits right behind it.
        self.assertIn('crate::sni::keepalive_answered();', h2.split('[h2] keepalive PONG from')[1])
        # 3.5.26: the stall branch is now the one that had NO payload either — a
        # missing ACK on a carrying tunnel is logged and does not close it.
        self.assertIn('crate::sni::keepalive_lost();',
                      h2.split('no PONG, no payload; {} since it was queued; the edge is silent, closing')[1])
        self.assertIn('crate::sni::returned();', h2.split('let got_data = drain_capsules')[1])
        self.assertIn('crate::sni::returned();', h3.split('if got_data && ready_fired')[1])

        # A name that stalls is the name's fault, not the gateway's. 3.5.54: every
        # MASQUE shape races, so the scan loop (and its per-gateway strikes) is
        # gone; the race defers the name that just failed on the way out of the
        # tunnel, so the next connect starts on the next accepted name and no
        # gateway is blamed for it.
        tail = masque.split('let ended = match &shape.gool_inner')[1].split('match ended {')[0]
        self.assertIn('if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {', tail)
        self.assertIn('crate::sni::defer_failed();', tail)
        self.assertNotIn('strikes.excuse();', masque.split('mod tests')[0])
        self.assertIn('pub(crate) fn take_stalled() -> bool', sni)

    def test_contract(self):
        self.contract(FILES)

    def test_the_thirty_eight_keep_every_name_and_lead_with_the_pool(self):
        names = presets()
        official = pool()
        good = known_good()
        self.assertEqual(len(names), 38, names)
        self.assertEqual(len(official), 8, official)
        self.assertEqual(good, ['grok.com', 'chatgpt.com', 'www.chess.com'])
        ordered = scan_order(names, official, good)
        self.assertEqual(len(ordered), len(names))
        self.assertEqual(sorted(ordered), sorted(names))
        self.assertEqual(ordered[:8], official)
        self.assertEqual(ordered[8:8 + len(good)], good)
        rest = [name for name in names if name not in official and name not in good]
        self.assertEqual(ordered[8 + len(good):], rest)
        self.assertEqual(len(set(ordered)), len(ordered))

    def test_a_name_already_ahead_is_not_repeated(self):
        names = ['grok.com', 'site.test', 'grok.com']
        self.assertEqual(scan_order(names, ['grok.com'], ['grok.com']), ['grok.com', 'site.test'])

    def test_mutations(self):
        for key, before, after in [
            ('sni_order', 'official.iter().copied().chain(KNOWN_GOOD.iter().copied())', 'official.iter().copied()'),
            ('sni_order', 'for name in names {', 'for name in names.iter().take(2) {'),
            ('sni', 'crate::sni_order::scan_order(names, POOL)', 'names.clone()'),
            ('sni', 'if with_proof(|proof| proof.answered()) {', 'if true {'),
            ('sni', 'if !with_proof(|proof| proof.stalled()) {', 'if false {'),
            ('sni_proof', 'self.in_use && self.returned && self.answered', 'self.in_use'),
            ('masque_h2', 'crate::sni::keepalive_lost();', ''),
            ('masque_h2', 'crate::sni::keepalive_answered();', ''),
            ('modes/masque', 'crate::sni::defer_failed();', '// the failed name is not deferred'),
            ('modes/masque', 'if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {', 'if false {'),
        ]:
            with self.subTest(mutation=before):
                self.assertIn(before, FILES[key])
                with self.assertRaises(AssertionError):
                    self.contract({**FILES, key: FILES[key].replace(before, after)})


if __name__ == '__main__':
    unittest.main()
