"""Static route contracts; mutations run on in-memory copies, not the shared tree."""
from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[1] / 'core/aether/src'
FILES = {key: (SRC / (key + '.rs')).read_text() for key in
         ('sni', 'prober', 'modes/masque', 'modes/mim', 'modes/gool', 'api')}


class Routes(unittest.TestCase):
    def contract(self, files):
        s, p, m = (files[k] for k in ('sni', 'prober', 'modes/masque'))
        for token in ('AETHER_SNI_CACHE', 'path.is_absolute()', 'names.len() > 1',
                      'fs::read_to_string', 'position(|known| known == name)',
                      'names.insert(0, name)', 'create_new(true)', 'fs::rename(&tmp, path)'):
            self.assertTrue(token in s, token)
        hunt = p.split('pub async fn hunt_best_gateway_avoiding')[1].split('async fn select_best')[0]
        for token in ('names.into_iter().flat_map', 'a.sni == b.sni', 'round.guises =',
                      'candidates.iter().copied()', 'select_best(stream, &st, *group, name, next).await',
                      'pr.guise += base', 'return Ok(pr)', 'SNI {name} scan failed',
                      'crate::sni::in_use(&self.sni)'):
            self.assertTrue(token in p, token)
        self.assertEqual(hunt.count('build_candidates('), 1)
        self.assertEqual(hunt.count('buffer_unordered'), 1)
        self.assertNotIn('tokio::spawn', hunt)
        self.assertIn('probe.guises[best.guise].adopt()', files['api'])
        quick = m.split('async fn quick_verify_masque_peer')[1].split('fn pinned_peer')[0]
        tunnel = m.split('async fn establish_masque(')[1].split('Ok(MasqueHop {')[0]
        for part, attempt in ((quick, 'verify_name('), (tunnel, 'establish_name(')):
            self.assertIn('crate::sni::candidates()', part)
            self.assertIn('for name in names', part)
            self.assertIn(attempt, part)
            self.assertIn('crate::sni::in_use(&name)', part)
            self.assertIn('SNI {name}', part)
            self.assertNotIn('buffer_unordered', part)
        self.assertIn('if over.is_none()', quick)
        self.assertIn('if verified {', quick)
        self.assertIn('Ok(ready) =>', tunnel)
        self.assertIn('timeout(startup_timeout, ready_rx).await', tunnel)
        # 3.5.54: no MASQUE tunnel dials itself any more — every hop is the race's
        # winner (the gool hop arrives already up, mim races both hops, the
        # library tunnel races its one endpoint), and the race rotates the
        # accepted names itself.
        self.assertNotIn('establish_masque(', files['modes/gool'])
        self.assertIn('outer: MasqueHop,', files['modes/gool'])
        self.assertNotIn('establish_masque(', files['modes/mim'])
        self.assertIn('match race_direct(&primary, &outer_shape, &avoid_inner).await {', files['modes/mim'])
        self.assertIn('match race_through(', files['modes/mim'])
        self.assertNotIn('let mut hop = establish_masque(', m)
        self.assertIn('let name = names[next_name % names.len()].clone();', m)
        # The live session no longer pre-verifies a gateway before dialling it:
        # the race dials and the first ready candidate wins. The only remaining
        # caller is the unit test below (and api.rs's explicit verify job).
        body = m.split('#[cfg(test)]')[0]
        self.assertEqual(body.count('quick_verify_masque_peer(&'), 0)
        self.assertEqual(body.count('quick_verify_masque_peer(identity'), 0)
        self.assertEqual(m.count('quick_verify_masque_peer(&identity,'), 1)

    def test_routes(self):
        self.contract(FILES)

    def test_mutations(self):
        for key, before, after in [
            ('sni', 'names.len() > 1', 'true'),
            ('sni', 'known == name', 'known != name'),
            ('sni', 'fs::rename(&tmp, path)', 'fs::copy(&tmp, path)'),
            ('prober', 'a.sni == b.sni', 'true'),
            ('prober', 'pr.guise += base', 'pr.guise += 0'),
            ('prober', 'return Ok(pr)', 'continue'),
            ('modes/masque', 'if verified {', 'if !verified {'),
            ('modes/masque', 'if over.is_none()', 'if true'),
            ('modes/masque', 'Ok(ready) =>', 'Err(ready) =>'),
            ('modes/mim', 'match race_through(', 'match Ok::<RaceWin, RaceEnd>(unreachable!()) {'),
            ('modes/gool', 'outer: MasqueHop,', 'outer: Option<MasqueHop>,'),
            ('api', 'probe.guises[best.guise].adopt()', 'probe.guises[0].adopt()'),
        ]:
            with self.subTest(mutation=before):
                self.assertTrue(before in FILES[key], before)
                with self.assertRaises(AssertionError):
                    self.contract({**FILES, key: FILES[key].replace(before, after)})


if __name__ == '__main__':
    unittest.main()
