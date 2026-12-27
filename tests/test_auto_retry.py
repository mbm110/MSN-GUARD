from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[1] / 'core/aether/src'

class AutoRetry(unittest.TestCase):
    def test_session(self):
        s = (SRC / 'sni.rs').read_text()
        c = s.split('pub fn candidates()')[1].split('pub fn current')[0]
        self.assertIn('if let Some(path) = profile.as_ref()', c)
        self.assertLess(c.index('order(&setting'), c.index('.prioritize(path, &mut names)'))
        start = (SRC / 'lib.rs').read_text().split('pub async fn run_with')[1].split('cli::parse_args')[0]
        self.assertIn('sni::reset_retries();', start)

    def test_failure(self):
        m = (SRC / 'modes/masque.rs').read_text().split('let ended = match &shape.gool_inner')[1].split('match ended {')[0]
        # A name that never answered a keepalive is not the gateway's fault: the
        # failure is deferred so the next connect starts on the next accepted
        # name, and no gateway is blamed for it. 3.5.54: the scan loop (and its
        # per-gateway strikes) is gone — every MASQUE shape races.
        self.assertIn('if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {', m)
        self.assertIn('crate::sni::defer_failed();', m)
        self.assertNotIn('strikes.excuse();', m)
