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
        m = (SRC / 'modes/masque.rs').read_text().split('let ended = match &gool_inner')[1].split('match ended {')[0]
        self.assertIn('if crate::sni::take_stalled() {\n            // The name never answered a keepalive', m)
        self.assertIn('strikes.excuse();', m)
        self.assertIn('if ended.is_err() && !matches!(ended, Err(AetherError::ExitLocation(_))) {\n            crate::sni::defer_failed();', m)
