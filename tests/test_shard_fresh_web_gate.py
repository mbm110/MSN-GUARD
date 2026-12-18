from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'app/src/main/java/com/msnguard/vpn'

class ShardFreshWebGate(unittest.TestCase):
    def test_connect_uses_only_the_same_fresh_response(self):
        s = (SRC / 'ShardManager.kt').read_text()
        region = s[s.index('private fun startLocked'):s.index('// 2) Real delay')]
        self.assertIn('val pool = refresh.nodes', region)
        self.assertIn('val counts = refresh.counts', region)
        self.assertNotIn('ShardSubscription.nodes(context)', region)
        self.assertIn('subscription update failed:', region)
        self.assertIn('healthyQueue = emptyList()', region)

    def test_listener_alone_cannot_select_a_half_working_node(self):
        s = (SRC / 'ShardManager.kt').read_text()
        region = s[s.index('private fun connectFromQueue'):s.index('private fun connectOne')]
        self.assertIn('ShardWebProbe.check', region)
        self.assertIn('next healthy config', region)
        self.assertIn('killProcess()', region)

    def test_telegram_rx_does_not_hide_a_failed_web_path(self):
        s = (SRC / 'MsnGuardVpnService.kt').read_text()
        region = s[s.index('val tx = ShardSocksFront.sessionTx'):s.index('// NATIVE CORE TUNNEL')]
        branch = region[region.index('if (downstreamMoved)'):region.index('// Idle session with')]
        self.assertNotIn('return null', branch)
        self.assertIn('ShardManager.isHealthy()', region)

    def test_health_checks_browser_dns_and_https(self):
        s = (SRC / 'ShardManager.kt').read_text()
        self.assertIn('ShardWebProbe.check(listenPort', s)

if __name__ == '__main__':
    unittest.main()
