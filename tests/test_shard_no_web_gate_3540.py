"""3.5.40 (SHARD): the web gate is gone and a failed start is the user's to retry.

This file replaces the 3.5.39 contract that pinned ShardWebProbe. The 3.5.40
instruction removed the web gate and the github.com rule, restored the
reference delay test (gstatic generate_204 through the probe), and made a
failed start terminal: the screen goes back to failed/disconnected with the
error and nothing retries behind the user's back.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / 'app/src/main/java/com/msnguard/vpn'


class ShardNoWebGate(unittest.TestCase):
    def test_connect_uses_only_the_same_fresh_response(self):
        s = (SRC / 'ShardManager.kt').read_text()
        region = s[s.index('private fun startLocked'):s.index('// 2) Real delay')]
        self.assertIn('val pool = refresh.nodes', region)
        self.assertIn('val counts = refresh.counts', region)
        self.assertNotIn('ShardSubscription.nodes(context)', region)
        self.assertIn('subscription update failed:', region)
        self.assertIn('healthyQueue = emptyList()', region)
        self.assertIn('lastFailureTerminal = true', region)

    def test_listener_alone_selects_a_node_and_no_web_gate_runs(self):
        s = (SRC / 'ShardManager.kt').read_text()
        region = s[s.index('private fun connectFromQueue'):s.index('private fun connectOne')]
        self.assertNotIn('ShardWebProbe', region)
        self.assertIn('next healthy config', region)
        self.assertIn('killProcess()', region)
        # Exhausting the queue is terminal, not a silent re-run.
        self.assertIn('lastFailureTerminal = true', region)

    def test_traffic_beats_probes_again(self):
        s = (SRC / 'MsnGuardVpnService.kt').read_text()
        region = s[s.index('val tx = ShardSocksFront.sessionTx'):s.index('// NATIVE CORE TUNNEL')]
        branch = region[region.index('if (downstreamMoved)'):region.index('// Idle session with')]
        self.assertIn('shardStrikes = 0', branch)
        self.assertIn('return null', branch)
        self.assertIn('ShardManager.isHealthy()', region)

    def test_health_check_is_the_reference_request_not_a_website(self):
        s = (SRC / 'ShardManager.kt').read_text()
        health = s.split('fun isHealthy(): Boolean', 1)[1]
        self.assertIn('ShardProbe.checkDetailed(listenPort, PROBE_TIMEOUT_MS)', health)
        self.assertNotIn('ShardWebProbe', health)
        self.assertNotIn('website', health)

    def test_github_rule_is_gone_but_dns_over_tcp_rule_stays(self):
        s = (SRC / 'ShardConfigs.kt').read_text()
        self.assertNotIn('full:github.com', s)
        self.assertIn('put("port", 53)', s)
        self.assertFalse((SRC / 'ShardWebProbe.kt').exists())


class ShardNoAutoRetry(unittest.TestCase):
    def test_terminal_flag_exists_on_the_manager(self):
        s = (SRC / 'ShardManager.kt').read_text()
        self.assertIn('var lastFailureTerminal: Boolean = false', s)
        self.assertIn('no automatic retry', s)

    def test_service_honours_the_terminal_flag(self):
        s = (SRC / 'MsnGuardVpnService.kt').read_text()
        self.assertIn('allowAutoReconnect: Boolean = true', s)
        self.assertIn('val mayRetry = allowAutoReconnect && willAutoReconnect()', s)
        self.assertIn('failAndStop(e.message ?: "SHARD start failed", allowAutoReconnect = !terminal)', s)
        self.assertIn('failAndStop(detail, allowAutoReconnect = false)', s)

    def test_failed_start_reports_failed_when_no_retry_is_due(self):
        s = (SRC / 'MsnGuardVpnService.kt').read_text()
        fail = s.split('val sealing = armed || keepSeal', 1)[1].split('connected.set(false)', 1)[0]
        self.assertIn('if (!(sealing && mayRetry))', fail)
        self.assertIn('sendStatus(STATUS_FAILED, detail)', fail)


if __name__ == '__main__':
    unittest.main()
