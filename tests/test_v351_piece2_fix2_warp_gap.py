"""3.5.51 piece two, fix 2 — the WARP fast-path audit gap.

The fast race's winner used to build a SECOND config of its own
(ShardConfigs.tunnelConfig at WarpIdentityFetcher.kt:620) and launch that,
so the config the core checked once was not the config that ran. The fast
path must run the SAME checked text the batch built, and a refusal must be
explicit (the winner is not launched, the reason is logged).

The batch itself only ever hands the core the node's own helper-bearing
tunnel config (tunnelCheck); the batch's multi-node text is not the text a
connect launches, so this test does NOT claim that for the batch.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "app", "src", "main", "java", "com", "msnguard", "vpn")


def read(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as fh:
        return fh.read()


def body_of(text, start_marker, end_marker):
    start = text.index(start_marker)
    end = text.index(end_marker, start + len(start_marker))
    return text[start:end]


class WarpFastPathRunsTheCheckedConfig(unittest.TestCase):
    def setUp(self):
        self.fetcher = read("WarpIdentityFetcher.kt")
        self.fast = body_of(
            self.fetcher,
            "private fun tryFastShard(",
            "\n    private fun finishShardProvision",
        )

    def test_the_fast_winner_never_builds_a_config_of_its_own(self):
        self.assertNotIn(
            "ShardConfigs.tunnelConfig(",
            self.fast,
            "the fast winner must not build a second config — the checked text runs",
        )

    def test_the_fast_winner_launches_the_checked_text(self):
        # the winner's launch text is the one checkAndBuild returned for it
        self.assertIn("val checked = ShardManager.checkAndBuild(", self.fast)
        self.assertIn("ShardConfigs.writeConfig(context, \"tunnel.json\", checked.text)", self.fast)

    def test_a_refusal_is_explicit_and_never_launches(self):
        # 3.5.60 item 4: the one build answers with its own value; the fast path says so
        # and must not fall through to a launch on a refused config
        self.assertIn("ShardManager.checkAndBuild(", self.fast)
        self.assertIn("checked.problem", self.fast)
        self.assertIn("Warp Identity: fast", self.fast)

    def test_the_checked_text_is_the_only_config_read_by_the_launch(self):
        # no ProcessBuilder in the fast path may point at a config file that
        # was not written from batch.config
        writes = re.findall(r"writeConfig\(context,\s*\"([^\"]+)\"", self.fast)
        self.assertEqual(
            ["warp-fast-probe.json", "tunnel.json"],
            writes,
            "the fast path writes exactly the probe batch and the checked tunnel text",
        )


class BatchTextIsNotTheConnectClaim(unittest.TestCase):
    """The batch hands the core the node's own helper-bearing tunnel config
    (tunnelCheck), never the multi-node batch text; the report says so."""

    def test_probe_batch_judges_each_node_through_tunnel_check(self):
        configs = read("ShardConfigs.kt")
        batch = body_of(configs, "fun probeBatch(", "\n    private fun appendEchOutbound(")
        self.assertIn("tunnelCheck.invoke(node, basePort + index)", batch)


if __name__ == "__main__":
    unittest.main()
