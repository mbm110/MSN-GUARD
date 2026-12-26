"""3.5.57 — the four WARP-cancel items, pinned at their call sites.

Each item is one defect in the cancel path of the WARP/Shard race, taken from
the same audit as the reference (PattNG):

  1. a cancelled WARP loop's tail stops only its own generation
     (WarpExitManager.stopIfOwned on the epoch), never a fresh start;
  2. the nodes a cancelled fast batch left out still name their reason in the
     log, before the cancel return;
  3. the method-switch cancel reaches the pinned path and the node rotation too
     (ShardManager.cancelTest), and a cancelled wait names itself;
  4. the winner's handoff is a real call (ShardManager.adoptWinner), the old
     listener holding SOCKS_PORT is ended and the port checked by binding it
     first (prepareWinnerPort), and no process kill is swallowed.

This file pins the CALL SITES, not just the definitions: deleting a real call
(main path or guard) must turn this test red.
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


class WarpCancelOwnership(unittest.TestCase):
    def setUp(self):
        self.warp = read("WarpExitManager.kt")
        self.start = body_of(self.warp, "fun start(", "private fun parseExitNode(")
        self.attach = body_of(self.warp, "fun attachToWarp(", "private fun binary(")

    def test_stop_if_owned_claims_the_epoch_atomically(self):
        fn = body_of(self.warp, "fun stopIfOwned(epoch: Int)", "fun probeTcpThroughExit(")
        self.assertIn("startEpoch.compareAndSet(epoch, epoch + 1)", fn)
        self.assertIn("stopAndWait(advanceEpoch = false)", fn)
        self.assertIn("return false", fn)

    def test_start_ends_every_cancel_exit_through_the_ownership_check(self):
        self.assertNotIn("stopAndWait()", self.start)
        self.assertNotIn("\n            stop()", self.start)
        self.assertEqual(6, self.start.count("stopIfOwned(epoch)"),
                         "start() must end each cancelled exit through stopIfOwned(epoch)")
        self.assertEqual(self.start.count("lastError = \"connect cancelled\""),
                         self.start.count("stopIfOwned(epoch)"),
                         "every cancel exit in start() must be paired with the teardown")

    def test_attach_ends_its_cancelled_preflight_through_the_ownership_check(self):
        self.assertNotIn("stopAndWait()", self.attach)
        self.assertEqual(2, self.attach.count("stopIfOwned(epoch)"),
                         "attachToWarp() must end both preflight failures through stopIfOwned(epoch)")

    def test_a_plain_stop_still_advances_the_epoch(self):
        stop = body_of(self.warp, "fun stop()", "fun stopIfOwned(")
        self.assertIn("stopAndWait()", stop)


class FastBatchDroppedNodes(unittest.TestCase):
    def setUp(self):
        self.fast = body_of(read("WarpIdentityFetcher.kt"),
                            "private fun tryFastShard(", "private fun finishShardProvision(")

    def test_dropped_nodes_are_logged_before_the_cancel_return(self):
        batch_call = self.fast.find("ShardConfigs.probeBatch(")
        self.assertGreater(batch_call, 0, "the batch call must exist")
        drop = self.fast.find("WarpFastBatch.dropLine(", batch_call)
        self.assertGreater(drop, batch_call, "the nodes a batch leaves out must be logged")
        cancel = self.fast.find("if (cancelled(token)) return null", batch_call)
        self.assertGreater(cancel, batch_call, "the cancel return must exist")
        self.assertLess(drop, cancel,
                        "the nodes left out by a cancelled batch must be logged before the cancel return")

    def test_the_drop_reason_falls_back_to_not_built(self):
        self.assertIn('batch.buildErrors[i] ?: "not built"', self.fast)


class MethodSwitchCancel(unittest.TestCase):
    def setUp(self):
        self.manager = read("ShardManager.kt")

    def test_all_three_start_paths_are_marked_as_starting(self):
        self.assertEqual(3, self.manager.count("duringStart {"),
                         "start(), startPinned() and rotate() must all mark the manager")
        for marker, end in (("fun start(", "private fun startLocked("),
                            ("fun startPinned(", "private fun connectFromQueue("),
                            ("fun rotate(", "fun isHealthy(")):
            self.assertIn("duringStart {", body_of(self.manager, marker, end), marker)

    def test_the_cancel_latch_guards_the_listener_wait(self):
        wait = body_of(self.manager, "private fun awaitListener(port: Int)", "private fun logLanSharing(")
        self.assertIn("if (stopRequestedDuringStart) return false", wait)

    def test_both_awaited_paths_name_a_cancelled_listener_wait(self):
        self.assertEqual(1, self.manager.count("connect cancelled while the pinned listener was coming up"))
        self.assertEqual(1, self.manager.count("connect cancelled while the listener was coming up"))

    def test_cancel_test_sets_the_latch_it_reads(self):
        cancel = body_of(self.manager, "fun cancelTest(", "@Synchronized")
        self.assertIn("if (testing.get() <= 0) return", cancel)
        self.assertIn("stopRequestedDuringStart = true", cancel)

    def test_the_queue_walk_names_a_cancel_instead_of_a_failed_config(self):
        walk = body_of(self.manager, "private fun connectFromQueue(", "private fun addressFamily(")
        cancel = walk.find("connect cancelled after")
        retry = walk.find('could not connect (${lastError.ifBlank { "unknown" }})')
        self.assertGreater(cancel, 0, "a cancelled queue walk must name itself")
        self.assertGreater(retry, 0, "the per-node failure log must exist")
        self.assertLess(cancel, retry,
                        "the cancel check must come before the node is counted as failed")
        self.assertIn('lastError = "connect cancelled"', walk)

    def test_the_method_switch_in_the_activity_cancels_the_shard_test(self):
        main = read("MainActivity.kt")
        self.assertEqual(1, main.count('ShardManager.cancelTest("method switched")'))
        i = main.index('ShardManager.cancelTest("method switched")')
        guard = main.rfind("if (protocol != Protocol.SHARD)", 0, i)
        self.assertTrue(guard > 0 and i - guard < 120,
                        "the cancel must sit behind the method-switch guard in updateConnectionMode")
        self.assertTrue(main.rfind("private fun updateConnectionMode", 0, i) > 0,
                        "the cancel must live in updateConnectionMode")


class WinnerHandoff(unittest.TestCase):
    def setUp(self):
        self.manager = read("ShardManager.kt")
        self.fast = body_of(read("WarpIdentityFetcher.kt"),
                            "private fun tryFastShard(", "private fun finishShardProvision(")

    def test_the_winner_is_handed_over_through_a_real_call(self):
        self.assertEqual(1, self.fast.count("ShardManager.adoptWinner(proc, winner)"))
        self.assertIn("fun adoptWinner(proc: Process, node: ShardNode): String?", self.manager)
        self.assertIn("val handoff = ShardManager.adoptWinner(proc, winner)", self.fast)
        self.assertIn("fast winner handoff failed", self.fast)
        self.assertIn("endProcess(proc, \"fast winner not handed over\")", self.fast)

    def test_the_old_listener_is_ended_and_its_port_checked_before_the_winner(self):
        self.assertEqual(1, self.fast.count("ShardManager.prepareWinnerPort(ShardManager.SOCKS_PORT)"))
        self.assertIn("fun prepareWinnerPort(port: Int): Boolean", self.manager)
        prep = self.fast.index("ShardManager.prepareWinnerPort(ShardManager.SOCKS_PORT)")
        launch = self.fast.index("val proc = pb.start()")
        self.assertLess(prep, launch, "the port must be freed before the winner launches")
        self.assertIn("private fun portFree(port: Int): Boolean", self.manager)
        self.assertIn("s.bind(java.net.InetSocketAddress(\"127.0.0.1\", port))", self.manager)

    def test_the_winner_process_is_asked_before_the_port(self):
        alive = self.fast.index("if (!proc.isAlive) break")
        port = self.fast.index("if (portAccepts(ShardManager.SOCKS_PORT, 400)) { up = true; break }")
        self.assertLess(alive, port)

    def test_no_reflection_handoff_is_left_behind(self):
        fetcher = read("WarpIdentityFetcher.kt")
        self.assertNotIn('getDeclaredField("process")', fetcher)
        self.assertNotIn("m.getDeclaredField", fetcher)

    def test_every_process_kill_goes_through_end_process(self):
        self.assertEqual(6, self.fast.count("endProcess("),
                         "cancelled, not-up, failed-handoff, launch-error, probe and the call itself")
        self.assertIn('endProcess(probeProc, "fast probe core")', self.fast)
        self.assertNotIn("probeProc?.destroy()", self.fast)
        fn = body_of(self.fast, "private fun endProcess(", "\n    }")
        self.assertIn("destroyForcibly()", fn)
        self.assertIn("still alive after the kill", fn)
        self.assertIn("could not be ended", fn)


if __name__ == "__main__":
    unittest.main()
