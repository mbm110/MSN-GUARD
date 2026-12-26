"""3.5.60 — the cleanup items, pinned on the source text of production files.

  item 3: the dead paths are gone from production — ShardConfigs.echHelperProblem
          (no production caller left once every connect path runs the one build,
          ShardManager.checkAndBuild) and ShardConfigs.probeConfig (no caller at
          all). No production file may still name them.
  item 4: the core check's answer is a value of its own — ShardManager.checkAndBuild
          returns a Checked and does not write the shared lastError field; every
          caller reads the answer it got back instead of the field.

Reference: patterniha/PattNG has no such pair of functions and no lastError field
(it asks the core through EchOutbound.serialize, CoreOutboundBuilder/EchOutbound.kt),
so nothing here is copied; every pin is on this app's own promise.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/main/java/com/msnguard/vpn"


def read(name):
    return (SRC / name).read_text(encoding="utf-8")


def block(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i)]


def head(text, start, length):
    i = text.index(start)
    return text[i:i + length]


class DeadPathsTest(unittest.TestCase):
    def setUp(self):
        self.configs = read("ShardConfigs.kt")

    def test_the_ech_helper_problem_path_is_gone(self):
        self.assertNotIn("fun echHelperProblem(", self.configs)

    def test_the_probe_config_path_is_gone(self):
        self.assertNotIn("fun probeConfig(", self.configs)

    def test_no_production_file_still_names_them(self):
        for path in sorted(SRC.rglob("*.kt")):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("echHelperProblem", text, str(path))
            self.assertNotIn("probeConfig", text, str(path))


class IndependentResultTest(unittest.TestCase):
    def setUp(self):
        self.manager = read("ShardManager.kt")

    def test_the_one_build_answers_with_a_value_of_its_own(self):
        self.assertIn("sealed class Checked", self.manager)

    def test_check_and_build_does_not_write_the_shared_field(self):
        body = block(self.manager, "fun checkAndBuild(", "private const val TAG")
        self.assertIn("): Checked {", body)
        self.assertNotIn("lastError", body)

    def test_the_shared_field_is_not_where_the_answer_is_read(self):
        for name in ("ShardManager.kt", "WarpExitManager.kt", "WarpIdentityFetcher.kt",
                     "ShardRealDelayTester.kt"):
            text = read(name)
            self.assertNotIn("lastError = ShardManager.lastError", text, name)
        fast = block(read("WarpIdentityFetcher.kt"),
                     "private fun tryFastShard(", "private fun finishShardProvision")
        self.assertNotIn("ShardManager.lastError", fast)

    def test_the_split_path_writes_its_reason_back_to_the_field(self):
        # the answer comes back as a value; the split path turns it into the
        # user-visible lastError it always was, then drops the candidate
        split = block(self.manager, "private fun startSmartSplit(", "private fun awaitListener(")
        self.assertIn('lastError = "Smart Split ${profile.attempt}: ', split)


class CallSitesTest(unittest.TestCase):
    """3.5.60 audit: the one build's real call sites are counted and each one is
    pinned, so deleting a real call site — or its answer handling — turns this
    suite red instead of passing quietly."""

    def test_the_one_build_has_exactly_seven_real_call_sites(self):
        total = 0
        per_file = {}
        for path in sorted(SRC.rglob("*.kt")):
            text = path.read_text(encoding="utf-8")
            n = text.count("checkAndBuild(") - text.count("fun checkAndBuild(")
            if n:
                per_file[path.name] = n
            total += n
        self.assertEqual(7, total, per_file)
        self.assertEqual({"ShardManager.kt": 3, "WarpExitManager.kt": 1,
                          "WarpIdentityFetcher.kt": 2, "ShardRealDelayTester.kt": 1}, per_file)

    def test_every_call_site_takes_the_answer_as_its_own_value(self):
        manager = read("ShardManager.kt")
        self.assertIn("val checked = checkAndBuild(", head(manager, "fun startPinned(", 3000))
        self.assertIn(
            "val checked = checkAndBuild(context, node, listenHost, port, logLevel, browserDnsTcp = true)",
            manager)
        self.assertIn("val checked = checkAndBuild(", head(manager, "private fun startSmartSplit(", 6000))
        self.assertEqual(3, manager.count("if (checked !is Checked.Built)"))
        warp = read("WarpExitManager.kt")
        self.assertIn("val checked = ShardManager.checkAndBuild(", warp)
        self.assertIn("if (checked !is ShardManager.Checked.Built)", warp)
        fetcher = read("WarpIdentityFetcher.kt")
        self.assertEqual(2, fetcher.count("val checked = ShardManager.checkAndBuild("))
        self.assertEqual(1, fetcher.count("if (checked !is ShardManager.Checked.Built)"))
        self.assertEqual(1, fetcher.count("if (checked is ShardManager.Checked.Built) null else checked.problem"))
        tester = read("ShardRealDelayTester.kt")
        self.assertIn("if (checked is ShardManager.Checked.Built) null else checked.problem", tester)
        for name in ("WarpIdentityFetcher.kt", "ShardRealDelayTester.kt"):
            self.assertNotIn(
                "?.text ?: checked.problem", read(name),
                f"{name}: a tunnelCheck answer is the refusal reason (null = loaded), not the config text")


if __name__ == "__main__":
    unittest.main()
