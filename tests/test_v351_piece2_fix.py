"""3.5.51 piece two, correction round — items 3 and 5 (runner truth, swap guard).

Item 3 drives tests/run_all.py as the CI does: a crash half-way with a few
fresh XML files must be red, the expected test list must be the measure, and a
discovered-vs-ran difference must reach the exit code. Removing the call of the
module-level tests must turn these red.
Item 5 reads the swap's generation guard: the selection and protocol checks
must run inside the queued start, and a rail change, the main dial and a
manual stop must advance the generation.
"""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_runner():
    spec = importlib.util.spec_from_file_location("run_all_fix", ROOT / "tests" / "run_all.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExpectedTestList(unittest.TestCase):
    """item 3 — the JVM verdict is taken against the list of tests this build has."""

    def test_expected_jvm_tests_are_read_from_the_source_tree(self):
        r = load_runner()
        expected = r.expected_jvm_tests(ROOT)
        # the real tree: every @Test in every src/test file, by class
        self.assertGreater(len(expected), 60)
        self.assertIn("com.msnguard.vpn.V351Piece2FixTest", expected)

    def test_a_crash_half_way_with_a_few_fresh_xml_files_is_red(self):
        r = load_runner()
        with tempfile.TemporaryDirectory() as d:
            started = time.time() - 1
            # three fresh files, but the suite has hundreds of classes: the run
            # crashed after them
            for i in range(3):
                pathlib.Path(d, f"TEST-C{i}.xml").write_text(
                    '<testsuite name="com.msnguard.vpn.C%d" tests="5" failures="0" errors="0" skipped="0"/>' % i
                )
            incomplete = []
            self.assertIsNotNone(r.report_jvm(d, started, incomplete))
            self.assertTrue(incomplete, "a few fresh XML files must not report a finished suite")

    def test_a_finished_suite_is_green_only_when_every_expected_class_reported(self):
        r = load_runner()
        with tempfile.TemporaryDirectory() as d:
            started = time.time() - 1
            expected = r.expected_jvm_tests(ROOT)
            methods = r.expected_test_methods()
            by_class = {}
            for m in methods:
                cls, method = m.rsplit(".", 1)
                by_class.setdefault(cls, []).append(method)
            for name in expected:
                names = by_class.get(name, [])
                cases = "".join('<testcase classname="%s" name="%s"/>' % (name, m) for m in names)
                pathlib.Path(d, "TEST-" + name + ".xml").write_text(
                    '<testsuite name="%s" tests="%d" failures="0" errors="0" skipped="0">%s</testsuite>' % (name, len(names), cases)
                )
            incomplete = []
            self.assertEqual(0, r.report_jvm(d, started, incomplete))
            self.assertFalse(incomplete)

    def test_the_exit_code_carries_a_discovered_ran_difference(self):
        r = load_runner()
        # a difference with no failure and no error must still be red
        self.assertEqual(1, r.exit_code(0, 0, 0, True, missing=1))
        self.assertEqual(0, r.exit_code(0, 0, 0, True, missing=0))
        self.assertNotEqual(r.count_note(2394, 2366), "")


class ModuleLevelCallIsWired(unittest.TestCase):
    """item 3 — removing the module-level run call makes the runner red."""

    def test_run_python_suite_runs_the_module_level_tests_and_counts_them(self):
        r = load_runner()
        ran, code, env = r.run_module_level_tests(str(ROOT / "tests"))
        self.assertGreaterEqual(ran, 28)
        self.assertEqual([], code)
        # run_python_suite's own totals include them
        src = (ROOT / "tests" / "run_all.py").read_text(encoding="utf-8")
        body = src[src.index("def run_python_suite("):src.index("def report_jvm(")]
        self.assertIn("run_module_level_tests(TESTS)", body)
        self.assertIn("ran = result.testsRun + m_ran", body)


class SwapGuardInsideTheQueue(unittest.TestCase):
    """item 5 — the queued start re-checks inside the post, and every user action advances the generation."""

    @classmethod
    def setUpClass(cls):
        cls.ui = (ROOT / "app/src/main/java/com/msnguard/vpn/MainActivity.kt").read_text(encoding="utf-8")

    def queued(self):
        start = self.ui.index("if (masterDnsSwitchPending) {")
        return self.ui[start:start + 1600]

    def test_selection_and_protocol_are_checked_inside_the_post(self):
        body = self.queued()
        post = body[body.index("window.decorView.post {"):body.index("renderMasterDnsBar()")]
        self.assertIn("val stillSelected", post)
        self.assertIn("val stillDns = selectedProtocol == Protocol.MASTERDNS", post)
        self.assertIn("!dnsSwitchGuard.takeIfStillArmed(seq)) return@post", post)

    def test_rail_change_advances_the_generation(self):
        body = self.ui[self.ui.index("private fun updateConnectionMode("):]
        body = body[:body.index("\n    private fun ")]
        self.assertIn("dnsSwitchGuard.retire()", body)
        self.assertIn("masterDnsSwitchPending = false", body)

    def test_main_dial_advances_the_generation(self):
        body = self.ui[self.ui.index("private fun onMainDialTapped("):]
        body = body[:body.index("\n    private fun ")]
        self.assertIn("dnsSwitchGuard.retire()", body)
        self.assertIn("masterDnsSwitchPending = false", body)

    def test_manual_stop_advances_the_generation(self):
        body = self.ui[self.ui.index("private fun disconnectTunnelFromUi("):]
        body = body[:body.index("\n    private fun ")]
        self.assertIn("dnsSwitchGuard.retire()", body)
        self.assertIn("masterDnsSwitchPending = false", body)


if __name__ == "__main__":
    unittest.main()
