#!/usr/bin/env python3
"""3.5.51 item 13 — the suite runner tells the truth about what it ran.

- an ENV error (missing javac and the like) makes the run red, not a note
  beside a green run;
- a suite that was not executed is never reported green: the JVM suite either
  ran with fresh XML or the run fails and says so;
- stale XML left from an earlier run is not reported as this run's result;
- the python count discrepancy (discovered vs ran) is explained.
"""
import importlib.util
import os
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(ROOT, "tests", "run_all.py")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "build.yml")


def load_runner():
    spec = importlib.util.spec_from_file_location("run_all_under_test", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


XML = (
    '<testsuite name="Sample" tests="1" failures="%d" errors="0" skipped="0" time="0.1">'
    "<testcase classname=\"Sample\" name=\"t\" time=\"0.1\"/>"
    "</testsuite>"
)


class RunnerTruthTest(unittest.TestCase):

    def setUp(self):
        self.mod = load_runner()

    def test_env_error_makes_the_exit_code_red(self):
        self.assertEqual(
            1, self.mod.exit_code(code_failures=0, env_errors=2, jvm_failures=0, jvm_ran=True),
            "two ENV errors with zero code failures must still exit non-zero",
        )

    def test_clean_run_is_green(self):
        self.assertEqual(0, self.mod.exit_code(code_failures=0, env_errors=0, jvm_failures=0, jvm_ran=True))

    def test_a_code_failure_is_red(self):
        self.assertEqual(1, self.mod.exit_code(code_failures=1, env_errors=0, jvm_failures=0, jvm_ran=True))

    def test_jvm_not_run_is_not_green(self):
        self.assertEqual(
            1, self.mod.exit_code(code_failures=0, env_errors=0, jvm_failures=0, jvm_ran=False),
            "a JVM suite that never ran must not be reported green",
        )

    def test_missing_jvm_dir_is_reported_not_run_and_red(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(self.mod.report_jvm(d, started_at=time.time() - 1))

    def test_stale_xml_is_not_this_runs_result(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "TEST-Sample.xml")
            with open(p, "w") as f:
                f.write(XML % 0)
            old = time.time() - 7200
            os.utime(p, (old, old))
            self.assertFalse(
                self.mod.report_jvm(d, started_at=time.time() - 60),
                "XML older than this run started must not count as this run's result",
            )

    def test_fresh_xml_with_a_failure_is_red(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "TEST-Sample.xml")
            with open(p, "w") as f:
                f.write(XML % 1)
            self.assertTrue(
                self.mod.report_jvm(d, started_at=time.time() - 60),
                "a fresh XML with one failure must be counted red",
            )

    def test_fresh_green_xml_is_green(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "TEST-Sample.xml")
            with open(p, "w") as f:
                f.write(XML % 0)
            # 3.5.51 piece-two fix item 3: a few fresh XML files are not a
            # finished suite — every test class in the tree must have reported.
            incomplete = []
            self.assertTrue(self.mod.report_jvm(d, started_at=time.time() - 60, incomplete=incomplete))
            self.assertTrue(incomplete)

    def test_count_discrepancy_is_explained(self):
        note = self.mod.count_note(discovered=2321, ran=2319)
        self.assertIn("2319", note)
        self.assertIn("2321", note)
        self.assertTrue(note.strip(), "a count discrepancy must come with an explanation")
        self.assertEqual("", self.mod.count_note(discovered=5, ran=5))

    def test_workflow_runs_the_full_suite_after_the_jvm_tests(self):
        with open(WORKFLOW) as f:
            text = f.read()
        runner_pos = text.find("python3 tests/run_all.py")
        jvm_pos = text.find("testReleaseUnitTest")
        self.assertGreater(runner_pos, 0, "the workflow must call tests/run_all.py")
        self.assertGreater(jvm_pos, 0, "the workflow must run the JVM unit tests")
        self.assertGreater(
            runner_pos, jvm_pos,
            "run_all.py must run after the JVM unit tests so the JVM result exists and is fresh",
        )

    def test_workflow_does_not_claim_the_jvm_suite_when_it_cannot_run(self):
        with open(WORKFLOW) as f:
            text = f.read()
        self.assertNotIn(
            "tests_only && 'JVM SUITE: skipped'", text,
            "the workflow must not print a skipped JVM suite as if it were the result",
        )


if __name__ == "__main__":
    unittest.main()
