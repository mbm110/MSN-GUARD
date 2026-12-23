import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows", "build.yml")


class FullSuiteContract(unittest.TestCase):
    """3.5.50 item 19: the workflow runs the whole python suite through one
    runner that reports the count and the result, and it never claims a suite
    it does not run."""

    def setUp(self):
        with open(WF, encoding="utf-8") as f:
            self.text = f.read()

    def test_workflow_runs_the_whole_python_suite(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "tests", "run_all.py")),
                        "tests/run_all.py is missing")
        self.assertIn("python3 tests/run_all.py", self.text,
                      "the workflow never runs the full python suite")
        self.assertNotIn("-p 'test_shard_native_wire_ci.py'", self.text,
                         "the workflow must not narrow the suite to one file")

    def test_runner_names_environment_errors_apart_from_code_errors(self):
        with open(os.path.join(ROOT, "tests", "run_all.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("ENV", src, "the runner must report environment errors separately")
        self.assertIn("javac", src, "the runner must know the javac environment error")


if __name__ == "__main__":
    unittest.main()
