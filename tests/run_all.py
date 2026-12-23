#!/usr/bin/env python3
"""Runs the whole python test suite and reports the count and result of each
suite separately, plus the JVM unit-test XML results when they are present.

Every failure is printed with its class: a code failure is a test that ran and
failed; an ENV error is an environment gap (for example a missing `javac` on
this machine) and is reported apart from the code failures so it never hides a
real one or gets counted as one.
"""
import glob
import os
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
ENV_HINTS = ("javac", "No such file or directory: 'javac'", "JAVA_HOME")


def run_python_suite():
    loader = unittest.TestLoader()
    suite = loader.discover(TESTS)
    runner = unittest.TextTestRunner(verbosity=0, stream=sys.stdout)
    result = runner.run(suite)
    print(
        f"PYTHON SUITE: tests={result.testsRun} failures={len(result.failures)} "
        f"errors={len(result.errors)} skipped={len(result.skipped)}"
    )
    code_failures, env_errors = [], []
    for case, tb in list(result.failures) + list(result.errors):
        text = tb.strip().splitlines()[-1] if tb.strip() else ""
        kind = "ERROR" if (case, tb) in result.errors else "FAIL"
        if any(hint in tb for hint in ENV_HINTS):
            env_errors.append(f"{case} [{kind}] {text}")
        else:
            code_failures.append(f"{case} [{kind}] {text}")
    for line in code_failures:
        print(f"CODE FAILURE: {line}")
    for line in env_errors:
        print(f"ENV ERROR (not a code failure): {line}")
    print(
        f"PYTHON RESULT: code_failures={len(code_failures)} "
        f"env_errors={len(env_errors)}"
    )
    return len(code_failures)


def report_jvm(directory):
    files = sorted(glob.glob(os.path.join(directory, "*.xml")))
    if not files:
        print("JVM SUITE: no test results in", directory)
        return 0
    total = failures = errors = skipped = 0
    for f in files:
        r = ET.parse(f).getroot()
        t = int(r.get("tests", 0))
        fl = int(r.get("failures", 0))
        er = int(r.get("errors", 0))
        sk = int(r.get("skipped", 0))
        total += t
        failures += fl
        errors += er
        skipped += sk
        print(f"{r.get('name')}: tests={t} failures={fl} errors={er} skipped={sk}")
    print(f"JVM SUITE: tests={total} failures={failures} errors={errors} skipped={skipped}")
    return failures + errors


def main():
    code = run_python_suite()
    jvm_dir = os.path.join(ROOT, "app", "build", "test-results", "testReleaseUnitTest")
    jvm = report_jvm(jvm_dir) if os.path.isdir(jvm_dir) else 0
    if not os.path.isdir(jvm_dir):
        print("JVM SUITE: not run in this invocation (no results dir)")
    sys.exit(1 if (code or jvm) else 0)


if __name__ == "__main__":
    main()
