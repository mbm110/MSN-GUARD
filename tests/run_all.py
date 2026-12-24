#!/usr/bin/env python3
"""Runs the whole python test suite and reports the count and result of each
suite separately, plus the JVM unit-test XML results when they are present.

Every failure is printed with its class: a code failure is a test that ran and
failed; an ENV error is an environment gap (for example a missing `javac` on
this machine) and is reported apart from the code failures so it never hides a
real one or gets counted as one.

3.5.51 item 13 — the runner tells the truth:
  - an ENV error makes the exit code red (it is not a note beside a green run);
  - a suite that did not run is NOT reported green: when the JVM XML is missing
    or older than this run's start marker the run exits non-zero and says so;
  - stale XML from an earlier run is never counted as this run's result;
  - a difference between the discovered and the ran python test count is
    explained on its own line.
"""
import ast
import glob
import importlib.util
import os
import subprocess
import sys
import time
import traceback
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
ENV_HINTS = ("javac", "No such file or directory: 'javac'", "JAVA_HOME")
START_MARKER = os.environ.get("SUITE_START_FILE", "/tmp/suite-start")


def exit_code(code_failures, env_errors, jvm_failures, jvm_ran):
    """1 when anything failed or when the JVM suite did not run, 0 otherwise."""
    if code_failures or env_errors or jvm_failures:
        return 1
    return 0 if jvm_ran else 1


def count_note(discovered, ran):
    """Explains a discovered-vs-ran count difference; empty when equal."""
    if discovered == ran:
        return ""
    return (
        f"python count: discovered={discovered} but ran={ran}; "
        "the difference is test cases that could not be loaded or instantiated "
        "(import / setUpClass error) and are listed below as errors"
    )


def run_started_at():
    try:
        with open(START_MARKER) as f:
            return float(f.read().strip())
    except Exception:
        return time.time()


def _module_level_files(directory):
    """(path, names) for every tests/test_*.py that defines plain `def test_*()`
    at module level — read from the source tree, without importing anything."""
    out = []
    for path in sorted(glob.glob(os.path.join(directory, "test_*.py"))):
        try:
            with open(path, encoding="utf-8") as f:
                tree = ast.parse(f.read(), path)
        except Exception:
            continue
        names = [
            n.name for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
        ]
        if names:
            out.append((path, names))
    return out


def module_level_count(directory):
    """3.5.51 piece-two item 2: how many module-level python tests exist."""
    return sum(len(names) for _, names in _module_level_files(directory))


def module_level_functions(directory):
    """(label, function) for each module-level python test, in file order.

    unittest only collects TestCase methods, so a plain `def test_x()` at module
    level was defined but never run. The label is file.function; a module that
    cannot be imported comes back with None so the run reports it."""
    found = []
    for path, names in _module_level_files(directory):
        stem = os.path.basename(path)[:-3]
        spec = importlib.util.spec_from_file_location("mlt_" + stem, path)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception as e:
            found.append((stem + " <import>", None))
            continue
        for name in names:
            found.append((stem + "." + name, getattr(mod, name, None)))
    return found


def run_module_level_tests(directory):
    """Runs the module-level tests; returns (ran, code_failures, env_errors)."""
    ran = 0
    code, env = [], []
    for label, fn in module_level_functions(directory):
        if fn is None:
            code.append(f"{label} [ERROR] module could not be imported")
            continue
        ran += 1
        try:
            fn()
        except Exception:
            tb = traceback.format_exc()
            text = tb.strip().splitlines()[-1] if tb.strip() else ""
            if any(hint in tb for hint in ENV_HINTS):
                env.append(f"{label} [ERROR] {text}")
            else:
                code.append(f"{label} [FAIL] {text}")
    return ran, code, env


def run_python_suite():
    loader = unittest.TestLoader()
    suite = loader.discover(TESTS)
    discovered = suite.countTestCases() + module_level_count(TESTS)
    runner = unittest.TextTestRunner(verbosity=0, stream=sys.stdout)
    result = runner.run(suite)
    # 3.5.51 piece-two item 2: the plain module-level tests run too and count in
    # the same totals — they were defined here for years and never executed.
    m_ran, m_code, m_env = run_module_level_tests(TESTS)
    ran = result.testsRun + m_ran
    print(
        f"PYTHON SUITE: tests={ran} failures={len(result.failures) + len(m_code)} "
        f"errors={len(result.errors) + len(m_env)} skipped={len(result.skipped)}"
    )
    note = count_note(discovered, ran)
    if note:
        print(note)
    code_failures, env_errors = [], []
    for case, tb in list(result.failures) + list(result.errors):
        text = tb.strip().splitlines()[-1] if tb.strip() else ""
        kind = "ERROR" if (case, tb) in result.errors else "FAIL"
        if any(hint in tb for hint in ENV_HINTS):
            env_errors.append(f"{case} [{kind}] {text}")
        else:
            code_failures.append(f"{case} [{kind}] {text}")
    code_failures += m_code
    env_errors += m_env
    for line in code_failures:
        print(f"CODE FAILURE: {line}")
    for line in env_errors:
        print(f"ENV ERROR (not a code failure): {line}")
    print(
        f"PYTHON RESULT: code_failures={len(code_failures)} "
        f"env_errors={len(env_errors)}"
    )
    return len(code_failures), len(env_errors)


def report_jvm(directory, started_at, incomplete=None):
    """Failure count of this run's JVM XML, or None when this run has none.

    None means NOT RUN: no XML, or every XML is older than [started_at].
    A caller must never print a green JVM result for None.

    3.5.51 piece-two item 2: a batch where some result files are stale is
    INCOMPLETE — the stale ones are not this run's result and the run is not
    green; [incomplete] (a list, when the caller passes one) gets a reason.
    """
    files = sorted(glob.glob(os.path.join(directory, "*.xml")))
    if not files:
        print("JVM SUITE: NOT RUN — no test results in", directory)
        return None
    fresh = [f for f in files if os.path.getmtime(f) >= started_at]
    stale = len(files) - len(fresh)
    if not fresh:
        print(
            f"JVM SUITE: NOT RUN — all {stale} result file(s) in {directory} "
            "are older than this run"
        )
        return None
    total = failures = errors = skipped = 0
    for f in fresh:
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
    if stale:
        print(
            f"JVM SUITE: INCOMPLETE — {stale} result file(s) older than this run "
            "are not counted and the run is not green"
        )
        if incomplete is not None:
            incomplete.append(f"{stale} stale result file(s)")
        return max(failures + errors, 1)
    print(f"JVM SUITE: tests={total} failures={failures} errors={errors} skipped={skipped}")
    return failures + errors


def main():
    started_at = run_started_at()
    code, env = run_python_suite()
    jvm_dir = os.path.join(ROOT, "app", "build", "test-results", "testReleaseUnitTest")
    incomplete = []
    jvm = report_jvm(jvm_dir, started_at, incomplete)
    jvm_ran = jvm is not None
    print(
        f"SUITE RESULT: python_code_failures={code} python_env_errors={env} "
        + (f"jvm_failures={jvm}" if jvm_ran else "jvm=NOT RUN")
        + (f" jvm_incomplete=1 ({'; '.join(incomplete)})" if incomplete else "")
    )
    sys.exit(exit_code(code, env, jvm or 0, jvm_ran and not incomplete))


if __name__ == "__main__":
    main()
