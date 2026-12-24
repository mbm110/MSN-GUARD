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
import re
import subprocess
import sys
import time
import traceback
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, "tests")
# What makes a failure an environment error and not a code failure: a tool the
# machine lacks, or the network refusing a download (a rate limit, a timeout,
# a name that does not resolve). Read on the LAST line of the traceback only.
ENV_HINTS = (
    "No such file or directory: 'javac'",
    "No such file or directory: 'java'",
    "JAVA_HOME is not set",
    "HTTP Error 429",
    "Too Many Requests",
    "HTTP Error 5",
    "urlopen error",
    "Temporary failure in name resolution",
    "Connection timed out",
    "Connection refused",
    "Max retries exceeded",
    "socket.timeout",
    "timed out",
)
START_MARKER = os.environ.get("SUITE_START_FILE", "/tmp/suite-start")


def is_env_error(last_line):
    """True when the exception's own last line names a missing tool or a
    network refusal. A code failure that merely quotes such a word in its
    message ("'x' not found in '# JAVA_HOME'") is read by its exception type
    first and is never an environment error."""
    head = last_line.split(":", 1)[0]
    if re.match(r"^(AssertionError|assertion|AssertionFailed)", head):
        return False
    return any(hint in last_line for hint in ENV_HINTS) or (
        head.startswith(("urllib.error.", "requests.exceptions.", "socket.timeout", "ConnectionResetError",
                         "TimeoutError", "ConnectionError"))
    )


def classify(case, tb, kind="FAIL"):
    """(code_failures, env_errors): an environment-only failure is one whose
    LAST line names a missing tool; anything else is a code failure. Only the
    last line is read — the traceback above it may quote any text, this
    runner's own included (fix 2, item 4)."""
    text = tb.strip().splitlines()[-1] if tb.strip() else ""
    entry = f"{case} [{kind}] {text}"
    if is_env_error(text):
        return [], [entry]
    return [entry], []


ENV_SKIP_REASONS = (
    "CI-only", "ci-only", "not installed", "requires a device", "needs a device",
    "not available on this machine", "no toolchain", "skipped on this host",
)


def is_environment_skip(reason):
    """True when a skip names the machine condition it waits for. Such a skip
    is reported and does not fail the run; any other skip does."""
    return any(word in (reason or "") for word in ENV_SKIP_REASONS)


def skips_are_failures(skipped):
    """A test that was skipped did not run; the suite is not green while any is."""
    return skipped


def exit_code(code_failures, env_errors, jvm_failures, jvm_ran, missing=0, not_run=0, skipped=0):
    """1 when anything failed, when the JVM suite did not run, or when tests
    were discovered but not run (a crashed or half-executed suite), 0 otherwise."""
    if code_failures or env_errors or jvm_failures or missing or not_run or skipped:
        return 1
    return 0 if jvm_ran else 1


def expected_jvm_tests(root):
    """The JVM test classes this build has, by fully-qualified name, read from
    the source tree: every `class X` under app/src/test/java whose own body
    carries a @Test (a file may hold several classes, nested ones included;
    only the ones with a @Test are reported by Gradle)."""
    base = os.path.join(root, "app", "src", "test", "java")
    out = []
    for dirpath, _dirs, names in os.walk(base):
        rel = os.path.relpath(dirpath, base)
        package = "" if rel == "." else ".".join(rel.split(os.sep)) + "."
        for name in names:
            if not name.endswith(".kt"):
                continue
            with open(os.path.join(dirpath, name), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if "@Test" not in text:
                continue
            # each `class X` whose body (up to the next class declaration)
            # carries a @Test is a test class Gradle reports
            decls = [(m.start(), m.group(1)) for m in re.finditer(
                r"(?m)^\s*(?:@[\w.]+(?:\([^\n]*\))?\s*)*(?:internal |private )?(?:open |abstract )?class\s+(\w+)", text)]
            for n, (pos, cls) in enumerate(decls):
                end = decls[n + 1][0] if n + 1 < len(decls) else len(text)
                if "@Test" in text[pos:end]:
                    out.append(package + cls)
    return sorted(set(out))
def count_note(discovered, ran):
    """The difference between the discovered and the ran python test count, or ""."""
    if discovered == ran:
        return ""
    return (
        f"PYTHON COUNT: discovered={discovered} ran={ran} "
        f"(a difference means some tests were collected but not executed)"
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
            # the same classifier as the main path, on the last line only
            c, e = classify(label, tb, "ERROR")
            code += c
            env += e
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
    # A skipped test did not pass. A skip is accepted only when it names the
    # machine condition it waits for (an environment skip: no toolchain, no
    # device, CI-only); a skip with no such reason is a failure.
    hard_skips = [
        (case, reason) for case, reason in result.skipped
        if not is_environment_skip(reason)
    ]
    if hard_skips:
        print("PYTHON SUITE: SKIPPED — " + ", ".join(
            f"{case} ({reason[:80]})" for case, reason in hard_skips[:6]))
        code_failures.append(f"{len(hard_skips)} skipped test(s) (a skipped test did not pass)")
    for case, tb in list(result.failures) + list(result.errors):
        text = tb.strip().splitlines()[-1] if tb.strip() else ""
        kind = "ERROR" if (case, tb) in result.errors else "FAIL"
        c, e = classify(case, tb, kind)
        code_failures += c
        env_errors += e
    code_failures += m_code
    env_errors += m_env
    for line in code_failures:
        print(f"CODE FAILURE: {line}")
    for line in env_errors:
        print(f"ENV ERROR (not a code failure): {line}")
    print(
        f"PYTHON RESULT: code_failures={len(code_failures)} "
        f"env_errors={len(env_errors)} discovered={discovered} ran={ran}"
    )
    return len(code_failures), len(env_errors), discovered, ran


def expected_test_methods(root=ROOT):
    """Every JVM test method of the tree, as the runner's class list names the
    class — `package.Class.method`, from the same scan as expected_jvm_tests
    (a class is the declaration whose own body, up to the next declaration,
    carries the @Test). (3.5.51 piece two, fix 2, item 4: the expected list is
    the tests themselves, not only the classes.)"""
    base = os.path.join(root, "app", "src", "test", "java")
    out = []
    for dirpath, _dirs, names in os.walk(base):
        rel = os.path.relpath(dirpath, base)
        package = "" if rel == "." else ".".join(rel.split(os.sep)) + "."
        for name in names:
            if not name.endswith(".kt"):
                continue
            with open(os.path.join(dirpath, name), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if "@Test" not in text:
                continue
            decls = [(m.start(), m.group(1)) for m in re.finditer(
                r"(?m)^\s*(?:@[\w.]+(?:\([^\n]*\))?\s*)*(?:internal |private )?(?:open |abstract )?class\s+(\w+)", text)]
            for n, (pos, cls) in enumerate(decls):
                end = decls[n + 1][0] if n + 1 < len(decls) else len(text)
                body = text[pos:end]
                for m in re.finditer(r"@Test(?:\([^\n]*\))?\s*(?:\n\s*@[\w.]+(?:\([^\n]*\))?\s*)*fun\s+(\w+)\s*\(", body):
                    out.append(f"{package}{cls}.{m.group(1)}")
    return sorted(set(out))


def report_jvm(directory, started_at, incomplete=None, expected=None, expected_methods=None):
    """Failure count of this run's JVM XML, or None when this run has none.

    None means NOT RUN: no XML, or every XML is older than [started_at].
    A caller must never print a green JVM result for None.

    3.5.51 piece-two item 2: a batch where some result files are stale is
    INCOMPLETE — the stale ones are not this run's result and the run is not
    green; [incomplete] (a list, when the caller passes one) gets a reason.
    """
    expected = expected if expected is not None else expected_jvm_tests(ROOT)
    expected_methods = expected_methods if expected_methods is not None else expected_test_methods()
    files = sorted(glob.glob(os.path.join(directory, "*.xml")))
    if not files:
        print(f"JVM SUITE: NOT RUN — no test results in {directory} ({len(expected)} test class(es) in the tree)")
        return None
    fresh = [f for f in files if os.path.getmtime(f) >= started_at]
    stale = len(files) - fresh.__len__()
    if not fresh:
        print(
            f"JVM SUITE: NOT RUN — all {stale} result file(s) in {directory} "
            "are older than this run"
        )
        return None
    total = failures = errors = skipped = 0
    zero = []
    skipped_one = []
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
        # a fresh result with no test at all (the class crashed before its
        # first test) or with every test skipped is not a pass for that class
        if t == 0 or (t > 0 and sk == t):
            zero.append(r.get("name"))
        if sk > 0:
            skipped_one.append(f"{r.get('name')} ({sk})")
    reported = {os.path.basename(f)[5:-4] for f in fresh}
    missing = sorted(set(expected) - reported)
    if stale:
        print(
            f"JVM SUITE: INCOMPLETE — {stale} result file(s) older than this run "
            "are not counted and the run is not green"
        )
        if incomplete is not None:
            incomplete.append(f"{stale} stale result file(s)")
    if skipped_one:
        # a test that did not run did not pass: one skipped test is red
        print("JVM SUITE: SKIPPED — " + ", ".join(skipped_one[:6]))
        if incomplete is not None:
            incomplete.append(f"{sum(int(x.split('(')[1][:-1]) for x in skipped_one)} skipped JVM test(s)")
    if zero:
        print(
            f"JVM SUITE: INCOMPLETE — {len(zero)} result file(s) of this run hold no "
            "test or only skipped ones (a class that crashed before its first test): "
            + ", ".join(zero[:6])
        )
        if incomplete is not None:
            incomplete.append(f"{len(zero)} result file(s) without a test")
    # every expected test method must have been reported by name
    ran_methods = set()
    for f in fresh:
        for tc in ET.parse(f).getroot().iter("testcase"):
            ran_methods.add(f"{tc.get('classname', '')}.{tc.get('name')}")
    missing_methods = sorted(set(expected_methods) - ran_methods)
    if missing_methods:
        print(
            f"JVM SUITE: INCOMPLETE — {len(missing_methods)} of {len(expected_methods)} expected "
            "test method(s) reported nothing for this run; the first few: "
            + ", ".join(missing_methods[:6])
        )
        if incomplete is not None:
            incomplete.append(f"{len(missing_methods)} expected test method(s) without a result")
    if missing:
        print(
            f"JVM SUITE: INCOMPLETE — {len(missing)} of {len(expected)} test class(es) "
            "in the tree reported nothing for this run (crashed, or not reached); "
            "the first few: " + ", ".join(missing[:6])
        )
        if incomplete is not None:
            incomplete.append(f"{len(missing)} test class(es) without a result")
    if stale or missing or zero or missing_methods or skipped_one:
        return max(failures + errors, 1)
    print(f"JVM SUITE: tests={total} failures={failures} errors={errors} skipped={skipped}")
    return failures + errors


def main():
    started_at = run_started_at()
    code, env, discovered, ran = run_python_suite()
    jvm_dir = os.path.join(ROOT, "app", "build", "test-results", "testReleaseUnitTest")
    incomplete = []
    jvm = report_jvm(jvm_dir, started_at, incomplete)
    jvm_ran = jvm is not None
    missing = max(discovered - ran, 0)
    print(
        f"SUITE RESULT: python_code_failures={code} python_env_errors={env} "
        + (f"jvm_failures={jvm}" if jvm_ran else "jvm=NOT RUN")
        + (f" jvm_incomplete=1 ({'; '.join(incomplete)})" if incomplete else "")
        + (f" python_missing={missing}" if missing else "")
    )
    sys.exit(exit_code(code, env, jvm or 0, jvm_ran and not incomplete, missing, not_run=missing))


if __name__ == "__main__":
    main()
