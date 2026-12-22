#!/usr/bin/env python3
"""Prints a per-class summary of the JVM unit-test XML results.

Usage: ci_test_report.py <test-results-dir>
"""
import glob
import os
import sys
import xml.etree.ElementTree as ET

d = sys.argv[1] if len(sys.argv) > 1 else "app/build/test-results/testReleaseUnitTest"
files = sorted(glob.glob(os.path.join(d, "*.xml")))
if not files:
    print("no test results in", d)
    sys.exit(0)

total = fail = err = skip = 0
for f in files:
    r = ET.parse(f).getroot()
    t = int(r.get("tests", 0))
    fl = int(r.get("failures", 0))
    er = int(r.get("errors", 0))
    sk = int(r.get("skipped", 0))
    total += t
    fail += fl
    err += er
    skip += sk
    print(f"{r.get('name')}: tests={t} failures={fl} errors={er} skipped={sk}")
    for tc in r.iter("testcase"):
        for bad in list(tc.iter("failure")) + list(tc.iter("error")):
            msg = (bad.get("message") or "").strip().splitlines()
            first = msg[0] if msg else ""
            print(f"  FAIL {tc.get('classname')}.{tc.get('name')}: {first[:200]}")
print(f"TOTAL tests={total} failures={fail} errors={err} skipped={skip}")
